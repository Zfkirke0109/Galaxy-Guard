#!/usr/bin/env python3
"""Issue 13.5: one command for a device run.

Reads the five device fields that docs/Android_and_Release.md lists, installs the commit's debug app and its
instrumented tests with `adb install -r`, which keeps the app's data, runs the instrumented suites and then the
performance harness with `am instrument -r`, and writes a JSON record: the device fields, the commit, the APK digests
and each test's outcome. The record holds no serial number.

It never uninstalls, clears data or changes a setting, and it refuses a device below SDK 28 (Android 9), the app's
minSdk. When an install is refused, it says what there is to decide, and leaves the decision to the device's owner.

    python3 tools/device_check.py --plan           # print the commands; ask the device nothing
    python3 tools/device_check.py --fields-only    # read the five fields; install nothing
    python3 tools/device_check.py                  # the base channel: the suites, then the harness
    python3 tools/device_check.py --channel inventory --suite suites
    python3 tools/device_check.py --suite harness --budgets s26

Exit status: 0 when every test ran and passed, or the fields were read; 1 when a test failed or a run did not
complete; 2 when the tool refused before any test ran. A refusal writes no record.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

APP_ID = "com.zfkirke0109.threatscanner"
RUNNER = APP_ID + ".test/androidx.test.runner.AndroidJUnitRunner"
HARNESS = APP_ID + ".performance.ScanPerformanceTest"
MIN_SDK = 28
PROPS = (("model", "ro.product.model"), ("sdk", "ro.build.version.sdk"), ("abi", "ro.product.cpu.abi"),
         ("verified_boot", "ro.boot.verifiedbootstate"))
# AOSP's shell has getconf since Android 10 (SDK 29). On Android 9, the kernel's listing of the shell's own memory
# gives the page size.
GETCONF_SDK = 29
GETCONF = ("shell", "getconf", "PAGE_SIZE")
SMAPS = ("shell", "grep", "-m", "1", "KernelPageSize", "/proc/self/smaps")
CHANNELS = ("base", "inventory")
SUITES = ("all", "suites", "harness")
BUDGETS = ("s26",)
SCHEMA = "ats-device-run-v1"

MAX_FIELD = 64                  # characters kept of a device field
MAX_NAME = 512                  # characters kept of a test's class or name, or of a status key
MAX_DETAIL = 8192               # characters kept of a stack, a status value or a run's message
MAX_TESTS = 2000                # tests kept from one run
MAX_REPORTS = 200               # statuses kept from one test, or from a run outside any test
MAX_KEYS = 64                   # keys kept from one status
MAX_OUTPUT = 32 * 1024 * 1024   # bytes read from one command

QUERY_TIMEOUT = 60
INSTALL_TIMEOUT = 600
RUN_TIMEOUT = 4 * 60 * 60

STATUS, STATUS_CODE = "INSTRUMENTATION_STATUS: ", "INSTRUMENTATION_STATUS_CODE: "
RESULT, CODE = "INSTRUMENTATION_RESULT: ", "INSTRUMENTATION_CODE: "
START = 1
OUTCOMES = {0: "passed", -1: "error", -2: "failed", -3: "ignored", -4: "assumption_failure"}
COUNTED = ("passed", "failed", "error", "ignored", "assumption_failure", "incomplete")


class Refused(Exception):
    """The tool stops before any test runs, and writes no record."""


def printable(text, limit, keep=""):
    """[text] with each character a terminal could act on shown as its code point, cut to at most [limit] characters."""
    shown = "".join(c if c.isprintable() or c in keep else f"U+{ord(c):04X}" for c in text)
    return shown if len(shown) <= limit else shown[:limit - 1] + "\N{HORIZONTAL ELLIPSIS}"


def detail(text):
    return printable(text, MAX_DETAIL, keep="\n\t")


def parse_instrumentation(text):
    """The tests and statuses in the output of `am instrument -r`, each part bounded.

    Each test has its class, its name, its outcome, the stack of a failure, and the statuses it sent itself while it
    ran, as the harness sends its measurements. A test that started and never finished is incomplete. Statuses sent
    outside any test, such as the one that says the instrumentation could not start, are kept with the run. The run is
    complete when the runner ended normally and every test it started finished.
    """
    run = {"completed": False, "code": None, "message": "", "tests": [], "reports": [], "truncated": False}
    tests = run["tests"]
    current = None                  # the test started and not yet finished
    block, result = {}, {}          # the status being read; the run's result
    value = None                    # (values, key) of a value that may continue on the next lines
    stray = []                      # lines that belong to no value

    def put(values, line):
        key, _, start = line.partition("=")
        if key not in values and len(values) >= MAX_KEYS:
            run["truncated"] = True
            return (None, None)
        values[key] = start[:MAX_DETAIL]
        return (values, key)

    for line in text.split("\n"):
        if line.endswith("\r"):
            line = line[:-1]
        if line.startswith(STATUS):
            value = put(block, line[len(STATUS):])
        elif line.startswith(STATUS_CODE):
            current = end_status(run, block, number(line[len(STATUS_CODE):]), current)
            block, value = {}, None
        elif line.startswith(RESULT):
            value = put(result, line[len(RESULT):])
        elif line.startswith(CODE):
            run["code"], value = number(line[len(CODE):]), None
        elif value is not None:
            values, key = value
            if values is not None and len(values[key]) < MAX_DETAIL:
                values[key] = (values[key] + "\n" + line)[:MAX_DETAIL]
        elif line.strip() and sum(len(s) for s in stray) < MAX_DETAIL:
            stray.append(line)

    for test in tests:
        test["detail"] = detail(test["detail"])
    messages = [result.get("shortMsg"), result.get("longMsg")]
    messages += [status.get("Error") for status in run["reports"]] + stray
    run["message"] = detail("\n".join(m for m in messages if m))
    run["counts"] = {outcome: sum(1 for t in tests if t["outcome"] == outcome) for outcome in COUNTED}
    run["completed"] = run["code"] == -1 and current is None and run["counts"]["incomplete"] == 0
    return run


def number(text):
    text = text.strip()
    return int(text) if re.fullmatch(r"-?[0-9]{1,9}", text) else None


def end_status(run, block, code, current):
    """Files one status: a test's start or end, or a status of its own. Returns the test now running."""
    cls, name = block.get("class"), block.get("test")
    if cls is not None and name is not None and (code == START or code in OUTCOMES):
        cls, name = printable(cls, MAX_NAME), printable(name, MAX_NAME)
        if code == START or current is None or (current["class"], current["name"]) != (cls, name):
            current = {"class": cls, "name": name, "outcome": "incomplete", "detail": "", "reports": []}
            if len(run["tests"]) < MAX_TESTS:
                run["tests"].append(current)
            else:
                run["truncated"] = True
        if code == START:
            return current
        current["outcome"] = OUTCOMES[code]
        current["detail"] = block.get("stack", "")
        return None
    status = {printable(key, MAX_NAME): detail(value) for key, value in block.items()}
    reports = current["reports"] if current is not None else run["reports"]
    if len(reports) < MAX_REPORTS:
        reports.append(status)
    else:
        run["truncated"] = True
    return current


def run_command(command, timeout):
    """Runs [command] and returns its exit status (None after [timeout] seconds), stdout and stderr, each cut at
    MAX_OUTPUT bytes."""
    try:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as e:
        raise Refused(f"Could not run {command[0]}: {e.strerror or e}. Pass --adb with the path to adb.") from e
    outputs = [bytearray(), bytearray()]

    def drain(pipe, into):
        for chunk in iter(lambda: pipe.read(65536), b""):
            into += chunk[:max(0, MAX_OUTPUT - len(into))]

    readers = [threading.Thread(target=drain, args=pair, daemon=True)
               for pair in zip((process.stdout, process.stderr), outputs)]
    for reader in readers:
        reader.start()
    try:
        code = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        code = None
    for reader in readers:
        reader.join(timeout=10)
    return code, outputs[0].decode("utf-8", "replace"), outputs[1].decode("utf-8", "replace")


class Device:
    def __init__(self, adb, serial):
        self.adb, self.serial = adb, serial

    def command(self, *args):
        return [self.adb, "-s", self.serial, *args]

    def query(self, args, what):
        code, out, err = run_command(self.command(*args), QUERY_TIMEOUT)
        if code != 0:
            raise Refused(f"Reading {what} failed: {printable((err or out).strip(), 400)}")
        return out[:-1] if out.endswith("\n") else out


def pick_device(adb, wanted):
    """The serial of the one device to use: [wanted], or the only device connected and ready."""
    code, out, err = run_command([adb, "devices"], QUERY_TIMEOUT)
    if code != 0:
        raise Refused(f"adb devices failed: {printable((err or out).strip(), 400)}")
    states = {}
    for line in out.splitlines():
        match = re.fullmatch(r"(\S+)\t(\S.*)", line.rstrip("\r"))
        if match:
            states[match.group(1)] = match.group(2).strip()
    unauthorized = "is not authorized for USB debugging: accept the prompt on the device, then run this again."
    if wanted is not None:
        state = states.get(wanted)
        if state is None:
            raise Refused(f"No device {printable(wanted, MAX_FIELD)} is connected.")
        if state == "unauthorized":
            raise Refused(f"Device {printable(wanted, MAX_FIELD)} {unauthorized}")
        if state != "device":
            raise Refused(f"Device {printable(wanted, MAX_FIELD)} is {printable(state, MAX_FIELD)}, not ready.")
        return wanted
    ready = [serial for serial, state in states.items() if state == "device"]
    if not states:
        raise Refused("No device is connected. Connect the phone with USB debugging allowed by its owner.")
    if not ready:
        if "unauthorized" in states.values():
            raise Refused(f"The device {unauthorized}")
        raise Refused("No device is ready: " + ", ".join(printable(s, MAX_FIELD) for s in states.values()) + ".")
    if len(ready) > 1:
        raise Refused(f"{len(ready)} devices are ready ({', '.join(printable(s, MAX_FIELD) for s in ready)}): "
                      "choose one with --serial.")
    return ready[0]


def read_fields(device):
    """The five fields, checked: no other property is read."""
    raw = {name: device.query(["shell", "getprop", prop], prop) for name, prop in PROPS}

    def malformed(what, value, kind):
        return Refused(f"The device reports {what} as '{printable(value, MAX_FIELD)}', which is not {kind}.")

    sdk, abi = raw["sdk"].strip(), raw["abi"].strip()
    if not re.fullmatch(r"[0-9]{1,4}", sdk):
        raise malformed("ro.build.version.sdk", raw["sdk"], "an API level")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", abi):
        raise malformed("ro.product.cpu.abi", raw["abi"], "an ABI name")
    if int(sdk) < MIN_SDK:
        raise Refused(f"The device reports SDK {int(sdk)}; the app needs SDK {MIN_SDK} (Android 9) or later.")
    read, form, unit = ((GETCONF, r"([1-9][0-9]{0,8})", 1) if int(sdk) >= GETCONF_SDK
                        else (SMAPS, r"KernelPageSize:\s+([1-9][0-9]{0,5}) kB", 1024))
    raw["page_size"] = device.query(read, "PAGE_SIZE")
    page = re.fullmatch(form, raw["page_size"].strip())
    if not page:
        raise malformed("PAGE_SIZE", raw["page_size"], "a page size")
    return {"model": printable(raw["model"], MAX_FIELD), "sdk": int(sdk), "abi": abi,
            "verified_boot": printable(raw["verified_boot"], MAX_FIELD), "page_size": int(page.group(1)) * unit}


def apk_paths(repo, channel):
    """The channel's debug app and instrumented-test APKs, which must already be built."""
    paths = [("app", repo / f"app/build/outputs/apk/{channel}/debug/app-{channel}-debug.apk"),
             ("tests", repo / f"app/build/outputs/apk/androidTest/{channel}/debug/app-{channel}-debug-androidTest.apk")]
    missing = [path.relative_to(repo).as_posix() for _, path in paths if not path.is_file()]
    if missing:
        raise Refused("Missing " + ", ".join(missing) + ". Build them first: "
                      "./gradlew :app:assembleDebug :app:assembleDebugAndroidTest")
    return paths


def describe(repo, role, path):
    digest, size = hashlib.sha256(), 0
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(1 << 20), b""):
            digest.update(chunk)
            size += len(chunk)
    return {"role": role, "path": path.relative_to(repo).as_posix(), "sha256": digest.hexdigest(), "bytes": size}


def install(device, repo, path):
    code, out, err = run_command(device.command("install", "-r", str(path)), INSTALL_TIMEOUT)
    if code == 0 and "Success" in (line.strip() for line in out.splitlines()):
        return
    lines = [line.strip() for line in (out + "\n" + err).splitlines() if line.strip()]
    raise Refused(f"Installing {path.relative_to(repo).as_posix()} failed: "
                  + printable(lines[-1] if lines else f"adb exited with {code}", 600) + "\n"
                  "This tool never uninstalls. If the device holds a copy of the app signed with another key, or a "
                  "newer one, only the device's owner can decide to uninstall it, which deletes its data, before "
                  "running this again.")


def planned_runs(suite, budgets):
    """Each instrumentation run as (suite, its -e arguments): the suites without the harness, then the harness."""
    runs = []
    if suite in ("all", "suites"):
        runs.append(("suites", ["-e", "notClass", HARNESS]))
    if suite in ("all", "harness"):
        runs.append(("harness", ["-e", "class", HARNESS] + (["-e", "budgets", budgets] if budgets else [])))
    return runs


def instrument(device, arguments, timeout):
    code, out, err = run_command(device.command("shell", "am", "instrument", "-r", "-w", *arguments, RUNNER), timeout)
    run = parse_instrumentation(out)
    notes = [run["message"]]
    if code is None:
        notes.append(f"adb did not finish within {timeout} s"
                     + ("." if run["completed"] else "; the run may still be going on the device."))
    if err.strip():
        notes.append(err.strip())
    run["message"] = detail("\n".join(n for n in notes if n))
    return run


def passed(run):
    """A run passes when it completed, which every test it started finishing is part of, with at least one test and
    none failed."""
    counts = run["counts"]
    return run["completed"] and bool(run["tests"]) and counts["failed"] + counts["error"] == 0


def git(repo, *args):
    try:
        result = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, errors="replace", timeout=QUERY_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def checkout(repo):
    """The commit and whether tracked files were changed, each None where git cannot say. In a folder that is no checkout
    but lies in one, git would answer for the other."""
    if git(repo, "rev-parse", "--show-prefix"):
        return {"commit": None, "tree_changed": None}
    status = git(repo, "status", "--porcelain", "--untracked-files=no")
    return {"commit": git(repo, "rev-parse", "HEAD"), "tree_changed": None if status is None else bool(status)}


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def write_record(path, record):
    """Writes [record] whole or not at all."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as file:
            json.dump(record, file, indent=2, ensure_ascii=True)
            file.write("\n")
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def find_adb(given):
    if given:
        return given
    for home in (os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT")):
        if home and os.path.isfile(os.path.join(home, "platform-tools", "adb")):
            return os.path.join(home, "platform-tools", "adb")
    found = shutil.which("adb")
    if not found:
        raise Refused("adb was not found: install Android SDK Platform-Tools, or pass --adb with its path.")
    return found


def show_plan(adb, serial, options, paths, runs, out):
    device = Device(adb or "adb", serial or "SERIAL")
    commands = [[device.adb, "devices"]]
    commands += [device.command("shell", "getprop", prop) for _, prop in PROPS]
    commands.append(device.command(*GETCONF))
    commands += [device.command("install", "-r", str(path)) for _, path in paths]
    commands += [device.command("shell", "am", "instrument", "-r", "-w", *arguments, RUNNER) for _, arguments in runs]
    print("These commands would run, in this order. Nothing has been asked of the device.")
    for command in commands:
        print("  " + shlex.join(command))
    print("On Android 9, which has no getconf, this one takes its place:")
    print("  " + shlex.join(device.command(*SMAPS)))
    print(f"The record would be written to {out}.")


def summary(record, out):
    device = record["device"]
    print(f"Device: {device['model']}, SDK {device['sdk']}, {device['abi']}, "
          f"verified boot {device['verified_boot'] or 'not reported'}, page size {device['page_size']}")
    print(f"Commit: {record['commit'] or 'unknown'}" + (" (with uncommitted changes)" if record["tree_changed"] else ""))
    for apk in record["apks"]:
        print(f"Installed {apk['path']} with install -r: sha256 {apk['sha256']}, {apk['bytes']} bytes")
    for run in record["runs"]:
        counts = ", ".join(f"{count} {outcome.replace('_', ' ')}" for outcome, count in run["counts"].items())
        print(f"{run['suite']}: {counts}; " + ("completed" if run["completed"] else "did not complete"))
        if run["message"]:
            print("  " + run["message"].replace("\n", "\n  "))
        for test in run["tests"]:
            if test["outcome"] in ("failed", "error", "incomplete"):
                first = test["detail"].split("\n", 1)[0]
                print(f"  {test['outcome'].upper()} {test['class']}#{test['name']}" + (f": {first}" if first else ""))
            for status in test["reports"]:
                print("  " + test["name"] + ": " + " ".join(f"{k}={v}" for k, v in status.items()))
    print(f"Record: {out}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--adb", help="path to adb (default: from ANDROID_HOME, ANDROID_SDK_ROOT or PATH)")
    parser.add_argument("--serial", help="the device to use when more than one is connected")
    parser.add_argument("--repo", type=Path, default=ROOT, help="the checkout whose APKs are installed")
    parser.add_argument("--channel", choices=CHANNELS, default="base")
    parser.add_argument("--suite", choices=SUITES, default="all",
                        help="all: the suites, then the harness; suites: all but the harness; harness: only it")
    parser.add_argument("--budgets", choices=BUDGETS, help="have the harness assert these budgets")
    parser.add_argument("--fields-only", action="store_true", help="read the five fields; install and run nothing")
    parser.add_argument("--plan", action="store_true", help="print the commands; ask the device nothing")
    parser.add_argument("--out", type=Path, help="the record (default: build/device-check/ in the checkout)")
    parser.add_argument("--timeout", type=int, default=RUN_TIMEOUT, help="seconds allowed for each run")
    options = parser.parse_args(argv)
    try:
        if options.budgets and options.suite == "suites":
            raise Refused("--budgets is for the harness: use it with --suite all or --suite harness.")
        repo = options.repo.resolve()
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        kind = "fields" if options.fields_only else options.channel
        out = options.out or repo / "build/device-check" / f"{stamp}-{kind}.json"
        paths = [] if options.fields_only else apk_paths(repo, options.channel)
        runs = [] if options.fields_only else planned_runs(options.suite, options.budgets)
        if options.plan:
            show_plan(options.adb, options.serial, options, paths, runs, out)
            return 0
        adb = find_adb(options.adb)
        device = Device(adb, pick_device(adb, options.serial))
        record = {"schema": SCHEMA, "tool": "tools/device_check.py", "started": now(),
                  **checkout(repo),
                  "channel": None if options.fields_only else options.channel,
                  "suite": None if options.fields_only else options.suite,
                  "budgets": options.budgets, "device": read_fields(device), "apks": [], "runs": []}
        for role, path in paths:
            record["apks"].append(describe(repo, role, path))
            install(device, repo, path)
    except Refused as refusal:
        print(f"device_check: {refusal}", file=sys.stderr)
        return 2
    try:
        for suite, arguments in runs:
            record["runs"].append({"suite": suite, "arguments": arguments,
                                   **instrument(device, arguments, options.timeout)})
    except KeyboardInterrupt:
        print("device_check: stopped; no record was written. A run may still be going on the device.", file=sys.stderr)
        return 130
    record["finished"] = now()
    record["passed"] = all(passed(run) for run in record["runs"]) if runs else None
    write_record(out, record)
    summary(record, out)
    return 1 if record["passed"] is False else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")  # a device's text can hold what the console cannot show
    sys.exit(main())
