"""Issue 13.5: one command for a device run, against a fake adb. Nothing here talks to a real device.

The fake adb logs every call and answers from a scenario. The tests show what the tool asks of a device: the five
fields that docs/Android_and_Release.md lists, an install that keeps the app's data, and instrumentation runs. Every
call is one of those. The record holds no serial number.
"""
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import device_check  # noqa: E402

SERIAL = "R5SYNTHETIC01"
ASCII = {"LC_ALL": "C", "PYTHONCOERCECLOCALE": "0", "PYTHONUTF8": "0"}  # a system whose encoding knows no other characters
RUNNER = "com.zfkirke0109.threatscanner.test/androidx.test.runner.AndroidJUnitRunner"
SCAN_TEST = "com.zfkirke0109.threatscanner.DocumentScanTest"
PROPS = {
    "ro.product.model": "SM-S948U",
    "ro.build.version.sdk": "37",
    "ro.product.cpu.abi": "arm64-v8a",
    "ro.boot.verifiedbootstate": "green",
}

FAKE_ADB = textwrap.dedent('''\
    import json, os, sys, time
    args = sys.argv[1:]
    with open(os.environ["FAKE_ADB_LOG"], "a", encoding="utf-8") as log:
        log.write(json.dumps(args) + "\\n")
    scenario = json.load(open(os.environ["FAKE_ADB_SCENARIO"], encoding="utf-8"))
    if args[:1] == ["-s"]:
        args = args[2:]
    if args == ["devices"]:
        print("List of devices attached")
        for serial, state in scenario["devices"]:
            print(serial + "\\t" + state)
        print()
    elif args[:2] == ["shell", "getprop"] and len(args) == 3 and args[2] in scenario["props"]:
        print(scenario["props"][args[2]])
    elif args == ["shell", "getconf", "PAGE_SIZE"] and scenario["props"]["ro.build.version.sdk"] == "28":
        print("/system/bin/sh: getconf: not found", file=sys.stderr)
        sys.exit(127)
    elif args == ["shell", "getconf", "PAGE_SIZE"]:
        print(scenario["page_size"])
    elif args == ["shell", "grep", "-m", "1", "KernelPageSize", "/proc/self/smaps"]:
        print(scenario["smaps"])
    elif args[:2] == ["install", "-r"] and len(args) == 3:
        role = "tests" if args[2].endswith("-androidTest.apk") else "app"
        answer = scenario["install"][role]
        if answer == "Success":
            print("Performing Streamed Install")
            print("Success")
        else:
            print("adb: failed to install " + args[2] + ": " + answer)
            sys.exit(scenario.get("install_status", 1))
    elif args[:3] == ["shell", "am", "instrument"]:
        kind = "harness" if "class" in args else "suites"
        sys.stdout.flush()
        time.sleep(scenario.get(kind + "_delay", 0))
        sys.stdout.write(scenario[kind])
    else:
        print("fake adb: unexpected call " + " ".join(args), file=sys.stderr)
        sys.exit(1)
''')


def status(test, code, current, extra="", cls=SCAN_TEST, numtests=2):
    """One status block as AndroidJUnitRunner prints it with `am instrument -r`, its keys in order."""
    return (
        f"INSTRUMENTATION_STATUS: class={cls}\n"
        f"INSTRUMENTATION_STATUS: current={current}\n"
        "INSTRUMENTATION_STATUS: id=AndroidJUnitRunner\n"
        f"INSTRUMENTATION_STATUS: numtests={numtests}\n"
        f"{extra}"
        "INSTRUMENTATION_STATUS: stream=\n"
        f"INSTRUMENTATION_STATUS: test={test}\n"
        f"INSTRUMENTATION_STATUS_CODE: {code}\n"
    )


def report(**values):
    """A status a test sends itself, as the harness sends its measurements."""
    return "".join(f"INSTRUMENTATION_STATUS: {k}={v}\n" for k, v in values.items()) + "INSTRUMENTATION_STATUS_CODE: 2\n"


PASSED = (
    status("markerIsSelfTest", 1, 1) + status("markerIsSelfTest", 0, 1)
    + status("ordinaryIsNoKnownMatch", 1, 2) + status("ordinaryIsNoKnownMatch", 0, 2)
    + "INSTRUMENTATION_RESULT: stream=\n\nTime: 1.5\n\nOK (2 tests)\n\n\nINSTRUMENTATION_CODE: -1\n"
)

FAILED = (
    status("markerIsSelfTest", 1, 1) + status("markerIsSelfTest", 0, 1)
    + status("ordinaryIsNoKnownMatch", 1, 2)
    + status("ordinaryIsNoKnownMatch", -2, 2,
             "INSTRUMENTATION_STATUS: stack=java.lang.AssertionError: expected:<NO_KNOWN_MATCH> but was:<REVIEW>\n"
             "\tat org.junit.Assert.fail(Assert.java:89)\n")
    + "INSTRUMENTATION_RESULT: stream=\n\nTime: 1.5\n\nFAILURES!!!\nTests run: 2,  Failures: 1\n\n\n"
    + "INSTRUMENTATION_CODE: -1\n"
)

CRASHED = (
    status("markerIsSelfTest", 1, 1)
    + "INSTRUMENTATION_RESULT: shortMsg=Process crashed.\nINSTRUMENTATION_CODE: 0\n"
)

NOT_STARTED = (
    "INSTRUMENTATION_STATUS: Error=Unable to find instrumentation info for: ComponentInfo{" + RUNNER + "}\n"
    "INSTRUMENTATION_STATUS: id=ActivityManagerService\n"
    "INSTRUMENTATION_STATUS_CODE: -1\n"
    "android.util.AndroidException: INSTRUMENTATION_FAILED: " + RUNNER + "\n"
)

HARNESS_PASSED = (
    status("scanLocalData", 1, 1, cls=device_check.HARNESS, numtests=1)
    + report(size_mib=256, p50_mib_s="41.5")
    + status("scanLocalData", 0, 1, cls=device_check.HARNESS, numtests=1)
    + "INSTRUMENTATION_RESULT: stream=\n\nOK (1 test)\n\n\nINSTRUMENTATION_CODE: -1\n"
)


class DeviceCheckTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="device-check-"))
        self.repo = self.dir / "repo"
        for channel in ("base", "inventory"):
            for role in ("app", "tests"):
                apk = self.apk(channel, role)
                apk.parent.mkdir(parents=True, exist_ok=True)
                apk.write_bytes(f"synthetic {channel} {role} apk".encode())
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        for setting in (("commit.gpgsign", "false"), ("core.hooksPath", os.devnull)):  # not the key and the hooks of whoever runs the tests
            subprocess.run(["git", "-C", str(self.repo), "config", *setting], check=True)
        subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                        "commit", "-q", "--allow-empty", "-m", "synthetic"], check=True)
        self.adb = self.dir / "adb"
        self.adb.write_text("#!" + sys.executable + "\n" + FAKE_ADB, encoding="utf-8")
        self.adb.chmod(self.adb.stat().st_mode | stat.S_IXUSR)
        self.log = self.dir / "adb.log"
        self.scenario = {"devices": [[SERIAL, "device"]], "props": dict(PROPS), "page_size": "16384",
                         "smaps": "KernelPageSize:        4 kB",
                         "install": {"app": "Success", "tests": "Success"}, "suites": PASSED, "harness": HARNESS_PASSED}
        self.out = self.dir / "record.json"

    def run_tool(self, *extra, adb=None, env=None):
        (self.dir / "scenario.json").write_text(json.dumps(self.scenario), encoding="utf-8")
        env = dict(os.environ, FAKE_ADB_LOG=str(self.log), FAKE_ADB_SCENARIO=str(self.dir / "scenario.json"), **(env or {}))
        args = [sys.executable, str(ROOT / "tools/device_check.py"), "--adb", str(adb or self.adb),
                "--repo", str(self.repo), "--out", str(self.out), *extra]
        return subprocess.run(args, capture_output=True, text=True, env=env, timeout=120)

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def fresh(self):
        """Forget the calls and the record of an earlier run."""
        for path in (self.log, self.out):
            if path.exists():
                path.unlink()

    def record(self):
        return json.loads(self.out.read_text(encoding="utf-8"))

    def apk(self, channel, role):
        if role == "app":
            return self.repo / f"app/build/outputs/apk/{channel}/debug/app-{channel}-debug.apk"
        return self.repo / f"app/build/outputs/apk/androidTest/{channel}/debug/app-{channel}-debug-androidTest.apk"

    def instrument(self, *filters):
        return ["-s", SERIAL, "shell", "am", "instrument", "-r", "-w", *filters, RUNNER]

    def assert_nothing_installed(self):
        self.assertFalse([c for c in self.calls() if "install" in c], self.calls())

    def test_a_run_reads_the_listed_fields_installs_and_runs_the_suites_then_the_harness(self):
        result = self.run_tool()
        self.assertEqual(0, result.returncode, result.stderr)
        app, tests = self.apk("base", "app"), self.apk("base", "tests")
        self.assertEqual([
            ["devices"],
            ["-s", SERIAL, "shell", "getprop", "ro.product.model"],
            ["-s", SERIAL, "shell", "getprop", "ro.build.version.sdk"],
            ["-s", SERIAL, "shell", "getprop", "ro.product.cpu.abi"],
            ["-s", SERIAL, "shell", "getprop", "ro.boot.verifiedbootstate"],
            ["-s", SERIAL, "shell", "getconf", "PAGE_SIZE"],
            ["-s", SERIAL, "install", "-r", str(app)],
            ["-s", SERIAL, "install", "-r", str(tests)],
            self.instrument("-e", "notClass", device_check.HARNESS),
            self.instrument("-e", "class", device_check.HARNESS),
        ], self.calls())
        record = self.record()
        self.assertEqual("ats-device-run-v1", record["schema"])
        self.assertEqual({"model": "SM-S948U", "sdk": 37, "abi": "arm64-v8a", "verified_boot": "green", "page_size": 16384},
                         record["device"])
        head = subprocess.run(["git", "-C", str(self.repo), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        self.assertEqual(head, record["commit"])
        self.assertIs(False, record["tree_changed"])
        self.assertEqual(("base", "all", None, True), (record["channel"], record["suite"], record["budgets"], record["passed"]))
        self.assertEqual([
            {"role": "app", "path": "app/build/outputs/apk/base/debug/app-base-debug.apk",
             "sha256": hashlib.sha256(app.read_bytes()).hexdigest(), "bytes": app.stat().st_size},
            {"role": "tests", "path": "app/build/outputs/apk/androidTest/base/debug/app-base-debug-androidTest.apk",
             "sha256": hashlib.sha256(tests.read_bytes()).hexdigest(), "bytes": tests.stat().st_size},
        ], record["apks"])
        suites, harness = record["runs"]
        self.assertEqual(("suites", ["-e", "notClass", device_check.HARNESS], True),
                         (suites["suite"], suites["arguments"], suites["completed"]))
        self.assertEqual([
            {"class": SCAN_TEST, "name": "markerIsSelfTest", "outcome": "passed"},
            {"class": SCAN_TEST, "name": "ordinaryIsNoKnownMatch", "outcome": "passed"},
        ], [{k: t[k] for k in ("class", "name", "outcome")} for t in suites["tests"]])
        self.assertEqual({"passed": 2, "failed": 0, "error": 0, "ignored": 0, "assumption_failure": 0, "incomplete": 0},
                         suites["counts"])
        self.assertEqual(("harness", ["-e", "class", device_check.HARNESS], True),
                         (harness["suite"], harness["arguments"], harness["completed"]))
        self.assertEqual([{"size_mib": "256", "p50_mib_s": "41.5"}], harness["tests"][0]["reports"])

    def test_the_record_holds_no_serial_number(self):
        self.assertEqual(0, self.run_tool().returncode)
        self.assertNotIn(SERIAL, self.out.read_text(encoding="utf-8"))

    def test_every_call_is_a_listed_read_an_install_or_an_instrumentation_run(self):
        """Across passing, failing and crashing runs, a refused install and every option, the tool never uninstalls,
        clears data, changes a setting or runs any other command."""
        runs = [((), {}), (("--suite", "harness", "--budgets", "s26"), {}), (("--channel", "inventory"), {}),
                (("--fields-only",), {}), ((), {"suites": FAILED}), ((), {"suites": CRASHED, "harness": NOT_STARTED}),
                ((), {"install": {"app": "Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE: signatures do not match]",
                                  "tests": "Success"}}),
                (("--fields-only",), {"props": dict(PROPS, **{"ro.build.version.sdk": "28"})})]
        for options, changes in runs:
            self.scenario.update(changes)
            self.run_tool(*options)
        self.assertGreater(len(self.calls()), 40)
        filters = {("class", device_check.HARNESS), ("notClass", device_check.HARNESS), ("budgets", "s26")}
        for call in self.calls():
            if call == ["devices"]:
                continue
            self.assertEqual(["-s", SERIAL], call[:2], call)
            rest = call[2:]
            if rest[:2] == ["shell", "getprop"]:
                self.assertEqual(3, len(rest), call)
                self.assertIn(rest[2], PROPS)
            elif rest[:2] == ["shell", "getconf"]:
                self.assertEqual(["shell", "getconf", "PAGE_SIZE"], rest)
            elif rest[:2] == ["shell", "grep"]:
                self.assertEqual(["shell", "grep", "-m", "1", "KernelPageSize", "/proc/self/smaps"], rest)
            elif rest[:1] == ["install"]:
                self.assertEqual(3, len(rest), call)
                self.assertEqual("-r", rest[1])
                self.assertTrue(Path(rest[2]).is_relative_to(self.repo / "app/build/outputs/apk"), call)
            else:
                self.assertEqual(["shell", "am", "instrument", "-r", "-w"], rest[:5], call)
                self.assertEqual(RUNNER, rest[-1])
                middle = rest[5:-1]
                self.assertEqual(0, len(middle) % 3, call)
                for i in range(0, len(middle), 3):
                    self.assertEqual("-e", middle[i], call)
                    self.assertIn((middle[i + 1], middle[i + 2]), filters)

    def test_on_android_9_which_has_no_getconf_the_kernel_gives_the_page_size(self):
        """As an Android 9 emulator answered on 2026-12-23. AOSP's shell has getconf since Android 10."""
        self.scenario["props"]["ro.build.version.sdk"] = "28"
        result = self.run_tool()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual((28, 4096), tuple(self.record()["device"][k] for k in ("sdk", "page_size")))
        self.assertNotIn(["-s", SERIAL, "shell", "getconf", "PAGE_SIZE"], self.calls())
        self.fresh()
        self.scenario["smaps"] = "KernelPageSize:       16 kB"
        self.assertEqual(0, self.run_tool("--fields-only").returncode)
        self.assertEqual(16384, self.record()["device"]["page_size"])
        for answer in ("", "4", "KernelPageSize:        4 MB", "KernelPageSize:        0 kB", "MMUPageSize:        4 kB"):
            self.fresh()
            self.scenario["smaps"] = answer
            result = self.run_tool()
            self.assertEqual(2, result.returncode, answer)
            self.assertIn("a page size", result.stderr)
            self.assert_nothing_installed()

    def test_android_10_is_the_first_asked_with_getconf(self):
        self.scenario["props"]["ro.build.version.sdk"] = "29"
        self.assertEqual(0, self.run_tool("--fields-only").returncode)
        self.assertEqual(16384, self.record()["device"]["page_size"])
        self.assertIn(["-s", SERIAL, "shell", "getconf", "PAGE_SIZE"], self.calls())

    def test_a_device_below_android_9_is_refused_before_anything_is_installed(self):
        self.scenario["props"]["ro.build.version.sdk"] = "27"
        result = self.run_tool()
        self.assertEqual(2, result.returncode)
        self.assertIn("SDK 27", result.stderr)
        self.assert_nothing_installed()
        self.assertFalse(self.out.exists())

    def test_no_device_an_unauthorized_device_and_two_devices_are_refused(self):
        for devices, message in (([], "No device"), ([[SERIAL, "unauthorized"]], "not authorized"),
                                 ([[SERIAL, "device"], ["emulator-5554", "device"]], "--serial")):
            self.scenario["devices"] = devices
            result = self.run_tool()
            self.assertEqual(2, result.returncode, devices)
            self.assertIn(message, result.stderr)
        self.assertEqual([["devices"]] * 3, self.calls())
        self.assertFalse(self.out.exists())

    def test_with_two_devices_the_serial_given_is_the_one_used(self):
        self.scenario["devices"] = [["emulator-5554", "device"], [SERIAL, "device"]]
        self.assertEqual(0, self.run_tool("--serial", SERIAL).returncode)
        self.assertTrue(all(call[:2] == ["-s", SERIAL] for call in self.calls()[1:]), self.calls())

    def test_a_serial_that_is_not_connected_is_refused(self):
        result = self.run_tool("--serial", "R5OTHER")
        self.assertEqual(2, result.returncode)
        self.assertIn("R5OTHER", result.stderr)
        self.assertEqual([["devices"]], self.calls())

    def test_missing_apks_are_refused_before_the_device_is_asked_anything(self):
        self.apk("base", "tests").unlink()
        result = self.run_tool()
        self.assertEqual(2, result.returncode)
        self.assertIn("app-base-debug-androidTest.apk", result.stderr)
        self.assertIn("assembleDebugAndroidTest", result.stderr)
        self.assertEqual([], self.calls())

    def test_adb_that_cannot_be_run_is_refused(self):
        result = self.run_tool(adb=self.dir / "no-such-adb")
        self.assertEqual(2, result.returncode)
        self.assertIn("adb", result.stderr)
        self.assertFalse(self.out.exists())

    def test_a_failed_install_stops_the_run_and_leaves_the_installed_app_alone(self):
        self.scenario["install"]["app"] = "Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE: signatures do not match]"
        result = self.run_tool()
        self.assertEqual(2, result.returncode)
        self.assertIn("INSTALL_FAILED_UPDATE_INCOMPATIBLE", result.stderr)
        # The owner is told what there is to decide, and what it costs; the tool does not decide it.
        self.assertIn("never uninstalls", result.stderr)
        self.assertIn("uninstall it, which deletes its data", result.stderr)
        self.assertFalse([c for c in self.calls() if "instrument" in c])
        self.assertFalse(self.out.exists())

    def test_a_failed_install_is_found_even_when_adb_exits_0(self):
        """Some adb versions exit 0 after a refused install, so the tool looks for Success."""
        self.scenario["install"]["tests"] = "Failure [INSTALL_FAILED_INSUFFICIENT_STORAGE]"
        self.scenario["install_status"] = 0
        result = self.run_tool()
        self.assertEqual(2, result.returncode)
        self.assertIn("INSTALL_FAILED_INSUFFICIENT_STORAGE", result.stderr)
        self.assertFalse([c for c in self.calls() if "instrument" in c])

    def test_a_run_that_does_not_finish_in_time_is_recorded_as_not_completed(self):
        self.scenario["suites_delay"] = 60
        result = self.run_tool("--timeout", "3")  # The harness has to end within this limit too, on a busy machine as well.
        self.assertEqual(1, result.returncode)
        suites, harness = self.record()["runs"]
        self.assertFalse(suites["completed"])
        self.assertIn("did not finish within 3 s", suites["message"])
        self.assertTrue(harness["completed"])

    def test_a_checkout_with_uncommitted_changes_is_marked(self):
        tracked = self.repo / "settings.gradle.kts"
        tracked.write_text("// synthetic\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.repo), "add", "settings.gradle.kts"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                        "commit", "-q", "-m", "synthetic"], check=True)
        tracked.write_text("// changed\n", encoding="utf-8")
        self.assertEqual(0, self.run_tool().returncode)
        self.assertIs(True, self.record()["tree_changed"])

    def test_a_folder_that_is_no_checkout_has_no_commit_and_no_claim_about_changes(self):
        """The source archive has no .git. Unpacked inside another repository, git would answer for that one."""
        shutil.rmtree(self.repo / ".git")
        for place in ("alone", "inside another repository"):
            if place != "alone":
                subprocess.run(["git", "init", "-q", str(self.dir)], check=True)
                subprocess.run(["git", "-C", str(self.dir), "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                                "-c", "core.hooksPath=" + os.devnull, "commit", "-q", "--allow-empty", "-m", "another project"], check=True)
            with self.subTest(place):
                result = self.run_tool()
                self.assertEqual(0, result.returncode, result.stderr)
                record = self.record()
                self.assertEqual((None, None), (record["commit"], record["tree_changed"]))
                self.assertIn("Commit: unknown", result.stdout)

    def test_a_folder_name_that_the_system_s_encoding_cannot_read_does_not_end_the_run(self):
        """Inside another repository, git answers with the folder's name, in whatever bytes it has."""
        shutil.rmtree(self.repo / ".git")
        subprocess.run(["git", "init", "-q", str(self.dir)], check=True)
        self.repo = self.repo.rename(self.dir / os.fsdecode(b"\xc3\x81gnes"))
        result = self.run_tool(env=ASCII)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIsNone(self.record()["commit"])

    def test_a_checkout_whose_changes_git_cannot_read_is_not_called_unchanged(self):
        (self.repo / ".git/index").write_bytes(b"no index")
        self.assertEqual(0, self.run_tool().returncode)
        record = self.record()
        self.assertRegex(record["commit"], "^[0-9a-f]{40}$")
        self.assertIsNone(record["tree_changed"])

    def test_a_failed_test_is_recorded_with_its_stack_and_fails_the_run(self):
        self.scenario["suites"] = FAILED
        result = self.run_tool()
        self.assertEqual(1, result.returncode)
        self.assertIn("ordinaryIsNoKnownMatch", result.stdout)
        record = self.record()
        self.assertFalse(record["passed"])
        suites = record["runs"][0]
        failed = [t for t in suites["tests"] if t["outcome"] == "failed"]
        self.assertEqual(["ordinaryIsNoKnownMatch"], [t["name"] for t in failed])
        self.assertIn("expected:<NO_KNOWN_MATCH> but was:<REVIEW>", failed[0]["detail"])
        self.assertIn("Assert.java:89", failed[0]["detail"])
        self.assertEqual(1, suites["counts"]["failed"])

    def test_a_crash_is_recorded_fails_the_run_and_the_harness_still_runs(self):
        self.scenario["suites"] = CRASHED
        result = self.run_tool()
        self.assertEqual(1, result.returncode)
        suites, harness = self.record()["runs"]
        self.assertFalse(suites["completed"])
        self.assertIn("Process crashed.", suites["message"])
        self.assertEqual("incomplete", suites["tests"][0]["outcome"])
        self.assertTrue(harness["completed"])

    def test_an_instrumentation_that_does_not_start_is_recorded_and_fails_the_run(self):
        self.scenario["suites"] = NOT_STARTED
        self.assertEqual(1, self.run_tool().returncode)
        suites = self.record()["runs"][0]
        self.assertFalse(suites["completed"])
        self.assertEqual([], suites["tests"])
        self.assertIn("Unable to find instrumentation info", suites["message"])
        self.assertIn("INSTRUMENTATION_FAILED", suites["message"])

    def test_a_run_with_no_tests_fails(self):
        self.scenario["suites"] = "INSTRUMENTATION_RESULT: stream=\n\nOK (0 tests)\n\n\nINSTRUMENTATION_CODE: -1\n"
        self.assertEqual(1, self.run_tool().returncode)
        self.assertFalse(self.record()["passed"])

    def test_the_inventory_channel_installs_its_own_apks(self):
        self.assertEqual(0, self.run_tool("--channel", "inventory").returncode)
        installs = [call[-1] for call in self.calls() if "install" in call]
        self.assertEqual([str(self.apk("inventory", "app")), str(self.apk("inventory", "tests"))], installs)
        self.assertEqual("inventory", self.record()["channel"])

    def test_each_suite_runs_alone_and_budgets_are_asserted_only_when_asked(self):
        self.assertEqual(0, self.run_tool("--suite", "suites").returncode)
        self.assertEqual([self.instrument("-e", "notClass", device_check.HARNESS)],
                         [call for call in self.calls() if "instrument" in call])
        self.fresh()
        self.assertEqual(0, self.run_tool("--suite", "harness").returncode)
        self.assertEqual([self.instrument("-e", "class", device_check.HARNESS)],
                         [call for call in self.calls() if "instrument" in call])
        self.assertIsNone(self.record()["budgets"])
        self.fresh()
        self.assertEqual(0, self.run_tool("--budgets", "s26").returncode)
        self.assertEqual([self.instrument("-e", "notClass", device_check.HARNESS),
                          self.instrument("-e", "class", device_check.HARNESS, "-e", "budgets", "s26")],
                         [call for call in self.calls() if "instrument" in call])
        self.assertEqual("s26", self.record()["budgets"])

    def test_budgets_are_refused_without_the_harness(self):
        result = self.run_tool("--suite", "suites", "--budgets", "s26")
        self.assertEqual(2, result.returncode)
        self.assertIn("--budgets", result.stderr)
        self.assertEqual([], self.calls())

    def test_device_values_are_checked_and_bounded(self):
        self.scenario["props"]["ro.product.model"] = "SM-\x1b[31mX\nINSTRUMENTATION_CODE: -1" + "M" * 300
        self.assertEqual(0, self.run_tool().returncode)
        model = self.record()["device"]["model"]
        self.assertLessEqual(len(model), device_check.MAX_FIELD)
        self.assertTrue(model.isprintable(), model)
        self.assertTrue(model.startswith("SM-U+001B[31mXU+000AINSTRUMENTATION_CODE"), model)
        for prop, value in (("ro.build.version.sdk", "thirty-seven"), ("ro.product.cpu.abi", "arm64-v8a extra")):
            self.scenario["props"] = dict(PROPS, **{prop: value})
            self.fresh()
            result = self.run_tool()
            self.assertEqual(2, result.returncode, prop)
            self.assertIn(prop, result.stderr)
            self.assert_nothing_installed()
        self.scenario["props"] = dict(PROPS)
        self.scenario["page_size"] = "lots"
        self.fresh()
        self.assertEqual(2, self.run_tool().returncode)
        self.assert_nothing_installed()

    def test_a_character_the_console_cannot_show_is_printed_as_its_number(self):
        self.scenario["props"]["ro.product.model"] = "M" * 300  # cut, and the cut marked with an ellipsis
        result = self.run_tool(env=ASCII)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("M\\u2026, SDK 37", result.stdout)
        self.assertTrue(self.record()["device"]["model"].endswith("M\u2026"))

    def test_a_verified_boot_state_the_device_does_not_report_is_said_so(self):
        """An emulator has no such property. The record keeps the empty value, as the device gave it."""
        self.scenario["props"]["ro.boot.verifiedbootstate"] = ""
        result = self.run_tool("--fields-only")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual("", self.record()["device"]["verified_boot"])
        self.assertIn("verified boot not reported,", result.stdout)

    def test_fields_only_reads_the_five_fields_and_installs_nothing(self):
        for channel in ("base", "inventory"):
            for role in ("app", "tests"):
                self.apk(channel, role).unlink()  # not needed to read the fields
        result = self.run_tool("--fields-only")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(6, len(self.calls()))
        self.assert_nothing_installed()
        record = self.record()
        self.assertEqual(16384, record["device"]["page_size"])
        self.assertEqual(([], []), (record["apks"], record["runs"]))
        self.assertIn("SM-S948U", result.stdout)

    def test_the_plan_lists_every_command_and_asks_the_device_nothing(self):
        result = self.run_tool("--plan")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual([], self.calls())
        self.assertIn("getprop ro.boot.verifiedbootstate", result.stdout)
        self.assertIn("shell getconf PAGE_SIZE", result.stdout)
        self.assertIn("On Android 9, which has no getconf", result.stdout)
        self.assertIn("shell grep -m 1 KernelPageSize /proc/self/smaps", result.stdout)
        self.assertIn("install -r " + str(self.apk("base", "app")), result.stdout)
        self.assertIn("am instrument -r -w -e notClass " + device_check.HARNESS, result.stdout)
        self.assertNotIn("uninstall", result.stdout)
        self.assertFalse(self.out.exists())


class InstrumentationParserTest(unittest.TestCase):
    def test_values_that_span_lines_are_kept_whole(self):
        run = device_check.parse_instrumentation(FAILED)
        self.assertEqual(2, len(run["tests"]))
        self.assertTrue(run["tests"][1]["detail"].startswith("java.lang.AssertionError"))
        self.assertIn("\tat org.junit.Assert.fail", run["tests"][1]["detail"])

    def test_each_status_code_has_its_outcome(self):
        text = "".join(status(f"t{code}", 1, i) + status(f"t{code}", code, i)
                       for i, code in enumerate((0, -1, -2, -3, -4), 1))
        text += "INSTRUMENTATION_RESULT: stream=\nINSTRUMENTATION_CODE: -1\n"
        run = device_check.parse_instrumentation(text)
        self.assertEqual(["passed", "error", "failed", "ignored", "assumption_failure"],
                         [t["outcome"] for t in run["tests"]])
        self.assertTrue(run["completed"])

    def test_a_status_a_test_sends_is_kept_with_that_test(self):
        run = device_check.parse_instrumentation(HARNESS_PASSED)
        self.assertEqual([{"size_mib": "256", "p50_mib_s": "41.5"}], run["tests"][0]["reports"])
        self.assertEqual([], run["reports"])

    def test_a_status_outside_any_test_is_kept_with_the_run(self):
        run = device_check.parse_instrumentation(NOT_STARTED)
        self.assertEqual("ActivityManagerService", run["reports"][0]["id"])

    def test_lines_ending_in_crlf_are_read_as_lf(self):
        crlf = device_check.parse_instrumentation(FAILED.replace("\n", "\r\n"))
        self.assertEqual(["passed", "failed"], [t["outcome"] for t in crlf["tests"]])
        self.assertEqual(device_check.parse_instrumentation(FAILED), crlf)

    def test_the_output_read_is_bounded(self):
        text = status("t", 1, 1) + status("t", -2, 1, "INSTRUMENTATION_STATUS: stack=" + "x" * 100_000 + "\n")
        detail = device_check.parse_instrumentation(text)["tests"][0]["detail"]
        self.assertLessEqual(len(detail), device_check.MAX_DETAIL)
        too_many = "".join(status(f"t{i}", 0, i) for i in range(device_check.MAX_TESTS + 5))
        run = device_check.parse_instrumentation(too_many)
        self.assertEqual(device_check.MAX_TESTS, len(run["tests"]))
        self.assertTrue(run["truncated"])
        chatty = status("t", 1, 1) + report(n=1) * (device_check.MAX_REPORTS + 5) + status("t", 0, 1)
        self.assertEqual(device_check.MAX_REPORTS, len(device_check.parse_instrumentation(chatty)["tests"][0]["reports"]))
        long_lines = "\n".join("stray " * 50 for _ in range(1000))
        self.assertLessEqual(len(device_check.parse_instrumentation(long_lines)["message"]), device_check.MAX_DETAIL)


if __name__ == "__main__":
    unittest.main()
