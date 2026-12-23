#!/usr/bin/env python3
"""Issue 14.5: rehearse a release of the current commit, on this machine and with a key that nobody keeps.

Two clones of the commit are built at different paths, each with its own Gradle, Cargo and Android home, and must give
the same bytes. The APKs are then checked against the release contract, signed with a key that is made for the run and
deleted, and verified. The record says it is a rehearsal. This tool takes no other key: a production key never passes
through it. It needs the Android SDK, the NDK, JDK 17, rustup and the network, and several gigabytes in --work.

    python3 tools/release_rehearsal.py --work /tmp/rehearsal --out build/release-rehearsal
"""
import argparse
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import struct
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import check_release_apk, check_release_docs, third_party  # noqa: E402

SCHEMA = "ats-release-rehearsal-v1"
CHANNELS = ("base", "inventory")
CHECKS = ("both builds give the same bytes", "the release contract holds", "signing changes only the signing block", "the signature verifies",
          "the signed APK is aligned to 16 KiB pages")
INPUTS = (
    "gradle/wrapper/gradle-wrapper.properties", "gradle/gradle-daemon-jvm.properties", "gradle/verification-metadata.xml", "buildscript-gradle.lockfile",
    "app/gradle.lockfile", "engine/gradle.lockfile", "update/gradle.lockfile", "native/tuf-bridge/rust-toolchain.toml", "native/tuf-bridge/Cargo.lock",
    "third_party/toolchain.json", "third_party/inventory.json",
)
# A build sees only these of the caller's variables: where the tools are, and how to reach the network from here.
PASSED_ON = (
    "PATH", "HOME", "JAVA_HOME", "ANDROID_HOME", "ANDROID_SDK_ROOT", "RUSTUP_HOME", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY",
    "http_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "CARGO_HTTP_CAINFO",
)
BUILD = ("--no-daemon", "--no-build-cache", "--console=plain", "-Pkotlin.compiler.execution.strategy=in-process", "-Pandroid.builder.sdkDownload=false")
ABOUT = 'println "rehearsal: gradle ${gradle.gradleVersion}, java ${System.getProperty(\'java.runtime.version\')} (${System.getProperty(\'java.vendor\')})"\n'
# Empty homes ask Maven Central for hundreds of files at once, and it can answer HTTP 429. Gradle asks again twice, within
# seconds, and then fails. The build starts again after these seconds, and only what it has not downloaded yet is missing.
RATE_LIMIT, WAITS = "Received status code 429 from server", (30, 60, 120, 240, 480)
# Left to itself, apksigner adds JAR signature files, which Android 9 and later do not need, and changes the padding between
# the files. The signed APK would then no longer be the reproducible one with a signing block added.
SIGNING = ("--v1-signing-enabled", "false", "--v4-signing-enabled", "false", "--alignment-preserved", "true")
MAGIC = b"APK Sig Block 42"


class Stop(Exception):
    """The rehearsal cannot go on, and leaves no record. A command that failed leaves everything it printed in `output`."""

    output = ""


def signing_problems(unsigned, signed):
    """What signing changed in an APK besides adding a signing block before the central directory."""
    def parts(apk):
        end = len(apk) - 22  # the end record; a comment after it would change what stands here
        start = struct.unpack_from("<I", apk, end + 16)[0]
        return start, apk[start:end], apk[end:end + 16], apk[end + 20:]

    if len(signed) < len(unsigned):
        return ["it is shorter than the unsigned APK"]
    (start, *directory), (moved, *signed_directory) = parts(unsigned), parts(signed)
    found = []
    if signed[:start] != unsigned[:start]:
        found.append("a file changed")
    if signed_directory != directory:
        found.append("the central directory changed")
    gap = signed[start:moved]
    size = struct.unpack("<Q", gap[-24:-16])[0] + 8 if len(gap) >= 32 and gap.endswith(MAGIC) else 0
    padding, block = gap[:max(len(gap) - size, 0)], gap[max(len(gap) - size, 0):]
    if not size or len(block) != size or struct.unpack("<Q", block[:8])[0] + 8 != size:
        found.append("there is no whole signing block")
    elif len(padding) >= 4096 or any(padding):
        found.append("there is more than padding before the signing block")
    return found


def signature_problems(output, certificate):
    """What `apksigner verify --verbose --print-certs` says that a good signature by one certificate does not."""
    lines = output.splitlines()
    wanted = ("Verifies", "Verified using v3 scheme (APK Signature Scheme v3): true", "Number of signers: 1", f"Signer #1 certificate SHA-256 digest: {certificate}")
    return [f"apksigner does not say: {line}" for line in wanted if line not in lines] + [line for line in lines if line.startswith(("WARNING", "ERROR"))]


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(*command, cwd=None, env=None):
    """What a command prints. A command that fails stops the rehearsal and shows its last lines."""
    result = subprocess.run([str(part) for part in command], cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    output = result.stdout.decode("utf-8", "replace")
    if result.returncode:
        failure = Stop("\n".join([*output.splitlines()[-40:], f"{Path(command[0]).name} ended with {result.returncode}"]))
        failure.output = output
        raise failure
    return output


def build(root, commit, directory, *, zone, about):
    """Clones the commit into a directory of its own, builds both channels there, and returns the clone and Gradle's output."""
    clone = directory / "source"
    environment = {name: os.environ[name] for name in PASSED_ON if name in os.environ}
    environment.update(LANG="C.UTF-8", TZ=zone)
    for name, home in (("GRADLE_USER_HOME", "gradle"), ("CARGO_HOME", "cargo"), ("ANDROID_USER_HOME", "android")):
        (directory / home).mkdir()
        environment[name] = str(directory / home)
    for wait in (*WAITS, None):
        run("git", "clone", "--quiet", "--no-hardlinks", "--no-checkout", root, clone)
        run("git", "-C", clone, "checkout", "--quiet", "--detach", commit)
        try:
            return clone, run(clone / "gradlew", *BUILD, "--init-script", about, *(f":app:assemble{channel.capitalize()}Release" for channel in CHANNELS), cwd=clone, env=environment)
        except Stop as failure:
            if wait is None or RATE_LIMIT not in failure.output:
                raise
        print(f"    a server asks for fewer downloads (HTTP 429): this build starts again, from a new clone, in {wait} s", flush=True)
        shutil.rmtree(clone)
        time.sleep(wait)


def release_apk(clone, channel):
    return clone / f"app/build/outputs/apk/{channel}/release/app-{channel}-release-unsigned.apk"


def sign(apks, directory, apksigner):
    """Signs copies of the APKs with a key that exists only while this runs. Returns them and the certificate's digest."""
    java = os.environ.get("JAVA_HOME")
    keytool = Path(java) / "bin/keytool" if java else "keytool"
    secret = {**os.environ, "REHEARSAL_PASSWORD": secrets.token_urlsafe(24)}
    vault = directory / "key"
    vault.mkdir(mode=0o700)
    store = ("-keystore", vault / "rehearsal.p12", "-alias", "rehearsal", "-storepass:env", "REHEARSAL_PASSWORD")
    try:
        run(keytool, "-genkeypair", "-storetype", "PKCS12", *store, "-keyalg", "RSA", "-keysize", "3072", "-validity", "1", "-dname", "CN=Disposable rehearsal key", env=secret)
        certificate = subprocess.run([str(part) for part in (keytool, "-exportcert", *store)], env=secret, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout
        signed = {}
        for channel, apk in apks.items():
            signed[channel] = directory / f"{channel}-signed.apk"
            run(apksigner, "sign", "--ks", store[1], "--ks-key-alias", "rehearsal", "--ks-pass", "env:REHEARSAL_PASSWORD", *SIGNING, "--out", signed[channel], apk, env=secret)
    finally:
        shutil.rmtree(vault)
    return signed, hashlib.sha256(certificate).hexdigest()


def attempt(*command):
    """[] when a check that is a command passes, and else what it printed."""
    try:
        run(*command)
    except Stop as failure:
        return str(failure).splitlines()
    return []


def rehearse(root, work, build_tools):
    """The record of one rehearsal, and the files to keep beside it."""
    if run("git", "-C", root, "status", "--porcelain", "--untracked-files=no"):
        raise Stop("there are uncommitted changes, and a rehearsal builds a commit")
    commit = run("git", "-C", root, "rev-parse", "HEAD").strip()
    committed = int(run("git", "-C", root, "show", "--no-patch", "--format=%ct", commit))
    tools = Path(os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or ".") / "build-tools" / build_tools
    if not (tools / "apksigner").is_file():
        raise Stop(f"set ANDROID_HOME to an Android SDK with build-tools {build_tools}")

    about = work / "about.gradle"
    about.write_text(ABOUT, encoding="utf-8")
    clones = []
    for number, (place, zone) in enumerate((("a", "UTC"), ("another/place", "Pacific/Kiritimati")), 1):
        print(f"build {number} of 2 ...", flush=True)
        (work / place).mkdir(parents=True)
        clone, output = build(root, commit, work / place, zone=zone, about=about)
        clones.append(clone)
    versions = re.search(r"(?m)^rehearsal: gradle (\S+), java (.+)$", output)
    if not versions:
        raise Stop("Gradle did not say which versions it runs on")

    apks = {channel: release_apk(clones[0], channel) for channel in CHANNELS}
    signed, certificate = sign(apks, work, tools / "apksigner")
    checks = []
    for channel, apk in apks.items():
        verified = subprocess.run([str(tools / "apksigner"), "verify", "--verbose", "--print-certs", str(signed[channel])], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8")
        outcomes = (
            check_release_apk.differences(apk.read_bytes(), release_apk(clones[1], channel).read_bytes()),
            check_release_apk.problems(apk, channel, clones[0], build_tools),
            signing_problems(apk.read_bytes(), signed[channel].read_bytes()),
            signature_problems(verified.stdout, certificate) + ([f"apksigner ended with {verified.returncode}"] if verified.returncode else []),
            attempt(tools / "zipalign", "-c", "-P", "16", "4", signed[channel]),
        )
        checks += [{"channel": channel, "check": name, "problems": problems} for name, problems in zip(CHECKS, outcomes, strict=True)]

    manifest = check_release_apk.manifest(apks["base"], build_tools)[1]
    when = datetime.fromtimestamp(committed, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    bom = third_party.sbom(clones[0], manifest["versionName"], commit, when).encode("utf-8")
    record = {
        "schema": SCHEMA, "what": "a rehearsal, signed with a key that was made for it and deleted; not a release", "passed": not any(check["problems"] for check in checks),
        "commit": commit, "version_name": manifest["versionName"], "version_code": manifest["versionCode"],
        "tools": {"gradle": versions[1], "java": versions[2], "rustc": run("rustc", "--version", cwd=clones[0] / "native/tuf-bridge").strip().splitlines()[-1],
                  "apksigner": run(tools / "apksigner", "--version").strip().splitlines()[-1], "build_tools": build_tools, "python": platform.python_version()},
        "inputs": {name: sha256(clones[0] / name) for name in INPUTS},
        "apks": [{"channel": channel, "file": apk.name, "sha256": sha256(apk), "bytes": apk.stat().st_size} for channel, apk in apks.items()],
        "bom_sha256": hashlib.sha256(bom).hexdigest(), "checks": checks,
        "still_open": [f"{path}:{line}: {what}" for path, line, what in check_release_docs.open_placeholders(clones[0])],
    }
    return record, {**{apk.name: apk.read_bytes() for apk in apks.values()}, "bom.cdx.json": bom}


def main(arguments=None, root=ROOT):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--work", type=Path, required=True, help="a directory that does not exist yet; it is deleted at the end")
    parser.add_argument("--out", type=Path, default=root / "build/release-rehearsal", help="where the record, the unsigned APKs and the bill of materials go")
    parser.add_argument("--build-tools", default="36.0.0", help="build-tools version that provides aapt2, apksigner and zipalign")
    options = parser.parse_args(arguments)
    work = options.work.resolve()
    options.out.mkdir(parents=True, exist_ok=True)
    (options.out / "record.json").unlink(missing_ok=True)
    try:
        work.mkdir(parents=True)
    except FileExistsError:
        print(f"{work} is there already, and the rehearsal deletes its directory at the end", file=sys.stderr)
        return 1
    try:
        record, files = rehearse(Path(root), work, options.build_tools)
    except (Stop, ValueError, OSError, subprocess.CalledProcessError) as failure:
        print(f"{failure}\nno rehearsal, and no record", file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(work)
    for name, data in files.items():
        (options.out / name).write_bytes(data)
    (options.out / "record.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    for check in record["checks"]:
        print(f"{'FAILED' if check['problems'] else 'passed'}: {check['channel']}: {check['check']}")
        for problem in check["problems"][:20]:
            print(f"    {problem}")
    if record["still_open"]:
        number = len(record["still_open"])
        print(f"the maintainer has {number} thing{'s' if number > 1 else ''} to supply before a release: tools/check_release_docs.py names {'them' if number > 1 else 'it'}")
    print(f"the rehearsal of {record['commit']} {'passed' if record['passed'] else 'FAILED'}; it is not a release")
    return 0 if record["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
