"""Issue 14.5: the release rehearsal, with stand-ins for Gradle and the Android SDK. Git, the ZIP files and the
signing block are real bytes; no key is made here, and nothing is downloaded or built."""
import contextlib
import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import check_release_apk, release_rehearsal, third_party  # noqa: E402

CERTIFICATE = b"synthetic certificate"
DIGEST = hashlib.sha256(CERTIFICATE).hexdigest()

# What `apksigner verify --verbose --print-certs` of build-tools 36.0.0 printed for a template signed here.
VERIFIED = f"""Verifies
Verified using v1 scheme (JAR signing): false
Verified using v2 scheme (APK Signature Scheme v2): false
Verified using v3 scheme (APK Signature Scheme v3): true
Verified using v3.1 scheme (APK Signature Scheme v3.1): false
Verified using v4 scheme (APK Signature Scheme v4): false
Verified for SourceStamp: false
Number of signers: 1
Signer #1 certificate DN: CN=Disposable rehearsal key
Signer #1 certificate SHA-256 digest: {DIGEST}
Signer #1 certificate SHA-1 digest: afe9fcc98b43a5062292bf245f3fcd8553909e38
Signer #1 key algorithm: RSA
Signer #1 key size (bits): 3072
"""


def archive(files, *, when=(1981, 1, 1, 1, 1, 2)):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, data in files.items():
            z.writestr(zipfile.ZipInfo(name, when), data)
    return out.getvalue()


def signed(apk, *, padding=0, block=None):
    """An APK with a signing block before its central directory, as apksigner writes one."""
    end = len(apk) - 22
    size, start = struct.unpack_from("<II", apk, end + 12)
    if block is None:
        body = b"signature" + struct.pack("<Q", 9 + 24) + b"APK Sig Block 42"
        block = struct.pack("<Q", 9 + 24) + body
    gap = bytes(padding) + block
    return apk[:start] + gap + apk[start:end + 16] + struct.pack("<I", start + len(gap)) + apk[end + 20:]


class ComparisonTest(unittest.TestCase):
    FILES = {"classes.dex": b"dex", "classes2.dex": b"engine", "assets/a": b"a"}

    def differences(self, first, second):
        return check_release_apk.differences(first, second)

    def test_the_same_bytes_have_no_differences(self):
        self.assertEqual([], self.differences(archive(self.FILES), archive(self.FILES)))

    def test_each_file_that_differs_is_named(self):
        other = {**self.FILES, "classes2.dex": b"other", "assets/b": b"b"}
        del other["assets/a"]
        self.assertEqual(["assets/a is only in the first", "assets/b is only in the second", "classes2.dex differs"], self.differences(archive(self.FILES), archive(other)))

    def test_a_difference_outside_the_files_is_still_one(self):
        first = archive(self.FILES)
        for second in (archive(self.FILES, when=(1981, 1, 1, 1, 1, 4)), archive(dict(reversed(self.FILES.items()))), first + b"\0"):
            with self.subTest(len(second)):
                self.assertEqual(["the files are the same, but they are packed differently"], self.differences(first, second))


class SigningTest(unittest.TestCase):
    APK = archive({"classes.dex": b"dex", "lib/arm64-v8a/libtuf_bridge.so": bytes(5000)})

    def problems(self, apk):
        return release_rehearsal.signing_problems(self.APK, apk)

    def test_a_signing_block_is_the_only_change_that_passes(self):
        self.assertEqual([], self.problems(signed(self.APK)))
        self.assertEqual([], self.problems(signed(self.APK, padding=4095)))
        good = signed(self.APK)
        block = good.index(b"signature") - 8
        for name, bad in {
            "not signed": self.APK,
            "a file changed": signed(archive({"classes.dex": b"DEX", "lib/arm64-v8a/libtuf_bridge.so": bytes(5000)})),
            "a file added": signed(archive({"classes.dex": b"dex", "lib/arm64-v8a/libtuf_bridge.so": bytes(5000), "META-INF/CERT.RSA": b"x"})),
            "a byte before the block": good[:50] + b"\1" + good[51:],
            "something hidden before the block": signed(self.APK, block=b"hidden" + good[block:block + 8 + 9 + 24]),
            "too much padding": signed(self.APK, padding=4096),
            "a block larger than its place": signed(self.APK, block=struct.pack("<Q", 1000) + b"signature" + struct.pack("<Q", 1000) + b"APK Sig Block 42"),
            "a size that is not the block's": good[:block] + struct.pack("<Q", 7) + good[block + 8:],
            "no magic": good.replace(b"APK Sig Block 42", b"APK Sig Block 43"),
            "the directory changed": good[:-60] + b"\1" + good[-59:],
            "a comment": good[:-2] + b"\1\0x",
            "another end record": good[:-22] + b"PK\5\7" + good[-18:],
            "a comment's length without a comment": good[:-2] + b"\1\0",
            "cut": good[:-30],
            "empty": b"",
        }.items():
            with self.subTest(name):
                self.assertNotEqual(good, bad)
                self.assertTrue(self.problems(bad))

    def test_apksigners_answer_is_read_line_by_line(self):
        problems = release_rehearsal.signature_problems
        self.assertEqual([], problems(VERIFIED, DIGEST))
        self.assertEqual([], problems("Picked up JAVA_TOOL_OPTIONS: -Dx=y\n" + VERIFIED, DIGEST))
        for name, old, new in (("not verified", "Verifies\n", "DOES NOT VERIFY\n"), ("no v3", "Scheme v3): true", "Scheme v3): false"), ("two signers", "signers: 1", "signers: 2"),
                               ("another key", DIGEST, "0" * 64), ("a warning", "Number of", "WARNING: META-INF/x not protected by signature.\nNumber of")):
            with self.subTest(name):
                self.assertTrue(problems(VERIFIED.replace(old, new), DIGEST))


# A stand-in for gradlew and every SDK and JDK tool, by the name it is started under. It logs what it was asked.
FAKE = textwrap.dedent('''\
    import json, os, pathlib, subprocess, sys, zipfile
    name, args = pathlib.Path(sys.argv[0]).name, sys.argv[1:]
    scenario = json.loads(pathlib.Path(SCENARIO).read_text("utf-8"))
    home = os.environ.get("GRADLE_USER_HOME") if name == "gradlew" else None
    with open(LOG, "a+", encoding="utf-8") as log:
        log.write(json.dumps([name, args, os.getcwd(), {**os.environ, "in the home": home and os.listdir(home)}]) + "\\n")
        log.seek(0)
        starts = sum(json.loads(line)[0] == name for line in log)
    if name in scenario["fail"]:
        print("synthetic failure of " + name)
        sys.exit(7)
    if name == "gradlew" and starts in scenario["limited"]:
        assert not pathlib.Path("half-built").exists()
        pathlib.Path("half-built").write_text("x")
        pathlib.Path(home, "downloaded-" + str(starts)).write_text("x")
        # The line that Gradle 9.5.0 prints. It listed dozens of other files after it.
        print("> Could not GET 'https://repo.invalid/a.pom'. Received status code 429 from server: Too Many Requests" + "\\n> Did not resolve another" * 60)
        sys.exit(1)
    if name == "gradlew":
        assert "gradle.gradleVersion" in pathlib.Path(args[args.index("--init-script") + 1]).read_text("utf-8")
        print("> Configure\\n" + scenario["about"] + "\\nBUILD SUCCESSFUL")
        if scenario["commit_meanwhile"]:
            pathlib.Path(REPO, "source.txt").write_text("changed while the first build ran")
            subprocess.run(["git", "-C", REPO, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qam", "another", "--allow-empty"], check=True)
        for channel in ("base", "inventory"):
            apk = pathlib.Path("app/build/outputs/apk", channel, "release", "app-" + channel + "-release-unsigned.apk")
            apk.parent.mkdir(parents=True)
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr(zipfile.ZipInfo("classes.dex"), pathlib.Path("source.txt").read_bytes() + channel.encode())
                if scenario["path_in_apk"]:
                    z.writestr(zipfile.ZipInfo("path"), os.getcwd())
    elif name == "keytool" and args[0] == "-genkeypair":
        store = pathlib.Path(args[args.index("-keystore") + 1])
        store.write_text("synthetic key store, password of " + str(len(os.environ[args[args.index("-storepass:env") + 1]])))
    elif name == "keytool" and args[0] == "-exportcert":
        sys.stdout.write("synthetic certificate")
    elif name == "apksigner" and args[0] == "sign":
        sys.path.insert(0, TESTS)
        from tests.test_release_rehearsal import signed
        source = pathlib.Path(args[-1]).read_bytes()
        pathlib.Path(args[args.index("--out") + 1]).write_bytes(signed(source) if not scenario["signing_changes"] else signed(source.replace(b"dex", b"DEX")))
    elif name == "apksigner" and args[0] == "verify":
        if list(pathlib.Path(args[-1]).parent.rglob("*.p12")):
            print("WARNING: the key is still there")
        print(scenario["verified"])
        sys.exit(scenario["verify_status"])
    elif name == "apksigner":
        print("0.9")
    elif name == "rustc":
        print("rustc 1.97.0 (synthetic)")
''')


class RehearsalTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        self.repo, self.work, self.out = self.dir / "repo", self.dir / "work", self.dir / "out"
        sdk, jdk, path = self.dir / "sdk", self.dir / "jdk", self.dir / "path"
        self.log = self.dir / "log"
        script = f"#!{sys.executable}\nLOG, SCENARIO, TESTS, REPO = {str(self.log)!r}, {str(self.dir / 'scenario')!r}, {str(ROOT)!r}, {str(self.repo)!r}\n{FAKE}"
        for tool in (self.repo / "gradlew", *(sdk / "build-tools/36.0.0" / name for name in ("apksigner", "zipalign", "aapt2")), jdk / "bin/keytool", path / "rustc"):
            tool.parent.mkdir(parents=True, exist_ok=True)
            tool.write_text(script, encoding="utf-8")
            tool.chmod(0o755)
        for name in (*release_rehearsal.INPUTS, "source.txt"):
            (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / name).write_text("dex " + name + "\n", encoding="utf-8")
        (self.repo / "SECURITY.md").write_text("Security\n\nWrite to [MAINTAINER: an address].\n", encoding="utf-8")
        self.git("init", "-q")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "synthetic")
        self.scenario = {"fail": [], "limited": [], "path_in_apk": False, "signing_changes": False, "commit_meanwhile": False, "verified": VERIFIED, "verify_status": 0,
                         "about": "rehearsal: gradle 9.5.0, java 17.0.13+11 (Synthetic)"}
        self.contract, self.waits = [], []
        self.environment = {
            **os.environ, "ANDROID_HOME": str(sdk), "JAVA_HOME": str(jdk), "PATH": f"{path}{os.pathsep}{os.environ['PATH']}",
            "GRADLE_RO_DEP_CACHE": "/shared", "GRADLE_OPTS": "-Dx", "CARGO_TARGET_DIR": "/shared", "RUSTFLAGS": "-x", "ORG_GRADLE_PROJECT_updateRoot": "x", "HTTPS_PROXY": "http://proxy.invalid",
        }

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], check=True, capture_output=True, text=True,
                              env={**os.environ, "GIT_COMMITTER_DATE": "2026-01-02T03:04:05Z"}).stdout.strip()

    def rehearse(self):
        (self.dir / "scenario").write_text(json.dumps(self.scenario), encoding="utf-8")
        self.addCleanup(time.tzset)
        with mock.patch.dict(os.environ, {**self.environment, "TZ": "Asia/Tokyo"}, clear=True), mock.patch.object(check_release_apk, "manifest", lambda *_: ("manifest", {"versionName": "1.2.3", "versionCode": 7}, [])), \
                mock.patch.object(check_release_apk, "problems", lambda apk, channel, root, build_tools: list(self.contract)), \
                mock.patch.object(third_party, "sbom", lambda root, version, commit, when: f"bill of {version} at {commit} of {when}\n"), \
                mock.patch.object(time, "sleep", self.waits.append), \
                contextlib.redirect_stdout(io.StringIO()) as printed, contextlib.redirect_stderr(printed):
            time.tzset()
            status = release_rehearsal.main(["--work", str(self.work), "--out", str(self.out)], root=self.repo)
        self.printed = printed.getvalue()
        return status

    def calls(self, name, first=None):
        lines = [json.loads(line) for line in self.log.read_text("utf-8").splitlines()] if self.log.exists() else []
        return [call for call in lines if call[0] == name and (first is None or call[1][:1] == [first])]

    def record(self):
        return json.loads((self.out / "record.json").read_text("utf-8"))

    def outcomes(self):
        return {(check["channel"], check["check"]): check["problems"] for check in self.record()["checks"]}

    def test_a_rehearsal_that_passes(self):
        (self.repo / "untracked").write_text("x", encoding="utf-8")
        (self.repo / "docs").mkdir()
        (self.repo / "docs/Privacy_Policy.md").write_text("[MAINTAINER: not in the commit]", encoding="utf-8")
        self.assertEqual(0, self.rehearse(), self.printed)
        record = self.record()
        self.assertEqual("ats-release-rehearsal-v1", record["schema"])
        self.assertTrue(record["passed"])
        self.assertEqual("a rehearsal, signed with a key that was made for it and deleted; not a release", record["what"])
        self.assertEqual((self.git("rev-parse", "HEAD"), "1.2.3", 7), (record["commit"], record["version_name"], record["version_code"]))
        self.assertEqual({(channel, check): [] for channel in ("base", "inventory") for check in release_rehearsal.CHECKS}, self.outcomes())
        for channel in ("base", "inventory"):
            name = f"app-{channel}-release-unsigned.apk"
            digest = hashlib.sha256((self.out / name).read_bytes()).hexdigest()
            self.assertEqual({"channel": channel, "file": name, "sha256": digest, "bytes": (self.out / name).stat().st_size}, next(apk for apk in record["apks"] if apk["channel"] == channel))
        for name in ("gradle/verification-metadata.xml", "app/gradle.lockfile", "native/tuf-bridge/Cargo.lock", "gradle/wrapper/gradle-wrapper.properties"):
            self.assertEqual(hashlib.sha256((self.repo / name).read_bytes()).hexdigest(), record["inputs"][name])
        self.assertEqual({"gradle": "9.5.0", "java": "17.0.13+11 (Synthetic)", "rustc": "rustc 1.97.0 (synthetic)", "apksigner": "0.9", "build_tools": "36.0.0"},
                         {key: value for key, value in record["tools"].items() if key != "python"})
        bom = (self.out / "bom.cdx.json").read_bytes()
        self.assertEqual(hashlib.sha256(bom).hexdigest(), record["bom_sha256"])
        self.assertEqual(f"bill of 1.2.3 at {record['commit']} of 2026-01-02T03:04:05Z\n", bom.decode())
        self.assertEqual({"record.json", "bom.cdx.json", "app-base-release-unsigned.apk", "app-inventory-release-unsigned.apk"}, {path.name for path in self.out.iterdir()})
        self.assertNotIn(str(self.dir), (self.out / "record.json").read_text("utf-8"))
        # A rehearsal passes without what only the maintainer can supply. A release may not go out without it.
        self.assertEqual(["SECURITY.md:3: an address"], record["still_open"])
        self.assertIn("the maintainer has 1 thing to supply before a release: tools/check_release_docs.py names it\n", self.printed)

    def test_the_two_builds_share_nothing_but_the_commit(self):
        self.rehearse()
        first, second = self.calls("gradlew", "--no-daemon")
        self.assertEqual(first[1], second[1])
        self.assertEqual([":app:assembleBaseRelease", ":app:assembleInventoryRelease"], [arg for arg in first[1] if arg.startswith(":")])
        self.assertIn("--no-build-cache", first[1])
        self.assertNotEqual(len(first[2]), len(second[2]))
        for key in ("GRADLE_USER_HOME", "CARGO_HOME", "ANDROID_USER_HOME"):
            homes = [first[3][key], second[3][key]]
            self.assertEqual(2, len(set(homes)))
            for build, home in zip((first, second), homes):
                self.assertTrue(Path(home).is_relative_to(Path(build[2]).parent), home)
        for build in (first, second):
            for key in ("GRADLE_RO_DEP_CACHE", "GRADLE_OPTS", "CARGO_TARGET_DIR", "RUSTFLAGS", "ORG_GRADLE_PROJECT_updateRoot"):
                self.assertNotIn(key, build[3])
            self.assertEqual("http://proxy.invalid", build[3]["HTTPS_PROXY"])
        self.assertNotEqual(first[3]["TZ"], second[3]["TZ"])

    def test_a_rate_limit_is_waited_out(self):
        """Empty homes ask Maven Central for hundreds of files at once, and it answers 429. Gradle itself gives up within seconds."""
        self.scenario["limited"] = [1, 2, 4]
        self.assertEqual(0, self.rehearse(), self.printed)
        self.assertTrue(self.record()["passed"])
        starts = self.calls("gradlew")
        self.assertEqual([starts[0][2]] * 3 + [starts[3][2]] * 2, [start[2] for start in starts])
        self.assertNotEqual(starts[0][2], starts[3][2])
        # What it downloaded stays, in that build's own home. The stand-in stops at a source tree that is not a new one.
        self.assertEqual([[], ["downloaded-1"], ["downloaded-1", "downloaded-2"], [], ["downloaded-4"]], [sorted(start[3]["in the home"]) for start in starts])
        self.assertEqual([30, 60, 30], self.waits)
        self.assertEqual(3, self.printed.count("(HTTP 429)"))

    def test_a_rate_limit_that_does_not_end_stops_the_rehearsal(self):
        self.scenario["limited"] = list(range(1, 100))
        self.assertEqual(1, self.rehearse())
        self.assertEqual([30, 60, 120, 240, 480], self.waits)
        self.assertEqual(6, len(self.calls("gradlew")))
        self.assertIn("gradlew ended with 1\nno rehearsal, and no record", self.printed)
        self.assertFalse((self.out / "record.json").exists())
        self.assertFalse(self.work.exists())

    def test_a_build_that_depends_on_its_path_is_found(self):
        self.scenario["path_in_apk"] = True
        self.assertEqual(1, self.rehearse())
        self.assertFalse(self.record()["passed"])
        self.assertEqual(["path differs"], self.outcomes()["base", "both builds give the same bytes"])
        self.assertIn("path differs", self.printed)

    def test_a_check_that_fails_fails_the_rehearsal(self):
        def broken(**scenario):
            self.scenario.update(scenario)

        for check, breaks in (
            ("the release contract holds", lambda: self.contract.append("asks for too much")),
            ("signing changes only the signing block", lambda: broken(signing_changes=True)),
            ("the signature verifies", lambda: broken(verified=VERIFIED.replace("Verifies", "DOES NOT VERIFY"))),
            ("the signature verifies", lambda: broken(verify_status=1)),
            ("the signed APK is aligned to 16 KiB pages", lambda: broken(fail=["zipalign"])),
        ):
            with self.subTest(check):
                self.setUp()
                breaks()
                self.assertEqual(1, self.rehearse())
                self.assertEqual({("base", check), ("inventory", check)}, {key for key, problems in self.outcomes().items() if problems})
                self.assertFalse(self.record()["passed"])

    def test_the_key_is_made_for_the_run_and_deleted_with_it(self):
        for failing in ([], ["apksigner"]):
            with self.subTest(failing):
                self.setUp()
                self.scenario["fail"] = failing
                self.rehearse()
                make, = self.calls("keytool", "-genkeypair")
                store = Path(make[1][make[1].index("-keystore") + 1])
                self.assertTrue(store.is_relative_to(self.work))
                self.assertFalse(store.exists())
                self.assertEqual([], list(self.dir.rglob("*signed.apk*")) if failing else [path for path in self.dir.rglob("*signed.apk*") if "unsigned" not in path.name])
                self.assertFalse(self.work.exists())
                for _, args, _, _ in self.calls("keytool") + self.calls("apksigner"):
                    self.assertFalse([arg for arg in args if arg.startswith("pass:")] or "-storepass" in args)

    def test_signing_is_told_to_leave_the_files_as_they_are(self):
        """Without these options apksigner 0.9 adds JAR signature files, changes the padding and writes a v4 file beside the APK."""
        self.rehearse()
        calls = self.calls("apksigner", "sign")
        self.assertEqual(2, len(calls))
        for _, args, _, _ in calls:
            options = dict(zip(args[1:-1:2], args[2:-1:2]))
            self.assertEqual(("false", "false", "true"), (options["--v1-signing-enabled"], options["--v4-signing-enabled"], options["--alignment-preserved"]))

    def test_a_commit_made_meanwhile_is_not_built(self):
        self.scenario["commit_meanwhile"] = True
        before = self.git("rev-parse", "HEAD")
        self.assertEqual(0, self.rehearse(), self.printed)
        self.assertNotEqual(before, self.git("rev-parse", "HEAD"))
        self.assertEqual(before, self.record()["commit"])

    def test_a_build_that_does_not_name_its_versions_stops(self):
        self.scenario["about"] = ""
        self.assertEqual(1, self.rehearse())
        self.assertIn("which versions", self.printed)
        self.assertFalse((self.out / "record.json").exists())

    def test_no_other_key_can_be_named(self):
        for option in ("--ks", "--key", "--keystore", "--ks-pass"):
            with self.subTest(option), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                release_rehearsal.main(["--work", str(self.work), "--out", str(self.out), option, "x"], root=self.repo)

    def test_a_build_that_fails_leaves_no_record_that_could_be_taken_for_a_pass(self):
        self.out.mkdir()
        (self.out / "record.json").write_text('{"passed": true}', encoding="utf-8")
        self.scenario["fail"] = ["gradlew"]
        self.assertEqual(1, self.rehearse())
        self.assertFalse((self.out / "record.json").exists())
        self.assertIn("synthetic failure of gradlew", self.printed)
        self.assertEqual((1, []), (len(self.calls("gradlew")), self.waits))
        self.assertFalse(self.work.exists())

    def test_only_a_commit_is_rehearsed_and_only_in_a_directory_of_its_own(self):
        (self.repo / "source.txt").write_text("changed", encoding="utf-8")
        self.assertEqual(1, self.rehearse())
        self.assertIn("uncommitted", self.printed)
        self.git("checkout", "source.txt")
        self.work.mkdir()
        (self.work / "kept").write_text("x", encoding="utf-8")
        self.assertEqual(1, self.rehearse())
        self.assertTrue((self.work / "kept").exists())
        self.assertEqual([], self.calls("gradlew"))


if __name__ == "__main__":
    unittest.main()
