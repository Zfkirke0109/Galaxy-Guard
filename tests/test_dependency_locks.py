"""Issue 14.1: everything the build takes from outside this repository is pinned, and checked against a digest.

These tests read the committed files. docs/Verification.md records the drill that shows Gradle and Cargo obey them.
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import third_party  # noqa: E402

PROJECTS = ("app", "engine", "update")
BUILD_FILES = ("build.gradle.kts", "settings.gradle.kts", *(f"{project}/build.gradle.kts" for project in PROJECTS))
WORKFLOWS = sorted((ROOT / ".github/workflows").glob("*.yml"))


def read(path):
    return (ROOT / path).read_text("utf-8")


def code(path):
    """A Kotlin build file without its comments."""
    return re.sub(r"(?m)(?:^|\s)//.*$", "", re.sub(r"/\*.*?\*/", "", read(path), flags=re.S))


def locked(path):
    """{module: the configurations it is locked for} from one of Gradle's lockfiles."""
    lines = [line.partition("=") for line in read(path).splitlines() if line and not line.startswith("#")]
    return {module: configurations.split(",") for module, _, configurations in lines if module != "empty"}


class GradleDependencyTest(unittest.TestCase):
    def test_every_projects_dependencies_are_locked_strictly(self):
        # In one place for all projects, so that a new one cannot be left out.
        everywhere = re.search(r"\nallprojects \{\n(.*?)\n\}", code("build.gradle.kts"), re.S)
        self.assertIsNotNone(everywhere)
        self.assertIn("lockAllConfigurations()", everywhere[1])
        self.assertIn("lockMode.set(LockMode.STRICT)", everywhere[1])
        self.assertEqual([f'":{project}"' for project in PROJECTS], re.search(r"include\((.*?)\)", code("settings.gradle.kts"))[1].split(", "))
        for path in BUILD_FILES[1:]:
            self.assertNotIn("dependencyLocking", code(path), path)
        # A repository that does not answer leaves a configuration without a lock, and Gradle still reports success.
        channels = re.findall(r'^        create\("(\w+)"\) \{$', code("app/build.gradle.kts"), re.M)
        self.assertEqual(["base", "inventory"], channels)
        built = {f"{channel}{build}{path}Classpath" for channel in channels for path in ("Compile", "Runtime")
                 for build in ("Release", "Debug", "DebugUnitTest", "DebugAndroidTest")}
        self.assertEqual(set(), built - {name for names in locked("app/gradle.lockfile").values() for name in names})
        self.assertIn("testRuntimeClasspath", {name for names in locked("update/gradle.lockfile").values() for name in names})
        self.assertTrue((ROOT / "engine/gradle.lockfile").is_file())

    def test_the_plugins_are_locked_too(self):
        self.assertRegex(code("build.gradle.kts"), r"buildscript \{\s*configurations\.classpath \{\s*resolutionStrategy\.activateDependencyLocking\(\)\s*\}\s*\}")
        plugins = locked("buildscript-gradle.lockfile")
        version = re.search(r'id\("com\.android\.application"\) version "([^"]+)"', code("build.gradle.kts"))[1]
        self.assertIn(f"com.android.tools.build:gradle:{version}", plugins)

    def test_every_locked_module_has_verified_digests(self):
        verified = third_party.verified_files((ROOT / "gradle/verification-metadata.xml").read_bytes())
        for path in ("buildscript-gradle.lockfile", *(f"{project}/gradle.lockfile" for project in PROJECTS)):
            with self.subTest(path):
                self.assertEqual([], [module for module in locked(path) if not verified.get(module)])

    def test_the_build_runs_on_linux_macos_and_windows(self):
        # Gradle downloads aapt2 for the machine it runs on, so writing the digests on one machine records one file.
        verified = third_party.verified_files((ROOT / "gradle/verification-metadata.xml").read_bytes())
        versions = [module.split(":")[2] for module in verified if module.startswith("com.android.tools.build:aapt2:")]
        self.assertTrue(versions)
        for version in versions:
            for host in ("linux", "osx", "windows"):
                with self.subTest(f"{version} {host}"):
                    self.assertIn(f"aapt2-{version}-{host}.jar", verified[f"com.android.tools.build:aapt2:{version}"])

    def test_robolectric_downloads_nothing_itself(self):
        # Left to itself, it fetches Android's 249 MB platform jar outside Gradle, which neither locks nor checks it.
        app = code("app/build.gradle.kts")
        self.assertIn('"-Drobolectric.offline=true"', app)
        self.assertIn('"-Drobolectric.dependency.dir=" + android.singleFile.parent', app)
        self.assertEqual([["robolectricAndroid"]], [names for module, names in locked("app/gradle.lockfile").items() if module.startswith("org.robolectric:android-all-instrumented:")])

    def test_nothing_turns_the_verification_off(self):
        self.assertNotIn("org.gradle.dependency.verification", read("gradle.properties"))
        for path in (*WORKFLOWS, *sorted((ROOT / "tools").glob("*.py"))):
            text = path.read_text("utf-8")
            with self.subTest(path.name):
                self.assertNotRegex(text, r"--(?:write|update)-locks|--write-verification-metadata|--dependency-verification|dependency\.verification")
                for line in text.splitlines():
                    if "gradlew" in line:
                        self.assertNotRegex(line, r"\s-[FM]\b")

    def test_a_build_waits_when_a_server_limits_downloads(self):
        # Maven Central limits how much one address may download, and then answers HTTP 429. Left to itself, Gradle asks 3 times within 3 seconds.
        settings = dict(line.split("=", 1) for line in read("gradle.properties").splitlines() if line and not line.startswith("#"))
        tries, first = (int(settings[f"systemProp.org.gradle.internal.repository.{name}"]) for name in ("max.tentatives", "initial.backoff"))
        self.assertGreaterEqual(sum(first * 2 ** number for number in range(tries - 1)), 5 * 60_000)
        # Maven Central asks for fewer requests, not more, and not to evade the limit, as a new connection for each try could.
        self.assertLessEqual(tries, 7)
        self.assertNotIn("connection", "".join(settings).lower())

    def test_ci_keeps_what_gradle_downloaded_and_nothing_else(self):
        # Gradle checks the kept files against their digests in every build. Nothing checks what a build made, or an unpacked Gradle.
        build = read(".github/workflows/android.yml").split("\n  emulator:\n")[0]
        self.assertEqual(["""\
          path: |
            ~/.gradle/caches/modules-2/files-*
            ~/.gradle/caches/modules-2/metadata-*
          key: libraries-${{ hashFiles('gradle/**', '**/*.lockfile') }}
          restore-keys: libraries-
"""], re.findall(r"(?m)^      - uses: actions/cache@.*\n        with:\n((?:          .*\n)+)", build))
        self.assertLess(build.index("actions/cache@"), build.index("gradlew"))
        # A release candidate uses nothing that another run left behind.
        for path in WORKFLOWS:
            with self.subTest(path.name):
                self.assertEqual(path.name == "android.yml", "cache@" in path.read_text("utf-8"))

    def test_versions_are_exact_and_repositories_are_the_two_known_ones(self):
        for path in BUILD_FILES:
            with self.subTest(path):
                for notation in re.findall(r'"([\w.-]+:[\w.-]+:[^"]*)"', code(path)):
                    self.assertRegex(notation, r"^[^:]+:[^:]+:[0-9][\w.-]*$")
                    self.assertNotIn("SNAPSHOT", notation)
                self.assertNotRegex(code(path), r"mavenLocal|flatDir|maven\s*[({]|isAllowInsecureProtocol")

    def test_the_wrapper_checks_its_distribution(self):
        wrapper = dict(line.split("=", 1) for line in read("gradle/wrapper/gradle-wrapper.properties").splitlines())
        self.assertRegex(wrapper["distributionSha256Sum"], r"^[0-9a-f]{64}$")
        self.assertRegex(wrapper["distributionUrl"], r"^https\\://services\.gradle\.org/distributions/gradle-[0-9.]+-bin\.zip$")


class ToolchainTest(unittest.TestCase):
    def test_the_build_runs_on_one_jdk_everywhere(self):
        # Compiled engine classes differ between JDK 17 and 21 (docs/Verification.md), so a release needs one of them.
        self.assertEqual("17", re.search(r"(?m)^toolchainVersion=(\d+)$", read("gradle/gradle-daemon-jvm.properties"))[1])
        self.assertEqual({"17"}, set(re.findall(r'JAVA_HOME=\$JAVA_HOME_(\d+)_X64"', "".join(path.read_text("utf-8") for path in WORKFLOWS))))

    def test_rust_is_one_exact_release_with_both_android_targets(self):
        toolchain = read("native/tuf-bridge/rust-toolchain.toml")
        self.assertRegex(toolchain, r'(?m)^channel = "\d+\.\d+\.\d+"$')
        targets = re.search(r"(?m)^targets = \[(.*)\]$", toolchain)[1]
        abis = re.search(r"val ABIS = mapOf\((.*)\)", code("app/build.gradle.kts"))[1]
        self.assertEqual(re.findall(r'"([^"]+)" to', abis), re.findall(r'"([^"]+)"', targets))
        self.assertEqual(list(third_party.ABIS), re.findall(r'"([^"]+)"', targets))

    def test_another_rust_release_builds_the_library_again(self):
        for path in ("app/build.gradle.kts", "update/build.gradle.kts"):
            with self.subTest(path):
                self.assertIn('crate.file("rust-toolchain.toml")', code(path))

    def test_ci_installs_the_pinned_rust_and_no_other(self):
        where = {"android.yml": "native/tuf-bridge", "release-candidate.yml": "${{ matrix.path }}/native/tuf-bridge"}
        for path in WORKFLOWS:
            text = path.read_text("utf-8")
            with self.subTest(path.name):
                self.assertEqual(["rustup toolchain install"] if path.name in where else [], re.findall(r"rustup .*", text))
                if path.name in where:
                    # rustup reads the release and the targets from rust-toolchain.toml in its working directory.
                    step = re.search(r"\n      - name: Install the pinned Rust toolchain\n(.*?)\n      (?:-|#)", text, re.S)[1]
                    self.assertIn(f"        working-directory: {where[path.name]}\n", step)

    def test_every_crate_comes_from_crates_io_with_its_digest(self):
        self.assertTrue(third_party.locked_crates(read("native/tuf-bridge/Cargo.lock")))
        for path in ("app/build.gradle.kts", "update/build.gradle.kts"):
            for line in code(path).splitlines():
                if '"cargo", "build"' in line:
                    self.assertIn('"--locked"', line, path)


if __name__ == "__main__":
    unittest.main()
