"""Issue 14.4: the check of a built release APK, on manifests in aapt2's own output format and on small ZIP files.

No Android SDK is needed here. tools/release_rehearsal.py and CI run the same check on the real release APKs.
"""
import io
import re
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import check_release_apk  # noqa: E402

APP = "com.zfkirke0109.threatscanner"
ANDROID = "http://schemas.android.com/apk/res/android:"

# aapt2 dump xmltree, shortened. A string keeps its raw form; a reference, a number and a flag do not have one.
SAMPLE = f'''N: android=http://schemas.android.com/apk/res/android (line=2)
  E: manifest (line=2)
    A: {ANDROID}versionCode(0x0101021b)=1
    A: package="{APP}" (Raw: "{APP}")
      E: uses-sdk (line=7)
        A: {ANDROID}minSdkVersion(0x0101020c)=28
      E: application (line=22)
        A: {ANDROID}label(0x01010001)=@0x7f0a0013
        A: {ANDROID}allowBackup(0x01010280)=false
          E: activity (line=35)
            A: {ANDROID}name(0x01010003)="a" (Raw: "b" (Raw: "a" (Raw: "b")
      E: queries (line=40)
'''


def element(name, attributes=(), *children):
    return name, dict(attributes), children


def component(kind, name, exported, permission=None, **more):
    return element(kind, {"name": name, "exported": exported, **({"permission": permission} if permission else {}), **more})


LAUNCHER = element("intent-filter", {}, element("action", {"name": "android.intent.action.MAIN"}), element("category", {"name": "android.intent.category.LAUNCHER"}))


def manifest(channel="base"):
    """The release manifest as it should be, written out by hand."""
    permissions = ["android.permission.INTERNET", "android.permission.WAKE_LOCK", "android.permission.ACCESS_NETWORK_STATE",
                   "android.permission.RECEIVE_BOOT_COMPLETED", f"{APP}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"]
    if channel == "inventory":
        permissions.append("android.permission.QUERY_ALL_PACKAGES")
    return element(
        "manifest", {"package": APP, "versionCode": 1, "versionName": "0.1.0-dev", "compileSdkVersion": 37},
        element("uses-sdk", {"minSdkVersion": 28, "targetSdkVersion": 37}),
        *(element("uses-permission", {"name": name}) for name in permissions),
        element("permission", {"name": f"{APP}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION", "protectionLevel": 2}),
        element(
            "application", {"name": f"{APP}.ThreatScannerApp", "allowBackup": False, "extractNativeLibs": False, "usesCleartextTraffic": False,
                            "fullBackupContent": "@0x7f0d0000", "dataExtractionRules": "@0x7f0d0001"},
            (*component("activity", f"{APP}.MainActivity", True)[:2], (LAUNCHER,)),
            component("activity", f"{APP}.details.DetailsActivity", False),
            component("activity", f"{APP}.details.ReportActivity", False),
            component("activity", f"{APP}.details.NoticesActivity", False),
            component("provider", "androidx.startup.InitializationProvider", False),
            component("service", "androidx.work.impl.background.systemjob.SystemJobService", True, "android.permission.BIND_JOB_SERVICE"),
            component("service", "androidx.room.MultiInstanceInvalidationService", False),
            component("receiver", "androidx.work.impl.utils.ForceStopRunnable$BroadcastReceiver", False),
            component("receiver", "androidx.work.impl.background.systemalarm.RescheduleReceiver", False),
            component("receiver", "androidx.work.impl.diagnostics.DiagnosticsReceiver", True, "android.permission.DUMP"),
            component("receiver", "androidx.profileinstaller.ProfileInstallReceiver", True, "android.permission.DUMP"),
        ),
    )


def dump(tree, depth=0):
    """What aapt2 prints for a manifest."""
    name, attributes, children = tree
    lines = [f"{'  ' * (2 * depth + 1)}E: {name} (line={depth + 1})"]
    for key, value in attributes.items():
        shown = {True: "true", False: "false"}.get(value, value) if isinstance(value, bool) else value
        if isinstance(value, str) and not value.startswith("@"):
            shown = f'"{value}" (Raw: "{value}")'
        prefix = "" if key == "package" else ANDROID
        lines.append(f"{'  ' * (2 * depth + 2)}A: {prefix}{key}{'' if key == 'package' else '(0x01010003)'}={shown}")
    return "\n".join(lines + [dump(child, depth + 1) for child in children])


def changed(tree, path, **attributes):
    """The manifest with some attributes of one element changed, a None taking the attribute away."""
    name, old, children = tree
    if path == name or old.get("name", "").endswith(path):
        return name, {key: value for key, value in {**old, **attributes}.items() if value is not None}, children
    return name, old, tuple(changed(child, path, **attributes) for child in children)


def added(tree, parent, child):
    name, attributes, children = tree
    return name, attributes, (*children, child) if name == parent else tuple(added(c, parent, child) for c in children)


def without(tree, path):
    name, attributes, children = tree
    return name, attributes, tuple(without(child, path) for child in children if not (child[0] == path or child[1].get("name", "").endswith(path)))


def library(align=0x4000):
    """The smallest ELF file that check_elf_alignment reads: one LOAD segment."""
    header = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    return header + struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, 120, 120, align)


class ManifestTest(unittest.TestCase):
    def problems(self, tree, channel="base"):
        return check_release_apk.manifest_problems(check_release_apk.parse(dump(tree)), channel)

    def test_aapt2s_output_is_read(self):
        root = check_release_apk.parse(SAMPLE)
        self.assertEqual(("manifest", {"versionCode": 1, "package": APP}), root[:2])
        sdk, application, queries = root[2]
        self.assertEqual({"minSdkVersion": 28}, sdk[1])
        self.assertEqual({"label": "@0x7f0a0013", "allowBackup": False}, application[1])
        self.assertEqual({"name": 'a" (Raw: "b'}, application[2][0][1])
        self.assertEqual(("queries", {}, []), queries)
        self.assertEqual(28, check_release_apk.parse(SAMPLE.replace("=28", "=0x0000001c"))[2][0][1]["minSdkVersion"])
        for broken in ("", "N: android=x (line=2)\n", SAMPLE.replace("  E: manifest", "  X: manifest"), SAMPLE.replace("=28", "=twenty-eight"), SAMPLE + SAMPLE,
                       SAMPLE.replace("      E: queries", "        E: queries"), SAMPLE.replace("        A: " + ANDROID + "minSdk", "  A: " + ANDROID + "minSdk")):
            with self.subTest(broken[:60]), self.assertRaises(ValueError):
                check_release_apk.parse(broken)

    def test_the_manifest_of_each_channel_passes(self):
        self.assertEqual([], self.problems(manifest()))
        self.assertEqual([], self.problems(manifest("inventory"), "inventory"))

    def test_a_channel_with_the_others_permissions_fails(self):
        self.assertRegex(self.problems(manifest("inventory"))[0], "QUERY_ALL_PACKAGES")
        self.assertRegex(self.problems(manifest(), "inventory")[0], "QUERY_ALL_PACKAGES")

    def test_whatever_leaves_the_contract_is_named(self):
        good = manifest()
        for expected, tree in {
            "package": changed(good, "manifest", package="org.example"),
            "targetSdkVersion": changed(good, "uses-sdk", targetSdkVersion=36),
            "minSdkVersion": changed(good, "uses-sdk", minSdkVersion=26),
            "compileSdkVersion": changed(good, "manifest", compileSdkVersion=36),
            "versionCode": changed(good, "manifest", versionCode=0),
            "versionName": changed(good, "manifest", versionName=None),
            "debuggable": changed(good, "application", debuggable=True),
            "testOnly": changed(good, "application", testOnly=True),
            "allowBackup": changed(good, "application", allowBackup=True),
            "usesCleartextTraffic": changed(good, "application", usesCleartextTraffic=None),
            "extractNativeLibs": changed(good, "application", extractNativeLibs=True),
            "dataExtractionRules": changed(good, "application", dataExtractionRules=None),
            "fullBackupContent": changed(good, "application", fullBackupContent=None),
            "networkSecurityConfig": changed(good, "application", networkSecurityConfig="@0x7f0d0002"),
            "sharedUserId": changed(good, "manifest", sharedUserId="org.example"),
            "profileable": added(good, "application", element("profileable", {"shell": True})),
            "queries": added(good, "manifest", element("queries")),
            "instrumentation": added(good, "manifest", element("instrumentation", {"name": "androidx.test.runner.AndroidJUnitRunner"})),
            "CAMERA": added(good, "manifest", element("uses-permission", {"name": "android.permission.CAMERA"})),
            "READ_CONTACTS": added(good, "manifest", element("uses-permission-sdk-23", {"name": "android.permission.READ_CONTACTS"})),
            "INTERNET": without(good, "android.permission.INTERNET"),
            "org.example.OPEN": added(good, "manifest", element("permission", {"name": "org.example.OPEN", "protectionLevel": 0})),
            "protectionLevel": changed(good, "permission", protectionLevel=1),
            "org.example.App": changed(good, "application", name="org.example.App"),
            "one application": added(good, "manifest", element("application")),
            "FixtureProvider": added(good, "application", component("provider", f"{APP}.FixtureProvider", False)),
            "FixtureTreeProvider": added(good, "application", component("provider", f"{APP}.FixtureTreeProvider", True, "android.permission.MANAGE_DOCUMENTS")),
            "SystemForegroundService": added(good, "application", component("service", "androidx.work.impl.foreground.SystemForegroundService", False)),
            "ReportActivity": changed(good, ".details.ReportActivity", exported=True),
            "DiagnosticsReceiver": changed(good, "DiagnosticsReceiver", permission=None),
            "SystemJobService": changed(good, "SystemJobService", permission="android.permission.INTERNET"),
            "MainActivity": without(good, ".MainActivity"),
            "than the launcher": added(good, "activity", element("intent-filter", {}, element("action", {"name": "android.intent.action.VIEW"}))),
            "grantUriPermissions": changed(good, "InitializationProvider", grantUriPermissions=True),
            "org.example.Alias": added(good, "application", component("activity-alias", "org.example.Alias", True)),
            "DetailsActivity": changed(good, ".details.DetailsActivity", exported=None),
        }.items():
            with self.subTest(expected):
                self.assertNotEqual(good, tree)
                found = self.problems(tree)
                self.assertTrue(found and any(expected in problem for problem in found), found)

    def test_the_documents_name_the_same_permissions_and_exported_components(self):
        text = (ROOT / "docs/Security_and_Compliance.md").read_text("utf-8")
        table = text.split("## Permissions and exported components", 1)[1].split("\n## ", 1)[0]
        rows = re.findall(r"(?m)^\| `([^`]+)`(, inventory channel only)? \|", table)
        documented = {(name.replace("${applicationId}", APP) if "." in name else f"android.permission.{name}", bool(only)) for name, only in rows}
        base, inventory = (check_release_apk.permissions(channel) for channel in ("base", "inventory"))
        self.assertEqual({(name, name not in base) for name in inventory}, documented)
        self.assertLessEqual(base, inventory)
        platform = next(line for line in text.splitlines() if line.startswith("| MASVS-PLATFORM-1 "))
        for (_, name), (exported, permission) in check_release_apk.COMPONENTS.items():
            if exported and permission:
                with self.subTest(name):
                    self.assertIn(f"`{name.rsplit('.', 1)[-1]}`", platform)
                    self.assertIn(f"`{permission.rsplit('.', 1)[-1]}`", platform)


class ContentTest(unittest.TestCase):
    ASSETS = {"catalog.json": b"{}", "echap.sha256": b"00\n", "rules/rules.json": b"[]", "notices/NOTICES.txt": b"notices\n", "notices/PRIVACY.txt": b"policy\n"}

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for name, data in self.ASSETS.items():
            path = self.root / check_release_apk.ASSETS[name]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

    def apk(self, change=None, *, compress=(), shift=0):
        files = {"AndroidManifest.xml": b"x", "classes.dex": b"dex", "resources.arsc": b"r", "res/a.xml": b"x", "META-INF/services/x": b"x", "kotlin/kotlin.kotlin_builtins": b"x",
                 "DebugProbesKt.bin": b"x", "assets/dexopt/baseline.prof": b"pro", "assets/dexopt/baseline.profm": b"prm", "lib/arm64-v8a/libtuf_bridge.so": library(), "lib/x86_64/libtuf_bridge.so": library(), **{f"assets/{name}": data for name, data in self.ASSETS.items()}}
        for name, data in (change or {}).items():
            files.pop(name) if data is None else files.update({name: data})
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            for name, data in files.items():
                info = zipfile.ZipInfo(name)
                info.compress_type = zipfile.ZIP_DEFLATED if name in compress else zipfile.ZIP_STORED
                if name.endswith(".so"):
                    info.extra = bytes((shift - out.tell() - 30 - len(name)) % 0x4000)
                z.writestr(info, data)
                info.extra = b""  # as in a real APK, only the local header has the padding
        return out.getvalue()

    def problems(self, *args, **options):
        return check_release_apk.content_problems(self.apk(*args, **options), self.root)

    def test_the_contents_of_a_release_pass(self):
        self.assertEqual([], self.problems())

    def test_whatever_leaves_the_contract_is_named(self):
        for expected, change in {
            "lib/arm64-v8a/libtuf_bridge.so": {"lib/arm64-v8a/libtuf_bridge.so": None},
            "lib/armeabi-v7a/libtuf_bridge.so": {"lib/armeabi-v7a/libtuf_bridge.so": library()},
            "lib/x86_64/libother.so": {"lib/x86_64/libother.so": library()},
            "res/raw/hidden": {"res/raw/hidden": library()},
            "META-INF/hidden.so": {"META-INF/hidden.so": b"x"},
            "assets/provenance.json": {"assets/provenance.json": b"{}"},
            "assets/dexopt/baseline.dex": {"assets/dexopt/baseline.dex": b"dex"},
            "assets/catalog.json": {"assets/catalog.json": b"{ }"},
            "assets/notices/NOTICES.txt": {"assets/notices/NOTICES.txt": None},
            "assets/notices/PRIVACY.txt": {"assets/notices/PRIVACY.txt": b"another policy\n"},
            "FixtureProvider": {"classes2.dex": b"...Lcom/zfkirke0109/threatscanner/FixtureProvider;..."},
            "other.bin": {"other.bin": b"x"},
            "classes.dex": {"classes.dex": None},
            "16 KiB": {"lib/x86_64/libtuf_bridge.so": library(align=0x1000)},
        }.items():
            with self.subTest(expected):
                found = self.problems(change)
                self.assertTrue(found and any(expected in problem for problem in found), found)

    def test_an_update_path_is_the_one_that_the_commit_names(self):
        packaged = {"assets/update/repository.txt": b"https://updates.example.org/ats/\n", "assets/update/root.json": b'{"signed": {"_type": "root"}}'}
        # Given on Gradle's command line only, it would make an APK that the commit does not decide.
        properties = self.root / "gradle.properties"
        for text in (None, "android.useAndroidX=true\n#updateRepository=https://updates.example.org/ats/\n#updateRoot=release/root.json\n"):
            if text:
                properties.write_text(text, "utf-8")
            self.assertEqual(sorted(f"{name} is not allowed" for name in packaged), sorted(self.problems(packaged)))
        (self.root / "release").mkdir()
        (self.root / "release/root.json").write_bytes(packaged["assets/update/root.json"])
        properties.write_text("android.useAndroidX=true\nupdateRepository=https://updates.example.org/ats/\nupdateRoot=release/root.json\n", "utf-8")
        self.assertEqual([], self.problems(packaged))
        for name in packaged:
            with self.subTest(name):
                self.assertEqual([f"{name} is missing"], self.problems({other: data for other, data in packaged.items() if other != name}))
                self.assertEqual([f"{name} differs from the update path in gradle.properties"], self.problems({**packaged, name: b"https://updates.example.net/\n"}))

    def test_only_release_builds_take_the_update_path_from_the_commit(self):
        # Every test runs on a debug build. Those tests expect no update path, and must not ask the production server for one.
        build = (ROOT / "app/build.gradle.kts").read_text("utf-8")
        self.assertEqual(1, build.count("addGeneratedSourceDirectory(updateConfigAssets, "))
        self.assertRegex(build, r'if \(variant\.buildType == "release" \|\| onCommandLine\) \{\s+variant\.sources\.assets\?\.addGeneratedSourceDirectory\(updateConfigAssets, ')
        self.assertIn('val onCommandLine = "updateRepository" in gradle.startParameter.projectProperties\n', build)

    def test_a_library_must_be_stored_and_aligned_so_that_android_can_map_it(self):
        self.assertIn("compressed", self.problems(compress=("lib/arm64-v8a/libtuf_bridge.so",))[0])
        self.assertIn("16 KiB", self.problems(shift=0x1000)[0])

    def test_the_same_name_twice_fails(self):
        import warnings
        out = io.BytesIO(self.apk())
        with warnings.catch_warnings(), zipfile.ZipFile(out, "a") as z:
            warnings.simplefilter("ignore")
            z.writestr("assets/catalog.json", self.ASSETS["catalog.json"])
        self.assertIn("twice", check_release_apk.content_problems(out.getvalue(), self.root)[0])


if __name__ == "__main__":
    unittest.main()
