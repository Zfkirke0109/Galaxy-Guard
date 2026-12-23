#!/usr/bin/env python3
"""Issue 14.4: a built release APK against the contract in docs/Security_and_Compliance.md.

Reads the APK and not the build files, because no unit test sees a release manifest. Everything in it must be on a
list here: a permission, component, asset or native library that a new dependency brings stops the release until
someone has looked at it, and changed the list and the document together.

    python3 tools/check_release_apk.py --channel base app/build/outputs/apk/base/release/app-base-release-unsigned.apk
"""
import argparse
import io
import os
import re
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import check_elf_alignment  # noqa: E402

APP = "com.zfkirke0109.threatscanner"
GUARD = f"{APP}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"
SIGNATURE = 2

# What each element may say. A required value is exact; None means any value, as long as there is one.
MANIFEST = {"package": APP, "versionCode": None, "versionName": None, "compileSdkVersion": 37}
MANIFEST_MAY = {"compileSdkVersionCodename", "platformBuildVersionCode", "platformBuildVersionName"}
SDK = {"minSdkVersion": 28, "targetSdkVersion": 37}
APPLICATION = {"name": f"{APP}.ThreatScannerApp", "allowBackup": False, "usesCleartextTraffic": False, "extractNativeLibs": False,
               "fullBackupContent": None, "dataExtractionRules": None}
APPLICATION_MAY = {"theme", "label", "icon", "roundIcon", "supportsRtl", "appComponentFactory"}

# (kind, name): whether other apps can reach it, and the permission they need.
COMPONENTS = {
    ("activity", f"{APP}.MainActivity"): (True, None),
    ("activity", f"{APP}.details.DetailsActivity"): (False, None),
    ("activity", f"{APP}.details.ReportActivity"): (False, None),
    ("activity", f"{APP}.details.NoticesActivity"): (False, None),
    ("provider", "androidx.startup.InitializationProvider"): (False, None),
    ("service", "androidx.work.impl.background.systemjob.SystemJobService"): (True, "android.permission.BIND_JOB_SERVICE"),
    ("service", "androidx.room.MultiInstanceInvalidationService"): (False, None),
    ("receiver", "androidx.work.impl.utils.ForceStopRunnable$BroadcastReceiver"): (False, None),
    ("receiver", "androidx.work.impl.background.systemalarm.RescheduleReceiver"): (False, None),
    ("receiver", "androidx.work.impl.diagnostics.DiagnosticsReceiver"): (True, "android.permission.DUMP"),
    ("receiver", "androidx.profileinstaller.ProfileInstallReceiver"): (True, "android.permission.DUMP"),
}

PAGE = 16 * 1024
LIBRARIES = ("lib/arm64-v8a/libtuf_bridge.so", "lib/x86_64/libtuf_bridge.so")
ASSETS = {  # as packaged, and the file in the repository that it must equal
    "catalog.json": "seed/catalog.json",
    "echap.sha256": "seed/echap.sha256",
    "rules/rules.json": "rules/rules.json",
    "notices/NOTICES.txt": "third_party/NOTICES.txt",
    "notices/PRIVACY.txt": "docs/Privacy_Policy.md",
}
REQUIRED = ("AndroidManifest.xml", "classes.dex", "resources.arsc", *LIBRARIES)
# The Android Gradle plugin makes the start-up profile, from the lists of methods that the AndroidX libraries bring. It
# tells Android what to compile at installation and holds no code.
MAY = re.compile(r"classes[0-9]+\.dex|DebugProbesKt\.bin|assets/dexopt/baseline\.profm?|(?:res|kotlin|META-INF)/.+")


def permissions(channel):
    names = {"INTERNET", "WAKE_LOCK", "ACCESS_NETWORK_STATE", "RECEIVE_BOOT_COMPLETED"} | ({"QUERY_ALL_PACKAGES"} if channel == "inventory" else set())
    return {f"android.permission.{name}" for name in names} | {GUARD}


LINE = re.compile(r"( *)([NEA]): (.+)")
ELEMENT = re.compile(r"([\w-]+) \(line=\d+\)")
ATTRIBUTE = re.compile(r"(?:http://schemas\.android\.com/apk/res/android:)?(\w+)(?:\(0x[0-9a-f]{8}\))?=(.*)")


def value(text):
    quoted = re.fullmatch(r'"(.*)" \(Raw: "\1"\)', text)
    if quoted:
        return quoted[1]
    if text in ("true", "false"):
        return text == "true"
    if re.fullmatch(r"-?[0-9]+|0x[0-9a-f]+", text):
        return int(text, 0)
    if re.fullmatch(r"@0x[0-9a-f]{8}", text):
        return text
    raise ValueError(f"not a value that aapt2 prints for a manifest: {text[:120]!r}")


def parse(text):
    """The root element of `aapt2 dump xmltree`, as (name, attributes, children)."""
    root, open_elements = None, []
    for line in text.splitlines():
        match = LINE.fullmatch(line)
        indent, kind, rest = (len(match[1]), match[2], match[3]) if match else (0, "", "")
        if kind == "E" and (name := ELEMENT.fullmatch(rest)):
            while open_elements and open_elements[-1][0] >= indent:
                open_elements.pop()
            element = (name[1], {}, [])
            if open_elements and indent == open_elements[-1][0] + 4:
                open_elements[-1][1][2].append(element)
            elif root is None:
                root = element
            else:
                raise ValueError(f"an element at an unexpected depth: {line[:120]!r}")
            open_elements.append((indent, element))
        elif kind == "A" and (attribute := ATTRIBUTE.fullmatch(rest)) and open_elements and indent == open_elements[-1][0] + 2:
            open_elements[-1][1][1][attribute[1]] = value(attribute[2])
        elif kind != "N":
            raise ValueError(f"not a line of aapt2's manifest dump: {line[:120]!r}")
    if root is None:
        raise ValueError("aapt2 printed no manifest")
    return root


def attribute_problems(where, attributes, wanted, may=frozenset()):
    found = [f"{where}: {key} is {attributes.get(key)!r}" + ("" if want is None else f" and must be {want!r}")
             for key, want in wanted.items() if (not attributes.get(key) if want is None else attributes.get(key) != want)]
    return found + [f"{where}: {key} is not allowed" for key in attributes if key not in wanted and key not in may]


def manifest_problems(root, channel):
    """What in a parsed manifest leaves the contract."""
    name, attributes, children = root
    found = attribute_problems("manifest", attributes, MANIFEST, MANIFEST_MAY) if name == "manifest" else [f"the root element is {name}"]
    kinds = {kind: [child for child in children if child[0] == kind] for kind in ("uses-sdk", "uses-permission", "permission", "application")}
    found += [f"manifest: {child[0]} is not allowed ({child[1].get('name')})" for child in children if child[0] not in kinds]
    if len(kinds["uses-sdk"]) != 1 or len(kinds["application"]) != 1:
        return found + ["the manifest does not have one uses-sdk and one application"]
    found += attribute_problems("uses-sdk", kinds["uses-sdk"][0][1], SDK)
    asked, wanted = {child[1].get("name") for child in kinds["uses-permission"]}, permissions(channel)
    found += [f"asks for {name}, which the {channel} channel must not" for name in sorted(map(str, asked - wanted))]
    found += [f"does not ask for {name}, which the {channel} channel needs" for name in sorted(wanted - asked)]
    for _, declared, _ in kinds["permission"]:
        found += attribute_problems("permission", declared, {"name": GUARD, "protectionLevel": SIGNATURE})

    _, attributes, parts = kinds["application"][0]
    found += attribute_problems("application", attributes, APPLICATION, APPLICATION_MAY)
    listed = {}
    for kind, attributes, below in parts:
        name, exported = attributes.get("name"), attributes.get("exported")
        listed[kind, name] = exported, attributes.get("permission")
        if (kind, name) not in COMPONENTS:
            found.append(f"{kind} {name} is not allowed")
        elif listed[kind, name] != COMPONENTS[kind, name]:
            found.append(f"{kind} {name}: exported is {exported} with permission {attributes.get('permission')}, and must be {COMPONENTS[kind, name]}")
        if attributes.get("grantUriPermissions"):
            found.append(f"{kind} {name}: grantUriPermissions is not allowed")
        if name == f"{APP}.MainActivity":
            filters = [sorted((part, inner.get("name")) for part, inner, _ in child[2]) for child in below]
            if filters != [[("action", "android.intent.action.MAIN"), ("category", "android.intent.category.LAUNCHER")]]:
                found.append(f"{name} answers more, or less, than the launcher: {filters}")
    return found + [f"{kind} {name} is missing" for kind, name in COMPONENTS if (kind, name) not in listed]


def assets(root):
    """The bytes of every asset that a release of the repository at root has, and what each must equal.

    The update path is there only if gradle.properties names it: a value given on Gradle's command line would make an
    APK that the commit does not decide.
    """
    root = Path(root)
    wanted = {name: ((root / source).read_bytes(), source) for name, source in ASSETS.items()}
    properties = root / "gradle.properties"
    given = dict(re.findall(r"(?m)^(updateRepository|updateRoot)=(.+)$", properties.read_text("utf-8"))) if properties.is_file() else {}
    if given:
        where = "the update path in gradle.properties"
        wanted["update/repository.txt"] = f"{given['updateRepository']}\n".encode("utf-8"), where
        wanted["update/root.json"] = (root / given["updateRoot"]).read_bytes(), where
    return {f"assets/{name}": both for name, both in wanted.items()}


def content_problems(apk, root):
    """What in an APK's files leaves the contract, for the repository at root."""
    found, wanted = [], assets(root)
    with zipfile.ZipFile(io.BytesIO(apk)) as archive:
        members = {member.filename: member for member in archive.infolist()}
        names = archive.namelist()
        found += [f"{name} is there twice" for name in members if names.count(name) > 1]
        found += [f"{name} is missing" for name in (*REQUIRED, *wanted) if name not in members]
        for name, member in members.items():
            data = archive.read(member)
            if name in LIBRARIES:
                start = member.header_offset + 30 + sum(struct.unpack_from("<HH", apk, member.header_offset + 26))
                if member.compress_type != zipfile.ZIP_STORED:
                    found.append(f"{name} is compressed, so Android cannot map it")
                elif start % PAGE or not check_elf_alignment.check_bytes(data, name)["ok"]:
                    found.append(f"{name} is not aligned to 16 KiB pages")
            elif name not in REQUIRED and name not in wanted and not MAY.fullmatch(name) or data[:4] == b"\x7fELF" or name.endswith(".so"):
                found.append(f"{name} is not allowed")
            elif name in wanted and data != wanted[name][0]:
                found.append(f"{name} differs from {wanted[name][1]}")
            elif name.endswith(".dex"):
                found += [f"{name} holds the debug class {fixture.decode()}" for fixture in sorted(set(re.findall(rb"threatscanner/(Fixture\w*)", data)))]
    return found


def differences(first, second):
    """What differs between two APKs, by file; [] only when every byte is the same."""
    if first == second:
        return []
    with zipfile.ZipFile(io.BytesIO(first)) as one, zipfile.ZipFile(io.BytesIO(second)) as other:
        names = sorted({*one.namelist(), *other.namelist()})
        found = [f"{name} is only in the first" if name not in other.namelist() else f"{name} is only in the second" if name not in one.namelist() else f"{name} differs"
                 for name in names if not (name in one.namelist() and name in other.namelist() and one.read(name) == other.read(name))]
    return found or ["the files are the same, but they are packed differently"]


def manifest(apk, build_tools):
    """The manifest of an APK file, as parse() gives it."""
    sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if not sdk:
        raise ValueError("set ANDROID_HOME to the Android SDK")
    aapt2 = Path(sdk) / "build-tools" / build_tools / "aapt2"
    return parse(subprocess.run([str(aapt2), "dump", "xmltree", "--file", "AndroidManifest.xml", str(apk)], check=True, stdout=subprocess.PIPE, encoding="utf-8").stdout)


def problems(apk, channel, root, build_tools):
    """What in an APK file leaves the contract, for the repository at root."""
    return manifest_problems(manifest(apk, build_tools), channel) + content_problems(Path(apk).read_bytes(), root)


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("apk", type=Path)
    parser.add_argument("--channel", choices=("base", "inventory"), required=True)
    parser.add_argument("--same-as", type=Path, metavar="APK", help="an APK from another build of the same commit, which must have the same bytes")
    parser.add_argument("--build-tools", default="36.0.0", help="build-tools version that provides aapt2")
    options = parser.parse_args(arguments)
    found = problems(options.apk, options.channel, ROOT, options.build_tools)
    if options.same_as:
        found += [f"against {options.same_as}: {difference}" for difference in differences(options.apk.read_bytes(), options.same_as.read_bytes())]
    for problem in found:
        print(f"{options.apk.name}: {problem}", file=sys.stderr)
    if not found:
        print(f"{options.apk.name}: the {options.channel} channel's release contract holds")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
