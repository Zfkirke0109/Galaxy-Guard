"""Build the unsigned test APK templates of issue 09 with aapt2, or check the committed ones (--check).

Each template is a harmless APK without code, compiled from a manifest in app/src/test/resources/apk. The JVM tests
sign copies of the templates with keys they generate and discard, so no key is stored. aapt2 from build-tools 36.0.0
and 37.0.0 gave the same bytes with platforms/android-37.0.
"""
import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = ROOT / "app/src/test/resources/apk"
# Template name -> the manifest it is compiled from and its minimum SDK level.
APKS = {
    "base-unsigned.apk": ("base.xml", 28),
    "feature-unsigned.apk": ("feature.xml", 28),
    "newer-unsigned.apk": ("newer.xml", 33),
}


def build(sdk: Path, build_tools: str, out: Path) -> None:
    aapt2 = sdk / "build-tools" / build_tools / "aapt2"
    android_jar = sdk / "platforms/android-37.0/android.jar"
    for path in (aapt2, android_jar):
        if not path.is_file():
            raise SystemExit(f"Missing {path}; install build-tools;{build_tools} and platforms;android-37.0")
    for apk, (manifest, min_sdk) in APKS.items():
        subprocess.run([str(aapt2), "link", "--manifest", str(TEMPLATES / manifest), "-I", str(android_jar),
                        "--min-sdk-version", str(min_sdk), "--target-sdk-version", "37", "-o", str(out / apk)], check=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="compare with the committed templates; write nothing")
    parser.add_argument("--build-tools", default="36.0.0", help="build-tools version that provides aapt2")
    args = parser.parse_args()
    sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if not sdk:
        raise SystemExit("Set ANDROID_HOME to the Android SDK")
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        build(Path(sdk), args.build_tools, out)
        changed = [apk for apk in APKS if not (TEMPLATES / apk).is_file()
                   or (TEMPLATES / apk).read_bytes() != (out / apk).read_bytes()]
        if args.check:
            for apk in changed:
                print(f"{apk} differs from what aapt2 builds from {APKS[apk][0]}", file=sys.stderr)
            print(f"{len(APKS) - len(changed)} of {len(APKS)} test APK templates match aapt2's output")
            return 1 if changed else 0
        for apk in APKS:
            (TEMPLATES / apk).write_bytes((out / apk).read_bytes())
        print(f"Wrote {len(APKS)} test APK templates to {TEMPLATES.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
