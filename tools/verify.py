"""Run the dependency-free host suite and compile the actual Android digest engine."""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(command):
    subprocess.run(command, cwd=ROOT, check=True)


def main():
    run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"])
    java = shutil.which("java")
    if not java:
        raise SystemExit("The engine checks require a JDK 17+ with java and the javac compiler module.")
    native_javac = shutil.which("javac")
    if native_javac:
        compiler = [native_javac, "--release", "17"]
    else:
        # A trimmed JRE can contain javac's module but omit the historical API table.
        print("Using the compiler module with Java 17 source and class targets on the host runtime.", flush=True)
        compiler = [java, "-m", "jdk.compiler/com.sun.tools.javac.Main", "-source", "17", "-target", "17"]
    sources = sorted(str(p) for p in (ROOT / "engine/src").rglob("*.java"))
    with tempfile.TemporaryDirectory() as out:
        run([*compiler, "-d", out, *sources])
        run([java, "-cp", out, "com.zfkirke0109.threatscanner.engine.EngineSelfTest"])


if __name__ == "__main__":
    main()
