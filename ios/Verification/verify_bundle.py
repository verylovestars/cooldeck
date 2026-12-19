"""Verify the built app can resolve its required embedded TLS framework.

Run after xcodebuild, before installation: python3 verify_bundle.py /path/CoolDeck.app
This artifact check complements, not replaces, sustained physical-device launch.
"""
import pathlib
import subprocess
import sys


def verify(app):
    framework = app / "Frameworks/OpenSSL.framework"
    library = framework / "OpenSSL"
    if not library.is_file():
        raise RuntimeError("Required OpenSSL.framework is missing from the app bundle")
    executable = app / "CoolDeck"
    binaries = [executable]
    debug_library = app / "CoolDeck.debug.dylib"
    if debug_library.is_file():
        binaries.append(debug_library)
    linked = "".join(subprocess.check_output(["otool", "-L", str(p)], text=True) for p in binaries)
    if "@rpath/OpenSSL.framework/OpenSSL" not in linked:
        raise RuntimeError("App no longer links the expected TLS framework; review this check")
    commands = subprocess.check_output(["otool", "-l", str(executable)], text=True)
    if "path @executable_path/Frameworks (offset" not in commands:
        raise RuntimeError("App runtime search path cannot resolve its embedded frameworks")
    subprocess.run(["codesign", "--verify", "--strict", str(framework)], check=True)
    subprocess.run(["codesign", "--verify", "--deep", "--strict", str(app)], check=True)
    print("PASS: embedded TLS framework, executable runtime search path, and bundle signatures")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: verify_bundle.py /path/CoolDeck.app")
    verify(pathlib.Path(sys.argv[1]))
