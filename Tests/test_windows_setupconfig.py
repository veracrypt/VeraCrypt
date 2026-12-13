#!/usr/bin/env python3
"""Test the Windows Setup registration of system encryption (SetupConfig.ini).

Builds the production code, and runs it on files of a temporary directory only.
Run in an MSVC environment: python Tests/test_windows_setupconfig.py
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path)
    args = parser.parse_args()
    if os.name != "nt" or not shutil.which("cl.exe"):
        parser.error("An MSVC developer environment on Windows is required")
    build = (args.build_dir or Path(tempfile.mkdtemp(prefix="vc-setupconfig-"))).resolve()
    build.mkdir(parents=True, exist_ok=True)
    # Windows would run a 32-bit program with "setup" in its name as an installer
    exe = build / "registration_test.exe"
    command = ["cl.exe", "/nologo", "/O2", "/W3", "/WX", "/MD", "/EHsc",
               "/DUNICODE", "/D_UNICODE",
               f"/I{ROOT / 'src'}", f"/I{ROOT / 'src/Common'}",
               str(ROOT / "Tests/windows_setupconfig_test.cpp"), f"/Fe:{exe}",
               "/link", "advapi32.lib"]
    result = subprocess.run(command, cwd=build, capture_output=True, text=True)
    (build / "build.log").write_text(result.stdout + result.stderr)
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)
    with tempfile.TemporaryDirectory(prefix="files-", dir=build) as files:
        subprocess.run([str(exe), files], cwd=build, check=True, timeout=30)


if __name__ == "__main__":
    main()
