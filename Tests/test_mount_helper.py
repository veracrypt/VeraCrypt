#!/usr/bin/env python3
"""Test the fstab helper mount.veracrypt against the installed veracrypt.

Usage (as root, after installing a package):
  python3 Tests/test_mount_helper.py [--helper /usr/sbin/mount.veracrypt]
      [--veracrypt /usr/bin/veracrypt]

The helper always runs /usr/bin/veracrypt; --veracrypt is only used here to
list and unmount. A copy of Tests/test.sha512.hc (password "test") is
mounted through the helper and through mount(8). Checked:

- password= mounts the volume;
- the helper itself rejects -N, unknown options, a missing -o or -t
  argument (also when another flag follows) and extra arguments; these
  run with -f, so veracrypt cannot be what refused them;
- readonly is rejected, including in fstab with an rw override; ro in
  fstab can be overridden with rw;
- -f checks the options and does not mount;
- NTFS and exFAT driver options are forwarded in --mount-options (including
  with ro/rw and through fstab) and don't reach the FAT filesystem;
- the last of ro/rw sets both VeraCrypt's protection and the filesystem;
  repeated -o lists are joined and empty elements ignored.
"""

import argparse
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "Tests" / "test.sha512.hc"
PASSWORD = "test"


class Checks:
    def __init__(self):
        self.failures = 0

    def check(self, desc, cond, detail=""):
        print(("ok   " if cond else "FAIL ") + desc, flush=True)
        if not cond:
            self.failures += 1
            if detail:
                print("     " + detail.strip().replace("\n", "\n     "))


def run(cmd, timeout=600):
    return subprocess.run(cmd, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          timeout=timeout)


def text(r):
    return r.stdout.decode("utf-8", "replace")


def fs_mode(mountpoint):
    """ro or rw of the filesystem mounted on mountpoint, or None."""
    with open("/proc/self/mountinfo") as f:
        for line in f:
            fields = line.split()
            if fields[4] == str(mountpoint):
                return fields[5].split(",")[0]
    return None


def aux_mounts():
    with open("/proc/self/mountinfo", "rb") as f:
        return [l for l in f if b"veracrypt_aux_mnt" in l]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--helper", default="/usr/sbin/mount.veracrypt")
    parser.add_argument("--veracrypt", default="/usr/bin/veracrypt")
    args = parser.parse_args()
    if os.geteuid() != 0:
        sys.exit("must run as root (mounting)")

    vc = args.veracrypt
    c = Checks()
    work = Path(tempfile.mkdtemp(prefix="vc-helper-"))
    mnt = work / "mnt"
    mnt.mkdir()
    volume = work / "test.hc"
    shutil.copyfile(FIXTURE, volume)

    def mounted():
        return run([vc, "--text", "--non-interactive", "--list",
                    str(volume)]).returncode == 0

    def unmount():
        if mounted():
            run([vc, "--text", "--non-interactive", "--unmount",
                 str(volume)])
        return not mounted()

    def helper(options=None, extra=()):
        cmd = ["sh", args.helper, str(volume), str(mnt), *extra]
        if options is not None:
            cmd += ["-o", options]
        return run(cmd)

    stub_dir = work / "stub"
    stub_dir.mkdir()
    stub_args_file = work / "stub.args"
    helper_path = str(Path(args.helper).resolve())
    installed_helper = shutil.which("mount.veracrypt",
                                    path="/sbin:/usr/sbin:/bin:/usr/bin")

    def run_with_stub(cmd):
        """Run cmd in a private mount namespace with a recording /usr/bin/veracrypt."""
        if stub_args_file.exists():
            stub_args_file.unlink()
        stub_script = (
            "#!/bin/sh\n"
            "out=" + shlex.quote(str(stub_args_file)) + "\n"
            ": > \"$out\"\n"
            "if [ \"$#\" -gt 0 ]; then\n"
            "    printf '%s\\0' \"$@\" > \"$out\"\n"
            "fi\n"
            "exit 0\n"
        )
        runner = (
            "set -e\n"
            "mount -t tmpfs -o mode=700,exec tmpfs \"$1\"\n"
            "printf '%s' \"$2\" > \"$1/veracrypt\"\n"
            "chmod 755 \"$1/veracrypt\"\n"
            "mount --bind \"$1/veracrypt\" /usr/bin/veracrypt\n"
            "if [ -n \"$3\" ]; then\n"
            "    cp \"$4\" \"$1/mount.veracrypt\"\n"
            "    chmod 755 \"$1/mount.veracrypt\"\n"
            "    mount --bind \"$1/mount.veracrypt\" \"$3\"\n"
            "fi\n"
            "shift 4\n"
            "exec \"$@\"\n"
        )
        r = run(["unshare", "-m", "--propagation", "private",
                 "sh", "-c", runner, "_",
                 str(stub_dir), stub_script,
                 installed_helper or "", helper_path,
                 *cmd])
        if not stub_args_file.exists():
            return r, None
        raw = stub_args_file.read_bytes()
        argv = raw.decode("utf-8", "surrogateescape").split("\0")[:-1] if raw else []
        return r, argv

    try:
        r = helper("password=" + PASSWORD)
        c.check("password= mounts", r.returncode == 0 and mounted(), text(r))
        c.check("volume content readable", mounted() and
                (mnt / "Dummy.txt").read_text() == "Dummy")
        unmount()

        # Rejected by the helper itself: with -f, veracrypt never runs.
        pw = "password=" + PASSWORD
        for desc, options, extra in (
                ("-N namespace", pw, ("-N", "1")),
                ("unknown option", pw, ("-x",)),
                ("missing -o argument", None, ("-o",)),
                ("missing -o argument before -f", pw, ("-o", "-f")),
                ("missing -o argument before -N", pw, ("-o", "-N1")),
                ("missing -t argument at the end", pw, ("-t",)),
                ("missing -t argument before -f", pw, ("-t", "-f")),
                ("readonly alias", pw + ",readonly", ()),
                ("extra argument", pw, ("extra",))):
            cmd = ["sh", args.helper, str(volume), str(mnt), "-f"]
            if options is not None:
                cmd += ["-o", options]
            r = run(cmd + list(extra))
            c.check("%s rejected by the helper" % desc,
                    r.returncode != 0 and "mount.veracrypt:" in text(r)
                    and not mounted(), text(r))
            unmount()
        r = helper(pw, ("-f",))
        c.check("-f checks the options and does not mount",
                r.returncode == 0 and not mounted(), text(r))
        unmount()

        # Verify the helper forwards kernel driver options in --mount-options
        # (not merely dropping them) and preserves them alongside ro/rw and fs options.
        for desc, options, expected_mount_opts, expected_fs_opts in (
                ("kernelntfs,kernelexfat", pw + ",kernelntfs,kernelexfat",
                 "kernelntfs,kernelexfat", ""),
                ("kernel-ntfs,kernel-exfat,ro", pw + ",kernel-ntfs,kernel-exfat,ro",
                 "kernel-ntfs,kernel-exfat,ro", "ro"),
                ("ro,kernelntfs,rw,uid=1000", pw + ",ro,kernelntfs,rw,uid=1000",
                 "kernelntfs", "uid=1000")):
            r, argv = run_with_stub(["sh", args.helper, str(volume), str(mnt),
                                     "-o", options])
            expected = ["--text", "--non-interactive", "--password=" + PASSWORD,
                        "--mount-options=" + expected_mount_opts,
                        "--fs-options=" + expected_fs_opts,
                        str(volume), str(mnt)]
            c.check("%s forwarded in --mount-options" % desc,
                    r.returncode == 0 and argv == expected and not mounted(),
                    text(r) + "argv=%r" % (argv,))

        # FAT rejects these options if the helper passes them to the filesystem;
        # the real veracrypt binary also rejects unknown --mount-options tokens.
        for options, read_only in (
                ("kernelntfs,kernelexfat", False),
                ("kernel-ntfs,kernel-exfat,ro", True)):
            r = helper(pw + "," + options)
            expected_mode = "ro" if read_only else "rw"
            c.check("%s with FAT" % options,
                    r.returncode == 0 and mounted() and fs_mode(mnt) == expected_mode,
                    text(r) + "fs=%s" % fs_mode(mnt))
            unmount()

        # ro/rw: the last one wins for VeraCrypt and the filesystem.
        for desc, options, extra, read_only in (
                ("ro", pw + ",ro", (), True),
                ("ro,rw", pw + ",ro,rw", (), False),
                ("rw,ro", pw + ",rw,ro", (), True),
                ("second -o ro", pw, ("-o", "ro"), True),
                ("empty elements", "," + pw + ",,ro,", (), True)):
            r = helper(options, extra)
            props = text(run([vc, "--text", "--non-interactive", "--list",
                              "--verbose", str(volume)]))
            vc_ro = re.search(r"read-only:\s*yes", props, re.I) is not None
            fs = fs_mode(mnt)
            c.check("%s: read-only %s for VeraCrypt and the filesystem"
                    % (desc, read_only),
                    r.returncode == 0 and vc_ro == read_only
                    and fs == ("ro" if read_only else "rw"),
                    text(r) + props + "fs=%s" % fs)
            unmount()

        # Use a private fstab so mount(8) resolves the override before the helper.
        fstab = work / "fstab"
        source, target = (str(p).replace("\\", "\\134").replace(" ", "\\040")
                          .replace("\t", "\\011").replace("\n", "\\012")
                          for p in (volume, mnt))
        for mode in ("ro", "readonly"):
            fstab.write_text("%s %s veracrypt %s,%s 0 0\n"
                             % (source, target, pw, mode))
            r = run(["mount", "--fstab", str(fstab), "-o", "rw", str(mnt)])
            if mode == "ro":
                c.check("rw overrides ro from fstab",
                        r.returncode == 0 and mounted() and fs_mode(mnt) == "rw",
                        text(r))
            else:
                c.check("readonly from fstab rejected despite rw override",
                        r.returncode != 0 and
                        "mount.veracrypt: readonly is not supported; use ro" in text(r)
                        and not mounted(), text(r))
            unmount()

        fstab.write_text("%s %s veracrypt %s,kernelntfs,kernel-exfat,ro 0 0\n"
                         % (source, target, pw))
        for desc, extra, expected_mount_opts, expect_ro in (
                ("kernel driver options from fstab", (),
                 "kernelntfs,kernel-exfat,ro", True),
                ("kernel driver options from fstab with rw override", ("-o", "rw"),
                 "kernelntfs,kernel-exfat", False)):
            r, argv = run_with_stub(["mount", "-n", "--fstab", str(fstab),
                                     *extra, str(mnt)])
            fs_opts = None
            if argv is not None:
                for a in argv:
                    if a.startswith("--fs-options="):
                        fs_opts = [o for o in a.split("=", 1)[1].split(",") if o]
            leaked = fs_opts is None or any(
                o in fs_opts for o in ("kernelntfs", "kernel-ntfs",
                                       "kernelexfat", "kernel-exfat"))
            ro_ok = fs_opts is not None and (("ro" in fs_opts) == expect_ro)
            c.check(desc,
                    r.returncode == 0 and argv is not None
                    and ("--mount-options=" + expected_mount_opts) in argv
                    and ro_ok and not leaked and not mounted(),
                    text(r) + "argv=%r" % (argv,))

        r = run(["mount", "-f", "-t", "veracrypt", "-o", pw, str(volume),
                 str(mnt)])
        c.check("mount -f -t veracrypt does not mount",
                r.returncode == 0 and not mounted(), text(r))
        unmount()
        c.check("no VeraCrypt FUSE mount left", not aux_mounts(),
                b"".join(aux_mounts()).decode("utf-8", "replace"))
    finally:
        unmount()
        if os.path.ismount(mnt) or aux_mounts():
            sys.exit("a test volume is still mounted; not removing %s" % work)
        shutil.rmtree(work, ignore_errors=True)

    if c.failures:
        sys.exit("%d check(s) failed" % c.failures)
    print("All checks passed")


if __name__ == "__main__":
    main()
