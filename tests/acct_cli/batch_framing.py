"""Only synthetic separators, incomplete rows and EOF. No account changes."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def require(ok, message):
    if not ok:
        raise ValueError(message)


def exercise(bindir, space):
    workspace = ["--workspace", space]
    tool = bindir / "chpasswd"
    opts = dict(capture_output=True, timeout=10)
    subprocess.run([bindir / "acct-init", *workspace], input=b"", check=True, **opts)
    usage = subprocess.run([tool, "--help"], check=True, **opts).stdout
    count = 0

    def snapshot():
        result = {}
        for f in space.rglob("*"):
            s = f.lstat()
            result[f] = (s.st_ino, s.st_mtime_ns, s.st_mode, s.st_nlink,
                         f.read_bytes() if f.is_file() else None)
        return result

    def check(args="", code=0, data=b"", *, expected=None, fd=None):
        nonlocal count
        count += 1
        before = snapshot()
        incoming = {"input": data} if fd is None else {"stdin": fd}
        p = subprocess.run([tool, *workspace, *args.split()], **incoming, **opts)
        tag = f"batch framing {count}"
        require(p.returncode == code and not p.stdout, tag + " status or stdout")
        if expected is not None:
            require(p.stderr == expected, tag + " diagnostic")
        elif code == 2 and args != "-e":
            require(p.stderr.endswith(usage), tag + " usage")
        else:
            require(bool(p.stderr) == bool(code), tag + " diagnostic presence")
        require(snapshot() == before, tag + " modified workspace")

    for args in ("", "-c SHA512", "-cSHA256", "--crypt-method=SHA256", "-s1000 -c SHA512",
                 "--crypt-method SHA512 --sha-rounds 999999999", "-cSHA256 --sha-rounds=1000"):
        check(args)
    for args in ("-c", "-s", "--crypt-method=", "--sha-rounds=", "-s 1000", "-c MD5",
                 "-c SHA512 -s 999", "-c SHA256 -s 1000000000", "-cSHA512 -s 01000",
                 "-c SHA512 -s +1000", "-c SHA512 -s 1.5", "-cSHA512 -cSHA256",
                 "-s1000 -s1000 -cSHA512", "-e -c SHA512", "-e", "--", "extra"):
        check(args, 2)
    for data, rows in ((b"\n", 1), (b" ", 1), (b"missing\n", 1), (b"missing\nrow", 2),
                       (b"z" * 255 + b"\n" + b"y" * 255, 2), (b"\n" * 16, 16)):
        expected = b"".join(b"chpasswd: line %d: missing new password\n" % i
                            for i in range(1, rows + 1))
        check("-c SHA512", 1, data, expected=expected + b"chpasswd: error detected, changes ignored\n")
    unavailable = b"Plaintext batch updates are unavailable.\n"
    for data in (b"\n" * 17, b"z" * 256, b":", b"\0", b"\r\n", b"x\n:\n", b"\n" * 16 + b"x"):
        check("", 1, data, expected=unavailable)
    # A directory descriptor returns a read error. Never treat it as EOF.
    fd = os.open(space, os.O_RDONLY)
    try:
        check("", 1, fd=fd, expected=unavailable)
    finally:
        os.close(fd)
    master, slave = os.openpty()
    try:
        check("", 1, fd=slave, expected=b"Interactive batch input is unavailable.\n")
    finally:
        os.close(slave)
        os.close(master)
    state = space / ".acct.state"
    state.chmod(0o640)
    check("", 1)
    print(f"{count} batch input boundaries, no changes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    root = parser.parse_args().bin.resolve()
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        exercise(root, Path(tmp))
