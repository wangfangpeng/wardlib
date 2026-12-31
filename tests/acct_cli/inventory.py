"""The managed-directory inventory never repairs, publishes or reveals a path."""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile


def check(ok, what):
    if not ok:
        raise ValueError(what)


def exercise(bindir, root):
    def run(tool, *args, code=0):
        p = subprocess.run([bindir / tool, "--workspace", root, *args], cwd=root,
                           input=b"", capture_output=True, timeout=10)
        check(p.returncode == code, f"{tool} expected {code} got {p.returncode}")
        return p

    def snapshot():
        return {p.relative_to(root): (p.lstat().st_ino, p.lstat().st_mode,
                p.read_bytes() if not p.is_symlink() and p.is_file() else None)
                for p in root.rglob("*")}

    def inspect(active, retired, unmatched):
        old = snapshot()
        p = run("acct-fsck", "--homes", code=2 if unmatched else 0)
        expected = f" active={active} retired={retired} unmatched={unmatched}\n".encode()
        check(re.fullmatch(rb"epoch=[1-9][0-9]*" + expected, p.stderr if unmatched else p.stdout),
              "unexpected counts or sensitive output")
        check(not (p.stdout if unmatched else p.stderr), "wrong channel")
        check(old == snapshot(), "inventory altered the workspace")

    run("acct-init")
    inspect(0, 0, 0)
    for name in ("home", "etc", "etc/skel"):
        (root / name).mkdir(mode=0o700)
    item = root / "etc/skel/fixture"
    item.write_bytes(b"synthetic-only\n")
    item.chmod(0o600)
    run("useradd", "-m", "orchard")
    inspect(1, 0, 0)
    run("usermod", "-d", "/home/field", "-m", "orchard")
    inspect(1, 0, 0)
    old = root / "home/field"
    moved = root / "saved"
    old.rename(moved)
    inspect(1, 0, 1)
    old.symlink_to(moved, target_is_directory=True)
    inspect(1, 0, 1)
    old.unlink()
    moved.rename(old)
    inspect(1, 0, 0)
    run("userdel", "-r", "orchard")
    inspect(0, 1, 0)
    # A new account may reuse the old path, but cannot take the retained root.
    run("useradd", "-d", "/home/field", "-m", "second")
    inspect(1, 1, 0)
    retired, = root.glob(".acct.retired.*")
    (retired / "fixture").write_bytes(b"changed\n")
    inspect(1, 1, 1)
    (old / "extra").touch()
    inspect(1, 1, 2)
    run("acct-fsck", "--homes", "extra", code=2)
    run("acct-events", "--homes", code=2)
    run("acct-init", "--homes", code=2)
    print("Read-only managed inventory: 10 snapshots, mixed active and retired records")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="acct-inventory-") as temp:
        exercise(args.bin.resolve(), Path(temp))
