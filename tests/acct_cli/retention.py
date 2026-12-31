"""A full retirement ledger cannot evict retained objects or authorize entry 65."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile


def require(ok, text):
    if not ok:
        raise ValueError(text)


def exercise(bindir, root):
    def run(tool, *args, code=0):
        result = subprocess.run([bindir / tool, "--workspace", root, *args],
                                capture_output=True, input=b"", cwd=root, timeout=15)
        require(result.returncode == code, f"{tool} got {result.returncode}, expected {code}")
        return result.stdout

    def inventory(active):
        counts = f" active={active} retired=64 unmatched=0\n".encode()
        require(re.fullmatch(rb"epoch=[0-9]+" + counts, run("acct-fsck", "--homes")),
                "managed count or seal mismatch")

    def retired():
        return {p.name: p.stat().st_ino for p in root.glob(".acct.retired.*")}

    run("acct-init")
    for p in ("home", "etc", "etc/skel"):
        (root / p).mkdir(mode=0o700)
    run("groupadd", "-g", "3200", "team")
    identities = set()
    for _ in range(64):
        run("useradd", "-m", "-N", "-g", "team", "-u", "2100", "reuse")
        identities.add((root / "home/reuse").stat().st_ino)
        run("userdel", "-r", "reuse")
    quarantined = retired()
    require(len(identities) == 64 and identities == set(quarantined.values()),
            "a retired object was overwritten or replaced")
    inventory(0)
    # The active and retired counts have separate limits. Keep the root account.
    for i in range(63):
        run("useradd", "-m", "-N", "-g", "team", "-u", str(2100 + i), f"active{i}")
    inventory(63)
    rows = (root / "passwd").read_bytes()
    current = root / "home/active0"
    inode = current.stat().st_ino
    run("userdel", "-r", "active0", code=1)
    require((root / "passwd").read_bytes() == rows and current.stat().st_ino == inode,
            "full ledger removed account or directory")
    require(retired() == quarantined, "quarantine changed at capacity")
    # An existing managed entry can still move with both limits reached.
    run("usermod", "-d", "/home/another", "-m", "active0")
    require((root / "home/another").stat().st_ino == inode and not current.exists(),
            "move at capacity changed the tree")
    run("acct-fsck")
    inventory(63)
    require(retired() == quarantined, "recovery changed quarantine")
    print("Managed capacity: 64 retirements, 63 active homes, safe refusal, move, reopen")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=os.getcwd(), prefix="acct-retention-") as work:
        exercise(options.bin.resolve(), Path(work))
