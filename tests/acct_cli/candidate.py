"""Read-only checks on explicit pairs with all data confined to the fixture."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def check(condition, message):
    if not condition:
        raise ValueError(message)


def snapshot(path):
    return {p.name: (p.stat().st_ino, p.stat().st_mode, p.read_bytes())
            for p in path.iterdir() if p.is_file() and not p.is_symlink()}


def exercise(bindir, root, gs):
    candidate = root / "candidate"
    count = 0

    def run(tool, *args, code=0, diagnostic=None):
        nonlocal count
        count += 1
        readonly = tool in ("pwck", "grpck")
        if readonly:
            active = snapshot(root)
            test = snapshot(candidate) if candidate.is_dir() else {}
        proc = subprocess.run([bindir / tool, "--workspace", root, *args],
                              cwd=root, input=b"", capture_output=True, timeout=10)
        check(proc.returncode == code, f"case {count} {tool} expected {code} got {proc.returncode}")
        check(not proc.stdout and bool(proc.stderr) == bool(code), f"streams {count}")
        check(b"private-fixture" not in proc.stderr, "raw test value in diagnostic")
        if diagnostic:
            check(diagnostic in proc.stderr and b"field " in proc.stderr, f"location {count}")
        if readonly:
            check(active == snapshot(root), f"active state changed {count}")
            if candidate.is_dir():
                check(test == snapshot(candidate), f"input changed {count}")

    run("acct-init")
    run("groupadd", "-g", "2111", "team")
    run("useradd", "-M", "-u", "2001", "-g", "team", "inner")
    pairs = ["candidate/passwd", "candidate/shadow"]
    groups = ["candidate/group"] + (["candidate/gshadow"] if gs else [])
    run("pwck", "-r", *pairs, code=1)
    candidate.mkdir(mode=0o700)
    run("grpck", "-r", *groups, code=1)
    for path in pairs + groups:
        dst = root / path
        src = root / dst.name
        dst.write_bytes(b"".join(reversed(src.read_bytes().splitlines(True))))
        dst.chmod(src.stat().st_mode & 0o777)
    passwd, shadow = (root / p for p in pairs)
    group = root / groups[0]
    shadow.write_bytes((root / "shadow").read_bytes())
    run("pwck", "-r", *pairs)
    run("pwck", "-q", "--read-only", *pairs)
    run("grpck", "-S", "-r", *groups)
    for args in (pairs, ["-s", *pairs], ["-r", *reversed(pairs)], ["-r", pairs[0]],
                 ["-r", *pairs, pairs[1]], ["-r", "-r", *pairs], ["-r", "../passwd", "shadow"],
                 ["-r", pairs[0], "shadow"], ["-r", "-s", *pairs]):
        run("pwck", *args, code=2)
    run("grpck", "-r", *groups, "candidate/gshadow", code=2)
    for p in (passwd, shadow, group):
        mode = p.stat().st_mode & 0o777
        tool, args = ("grpck", groups) if p == group else ("pwck", pairs)
        original = p.read_bytes()
        p.chmod(0o666)
        run(tool, "-r", *args, code=1)
        p.unlink()
        p.symlink_to(root / p.name)
        run(tool, "-r", *args, code=1)
        p.unlink()
        os.link(root / p.name, p)
        run(tool, "-r", *args, code=1)
        p.unlink()
        os.mkfifo(p, mode)
        run(tool, "-r", *args, code=1)
        p.unlink()
        p.write_bytes(b"x" * (128 * 1024 + 1))
        p.chmod(mode)
        run(tool, "-r", *args, code=1)
        p.write_bytes(original)
    candidate.chmod(0o750)
    run("pwck", "-r", *pairs, code=1)
    candidate.chmod(0o700)
    moved = root / "elsewhere"
    candidate.rename(moved)
    candidate.symlink_to(moved, target_is_directory=True)
    run("pwck", "-r", *pairs, code=1)
    candidate.unlink()
    moved.rename(candidate)
    old = shadow.read_bytes()
    shadow.write_bytes(old + b"private-fixture\n")
    run("pwck", "-r", "--quiet", *pairs, code=2, diagnostic=b"shadow, line 3")
    shadow.write_bytes(old)
    old = passwd.read_bytes()
    passwd.write_bytes(old.replace(b":2111:", b":2999:"))
    run("pwck", "-r", *pairs, code=2, diagnostic=b"passwd, line 1")
    passwd.write_bytes(old)
    old = group.read_bytes()
    group.write_bytes(old.replace(b":2111:", b":2111:private-fixture"))
    run("grpck", "--read-only", "--silence-warnings", *groups, code=2, diagnostic=b"group, line 1")
    group.write_bytes(old)
    side = candidate / "gshadow"
    if gs:
        old = side.read_bytes()
        side.write_bytes(b"")
        run("grpck", "-r", *groups, code=2, diagnostic=b"gshadow, line unknown")
        side.write_bytes(old)
    else:
        side.touch(mode=0o600)
        run("grpck", "-r", *groups, code=1)
        side.unlink()
    run("pwck", "-r", *pairs)
    run("grpck", "-r", *groups)
    print(f"candidate files: {count} processes, gshadow={gs}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--gshadow", action="store_true")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=os.getcwd(), prefix="acct-check-") as work:
        exercise(options.bin.resolve(), Path(work), options.gshadow)
