"""Managed directory operations in a fresh, private workspace only."""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile


def require(ok, message):
    if not ok:
        raise ValueError(message)


def exercise(bindir, root, gshadow):
    count = 0
    folder = root / "sandbox"
    home = folder / "home"
    skel = folder / "etc" / "skel"
    tables = ["passwd", "shadow", "group"] + (["gshadow"] if gshadow else [])

    def state():
        return {name: ((folder / name).stat().st_ino, (folder / name).read_bytes())
                for table in tables for name in (table, table + "-")}

    def rows(table, name):
        return [r.split(":") for r in (folder / table).read_text().splitlines()
                if r.startswith(name + ":")]

    def run(tool, *args, code=0, space=folder, output=b"", diagnostic=None):
        nonlocal count
        count += 1
        before = state() if code else None
        p = subprocess.run([bindir / tool, "--workspace", space, *args], input=b"", cwd=root,
                           capture_output=True, timeout=10)
        require(p.returncode == code, f"case {count} {tool} expected {code}, got {p.returncode}")
        if diagnostic is not None:
            require(p.stderr == diagnostic, f"bad diagnostic {count}")
        if code:
            require(p.stderr and not p.stdout and before == state(), f"refusal {count}")
            if code == 12:
                require(b"not committed" in p.stderr, f"unclear outcome {count}")
        elif tool not in ("acct-init", "acct-fsck"):
            require(not p.stderr and p.stdout == output, f"unexpected output {count}")

    folder.mkdir(mode=0o700)
    run("acct-init")
    for path in (home, skel.parent, skel):
        path.mkdir(mode=0o700)
    (skel / "item").write_bytes(b"example\n")
    (skel / "item").chmod(0o640)
    defs = folder / "login.defs"
    defs.write_bytes(b"HOME_MODE 0750\nUSERGROUPS_ENAB yes\n")
    defs.chmod(0o600)
    run("useradd", "-m", "outer")
    source, moved = home / "outer", home / "moved"
    inode = source.stat().st_ino
    child = (source / "item").stat().st_ino

    def intact(path):
        return (path.is_dir() and not path.is_symlink() and path.stat().st_ino == inode and
                path.stat().st_mode & 0o7777 == 0o750 and (path / "item").stat().st_ino == child
                and (path / "item").read_bytes() == b"example\n")

    # No physical operation is inferred from ordinary edits or a missing operand.
    receipt = (folder / ".acct.state").read_bytes()
    for args in (("-m",), ("-m", "-m", "-d", "/home/moved"), ("-m", "-d", "/outside"),
                 ("-m", "-d", "/home/a/b"), ("-m", "-d", "/home/-other"),
                 ("-m", "-d", "/home/one", "--home", "/home/two"),
                 ("-d", "/home/moved", "--", "-m"),
                 ("-m", "-d", "/home/moved", "-l", "new"),
                 ("-u", "1800", "--move-home", "--home", "/home/moved"),
                 ("-m", "-d", "/home/moved", "-c", "note")):
        run("usermod", *args, "outer", code=2)
    for args in (("-f", "-r"), ("-r", "--remove"), ("-r", "--unknown")):
        run("userdel", *args, "outer", code=2)
    run("usermod", "--move-home", "-d", "/home/moved", "absent", code=6,
        diagnostic=b"usermod: user 'absent' does not exist\n")
    run("userdel", "--remove", "absent", code=6,
        diagnostic=b"userdel: user 'absent' does not exist\n")
    require((folder / ".acct.state").read_bytes() == receipt, "issued for invalid options")

    moved.mkdir(mode=0o700)
    marker = moved.stat().st_ino
    run("usermod", "-m", "-d", "/home/moved", "outer", code=12)
    require(moved.stat().st_ino == marker and intact(source), "touched occupied destination")
    moved.rmdir()
    moved.symlink_to(skel)
    run("usermod", "-d", "/home/moved", "-m", "outer", code=12)
    require(moved.is_symlink() and intact(source), "replaced existing link")
    moved.unlink()
    previous = state()
    run("usermod", "--move-home", "-d", "/home/outer", "outer", output=b"usermod: no changes\n")
    require(previous == state() and intact(source), "same path changed account or tree")
    run("usermod", "--home", "/home/moved", "--move-home", "outer")
    require(not source.exists() and intact(moved) and
            rows("passwd", "outer")[0][5] == "/home/moved", "managed move")
    for path in ("/home/moved", "/home/moved/sub", "/home/MOVED"):
        run("useradd", "-M", "-d", path, "overlap", code=1)
    require(intact(moved), "assigned an existing managed root to another account")
    run("acct-fsck")
    run("userdel", "--remove", "outer")
    retired = list(folder.glob(".acct.retired.*"))
    require(len(retired) == 1 and re.fullmatch(r"\.acct\.retired\.[0-9a-f]{16}", retired[0].name)
            and intact(retired[0]) and not moved.exists() and
            all(not rows(t, "outer") for t in tables), "retirement or matching private group")
    run("acct-fsck")

    # A home field alone does not grant authority over a matching directory.
    run("useradd", "-M", "outer")
    source.mkdir(mode=0o700)
    run("usermod", "-m", "-d", "/home/moved", "outer", code=12)
    run("userdel", "-r", "outer", code=12)
    run("userdel", "outer")
    require(source.is_dir() and intact(retired[0]), "removed unmanaged or retired home")
    run("useradd", "-m", "keep")
    run("userdel", "keep")
    require((home / "keep" / "item").is_file(), "ordinary deletion removed a delivered tree")

    # A metadata change can relinquish a binding, never recreate it.
    run("useradd", "-m", "detached")
    run("usermod", "-d", "/home/newfield", "detached")
    run("usermod", "-d", "/home/detached", "detached")
    run("userdel", "-r", "detached", code=12)
    require((home / "detached" / "item").is_file() and not (home / "newfield").exists(),
            "metadata edit changed physical tree")
    run("useradd", "-m", "missing")
    saved = folder / "saved"
    (home / "missing").rename(saved)
    run("usermod", "-m", "-d", "/home/unused", "missing", code=12)
    run("userdel", "-r", "missing", code=12)
    require(not (home / "missing").exists() and not (home / "unused").exists(),
            "recreated a missing managed home")
    saved.rename(home / "missing")
    run("useradd", "-m", "again")
    run("usermod", "-d", "/home/newfirst", "-m", "again")
    run("usermod", "-m", "-d", "/home/newlast", "again")
    require(not (home / "again").exists() and not (home / "newfirst").exists() and
            (home / "newlast" / "item").is_file(), "second managed move")
    run("acct-fsck")

    # Even a managed account cannot request a directory action through -P.
    image = folder / "image"
    inner = image / "etc"
    for path in (image, inner):
        path.mkdir(mode=0o700)
    run("acct-init", space=inner)
    for path in (inner / "home", inner / "etc", inner / "etc" / "skel"):
        path.mkdir(mode=0o700)
    run("useradd", "-m", "inside", space=inner)
    before = (inner / ".acct.state").read_bytes()
    run("userdel", "-P", "/image", "-r", "inside", code=2)
    run("usermod", "--prefix", "/image", "-d", "/home/moved", "-m", "inside", code=2)
    require((inner / ".acct.state").read_bytes() == before and (inner / "home/inside").is_dir()
            and not (inner / "home/moved").exists(), "prefix modified an inner home")

    run("useradd", "-m", "changed")
    changed = home / "changed" / "item"
    changed.write_bytes(b"altered\n")
    run("usermod", "-d", "/home/moved", "-m", "changed", code=12)
    run("userdel", "-r", "changed", code=12)
    require(changed.read_bytes() == b"altered\n" and not moved.exists(), "moved modified tree")
    require(list(folder.glob(".acct.retired.*")) == retired and intact(retired[0]),
            "retired object changed")
    print(f"managed lifecycle: {count} process checks, gshadow={gshadow}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--gshadow", action="store_true")
    parser.add_argument("--core", action="store_true")
    opts = parser.parse_args()
    require((opts.bin / "pwck").exists() != opts.core, "incorrect CLI profile")
    with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="acct-lifecycle-") as tmp:
        exercise(opts.bin.resolve(), Path(tmp).resolve(), opts.gshadow)
