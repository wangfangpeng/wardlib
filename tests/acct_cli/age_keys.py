"""Request-local creation settings. Every fixture is a synthetic private domain."""
import argparse
from pathlib import Path
import subprocess
import tempfile


def check(result, name):
    if not result:
        raise ValueError(name)


def exercise(bindir, root):
    space = root / "fixture"
    space.mkdir(mode=0o700)
    commands = 0

    def state():
        return {p.name: (p.stat().st_ino, p.read_bytes()) for p in space.iterdir() if p.is_file()}

    def run(tool, *args, reject=False):
        nonlocal commands
        commands += 1
        old = state() if reject else None
        p = subprocess.run([bindir / tool, "--workspace", space, *args], cwd=root,
                           input=b"", capture_output=True, timeout=15)
        if reject:
            check(p.returncode == 2 and p.stderr and not p.stdout and old == state(),
                  f"case {commands} must fail before reservation, got {p.returncode}")
        else:
            check(not p.returncode and not p.stderr, f"case {commands} exit {p.returncode}")

    def row(name, expected):
        records = (space / "shadow").read_text().splitlines()
        fields = [line.split(":")[3:6] for line in records if line.startswith(name + ":")]
        check(fields == [expected.split(":")], f"case {commands} aging columns")
        check((space / "shadow").read_bytes() == (space / "shadow-").read_bytes(), "backup skew")

    run("acct-init")
    login = space / "login.defs"
    login.write_text("PASS_MIN_DAYS 3\nPASS_MAX_DAYS 90\nPASS_WARN_AGE 7\n")
    login.chmod(0o600)
    original = (login.stat().st_ino, login.read_bytes())
    run("groupadd", "-g", "1700", "orchard")

    def add(name, *opts, reject=False):
        run("useradd", "-M", "-g", "orchard", *opts, name, reject=reject)

    add("before")
    row("before", "3:90:7")
    add("zero", "-K", "PASS_MAX_DAYS=0", "--key=PASS_MIN_DAYS=0", "-KPASS_WARN_AGE=0")
    row("zero", "0:0:0")
    add("wide", "--key", "PASS_MIN_DAYS=120", "-KPASS_MAX_DAYS=180", "-KUID_MIN=3200")
    row("wide", "120:180:7")
    check(any(line.startswith("wide:x:3200:") for line in (space / "passwd").read_text().splitlines()),
          "mixed UID and age override")
    add("disabled", "-KPASS_MAX_DAYS=-1", "--key", "PASS_WARN_AGE=14")
    row("disabled", "3::14")
    add("quoted", "-c", "-KPASS_MAX_DAYS=2")
    row("quoted", "3:90:7")
    add("after")
    row("after", "3:90:7")
    row("before", "3:90:7")
    for value in ("PASS_MIN_DAYS=91", "PASS_MAX_DAYS=2", "PASS_WARN_AGE=9223372036854775808",
                  "PASS_MAX_DAYS=-2", "PASS_MIN_DAYS=-1", "PASS_WARN_AGE=-1", "PASS_MIN_DAYS=03",
                  "PASS_MAX_DAYS=+7", "PASS_MAX_DAYS=", "PASS_WARN_AGE= 8", "PASS_WARN_AGE=1=2",
                  "PASS_MIN_DAYS=3,PASS_MAX_DAYS=4", "pass_min_days=4", "GID_MAX=1800"):
        add("refused", "-K", value, reject=True)
    for key in ("PASS_MIN_DAYS=0", "PASS_MAX_DAYS=120", "PASS_WARN_AGE=7"):
        add("twice", "-K", key, "--key=" + key, reject=True)
    run("useradd", "-r", "-KPASS_MAX_DAYS=4", "service", reject=True)
    run("useradd", "-D", "-KPASS_MAX_DAYS=4", reject=True)
    run("groupadd", "-KPASS_MIN_DAYS=3", "wrong", reject=True)
    run("usermod", "-KPASS_MAX_DAYS=120", "after", reject=True)
    for folder in ("home", "etc", "etc/skel"):
        (space / folder).mkdir(mode=0o700)
    run("useradd", "-m", "-KPASS_MAX_DAYS=14", "-g", "orchard", "tree")
    row("tree", "3:14:7")
    check((space / "home/tree").is_dir(), "home and aging override must commit together")
    check((login.stat().st_ino, login.read_bytes()) == original, "modified login.defs")
    run("acct-fsck")
    print(f"verified {commands} workspace processes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        exercise(args.bin.resolve(), Path(tmp))
