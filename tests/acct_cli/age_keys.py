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

    def run(tool, *args, reject=False, code=2):
        nonlocal commands
        commands += 1
        old = state() if reject else None
        p = subprocess.run([bindir / tool, "--workspace", space, *args], cwd=root,
                           input=b"", capture_output=True, timeout=15)
        if reject:
            check(p.returncode == code and p.stderr and not p.stdout and old == state(),
                  f"case {commands} must fail before reservation, got {p.returncode}")
            return p.stderr
        else:
            check(not p.returncode and not p.stderr, f"case {commands} exit {p.returncode}")
            return p.stdout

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
    add("quotedlong", "--comment=--key=PASS_MIN_DAYS=-1")
    row("quotedlong", "3:90:7")
    add("clear", "-KPASS_MIN_DAYS=-1", "--key=PASS_WARN_AGE=-1")
    row("clear", ":90:")
    add("octal", "-K", "PASS_MIN_DAYS=+7", "-KPASS_WARN_AGE=012", "-KPASS_MAX_DAYS=0x10")
    row("octal", "7:16:10")
    add("large", "-KPASS_MAX_DAYS=9223372036854775807", "-KPASS_WARN_AGE=0X7F")
    row("large", "3:9223372036854775807:127")
    add("repeat", "-K", "PASS_MIN_DAYS=3", "--key=PASS_MIN_DAYS=4", "-KPASS_MIN_DAYS=4",
        "--key", "PASS_MAX_DAYS=120", "-KPASS_MAX_DAYS=14",
        "-KPASS_WARN_AGE=-1", "-KPASS_WARN_AGE=0x10")
    row("repeat", "4:14:16")
    add("after")
    row("after", "3:90:7")
    row("before", "3:90:7")
    for value in ("PASS_MIN_DAYS=91", "PASS_MAX_DAYS=2", "PASS_WARN_AGE=9223372036854775808",
                  "PASS_MAX_DAYS=-2", "PASS_MIN_DAYS=-2", "PASS_WARN_AGE=-3", "PASS_MIN_DAYS=08",
                  "PASS_MAX_DAYS=+", "PASS_MAX_DAYS=", "PASS_WARN_AGE= 8", "PASS_WARN_AGE=1=2",
                  "PASS_MIN_DAYS=3,PASS_MAX_DAYS=4", "pass_min_days=4", "GID_MAX=1800",
                  "PASS_MAX_DAYS=0x8000000000000000", "PASS_WARN_AGE=0x", "PASS_WARN_AGE=+0x",
                  "PASS_WARN_AGE=0xg", "PASS_WARN_AGE=1a", "PASS_MIN_DAYS=-01"):
        add("refused", "-K", value, reject=True)
    for invalid in ("", "08", "0x", "++7", "4 ", "-2", "9223372036854775808"):
        add("badfirst", "-KPASS_MIN_DAYS=" + invalid, "-KPASS_MIN_DAYS=4", reject=True)
    add("badlast", "-KPASS_MIN_DAYS=3", "--key", "PASS_MIN_DAYS=08", reject=True)
    add("twice", "-KUID_MIN=3200", "--key=UID_MIN=3300", reject=True)
    add("tail", "--", "-KPASS_MIN_DAYS=4", reject=True)
    run("useradd", "-D", "-KPASS_MIN_DAYS=3", "-b", "/other", reject=True)
    run("useradd", "-D", "-KUNKNOWN_KEY=4", reject=True)
    run("groupadd", "-r", "-g", "998", "syspanel")
    for args in (("-D",), ("-M", "-r", "-g", "syspanel", "service"),
                 ("-M", "-g", "orchard", "refused")):
        for invalid in ("PASS_MAX_DAYS=2", "PASS_WARN_AGE=unknown", "PASS_MIN_DAYS=-2"):
            run("useradd", *args, "-K", invalid, reject=True)
        err = run("useradd", *args, "-K", "PASS_WARN_AGE", reject=True, code=3)
        check(err == b"useradd: -K requires KEY=VALUE\n", "incomplete key diagnostic")
    before = state()
    display = run("useradd", "-D")
    check(display and run("useradd", "-D", "--key", "PASS_MAX_DAYS=4") == display and state() == before,
          "read-only -D with a request-local age key")
    run("useradd", "-M", "-r", "-g", "syspanel", "-KPASS_MAX_DAYS=4", "service")
    row("service", "::")
    run("groupadd", "-KPASS_MIN_DAYS=3", "wrong", reject=True)
    run("usermod", "-KPASS_MAX_DAYS=120", "after", reject=True)
    for folder in ("home", "etc", "etc/skel"):
        (space / folder).mkdir(mode=0o700)
    run("useradd", "-m", "-KPASS_MAX_DAYS=14", "-g", "orchard", "tree")
    row("tree", "3:14:7")
    row("before", "3:90:7")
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
