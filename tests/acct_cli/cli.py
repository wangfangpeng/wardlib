"""Process-level CLI checks against freshly initialized, private synthetic workspaces."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

BASE = "groupadd groupmod groupdel useradd usermod userdel chage chpasswd faillock".split()
EXTRA = "gpasswd pwck grpck".split()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def exercise(bindir, root, core, gshadow):
    space = root / "sandbox"
    space.mkdir(mode=0o700)
    count = 0
    tables = ["passwd", "shadow", "group"] + (["gshadow"] if gshadow else [])

    def files():
        return {name: (space / name).read_bytes() for name in tables}

    def row(name, key):
        rows = [s.split(":") for s in (space / name).read_text().splitlines()]
        found = [r for r in rows if r[0] == key]
        require(len(found) == 1, f"missing or duplicate {name} row")
        return found[0]

    def run(tool, *args, code=0, workspace=space, diag=()):
        nonlocal count
        count += 1
        cmd = [bindir / tool]
        if workspace is not None:
            cmd += ["--workspace", workspace]
        p = subprocess.run([*cmd, *args], input=b"", capture_output=True, cwd=root, timeout=10)
        require(p.returncode == code, f"CLI case {count} {tool}: expected {code}, got {p.returncode}")
        if code:
            require(p.stderr and not p.stdout, f"{tool} failure streams")
        elif not diag and tool not in ("acct-init", "acct-fsck"):
            require(not p.stderr, f"{tool} unexpected diagnostic")
        require(all(text in p.stderr for text in diag), f"{tool} missing diagnostic")
        return p.stdout

    for tool in BASE + EXTRA:
        if core and tool in EXTRA:
            require(not (bindir / tool).exists(), f"{tool} in core build")
            continue
        require(b"--workspace" in run(tool, "--help", workspace=None), "missing workspace usage")
        run(tool, "placeholder", code=2, workspace=None)
    for flag in ("-a", "--append"):
        for help_flag in ("-h", "--help"):
            for pair in ((flag, help_flag), (help_flag, flag)):
                require(b"--workspace" in run("groupmod", *pair, workspace=None),
                        "targetless groupmod help")
    require(not list(space.iterdir()), "help or bad command modified the workspace")
    run("acct-init")
    require((space / "gshadow").exists() == gshadow, "gshadow profile mismatch")
    baseline = files()
    link = root / "alias"
    link.symlink_to(space, target_is_directory=True)
    parent = root / "parent"
    parent.symlink_to(root, target_is_directory=True)
    empty = root / "empty"
    empty.mkdir(mode=0o700)
    for unsafe in (link, parent / space.name, space / ".." / space.name, empty, root / "missing"):
        run("groupadd", "denied", code=1, workspace=unsafe)
    space.chmod(0o750)
    run("groupadd", "denied", code=1)
    space.chmod(0o700)
    run("groupadd", "--workspace", str(space), "twice", code=2)
    run("groupadd", "-r", "-f", "system", code=2)
    run("groupadd", "-g", "1000", "--gid", "1001", "twice", code=2)
    run("groupadd", "-g", "0", "invalid", code=4)
    run("groupadd", "12345", code=3)
    run("useradd", "-m", "-M", "unsupported", code=2)
    run("useradd", "-P", str(empty), "unsupported", code=2)
    run("userdel", "-R", str(empty), "unsupported", code=2)
    run("userdel", "root", code=2)
    run("chpasswd", "--unknown", code=2)
    run("chpasswd", "-e", code=2)
    run("chpasswd", code=2)
    run("faillock", "--user", "missing", code=6)
    run("faillock", "--reset", code=2)
    run("faillock", "--user", "missing", "--user", "root", code=2)
    receipts = (space / ".acct.state").read_bytes()
    run("faillock", "--dir", str(empty), "--user", "root", code=2)
    run("faillock", "--conf", str(empty), "--user", "root", code=2)
    require(receipts == (space / ".acct.state").read_bytes(), "alternate source changed state")
    require(files() == baseline, "an invalid request changed account files")

    # Only the default workspace-relative home and an empty template.
    # Configuration, operand and system-range refusals precede issue_op.
    for args in (("-m", "-r"), ("-m", "-b", "/other"), ("-m", "-d", "/home/other"),
                 ("-k", "/etc/skel"), ("-m", "-k", "/other"), ("-k", "relative", "-m")):
        run("useradd", *args, "hometest", code=2)
    require((space / ".acct.state").read_bytes() == receipts, "early refusal left a receipt")
    home = space / "home"
    etc = space / "etc"
    etc.mkdir(mode=0o700)
    skel = etc / "skel"
    skel.mkdir(mode=0o700)

    def home_failure():
        run("useradd", "-m", "hometest", code=12, diag=(b"not committed",))
        require(files() == baseline, "home preflight published the account")

    home_failure()
    require(not home.exists(), "missing parent created")
    home.symlink_to(empty, target_is_directory=True)
    home_failure()
    home.unlink()
    home.mkdir(mode=0o700)
    home.chmod(0o750)
    home_failure()
    home.chmod(0o700)
    skel.rmdir()
    home_failure()
    skel.symlink_to(empty, target_is_directory=True)
    home_failure()
    skel.unlink()
    skel.mkdir(mode=0o700)
    (skel / "item").touch()
    home_failure()
    (skel / "item").unlink()
    require(not list(home.iterdir()), "template refusal created a target")
    occupied = home / "hometest"
    occupied.mkdir(mode=0o700)
    home_failure()
    occupied.rmdir()
    occupied.write_bytes(b"occupied")
    home_failure()
    require(occupied.read_bytes() == b"occupied", "existing target changed")
    occupied.unlink()
    for path in (empty, empty / "missing"):
        occupied.symlink_to(path)
        home_failure()
        require(occupied.is_symlink(), "existing link replaced")
        occupied.unlink()

    run("useradd", "--create-home", "--skel", "/etc/skel", "-b", "/home", "hometest")
    require(occupied.is_dir() and not occupied.is_symlink() and not list(occupied.iterdir()),
            "missing empty home")
    require(occupied.stat().st_mode & 0o7777 == 0o700 and
            row("passwd", "hometest")[5] == "/home/hometest", "home metadata mismatch")
    run("useradd", "-m", "-d", "/home/hometwo", "-m", "hometwo")
    require((home / "hometwo").is_dir(), "explicit default directory not created")
    run("acct-fsck")

    run("groupadd", "--gid", "2000", "team")
    require(row("group", "team") == ["team", "x", "2000", ""], "group creation")
    before = files()
    old_receipts = (space / ".acct.state").read_bytes()
    run("groupadd", "-f", "team")
    run("groupadd", "-f", "-U", "missing", "team")
    require((space / ".acct.state").read_bytes() == old_receipts, "forced no-op wrote a receipt")
    run("groupadd", "team", code=9)
    run("groupadd", "-g", "2000", "blocked", code=4)
    run("groupadd", "-f", "-g", "1", "team", code=4)
    run("groupadd", "-f", "-K", "GID_MIN=2100", "team", code=4)
    run("groupmod", "team", code=2)
    run("groupdel", "-f", "team", code=2)
    run("groupdel", "xmissing", code=6)
    require(files() == before, "forced or refused creation changed data")
    run("groupadd", "-f", "-g2000", "other")
    require(row("group", "other")[2] == "2001", "automatic GID after collision")
    run("useradd", "-g", "team", "--uid", "1200", "-c", "Example", "alpha")
    require(row("passwd", "alpha")[2:6] == ["1200", "2000", "Example", "/home/alpha"],
            "user creation")
    require(row("shadow", "alpha")[3:6] == ["0", "90", "7"], "initial age values")
    run("useradd", "-b", "/virtual", "beta")
    require(row("passwd", "beta")[5] == "/virtual/beta", "home path metadata")
    require(row("passwd", "beta")[3] == row("group", "beta")[2], "implicit primary group")
    before = files()
    receipts = (space / ".acct.state").read_bytes()
    status = run("faillock", "--user", "beta")
    require(status.startswith(b"count=0 locked=0") and b"beta" not in status,
            "initial failure state or output")
    require((space / ".acct.state").read_bytes() == receipts, "query modified state")
    run("faillock", "--user", "beta", "--reset")
    require((space / ".acct.state").read_bytes() != receipts, "clear lacked a receipt")
    require(run("faillock", "--user=beta") == status and files() == before,
            "targeted clear changed account data")
    run("usermod", "-L", "beta")
    run("usermod", "-U", "beta", code=1)
    run("usermod", "--lock", "missing", code=6)
    require(files() == before, "lock marker changed after rejected unlock")
    run("groupdel", "team", code=8)
    run("groupmod", "-a", "-U", "alpha,beta,alpha", "other")
    require(row("group", "other")[3] == "alpha,beta", "deduplicated membership")
    if gshadow:
        require(row("gshadow", "other")[3] == "alpha,beta", "companion members")
    before = files()
    run("groupmod", "-U", ",,,", "other", code=2)
    run("groupmod", "-U", "alpha", "-U", "beta", "other", code=2)
    run("groupmod", "-a", "other", code=2)
    run("groupmod", "-g", "2020", "-U", "missing", "other", code=10)
    receipt = (space / ".acct.state").read_bytes()
    run("usermod", "-u", "1221", "-G", "other,missing", "alpha", code=6)
    run("useradd", "-G", "missing", "uncreated", code=6)
    require(receipt == (space / ".acct.state").read_bytes(), "missing groups left a reservation")
    run("useradd", "-g", "missing", "uncreated", code=6)
    run("useradd", "-c", "bad:column", "uncreated", code=2)
    require(files() == before, "partial edit after rejection")
    run("usermod", "-l", "gamma", "-u", "1250", "alpha")
    require(row("group", "other")[3] == "gamma,beta", "rename did not follow group membership")
    run("groupmod", "-g", "2300", "-n", "staff", "team")
    require(row("passwd", "gamma")[2:4] == ["1250", "2300"], "primary GID rewrite")
    run("groupmod", "-n", "staff", "staff")
    run("chage", "-m", "2", "-M", "45", "-d", "2024-02-29", "-E", "2030-01-01", "gamma")
    before = files()
    output = run("chage", "-li", "gamma")
    require(b"2024-02-29" in output and b"2030-01-01" in output and b": 45\n" in output,
            "ISO age output")
    run("chage", "-E", "2023-02-29", "gamma", code=2)
    run("chage", "-M", "1", "gamma", code=2)
    require(files() == before, "age display or rejected update modified data")
    if not core:
        run("pwck", "-r")
        run("grpck", "--read-only")
        run("pwck", "-s", "-r", code=2)
        run("grpck", "-r", str(empty), code=2)
        require(files() == before, "check modified data")
        run("pwck", "--sort")
        run("grpck", "-s")
        run("gpasswd", "-r", "other", code=0 if gshadow else 2)
        if gshadow:
            require(row("gshadow", "other")[1] == "", "remove synthetic marker")
        run("gpasswd", "-R", "other", code=0 if gshadow else 2)
        if gshadow:
            require(row("gshadow", "other")[1] == "!", "restore synthetic marker")
        run("gpasswd", "-d", "beta", "other")
        require(row("group", "other")[3] == "gamma", "member removal")
        run("gpasswd", "-a", "beta", "other")
        run("gpasswd", "-A", "gamma", "other", code=0 if gshadow else 2)
        if gshadow:
            require(row("gshadow", "other")[2:] == ["gamma", "gamma,beta"], "administrator list")
    run("groupmod", "-U", "", "other")
    require(not row("group", "other")[3], "empty replacement")
    run("usermod", "-a", "-G", "other", "gamma")
    require(row("group", "other")[3] == "gamma", "supplementary group not added")
    run("userdel", "gamma")
    require(not row("group", "other")[3], "membership retained after deletion")
    run("groupdel", "staff")
    run("groupdel", "other")
    # Optional defaults are viewed against the current group index. Never
    # allow a selected but unsupported source to turn into a silent fallback.
    receipts = (space / ".acct.state").read_bytes()
    before = files()
    require(b"HOME=/home\n" in run("useradd", "-D"), "missing built-in default")
    login, directory = space / "login.defs", space / "default"
    user = directory / "useradd"

    def configure(path, data):
        path.write_bytes(data)
        path.chmod(0o600)

    directory.symlink_to(empty, target_is_directory=True)
    run("useradd", "-D", code=1)
    directory.unlink()
    directory.mkdir(mode=0o700)
    login.symlink_to(empty)
    run("useradd", "-D", code=1)
    login.unlink()
    configure(login, b"UMASK 027\n")
    user.symlink_to(login)
    run("useradd", "-D", code=1)
    user.unlink()
    os.link(login, user)
    run("useradd", "-D", code=1)
    user.unlink()
    configure(user, b"GROUP=beta\nHOME=/virtual\nSHELL=/bin/sh\n")
    login.chmod(0o644)
    run("useradd", "-D", code=1)
    login.chmod(0o600)
    directory.chmod(0o750)
    run("useradd", "-D", code=1)
    directory.chmod(0o700)
    output = run("useradd", "--defaults")
    require(b"HOME=/virtual\n" in output and b"SHELL=/bin/sh\n" in output, "selected defaults")
    run("useradd", "-D", "-b", "/another", code=2)
    run("useradd", "unsupported", code=2)
    run("groupadd", "unsupported", code=2)
    run("usermod", "--lock", "beta", code=2)
    run("faillock", "--user", "beta")
    if not core:
        run("grpck", "-r")
        run("grpck", "--sort", code=2)
    require(user.read_bytes() == b"GROUP=beta\nHOME=/virtual\nSHELL=/bin/sh\n", "config edited")
    configure(login, b"NEW_KEY yes\n")
    configure(user, b"OTHER=on\nHOME=/read\n")
    require(b"HOME=/read\n" in run("useradd", "-D", diag=(b"login.defs:", b"default/useradd:",
                                                         b"unknown", b"line 1")),
            "unknown setting did not preserve valid defaults")
    configure(login, b"LOGIN_RETRIES 2\n")
    run("useradd", "-D", code=1, diag=(b"login.defs", b"unsupported", b"line 1"))
    configure(login, b"UMASK 027\n# gap\nUMASK 027\n")
    run("useradd", "-D", code=1, diag=(b"login.defs", b"duplicate UMASK", b"line 1", b"line 3"))
    run("useradd", "-M", "badconfig", code=1, diag=(b"login.defs", b"duplicate UMASK", b"line 1", b"line 3"))
    configure(login, b"PASS_MIN_DAYS 20\nPASS_MAX_DAYS 10\n")
    run("useradd", "-D", code=1, diag=(b"line 1", b"line 2"))
    configure(login, b"x" * 65536)
    run("useradd", "-D", code=1)
    login.unlink()
    configure(user, b"HOME=/first\nHOME=/other\n")
    run("useradd", "-D", code=1, diag=(b"default/useradd", b"duplicate HOME", b"line 1", b"line 2"))
    run("useradd", "-d", "/explicit", "badconfig", code=1, diag=(b"duplicate HOME", b"line 1", b"line 2"))
    run("useradd", "-m", "badconfig", code=1, diag=(b"duplicate HOME", b"line 1", b"line 2"))
    require(not (home / "badconfig").exists(), "invalid config created a home")
    configure(user, b"GROUP=missing\n")
    run("useradd", "-D", code=1)
    run("useradd", "unsupported", code=1)
    require(files() == before and receipts == (space / ".acct.state").read_bytes(),
            "read-only defaults changed workspace")
    run("acct-fsck")
    require(row("passwd", "beta")[3] == row("group", "beta")[2], "reopen lost user or group")
    require(not list(empty.iterdir()), "alternate directory modified")
    print(f"private CLI: {count} process checks, core={core}, gshadow={gshadow}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--core", action="store_true")
    parser.add_argument("--gshadow", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="acct-cli-") as tmp:
        exercise(args.bin.resolve(), Path(tmp).resolve(), args.core, args.gshadow)


if __name__ == "__main__":
    main()
