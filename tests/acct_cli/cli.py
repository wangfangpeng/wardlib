"""Process-level CLI checks against freshly initialized, private synthetic workspaces."""

import argparse
import os
import select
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

    def run(tool, *args, code=0, workspace=space, diag=(), data=b"", prompts=False, expected_err=None):
        nonlocal count
        count += 1
        cmd = [bindir / tool]
        if workspace is not None:
            cmd += ["--workspace", workspace]
        p = subprocess.run([*cmd, *args], input=data, capture_output=True, cwd=root, timeout=10)
        require(p.returncode == code, f"CLI case {count} {tool}: expected {code}, got {p.returncode}")
        if code:
            require(p.stderr and bool(p.stdout) == prompts, f"{tool} failure streams")
        elif not diag and tool not in ("acct-init", "acct-fsck"):
            require(not p.stderr, f"{tool} unexpected diagnostic")
        require(all(text in p.stderr for text in diag), f"{tool} missing diagnostic")
        if expected_err is not None:
            require(p.stderr == expected_err, f"{tool} unexpected error text")
        return p.stdout

    pages = {}
    for tool in BASE + EXTRA:
        if core and tool in EXTRA:
            require(not (bindir / tool).exists(), f"{tool} in core build")
            continue
        pages[tool] = run(tool, "--help", workspace=None)
        require(b"--workspace" in pages[tool], "missing workspace usage")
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
    run("chpasswd")
    run("faillock", "--user", "missing", code=1,
        expected_err=b"faillock: Error no such user: missing\n")
    run("faillock", "--reset", code=2 if core else 0)
    run("faillock", "--user", "missing", "--user", "root", code=2)
    receipts = (space / ".acct.state").read_bytes()
    run("faillock", "--dir", str(empty), "--user", "root", code=2)
    run("faillock", "--conf", str(empty), "--user", "root", code=2)
    require(receipts == (space / ".acct.state").read_bytes(), "alternate source changed state")
    require(files() == baseline, "an invalid request changed account files")

    # The directory participant receives only controlled workspace-relative paths.
    # Configuration, operand and system-range refusals precede issue_op.
    for args in (("-m", "-r"), ("-m", "-b", "/other"), ("-m", "-d", "/home/more/other"),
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
    (skel / "item").chmod(0o660)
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
    (skel / "item").symlink_to(empty)
    run("useradd", "-m", "badentry", code=12)
    (skel / "item").unlink()
    (skel / ".note").write_bytes(b"template\n")
    (skel / ".note").chmod(0o640)
    (skel / "sub").mkdir(mode=0o700)
    (skel / "sub").chmod(0o750)
    (skel / "sub" / "file").write_bytes(b"fixture\n")
    (skel / "sub" / "file").chmod(0o755)
    run("useradd", "-m", "-d", "/home/hometwo", "-m", "hometwo")
    for name in (".note", "sub", "sub/file"):
        template, delivered = skel / name, home / "hometwo" / name
        require(delivered.stat().st_mode == template.stat().st_mode and
                not template.samefile(delivered), "template mode or alias")
        if template.is_file():
            require(delivered.read_bytes() == template.read_bytes(), "template contents")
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
    run("useradd", "-c", "bad:column", "uncreated", code=3,
        expected_err=b"useradd: invalid comment\n")
    run("usermod", "--comment", "private:column", "alpha", code=3,
        expected_err=b"usermod: invalid field\n")
    for cmd, user in (("useradd", "uncreated"), ("usermod", "alpha")):
        run(cmd, "--shell", "/private:column", user, code=3,
            expected_err=f"{cmd}: invalid shell\n".encode())
    require(receipt == (space / ".acct.state").read_bytes(), "invalid field reserved an operation")
    require(files() == before, "partial edit after rejection")
    for opt in ("-l", "--login"):
        require(run("usermod", opt, "alpha", "alpha") == b"usermod: no changes\n",
                "same login did not report a confirmed no-op")
    run("usermod", "-l", "absent", "absent", code=6)
    run("usermod", "-l", "root", "root", code=2)
    run("usermod", "-l", "alpha", "-l", "alpha", "alpha", code=2)
    run("usermod", "-l", "alpha", "-G", "missing", "alpha", code=6)
    require(receipt == (space / ".acct.state").read_bytes() and files() == before,
            "same or rejected login reserved an operation")
    require(not run("usermod", "--login=alpha", "-c", "Revised", "alpha") and
            row("passwd", "alpha")[4] == "Revised" and row("group", "other")[3] == "alpha,beta",
            "same login dropped a separate edit or reordered memberships")
    run("usermod", "-l", "gamma", "-u", "1250", "alpha")
    require(row("group", "other")[3] == "beta,gamma", "rename did not follow group membership")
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

    quiet_receipts = (space / ".acct.state").read_bytes()
    run("chage", "root", code=2)
    run("chage", "nonexistent", code=1,
        expected_err=b"chage: user 'nonexistent' does not exist in /etc/passwd\n")
    prompts = run("chage", "gamma", data=b"\n" * 6)
    require(prompts.count(b"]: ") == 6 and b"2024-02-29" in prompts and b"2030-01-01" in prompts,
            "interactive age order or defaults")
    for text in (b"", b"1\n55\n", b"1\n55\n2027-02-29\n3\n7\n\n", b"50\n10\n\n\n\n\n",
                 b"1\n55\n\n3\n7\n2031-02-09", b"1\x00\n", b"1" * 21 + b"\n"):
        run("chage", "gamma", code=1, prompts=True, data=text)
    require(files() == before and quiet_receipts == (space / ".acct.state").read_bytes(),
            "age cancellation or empty answers changed state")
    count += 1
    with subprocess.Popen([bindir / "chage", "--workspace", space, "gamma"], cwd=root,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
        try:
            require(select.select([p.stdout], [], [], 10)[0] and p.stdout.readline().startswith(b"Changing"),
                    "missing initial age prompt")
            require(quiet_receipts == (space / ".acct.state").read_bytes(), "prompt reserved an op")
            run("chage", "-m", "3", "gamma")
            live = files()
            _, error = p.communicate(input=b"4\n\n\n\n\n\n", timeout=10)
            require(p.returncode == 1 and error and files() == live,
                    "interactive edit wrote over a later change")
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
    run("chage", "gamma", data=b" 4 \n65\n2024-03-01\n 3\n2\n2034-01-02\n")
    updated = row("shadow", "gamma")
    require(updated[3:7] == ["4", "65", "3", "2"] and
            b"2034-01-02" in run("chage", "-li", "gamma"), "interactive field mapping")
    run("chage", "gamma", data=b"\n-1\n-1\n\n-1\n-1\n")
    updated = row("shadow", "gamma")
    require(updated[2:8] == ["", "4", "", "3", "", ""], "interactive clearing")
    before = files()
    if not core:
        run("pwck", "-r")
        run("grpck", "--read-only")
        run("pwck", "-s", "-r", code=1)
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
    builtin = run("useradd", "-D")
    require(b"HOME=/home\n" in builtin and
            b"SKEL=/etc/skel\nUSRSKEL=/usr/etc/skel\nCREATE_MAIL_SPOOL=no\n" in builtin,
            "missing built-in default")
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
    run("useradd", "unsupported", code=2, diag=(b"login-record",))
    run("faillock", "--user", "beta")
    if not core:
        run("grpck", "-r")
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
    user.unlink()
    directory.rmdir()
    run("useradd", "-D", "-b", "/absent", code=1)
    require(not directory.exists(), "defaults writer created a missing parent")
    directory.mkdir(mode=0o700)
    run("useradd", "-D", "-s", "/bin/sh")
    backup = directory / "useradd-"
    require(not backup.exists(), "backup invented on first edit")
    require(run("faillock", "--user=beta") == status, "defaults invalidated failure state")
    require(user.read_bytes() == b"SHELL=/bin/sh\n" and user.stat().st_mode & 0o7777 == 0o600,
            "first defaults edit or mode")
    run("useradd", "nolog", code=2, diag=(b"login-record",))
    require(files() == before, "defaults edits changed account tables")

    limits = (b"UID_MIN 2800\nUID_MAX 2899\nGID_MIN 3000\nGID_MAX 3099\n"
              b"SYS_UID_MIN 996\nSYS_UID_MAX 998\nSYS_GID_MIN 996\nSYS_GID_MAX 998\n"
              b"PASS_MIN_DAYS 3\nPASS_MAX_DAYS 45\nPASS_WARN_AGE 9\nUSERGROUPS_ENAB no\n")
    configure(login, limits)
    configure(user, b"LOG_INIT=no\n")
    run("groupadd", "-g", "3000", "first")
    run("groupadd", "-g", "3001", "second")
    run("groupadd", "-g", "3002", "third")
    run("groupadd", "-f", "-K", "GID_MIN=2999", "first", code=4)
    run("groupadd", "-f", "-K", "GID_MIN=3001", "first", code=4)
    run("groupadd", "-f", "-g", "3001", "-K", "GID_MIN=3001", "retry")
    require(row("group", "retry")[2] == "3003", "narrowed group collision")
    run("groupadd", "-g", "2999", "invalid", code=4)
    run("useradd", "-K", "UID_MAX=2900", "-g", "first", "invalid", code=4)
    run("useradd", "-K", "UID_MIN=2850", "-g", "first", "narrow")
    require(row("passwd", "narrow")[2] == "2850", "narrowed UID")
    run("groupadd", "-r", "sysgroup")
    run("useradd", "-r", "-g", "sysgroup", "sysuser")
    require(row("passwd", "sysuser")[2:4] == ["998", "998"], "configured system ranges")
    run("groupadd", "-r", "-f", "sysgroup", code=2)
    run("groupadd", "-r", "-g", "999", "invalid", code=4)

    before = files()
    receipts = (space / ".acct.state").read_bytes()
    for key, value, code, detail in (
            ("-g", "missing", 6, b"group 'missing' does not exist"),
            ("-f", "-2", 3, b"invalid numeric argument '-2'"),
            ("--inactive", "no", 3, b"invalid numeric argument 'no'"),
            ("--expiredate", "not-a-date", 3, b"invalid date 'not-a-date'"),
            ("-s", "relative", 3, b"invalid shell 'relative'"),
            ("-b", "relative", 3, b"invalid base directory 'relative'")):
        run("useradd", "-D", key, value, code=code, expected_err=b"useradd: " + detail + b"\n")
    for args, code in ((("-g", "absent"), 6), (("-g", "root"), 6), (("-g",), 2),
                       (("-b", "invalid/path", "-b", "/next"), 3), (("-b/old#bad", "-b/next"), 3),
                       (("-b", "/bad path", "--base-dir=/next"), 3), (("-b/old", "-b"), 2),
                       (("-s", "/first", "-s", "/next"), 2), (("-e", "2031-02-29"), 3),
                       (("-m",), 2), (("-D",), 2), (("-u", "2801"), 2)):
        exact = pages["useradd"] if args[0] in ("-m", "-u") else None
        run("useradd", "-D", *args, code=code, diag=(b"Invalid defaults value",) if code == 3 else (),
            expected_err=exact)
    for args in (("--create-home",), ("--uid", "2801")):
        run("useradd", "--defaults", *args, code=2, expected_err=pages["useradd"])
    generic = b"Invalid arguments or unsupported operation.\n"
    for bad in ("2031-02-29", "text/field", "bad\nword", "z" * 65):
        run("chage", "-d", bad, "alpha", code=2, expected_err=generic)
    for value in ("invalid/path", "bad body", "newline\ntext", "z" * 65, "can't", "-KPASS_MIN_DAYS=4"):
        run("useradd", "-D", "-s", value, code=3, expected_err=b"Invalid defaults value.\n")
    for key in ("-e", "-f"):
        for value in ("word1", "private/text", "a b", "a_b", "z" * 65, "a\nb", "a'b"):
            run("useradd", "-D", key, value, code=3, expected_err=b"Invalid defaults value.\n")
        run("useradd", "-D", "-b", "/other", key, "no", code=3,
            expected_err=b"Invalid defaults value.\n")
    run("useradd", "-b", "/other", "-D", code=2)
    require(user.read_bytes() == b"LOG_INIT=no\n" and (space / ".acct.state").read_bytes() == receipts,
            "invalid defaults option wrote data")
    run("useradd", "-D", "-b", "/first", "-b", "/next")
    require(user.read_bytes() == b"LOG_INIT=no\nHOME=/next\n" and backup.read_bytes() == b"LOG_INIT=no\n",
            "last validated -D base or previous file")
    run("useradd", "--defaults", "--base-dir=/one", "-b/two", "--base-dir", "/final")
    require(user.read_bytes() == b"LOG_INIT=no\nHOME=/final\n" and
            backup.read_bytes() == b"LOG_INIT=no\nHOME=/next\n" and
            b"HOME=/final" in run("useradd", "-D").splitlines(), "repeated base and display")
    initial = (b"# retained\r\nVENDOR=untouched\r\n HOME = /before  # note\r\n"
               b"LOG_INIT=no\nGROUPS=second,3002\nCREATE_MAIL_SPOOL=no")
    configure(user, initial)
    run("useradd", "--defaults", "--base-dir=/virtual", "--shell", "/bin/sh",
        "--gid", "first", "--inactive=7", "--expiredate", "2032-02-29", diag=(b"unknown",))
    expected = (initial.replace(b"/before", b"/virtual") +
                b"\nGROUP=3000\nINACTIVE=7\nEXPIRE=2032-02-29\nSHELL=/bin/sh\n")
    require(user.read_bytes() == expected and files() == before, "defaults rewrite lost content")
    require(backup.read_bytes() == initial and backup.stat().st_mode & 0o7777 == 0o600,
            "previous defaults missing from private backup")
    output = run("useradd", "-D", diag=(b"unknown",))
    require(all(line in output.splitlines() for line in (b"HOME=/virtual", b"GROUP=3000",
            b"INACTIVE=7", b"EXPIRE=2032-02-29", b"SHELL=/bin/sh")) and
            b"VENDOR" not in output and b"retained" not in output, "defaults display")
    inode, backup_inode = user.stat().st_ino, backup.stat().st_ino
    run("useradd", "-D", "-s", "/bin/sh", diag=(b"unknown",))
    require(user.stat().st_ino == inode and user.read_bytes() == expected and
            backup.stat().st_ino == backup_inode and backup.read_bytes() == initial,
            "same-value defaults replaced file")
    configure(user, expected.replace(b"VENDOR=untouched\r\n", b""))
    run("useradd", "applied")
    require(row("passwd", "applied")[3:] == ["3000", "", "/virtual/applied", "/bin/sh"],
            "configured primary, base or shell")
    require(row("shadow", "applied")[3:7] == ["3", "45", "9", "7"] and
            b"2032-02-29" in run("chage", "-li", "applied"), "configured ages")
    require(all("applied" in row("group", name)[3].split(",") for name in ("second", "third")),
            "named/numeric supplementary defaults")
    run("useradd", "-d", "/chosen", "-b", "/ignored", "-g", "second", "-G", "first",
        "-s", "/bin/sh2", "-f", "-1", "-e", "", "overridden")
    require(row("passwd", "overridden")[3:] == ["3001", "", "/chosen", "/bin/sh2"]
            and not any(row("shadow", "overridden")[6:8]), "explicit options not preserved")
    require("overridden" in row("group", "first")[3].split(",") and
            "overridden" not in row("group", "third")[3].split(","), "explicit groups not used")
    run("useradd", "-D", "-f", "-1", "-s", "", "-e", "")
    run("useradd", "-N", "ordinary")
    require(not any(row("shadow", "ordinary")[6:8]), "explicit empty defaults")
    run("useradd", "-U", "private")
    require(row("passwd", "private")[3] == row("group", "private")[2], "explicit private group")
    run("useradd", "-U", "-g", "first", "invalid", code=2)
    run("useradd", "-N", "-U", "invalid", code=2)
    run("groupmod", "-g", "3050", "first", code=1)
    require(row("group", "first")[2] == "3000", "changed referenced default group")

    configure(login, limits.replace(b"USERGROUPS_ENAB no", b"USERGROUPS_ENAB yes"))
    run("useradd", "paired")
    run("userdel", "paired")
    require(not any(line.startswith("paired:") for line in (space / "group").read_text().splitlines()),
            "eligible private group remained")
    run("useradd", "kept")
    run("groupmod", "-U", "ordinary", "kept")
    run("userdel", "kept")
    require(row("group", "kept")[3] == "ordinary", "group with other members removed")
    run("useradd", "-N", "shared")
    require(row("passwd", "shared")[3] == "3000", "explicit shared group")

    # Directory policy only applies to an actual home creation request.
    configure(user, b"LOG_INIT=no\nGROUP=first\nHOME=/other\nSKEL=/other\n")
    configure(login, limits + b"CREATE_HOME yes\nHOME_MODE 0700\n")
    run("useradd", "alternate", code=2)
    run("useradd", "-M", "metadata")
    require(row("passwd", "metadata")[5] == "/other/metadata" and not (home / "metadata").exists(),
            "no-create override")
    run("useradd", "-m", "-b", "/ignored", "-d", "/home/custom", "-k", "/ignored",
        "-k", "/etc/skel", "custom")
    require((home / "custom" / ".note").is_file(), "explicit home or template override")
    configure(user, b"LOG_INIT=no\nGROUP=first\n")
    run("useradd", "automatic")
    require((home / "automatic" / ".note").is_file(), "CREATE_HOME not honored")
    run("useradd", "-r", "-g", "sysgroup", "nohome")
    require(not (home / "nohome").exists(), "implicit home for system account")
    (etc / "empty").mkdir(mode=0o700)
    run("useradd", "-m", "-k", "/etc/empty", "-d", "/home/other", "hcustom")
    require(not list((home / "other").iterdir()) and
            row("passwd", "hcustom")[5] == "/home/other", "custom home or empty template")
    run("useradd", "-m", "-k", "/etc/absent", "missing", code=12, diag=(b"not committed",))
    for opt, path in (("-k", "/etc/.hidden"), ("-k", "/etc/empty/nested"),
                      ("-d", "/home/.hidden"), ("-d", "/home/../other")):
        run("useradd", "-m", opt, path, "invalid", code=2)
    (etc / "alt").mkdir(mode=0o700)
    configure(etc / "alt" / "item", b"custom template\n")
    configure(user, b"LOG_INIT=no\nGROUP=first\nSKEL=/etc/alt\n")
    for name, config, mode in (("configured", b"HOME_MODE 0750\n", 0o750),
                               ("masked", b"UMASK 027\n", 0o750),
                               ("explicit", b"UMASK 000\nHOME_MODE 0700\n", 0o700)):
        configure(login, limits + b"CREATE_HOME yes\n" + config)
        run("useradd", name)
        require((home / name).stat().st_mode & 0o7777 == mode and
                (home / name / "item").read_bytes() == b"custom template\n",
                "configured template or directory mode")
    run("useradd", "-m", "-k", "/etc/skel", "original")
    require((home / "original" / ".note").is_file(), "explicit template ignored")
    for setting in (b"HOME_MODE 0770", b"HOME_MODE 0702", b"HOME_MODE 0600", b"UMASK 000"):
        configure(login, limits + b"CREATE_HOME yes\n" + setting + b"\n")
        run("useradd", "invalid", code=2)
    configure(user, b"LOG_INIT=no\nGROUP=first\nSKEL=/etc/absent\n")
    run("useradd", "-M", "skipped")
    require(not (home / "skipped").exists(), "no-create read a missing template")
    configure(login, limits + b"MAX_MEMBERS_PER_GROUP 3\n")
    run("useradd", "-M", "fragmented")
    require(row("passwd", "fragmented")[3] == "3000", "configured primary with split groups")
    configure(login, b"UID_MIN 900\nUID_MAX 2000\n")
    run("useradd", "-D", code=1)
    configure(login, limits)
    for data in (b"LOG_INIT=yes\n", b"LOG_INIT=no\nCREATE_MAIL_SPOOL=yes\n"):
        configure(user, data)
        run("useradd", "invalid", code=2)
    # The second template is a displayed logical value only. Preserve the
    # source verbatim and refuse even with a usable primary override.
    configure(login, limits + b"CREATE_HOME yes\n")
    before = files()
    for value in (b"", b"/usr/etc/skel", b"/usr/etc/alt"):
        initial = (b"LOG_INIT=no\nGROUP=first\n USRSKEL = " + value +
                   b"  # retained\r\nSHELL=/bin/sh\n")
        configure(user, initial)
        receipts = (space / ".acct.state").read_bytes()
        default = value or b"/usr/etc/skel"
        output = run("useradd", "-D")
        require(b"SKEL=/etc/skel\nUSRSKEL=" + default + b"\nCREATE_MAIL_SPOOL=no\n" in output,
                "secondary template display order or value")
        run("useradd", "deferred", code=2, diag=(b"USRSKEL",))
        run("useradd", "-m", "-k", "/etc/skel", "deferred", code=2, diag=(b"USRSKEL",))
        require(receipts == (space / ".acct.state").read_bytes() and
                not (home / "deferred").exists() and user.read_bytes() == initial,
                "unsupported secondary template reserved or wrote data")
        run("useradd", "-D", "-s", "/bin/false")
        require(user.read_bytes() == initial.replace(b"/bin/sh", b"/bin/false") and
                backup.read_bytes() == initial, "defaults edit rewrote secondary template")
    receipts = (space / ".acct.state").read_bytes()
    kept = user.read_bytes(), backup.read_bytes()
    run("useradd", "-D", "--usrskel", "/usr/etc/other", code=2)
    require((user.read_bytes(), backup.read_bytes()) == kept, "unexpected secondary template editor")
    for invalid in (b"USRSKEL=\nUSRSKEL=/next\n", b"USRSKEL=/same\nUSRSKEL=/same\n",
                    b"USRSKEL=relative\n", b"USRSKEL=/other/../root\n"):
        configure(user, invalid)
        run("useradd", "-D", code=1, diag=(b"USRSKEL",))
        run("useradd", "-D", "-e", "", code=1, diag=(b"USRSKEL",))
        require(user.read_bytes() == invalid, "invalid secondary template rewritten")
    require(before == files() and receipts == (space / ".acct.state").read_bytes(),
            "secondary template validation changed workspace")
    configure(user, b"LOG_INIT=no\nGROUP=first\nUSRSKEL=/usr/etc/alt\n")
    run("useradd", "-M", "metaonly")
    require(row("passwd", "metaonly")[5] == "/home/metaonly" and
            not (home / "metaonly").exists(), "secondary template blocked metadata-only operation")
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
