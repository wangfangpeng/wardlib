"""Failure-accounting administration in an isolated synthetic workspace."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile


def require(ok, message):
    if not ok:
        raise ValueError(message)


def exercise(bindir, root, core, gshadow):
    space = root / "workspace"
    space.mkdir(mode=0o700)
    directory = "/etc/ward/faillock"
    config = "/etc/security/faillock.conf"
    etc = space / "etc"
    security = etc / "security"
    file = security / "faillock.conf"
    valid = (b"# synthetic-only\r\n deny = 5 # test\r\nfail_interval=900\n"
             b"unlock_time = 300\nlock_persist=yes\ndir=/etc/ward/faillock/")
    count = 0

    def run(tool, *args, code=0, where=space):
        nonlocal count
        count += 1
        p = subprocess.run([bindir / tool, "--workspace", where, *args], cwd=root,
                           input=b"", capture_output=True, timeout=10)
        require(p.returncode == code, f"case {count} {tool} expected {code}, got {p.returncode}")
        require(not p.stdout and p.stderr if code else not p.stderr, f"case {count} streams")
        require(b"synthetic-only" not in p.stdout + p.stderr, "unexpected configuration echo")
        return p.stdout

    def state():
        return {p.name: (p.stat().st_ino, p.read_bytes()) for p in space.iterdir() if p.is_file()}

    def check(*args, code=0, write=False):
        before = state()
        result = run("faillock", *args, code=code)
        after = state()
        old, new = before.pop(".acct.state"), after.pop(".acct.state")
        require(before == after and (old != new) == write, f"case {count} state changes")
        return result

    def configure(text):
        file.write_bytes(text)
        file.chmod(0o600)

    run("acct-init")
    require((space / "gshadow").exists() == gshadow, "gshadow mismatch")
    extension = 2 if core else 0
    require(not check(code=extension), "nonempty initial list")
    require(not check("--reset", code=extension, write=not core), "empty reset output")
    require(not check(code=extension), "empty reset materialized a row")
    require(not run("acct-events"), "event emitted for empty reset")
    check("--conf", config, code=2 if core else 1)
    check("--dir", directory, code=extension)
    require(not etc.exists(), "implicit configuration install")
    status = b"count=0 locked=0 remaining=0 permanent=0 restricted=0\n"

    def table(name):
        return name + b":\nWhen                Type  Source                                           Valid\n"

    for args in (("--user", "absent"), ("--user", "absent", "--reset"),
                 ("--reset", "--user", "absent"), ("--user=absent",),
                 ("--user", "bad.name"), ("--user", "0opaque"), ("--user", "opaque$")):
        before = state()
        p = subprocess.run([bindir / "faillock", "--workspace", space, *args], cwd=root,
                           input=b"", capture_output=True, timeout=10)
        count += 1
        expected = (b"faillock: Error no such user: absent\n" if "absent" in args else
                    b"faillock: account unavailable.\n")
        require(p.returncode == 1 and not p.stdout and p.stderr == expected and before == state(),
                f"case {count} unavailable operand or state")
    for name in ("alpha", "beta"):
        run("useradd", "-M", name)
        require(check("--user", name) == status, "uninitialized status")
        check("--reset", "--user", name, write=True)
        require(check("--user", name) == table(name.encode("ascii")), "reset table")
        require(check("--user=" + name) == status, "stable summary after reset")
        event = run("acct-events")
        require(re.fullmatch(rb"[0-9a-f]{32} epoch=\d+ tables=\d+ changes=\d+\n", event),
                "missing account creation")
        run("acct-events", "--ack", event[:32].decode())
    report = b"account=2 " + status + b"account=3 " + status
    require(check(code=extension) == (b"" if core else report), "all-record list")
    etc.mkdir(mode=0o700)
    security.mkdir(mode=0o700)
    configure(valid)
    require(check("--user", "alpha") == table(b"alpha"), "implicit file")
    before = state()
    summary = run("acct-status", "alpha")
    require(b"class=regular " in summary and b"failures=0 failure_lock=0" in summary and
            b"alpha" not in summary and before == state(), "status ignored bound settings")
    require(check("--dir", directory + "/", "--user", "alpha", code=extension) ==
            (b"" if core else table(b"alpha")), "separate operand with directory")
    require(check("--conf", config, "--user=alpha", code=extension) ==
            (b"" if core else status), "summary with config")
    selected = check("--dir=" + directory, "--conf=" + config, code=extension)
    require(selected == (b"" if core else report), "explicit file and directory")
    check("--conf", config, "--reset", "--dir", directory, code=extension, write=not core)
    require(file.read_bytes() == valid and check("--user", "beta") == table(b"beta"),
            "changed config or unrelated restriction")
    event = run("acct-events")
    if core:
        require(not event, "core exposed a global operation")
    else:
        require(re.fullmatch(rb"[0-9a-f]{32} epoch=\d+ tables=64 changes=2\n", event),
                "global event or change count")
        op = event[:32].decode()
        require(run("acct-op", "--failure-all", op).startswith(b"NEW epoch="), "global receipt")
        run("acct-op", "--failure", op, code=1)
        run("acct-op", op, code=1)
        run("acct-events", "--ack", op)
        require(check() == report, "cleared records disappeared")
    for args in (("--dir",), ("--conf",), ("--user",), ("--reset", "--user"),
                 ("--reset", "--reset"), ("--user=", "--reset"), ("--user", "--reset"),
                 ("--user", "alpha", "--user", "beta"), ("--reset", "alpha"),
                 ("--conf", config, "--conf", config), ("--dir", directory, "--dir", directory),
                 ("--dir", "missing", "--reset"), ("--conf", str(file)),
                 ("--dir", "/var/run/faillock"), ("--dir", "/run/ward/faillock", "--reset"),
                 ("--conf", "/etc/security/other.conf", "--reset")):
        check(*args, code=2)
    # A supplied directory never masks invalid or conflicting file policy.
    for setting in (b"deny=4", b"fail_interval=0", b"unlock_time=0", b"lock_persist=no",
                    b"dir=/run/ward/faillock", b"deny=5\ndeny=5", b"even_deny_root",
                    b"even_deny_root=yes", b"root_unlock_time=300", b"vendor=synthetic-only",
                    b"deny=18446744073709551621", b"deny=5\x00", b"#" * 65536):
        configure(setting)
        check("--user", "beta", "--reset", code=1)
        check("--dir", directory, "--reset", code=2 if core else 1)
    configure(b"deny=4\n")
    check(code=2 if core else 1)
    before = state()
    run("acct-status", "alpha", code=1)
    require(before == state(), "status changed data under incompatible settings")
    configure(valid)
    file.chmod(0o640)
    check("--user", "beta", code=1)
    file.chmod(0o600)
    security.chmod(0o750)
    check("--user", "beta", code=1)
    security.chmod(0o700)
    external = root / "fixture"
    file.rename(external)
    file.symlink_to(external)
    check("--user", "beta", code=1)
    file.unlink()
    os.link(external, file)
    check("--user", "beta", code=1)
    file.unlink()
    os.mkfifo(file, 0o600)
    check("--user", "beta", code=1)
    file.unlink()
    elsewhere = root / "elsewhere"
    security.rename(elsewhere)
    security.symlink_to(elsewhere)
    check("--user", "beta", code=1)
    security.unlink()
    elsewhere.rename(security)
    require(check("--user", "beta") == table(b"beta"), "implicit file absent after explicit removal")
    check("--conf", config, "--reset", code=2 if core else 1)
    configure(valid)
    # The private security namespace cannot also be a home template.
    for path in ("home", "default"):
        (space / path).mkdir(mode=0o700)
    for skel in ("/etc/security", "/etc/SeCuRiTy"):
        run("useradd", "-m", "-k", skel, "invalid", code=2)
    defaults = space / "default/useradd"
    defaults.write_bytes(b"LOG_INIT=no\nSKEL=/etc/security\n")
    defaults.chmod(0o600)
    run("useradd", "-m", "invalid", code=2)
    require(not list((space / "home").iterdir()) and file.read_bytes() == valid,
            "configuration exposed through a home template")
    image = space / "image"
    inner = image / "etc"
    image.mkdir(mode=0o700)
    inner.mkdir(mode=0o700)
    run("acct-init", where=inner)
    before = (inner / ".acct.state").read_bytes()
    run("useradd", "-P", "/image", "-m", "-k", "/etc/security", "invalid", code=2)
    require(before == (inner / ".acct.state").read_bytes(), "prefix template affected inner state")
    print(f"failure administration: {count} process checks, core={core}, gshadow={gshadow}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--core", action="store_true")
    parser.add_argument("--gshadow", action="store_true")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="acct-fail-admin-") as tmp:
        exercise(options.bin.resolve(), Path(tmp).resolve(), options.core, options.gshadow)
