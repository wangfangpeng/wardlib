"""Joint read-only inventory of a fixed local table set. Synthetic rows only."""
import argparse
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def snapshot(root):
    state = {}
    for path in root.rglob("*"):
        st = path.lstat()
        # Never open a FIFO or follow a link in the input.
        data = path.read_bytes() if stat.S_ISREG(st.st_mode) else None
        state[path.relative_to(root)] = st.st_ino, st.st_mode, st.st_nlink, st.st_mtime_ns, data
    return state


def exercise(bindir, root, gs, core):
    candidate = root / "candidate"
    tables = ["passwd", "shadow", "group"] + (["gshadow"] if gs else [])
    count = 0

    def invoke(tool, *args, code=0):
        nonlocal count
        count += 1
        old = snapshot(root) if tool == "acct-preflight" else None
        p = subprocess.run([bindir / tool, "--workspace", root, *args], cwd=root, input=b"",
                           capture_output=True, timeout=10)
        require(p.returncode == code, f"{tool} {count} expected {code} got {p.returncode}")
        if old is not None:
            require(snapshot(root) == old, f"read-only operation changed files {count}")
        return p

    def check(expected=None, code=1):
        p = invoke("acct-preflight", "--candidate", code=code)
        if expected is None:
            require(not p.stdout and p.stderr == b"candidate inventory unavailable\n",
                    f"failure leaked or fell back {count}")
        else:
            require(not p.stderr and p.stdout == b"source=candidate " + expected,
                    f"unexpected inventory {count}")

    usage = subprocess.run([bindir / "acct-preflight", "--help"], cwd=root, input=b"",
                           capture_output=True, timeout=10)
    count += 1
    require(not usage.returncode and not usage.stderr and b"[--candidate]" in usage.stdout and
            not list(root.iterdir()), "wrong help or unexpected workspace access")
    invoke("acct-init")
    login = root / "login.defs"
    login.write_bytes(b"MAX_MEMBERS_PER_GROUP 1\n")
    login.chmod(0o600)
    invoke("groupadd", "-g", "2111", "team")
    for index, name in enumerate(("oak", "pine")):
        invoke("useradd", "-M", "-g", "team", "-u", str(2001 + index), name)
    invoke("groupadd", "-g", "2112", "-U", "oak,pine", "cohort")
    live = invoke("acct-preflight")
    report = live.stdout
    require(not live.stderr and re.fullmatch(
        rb"format-profile=sm3,sha512 epoch=[1-9][0-9]* empty=0 prohibited=0 marked=3 "
        rb"recognized=0 unsupported=0 damaged=0 blocked=0\n"
        rb"history_rows=3 history_entries=0 history_unsupported=0 history_unknown=0\n", report),
        "unexpected active inventory")
    for args in (("--candidate", "elsewhere"), ("--candidate", "--candidate"),
                 ("--candidate=elsewhere",), ("candidate",)):
        p = invoke("acct-preflight", *args, code=2)
        require(not p.stdout and p.stderr.startswith(b"usage:") and b"elsewhere" not in p.stderr,
                "unexpected argument diagnostic")
    check()
    candidate.mkdir(mode=0o700)
    check()
    source = {name: (root / name).read_bytes() for name in tables}

    def put(name, data):
        path = candidate / name
        path.write_bytes(data)
        path.chmod(stat.S_IMODE((root / name).stat().st_mode))

    for name, data in source.items():
        put(name, data)
    check(report, 0)

    for extra in ["opasswd", ".acct.state", "other"] + ([] if gs else ["gshadow"]):
        p = candidate / extra
        p.write_bytes(b"unexpected\n")
        p.chmod(0o600)
        check()
        p.unlink()
    candidate.chmod(0o750)
    check()
    candidate.chmod(0o700)
    moved = root / "saved"
    candidate.rename(moved)
    candidate.symlink_to(moved, target_is_directory=True)
    check()
    candidate.unlink()
    moved.rename(candidate)
    for name, original in source.items():
        p = candidate / name
        p.chmod(0o666)
        check()
        p.unlink()
        check()
        p.symlink_to(root / name)
        check()
        p.unlink()
        os.link(root / name, p)
        check()
        p.unlink()
        os.mkfifo(p, 0o600)
        check()
        p.unlink()
        put(name, b"x" * (128 * 1024 + 1))
        check()
        put(name, b"not-a-row\n")
        check()
        put(name, original)
    check(report, 0)

    # The active mapping remains authoritative. Never reassign an identity
    # based on row number, a changed name, or a new UID with the same name.
    passwd, shadow, group = (source[n] for n in tables[:3])
    put("passwd", b"".join(reversed(passwd.splitlines(True))))
    check(report, 0)
    put("passwd", passwd.replace(b":2001:", b":2021:", 1))
    check()
    for name, data in source.items():
        put(name, data.replace(b"oak", b"elm"))
    check()
    for name, data in source.items():
        put(name, data)
    put("passwd", passwd + b"fir:x:2113:2111::/home/fir:/bin/sh\n")
    put("shadow", shadow + b"fir:!:::::::\n")
    check()
    for name, data in source.items():
        if name == "gshadow":
            data = data.replace(b"oak,pine", b"oak")
        else:
            data = b"".join(line for line in data.splitlines(True) if b"pine" not in line)
        put(name, data)
    check()
    for name, data in source.items():
        put(name, data)

    # A primary GID can change only together with its referenced group.
    put("passwd", passwd.replace(b":2111:", b":2119:"))
    check()
    put("group", group.replace(b":2111:", b":2119:"))
    check(report, 0)
    put("passwd", passwd)
    check()
    put("group", group)
    # Use the persisted group layout, even after login.defs changes.
    login.write_bytes(b"MAX_MEMBERS_PER_GROUP 0\n")
    check(report, 0)
    fragments = b"cohort:x:2112:oak\ncohort:x:2112:pine\n"
    require(fragments in group, "missing split fixture")
    put("group", group.replace(fragments, b"cohort:x:2112:oak,pine\n"))
    check()
    put("group", group)
    if gs:
        put("gshadow", source["gshadow"].replace(b"oak,pine", b"oak"))
        check()
        put("gshadow", source["gshadow"])

    # A structurally valid inventory can be blocked. No names or row contents
    # appear, including for deliberately empty synthetic fields.
    put("shadow", shadow.replace(b"oak:!:", b"oak::"))
    check(report.replace(b"empty=0", b"empty=1").replace(b"marked=3", b"marked=2")
          .replace(b"blocked=0", b"blocked=1"))
    put("shadow", shadow.replace(b"oak:!:", b"oak:*:"))
    check(report.replace(b"prohibited=0", b"prohibited=1").replace(b"marked=3", b"marked=2"), 0)
    put("shadow", shadow)
    require(invoke("acct-preflight").stdout == report, "candidate affected active inventory")
    invoke("usermod", "-l", "birch", "pine")
    check()
    print(f"joint candidate inventory: {count} processes, core={core}, gshadow={gs}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--core", action="store_true")
    parser.add_argument("--gshadow", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="preflight-") as tmp:
        exercise(args.bin.resolve(), Path(tmp).resolve(), args.gshadow, args.core)
