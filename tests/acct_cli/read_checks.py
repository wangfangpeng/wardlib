"""Read-only account checks and bounded diagnostics in private HOST fixtures."""
import argparse
from pathlib import Path
import subprocess
import tempfile


def require(ok, message):
    if not ok:
        raise ValueError(message)


def exercise(bindir, root, gshadow):
    marker = b"fixture-private-only"
    candidate = root / "candidate"
    pair = ["candidate/passwd", "candidate/shadow"]
    groups = ["candidate/group"] + (["candidate/gshadow"] if gshadow else [])
    count = 0

    def snapshot():
        return {p.relative_to(root): (p.stat().st_ino, p.stat().st_mode,
                p.read_bytes() if p.is_file() else None) for p in root.rglob("*")}

    def run(tool, *args, code=0, diagnostic=None):
        nonlocal count
        count += 1
        readonly = tool in ("pwck", "grpck")
        before = snapshot() if readonly else None
        # A check must never switch into confirmation or repair mode.
        p = subprocess.run([bindir / tool, "--workspace", root, *args], cwd=root, input=b"yes\n",
                           capture_output=True, timeout=10)
        require(p.returncode == code and not p.stdout, f"{tool} {count} exit {p.returncode}")
        require(marker not in p.stderr, f"raw data at {count}")
        if diagnostic is not None:
            require(p.stderr == diagnostic, f"diagnostic mismatch {count}")
        else:
            require(bool(p.stderr) == bool(code), f"unexpected streams {count}")
        if readonly:
            require(before == snapshot(), f"read-only command altered state {count}")

    run("acct-init")
    run("groupadd", "-g", "2105", "team")
    run("useradd", "-M", "-g", "team", "-u", "2106", "guest")
    for tool, quiet, longname in (("pwck", "-q", "--quiet"), ("grpck", "-S", "--silence-warnings")):
        for args in ((), (quiet,), (longname,), ("-r",), ("--read-only",), ("-r", quiet),
                     (longname, "--read-only"), ("-r" + quiet[1:],), (quiet + "r",)):
            run(tool, *args)
        for args in ((quiet, quiet), ("-r", "--read-only"), ("-r", "-s"), ("-s", quiet),
                     ("--badname",), ("--unknown",), ("-R", "/image")):
            if args == ("-r", "-s"):
                run(tool, *args, code=1, diagnostic=f"{tool}: -s and -r are incompatible\n".encode())
            else:
                run(tool, *args, code=2)

    config = root / "login.defs"
    config.write_bytes(b"VENDOR " + marker + b"\n")
    config.chmod(0o600)
    for tool, quiet in (("pwck", "-q"), ("grpck", "-S")):
        run(tool, diagnostic=b"login.defs: 1 unknown settings, first at line 1\n")
        run(tool, quiet)
    config.write_bytes(b"UMASK " + marker + b"\n")
    for tool, quiet in (("pwck", "-q"), ("grpck", "-S")):
        run(tool, quiet, code=1)
    config.unlink()

    unavailable = b"Candidate check unavailable.\n"
    run("pwck", "-r", *pair, code=1, diagnostic=unavailable)
    run("grpck", "-r", *groups, code=1, diagnostic=unavailable)
    candidate.mkdir(mode=0o700)
    original = {}
    for operand in pair + groups:
        path = root / operand
        active = root / path.name
        original[path.name] = active.read_bytes()
        path.write_bytes(original[path.name])
        path.chmod(active.stat().st_mode & 0o777)
    for tool, paths in (("pwck", pair), ("grpck", groups)):
        run(tool, "-r", *paths)
        run(tool, *paths, code=2)
        run(tool, "-s", *paths, code=2)
    # The first error is reported by fixed table, line and ordinal field.
    # Unknown locations have no guessed position. Cross-table failures can
    # point back to the immutable workspace side of the compared pair.
    def issue(name, data, line, field, reason, linked=None):
        users = name in ("passwd", "shadow")
        workspace = linked and (linked in ("passwd", "shadow")) != users
        heading = "Candidate reference to workspace table" if workspace else "Candidate table"
        where = f"{heading} {linked or name}, line {line}, field {field}. {reason}.\n"
        path = candidate / name
        require(data != original[name], f"ineffective mutation {count}")
        path.write_bytes(data)
        run("pwck" if users else "grpck", "-q" if users else "-S",
            "-r", *(pair if users else groups), code=2, diagnostic=where.encode())
        path.write_bytes(original[name])

    passwd, shadow, group = (original[k] for k in ("passwd", "shadow", "group"))
    issue("passwd", passwd + marker + b"\n", 3, 2, "Wrong field count")
    issue("passwd", passwd.replace(b"guest:", b"+" + marker + b":"), 2, 1, "Invalid name")
    issue("passwd", passwd.replace(b":2106:", b":" + marker + b":"), 2, 3, "Invalid number")
    issue("passwd", passwd.replace(b":2105:", b":2900:"), 2, 4, "Unresolved reference")
    issue("passwd", passwd + passwd.splitlines(True)[1], 3, 1, "Duplicate entry")
    issue("shadow", shadow.replace(b"guest:", marker + b":"), 2, 1, "Unresolved reference")
    issue("shadow", shadow + marker + b"\0\n", 3, 1, "Invalid separator")
    issue("shadow", shadow + b"\n", 3, "unknown", "Empty input")
    issue("shadow", shadow.splitlines(True)[0], 2, 1, "Unresolved reference", "passwd")
    issue("group", group + b"third:x:2105:\n", 3, 3, "Duplicate entry")
    issue("group", group.replace(b":2105:", b":2105:guest,,guest"), 2, 4, "Invalid list or layout")
    issue("group", group.replace(b":2105:", b":2105:guest,guest"), 2, 4, "Duplicate entry")
    issue("group", group.replace(b":2105:", b":2105:" + marker), 2, 4, "Unresolved reference")
    issue("group", group.replace(b":2105:", b":2107:"), 2, 4, "Unresolved reference", "passwd")
    issue("group", group + b"x" * 65536, 3, "unknown", "Limit exceeded")
    if gshadow:
        issue("gshadow", b"", "unknown", "unknown", "Empty input")
        issue("gshadow", original["gshadow"].splitlines(True)[0], 2, 1, "Unresolved reference",
              "group")
        issue("group", group.replace(b":2105:", b":2105:guest"), 2, 4, "Membership mismatch",
              "gshadow")

    # A final newline is optional in a candidate. The reader never appends it.
    for operand in pair + groups:
        path = root / operand
        path.write_bytes(original[path.name].rstrip(b"\n"))
    run("pwck", "-r", *pair)
    run("grpck", "-r", *groups)
    # Only the damaged primary, with a verifiable committed copy and no
    # pending publication, may be diagnosed. Raw rows stay in this fixture.
    unknown = b"Workspace check unavailable.\n"
    for name, tool, other, quiet in [("passwd", "pwck", "grpck", "-q"),
                                      ("group", "grpck", "pwck", "-S")]:
        active = root / name
        clean = active.read_bytes()
        row = len(clean.splitlines()) + 1
        damaged = clean + marker + b"\n"
        active.write_bytes(damaged)
        where = f"Workspace table {name}, line {row}, field 2. Wrong field count.\n".encode()
        for args in [(), ("--read-only",), (quiet, "-r")]:
            run(tool, *args, code=2, diagnostic=where)
        run(other, "-r", code=1, diagnostic=unknown)
        run(tool, "-r", *(pair if name == "passwd" else groups), code=1, diagnostic=unavailable)
        for transient in (".acct.prepared", ".acct.decision", ".acct.n0", ".acct.n8",
                          ".acct.home", ".acct.defaults", ".acct.defaults-old"):
            path = root / transient
            with path.open("xb") as fp:
                fp.write(marker)
            path.chmod(0o600)
            run(tool, code=1, diagnostic=unknown)
            path.unlink()
        for extra in (name + "-", ".acct.state", "shadow"):
            path = root / extra
            saved = path.read_bytes()
            path.write_bytes(saved + marker)
            run(tool, code=1, diagnostic=unknown)
            path.write_bytes(saved)
        config.write_bytes(b"UMASK not-a-number\n")
        config.chmod(0o600)
        run(tool, code=1, diagnostic=unknown)
        config.unlink()
        active.chmod(0o666)
        run(tool, code=1, diagnostic=unknown)
        active.chmod(0o644)
        # A parseable but uncommitted edit is still a recovery case.
        active.write_bytes(clean.rstrip(b"\n"))
        run(tool, code=1, diagnostic=unknown)
        active.write_bytes(clean)
        run(tool, "-r")
    # A mismatching backup invalidates trust in the live generation. The CLI
    # must not overwrite it, use the candidate as fallback or guess a row.
    (root / "group-").write_bytes(marker + b"\n")
    run("grpck", code=1)
    run("pwck", "-r", code=1)
    run("grpck", "-r", *groups, code=1)
    print(f"read-only checks: {count} processes, gshadow={gshadow}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--gshadow", action="store_true")
    opts = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="acct-read-checks-") as temp:
        exercise(opts.bin.resolve(), Path(temp), opts.gshadow)
