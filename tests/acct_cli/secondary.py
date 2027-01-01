"""Five-key edits and the missing built-in secondary template, under --workspace."""
import argparse
import csv
import hashlib
from pathlib import Path
import shlex
import subprocess
import tempfile


FULL = (b"# synthetic settings\nGROUP=1000\nGROUPS=\nHOME=/home\nINACTIVE=-1\nEXPIRE=\n"
        b"SHELL=/bin/sh\nSKEL=/etc/skel\nCREATE_MAIL_SPOOL=no\nLOG_INIT=no\n")
LINE = b"USRSKEL=/usr/etc/skel\n"
KEYS = {"u03", "u04", "u05", "u06", "u07", "u08", "u14", "u15", "u16", "u17", "u18", "u24"}


def check(ok, label):
    if not ok:
        raise ValueError(label)


def exercise(bindir, space):
    def run(tool, *args, code=0, root=space):
        p = subprocess.run([bindir / tool, "--workspace", root, *args], cwd=space,
                           capture_output=True, input=b"", timeout=15)
        check(p.returncode == code, f"{tool} {args}: {p.returncode} != {code}")
        return p

    def write(path, data):
        path.write_bytes(data)
        path.chmod(0o600)

    run("acct-init")
    run("groupadd", "-g", "1000", "base")
    run("groupadd", "-g", "1002", "aux")
    (space / "default").mkdir(mode=0o700)
    write(space / "login.defs", b"UID_MIN 1000\nUID_MAX 60000\nGID_MIN 1000\nGID_MAX 60000\n")
    user = space / "default/useradd"
    backup = space / "default/useradd-"
    state = space / ".acct.state"
    observed = set()
    with Path(__file__).with_name("defaults_4143.tsv").open(encoding="ascii") as tsv:
        for row in csv.DictReader(tsv, delimiter="\t"):
            case = row["sample"]
            if case not in KEYS:
                continue
            check(case not in observed and row["preset"] == "standard", case)
            observed.add(case)
            write(user, FULL)
            p = run("useradd", "-D", *shlex.split(row["extra_args"]))
            check(row["exit"] == "0" and not p.stdout and not p.stderr, case)
            for data, key in ((FULL, "before"), (user.read_bytes(), "after"),
                              (backup.read_bytes(), "backup"), (p.stdout, "stdout"),
                              (p.stderr, "stderr")):
                check(hashlib.sha256(data).hexdigest() == row[key + "_sha256"], f"{case} {key}")
    check(observed == KEYS, "reference coverage")

    # Query does not normalize. The first explicit edit completes a missing
    # default, including on a same-value assignment. Retrying is idempotent.
    def versions():
        return (user.stat().st_ino, user.read_bytes(), backup.stat().st_ino, backup.read_bytes(),
                run("acct-fsck").stdout, run("acct-events").stdout)

    write(user, FULL)
    before = versions()
    run("useradd", "-D")
    run("useradd", "-D", "-K", "PASS_MAX_DAYS=5")
    check(versions() == before, "query changed defaults")
    run("useradd", "-D", "-g", "base")
    check(user.read_bytes() == FULL + LINE and backup.read_bytes() == FULL, "group edit")
    write(user, FULL)
    run("useradd", "-D", "-s", "/bin/sh")
    check(user.read_bytes() == FULL + LINE and backup.read_bytes() == FULL, "normalized edit")
    before = versions()
    for option, value in (("-f", "-1"), ("-e", ""), ("-s", "/bin/sh"), ("-g", "base")):
        run("useradd", "-D", option, value)
        check(versions() == before, option)
    for src in (FULL.replace(b"GROUPS=\n", b""), FULL + b"UNRECOGNIZED=42\n",
                FULL + b"USRSKEL=\n", FULL + b"USRSKEL=/usr/etc/other\n"):
        write(user, src)
        before = versions()
        run("useradd", "-D", "-s", "/bin/sh")
        check(versions() == before, "unexpected normalization")

    def edit(source, suffix=b""):
        write(user, source)
        run("useradd", "-D", "-s", "/bin/false")
        expected = (source.replace(b"/bin/sh", b"/bin/false") if source else b"SHELL=/bin/false\n")
        check(user.read_bytes() == expected + suffix and backup.read_bytes() == source,
              "defaults or backup changed outside the approved edit")

    edit(b"")
    edit(FULL.replace(b"GROUPS=\n", b""))
    edit(FULL + b"UNRECOGNIZED=42\n")
    edit(FULL + LINE)
    edit(FULL, LINE)

    # The inserted line counts toward the same limit as the five-key edit.
    # At the limit both source and backup remain readable. One byte over
    # must leave both files in place and keep the next view usable.
    spare = 65535 - len(FULL) - len(LINE) - (len(b"/bin/false") - len(b"/bin/sh"))
    edge = FULL + b"#" + b"x" * (spare - 2) + b"\n"
    edit(edge, LINE)
    check(len(user.read_bytes()) == 65535, "exact limit")
    run("useradd", "-D")
    write(user, edge + b"\n")
    def files():
        return [(p.stat().st_ino, p.read_bytes()) for p in (user, backup)]

    frozen = files()
    run("useradd", "-D", "-s", "/bin/false", code=1)
    check(files() == frozen, "overflow must preserve source and backup")
    write(user, edge + b"    \n")
    frozen = files()
    run("useradd", "-D", "-s", "/bin/sh", code=1)
    check(files() == frozen, "same-value edit exceeded the file limit")
    run("useradd", "-D")
    edit(FULL, LINE)

    home, etc, usr = space / "home", space / "etc", space / "usr"
    for path in (home, etc, etc / "skel"):
        path.mkdir(mode=0o700)
    write(etc / "skel/item", b"from first tree")
    parent, second = usr / "etc", usr / "etc/skel"

    def create(name):
        run("useradd", "-m", name)
        check((home / name / "item").read_bytes() == b"from first tree", name)

    def reject(line=LINE):
        write(user, FULL + line)
        receipt = state.read_bytes()
        p = run("useradd", "-m", "-k", "/etc/skel", "deferred", code=2)
        check(not p.stdout and b"USRSKEL" in p.stderr and state.read_bytes() == receipt and
              not (home / "deferred").exists() and user.read_bytes() == FULL + line,
              "unproven secondary absence")

    create("first")
    check(not usr.exists(), "created usr")
    for line in (b"USRSKEL=\n", b"USRSKEL=/usr/etc/other\n", b" " + LINE):
        reject(line)
    usr.symlink_to("missing", target_is_directory=True)
    reject()
    edit(FULL)
    usr.unlink()
    usr.mkdir(mode=0o700)
    write(user, FULL + LINE)
    create("second")
    check(not parent.exists(), "created usr/etc")
    parent.symlink_to("missing", target_is_directory=True)
    reject()
    parent.unlink()
    parent.mkdir(mode=0o700)
    parent.chmod(0o750)
    reject()
    edit(FULL)
    parent.chmod(0o700)
    edit(FULL, LINE)
    create("third")
    check(not second.exists(), "created secondary leaf")
    second.symlink_to("missing", target_is_directory=True)
    reject()
    second.unlink()
    write(second, b"unrelated")
    reject()
    check(second.read_bytes() == b"unrelated", "secondary file changed")
    second.unlink()
    second.mkdir(mode=0o700)
    reject()
    write(user, FULL)
    before = versions()
    run("useradd", "-D", "-s", "/bin/sh")
    check(versions() == before, "existing secondary tree must inhibit completion")
    edit(FULL)
    write(second / "item", b"second tree")
    reject()
    run("useradd", "-M", "metadata")
    check(not (home / "metadata").exists() and
          (second / "item").read_bytes() == b"second tree", "metadata-only operation")
    run("acct-fsck")

    # The outer secondary tree is present. Only the inner root supplies
    # proof for the five-key edit and no selector permits home delivery.
    before = (user.read_bytes(), backup.read_bytes(), state.read_bytes())
    image = space / "image"
    inner = image / "etc"
    for path in (image, inner):
        path.mkdir(mode=0o700)
    run("acct-init", root=inner)
    for name, gid in (("base", "1000"), ("aux", "1002")):
        run("groupadd", "-g", gid, name, root=inner)
    (inner / "default").mkdir(mode=0o700)
    inner_file = inner / "default/useradd"
    write(inner_file, FULL)
    run("useradd", "-P", "/image", "-D", "-b", "/opt/accounts", "-s", "/bin/false",
        "-e", "2032-02-29", "-f", "7", "-g", "aux")
    expected = (b"# synthetic settings\nGROUP=1002\nGROUPS=\nHOME=/opt/accounts\n"
                b"INACTIVE=7\nEXPIRE=2032-02-29\nSHELL=/bin/false\nSKEL=/etc/skel\n"
                b"CREATE_MAIL_SPOOL=no\nLOG_INIT=no\n")
    check(inner_file.read_bytes() == expected + LINE and
          (inner / "default/useradd-").read_bytes() == FULL, "inner five-key edit")
    receipt = (inner / ".acct.state").read_bytes()
    run("useradd", "--prefix=/image", "-m", "-d", "/home/blocked", "blocked", code=2)
    check((inner / ".acct.state").read_bytes() == receipt and
          not (inner / "home").exists(), "prefix permitted directory delivery")
    check(before == (user.read_bytes(), backup.read_bytes(), state.read_bytes()) and
          (second / "item").read_bytes() == b"second tree", "outer workspace changed")
    print("PASS defaults 12 exact edits, no-op/sparse sources and fixed secondary tree controls")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as directory:
        exercise(args.bin.resolve(), Path(directory))
