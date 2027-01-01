"""Run the frozen synthetic arguments with a standard gshadow preview only."""
import argparse
import csv
import hashlib
import io
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
TABLES = ("passwd", "shadow", "group", "gshadow", "default/useradd")
RESULTS = HERE / "shadow_pairs.tsv"
TOOLS = {"chage", "chpasswd", "gpasswd", "pwck", "grpck", "useradd", "userdel", "usermod"}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def plans():
    # Parse literal rows only. Never source the Linux script or use a shell.
    tool = None
    items = {}

    def add(n, tag, args):
        key = (tool + "." + n, tag)
        require(tool in TOOLS and key not in items, "invalid or duplicate case")
        items[key] = (tool, args)

    for line in (HERE / "oracle_shadow.sh").read_text(encoding="ascii").splitlines():
        if line.startswith("start "):
            tool = line.split()[1]
        elif line.startswith("help_pair "):
            n = line.split()[1]
            add(n, "short", ["-h"])
            add(n, "long", ["--help"])
        elif line.startswith("one "):
            _, n, tag, *args = shlex.split(line)
            add(n, tag, args)
    return items


def ledger(p):
    with p.open(encoding="ascii") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    by_case = {(r["case_id"], r["probe"]): r for r in rows}
    require(len(by_case) == len(rows) == 119, "wrong upstream extent")
    return by_case


def data(root):
    return [(root / name).read_bytes() for name in TABLES]


def exercise(bindir, directory, tool, args, key, *, read_only=False):
    def invoke(program, *argv, stdin=b""):
        return subprocess.run([bindir / program, "--workspace", directory, *argv],
                              env={**os.environ, "LC_ALL": "C", "TZ": "UTC"}, cwd=directory,
                              input=stdin, capture_output=True, timeout=15)

    setup = [
        ("acct-init",), ("groupadd", "-g", "1002", "aux"),
        ("groupadd", "-g", "1000", "base"), ("groupadd", "-g", "1001", "team"),
        ("useradd", "-N", "-g", "base", "-u", "2101", "-s", "/bin/sh", "pine"),
        ("useradd", "-N", "-g", "base", "-G", "aux", "-u", "2100", "-s", "/bin/sh", "leaf"),
    ]
    # Give the dialogue a fixed last-change date and the same age fields as
    # the guest. Do not let today's date enter the recorded output.
    if tool == "chage":
        setup.append(("chage", "-d", "2022-01-08", "-m", "3", "-M", "45", "-W", "9", "leaf"))
    for request in setup:
        require(invoke(*request).returncode == 0, "setup failed " + request[0])
    (directory / "default").mkdir(mode=0o700)
    for name, text in [
        ("login.defs", "UID_MIN 1000\nUID_MAX 4999\nGID_MIN 1000\nGID_MAX 4999\n"
         "SYS_UID_MIN 995\nSYS_UID_MAX 999\nSYS_GID_MIN 995\nSYS_GID_MAX 999\n"
         "CREATE_HOME no\nUSERGROUPS_ENAB no\nPASS_MIN_DAYS 3\nPASS_MAX_DAYS 45\n"
         "PASS_WARN_AGE 9\n"),
        ("default/useradd", "GROUP=1000\nGROUPS=\nHOME=/home\nINACTIVE=-1\nEXPIRE=\n"
         "SHELL=/bin/sh\nSKEL=/etc/skel\nCREATE_MAIL_SPOOL=no\nLOG_INIT=no\n")]:
        path = directory / name
        path.write_text(text, encoding="ascii")
        path.chmod(0o600)
    # Damage one synthetic live file inside this disposable domain only.
    # The preview additionally has a trusted metadata record and backups.
    broken = tool in {"pwck", "grpck"} and key[1] == "invalid"
    if broken:
        with (directory / ("passwd" if tool == "pwck" else "group")).open("ab") as stream:
            stream.write(b"malformed\n")
    before = data(directory)
    if broken or read_only:
        watched = {f: (f.stat().st_ino, f.read_bytes()) for f in directory.rglob("*")
                   if f.is_file()}
    stdin = {("chage.00", "interactive"): b"\n" * 6,
             ("chpasswd.00", "malformed"): b"not-a-row\n"}.get(key, b"")
    p = invoke(tool, *args, stdin=stdin)
    require(0 <= p.returncode < 124, "abnormal termination " + str(key))
    mask = sum(1 << i for i, (a, b) in enumerate(zip(before, data(directory))) if a != b)
    require(not p.returncode or mask == 0, "rejected change reached a table " + str(key))
    if broken or read_only:
        require(p.returncode != 0, "unexpected success " + str(key))
        require(watched == {f: (f.stat().st_ino, f.read_bytes()) for f in directory.rglob("*")
                            if f.is_file()}, "unexpected change to rejected workspace " + str(key))
    return p, mask


def compare(bindir):
    for path, digest in (
        (HERE / "oracle_shadow.sh", "973fc6bb372e7f49408aece9d39def15794411b140de492f45314c10dc99ea62"),
        (HERE / "oracle_shadow_effects.tsv", "6fd47c817abf1e3436530b4ea943dc238f81db51f117f5126e6e3c211b487b3a"),
        (HERE.parent / "acct" / "pre05_shadow.tsv", "1f1980e1c63c0b40d0185589155f6b5485aac5150fc5980c64dc97ef22b251fc"),
    ):
        require(hashlib.sha256(path.read_bytes()).hexdigest() == digest, "changed reference " + path.name)
    oracle = ledger(HERE.parent / "acct" / "pre05_shadow.tsv")
    effects = ledger(HERE / "oracle_shadow_effects.tsv")
    rows = plans()
    require(oracle.keys() == effects.keys() == rows.keys(), "different identifier sets")
    yield ("case_id", "probe", "original_exit", "original_changed", "preview_exit",
           "preview_changed", "stdout_equal", "stderr_equal",
           "preview_stdout_bytes", "preview_stdout_sha256", "preview_stderr_bytes", "preview_stderr_sha256")
    for key, (tool, args) in rows.items():
        original = oracle[key]
        row = (*key, original["exit"], effects[key]["changed"])
        with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="pair-") as tmp:
            p, mask = exercise(bindir, Path(tmp), tool, args, key)
        same, streams = [], []
        for field, raw in (("stdout", p.stdout), ("stderr", p.stderr)):
            digest = hashlib.sha256(raw).hexdigest()
            streams.extend((len(raw), digest))
            same.append(int(len(raw) == int(original[field + "_bytes"]) and
                            digest == original[field + "_sha256"]))
        yield (*row, p.returncode, mask, *same, *streams)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--tsv", action="store_true")
    ns = parser.parse_args()
    b = ns.bin.resolve()
    for name in TOOLS | {"acct-init", "groupadd"}:
        require((b / name).is_file() and not (b / name).is_symlink(), "require preview " + name)
    out = io.StringIO()
    csv.writer(out, delimiter="\t", lineterminator="\n").writerows(compare(b))
    if ns.tsv:
        sys.stdout.write(out.getvalue())
    else:
        require(out.getvalue().encode("ascii") == RESULTS.read_bytes(), "comparison drift")
        print("119 shadow pairs including 6 damaged temporary account domains")
