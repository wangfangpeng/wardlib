"""Replay the 66 frozen shadow 4.14.3 display cases through a private preview."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
import io
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "acct" / "age_observations.tsv"
REFERENCE = "1c255b2c6c9149cad80717e6768297848dac8467cf96cfc267f9d4f3610a985a"
TABLE = HERE / "age_pairs.tsv"
FORMS = {("-l",), ("-l", "-i"), ("-il",), ("-li",), ("-i", "-l"), ("--list", "--iso8601")}
EMPTY_DEFAULTS = {"a01n", "a01i", "a04n", "a04i", "a08n", "a08i"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def observations():
    raw = SOURCE.read_bytes()
    require(sha256(raw).hexdigest() == REFERENCE, "review original age observations")
    rows = list(csv.DictReader(io.StringIO(raw.decode("ascii")), delimiter="\t", strict=True))
    require(len({r["sample"] for r in rows}) == len(rows) == 66, "age case inventory")
    require({r["sample"] for r in rows if r["tz"] != "UTC"} == {"x03", "x04"}, "UTC split")
    return rows


def snapshot(root):
    result = {}
    for path in root.rglob("*"):
        st = path.lstat()
        require(stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode), "unexpected object")
        digest = sha256(path.read_bytes()).digest() if stat.S_ISREG(st.st_mode) else None
        result[path.relative_to(root)] = st.st_ino, st.st_mode, st.st_nlink, st.st_mtime_ns, digest
    return result


def fields(root, name):
    records = [line.split(b":") for line in (root / name).read_bytes().splitlines()
               if line.startswith(b"sample:")]
    require(len(records) == 1, "missing or duplicate synthetic account")
    return records[0]


def invoke(bindir, root, tool, *args, zone="UTC"):
    return subprocess.run([bindir / tool, "--workspace", root, *args], cwd=root,
                          env={**os.environ, "LC_ALL": "C", "TZ": zone}, input=b"",
                          capture_output=True, timeout=15)


def setup(bindir, root, tool, *args):
    p = invoke(bindir, root, tool, *args)
    require(not p.returncode and not p.stderr, "fixture setup failed " + tool)


def exercise(bindir, root, row):
    sample, zone = row["sample"], row["tz"]
    command, *flags, target = shlex.split(row["command"])
    require(command == "./tools/chage" and target == "sample" and tuple(flags) in FORMS and
            zone in {"UTC", "EST5"}, "unrecognized query " + sample)
    case = "chage.06" if flags == ["-l"] else "chage.04"
    values = row["shadow_3_8"].split(":")
    require(len(values) == 6 and all(not s or s.isdecimal() for s in values), "invalid fields")
    # Ordinary defaults set the minimum and warning. A synthetic system account
    # starts with both unset, without bypassing the CLI's -m/-W validation.
    system = sample in EMPTY_DEFAULTS
    require(system == (not values[1] and not values[3]), "age defaults changed")
    uid = "997" if system else "1001"
    setup(bindir, root, "acct-init")
    setup(bindir, root, "useradd", "-M", "-U", *(["-r"] if system else []), "-u", uid, target)
    require(fields(root, "passwd")[2] == uid.encode("ascii"), "fixture UID")
    args = []
    for flag, value in zip("dmMWIE", values):
        if value or flag not in "mW":
            args.extend(("-" + flag, value or "-1"))
    if any(values):
        setup(bindir, root, "chage", *args, target)
    require(fields(root, "shadow")[2:8] == [x.encode("ascii") for x in values],
            "six persisted fields do not match " + sample)

    before = snapshot(root)
    p = invoke(bindir, root, "chage", *flags, target, zone=zone)
    require(snapshot(root) == before, "read changed workspace " + sample)
    actual = (str(p.returncode), str(len(p.stdout)), sha256(p.stdout).hexdigest(), str(len(p.stderr)))
    require(not p.returncode and not p.stderr and
            actual == tuple(row[f] for f in ("exit", "stdout_bytes", "stdout_sha256", "stderr_bytes")),
            "original display mismatch " + sample)
    if zone != "UTC":
        utc = invoke(bindir, root, "chage", *flags, target)
        require(not utc.returncode and not utc.stderr and utc.stdout == p.stdout and snapshot(root) == before,
                "expected UTC day semantics " + sample)
    return sample, case, zone, uid, *actual


def controls(bindir, root):
    setup(bindir, root, "acct-init")
    setup(bindir, root, "useradd", "-M", "-U", "-u", "1001", "sample")
    before = snapshot(root)
    for args in ("-m -1", "-W -1", "-d 2023-02-29", "-l -i -i", "-ili", "-i", "-l -d 12"):
        p = invoke(bindir, root, "chage", *args.split(), "sample")
        require(p.returncode == 2 and p.stderr and not p.stdout and snapshot(root) == before,
                "strict preview control " + args)


def replay(bindir):
    for name in ("acct-init", "useradd", "chage"):
        path = bindir / name
        require(path.is_file() and not path.is_symlink(), "require private preview " + name)
    output = io.StringIO()
    writer = csv.writer(output, delimiter="\t", lineterminator="\n")
    writer.writerow(("sample case_id tz fixture_uid preview_exit preview_stdout_bytes "
                     "preview_stdout_sha256 preview_stderr_bytes").split())
    counts = Counter()
    for row in observations():
        with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="age-pair-") as directory:
            result = exercise(bindir, Path(directory).resolve(), row)
        counts.update(result[1:4])
        writer.writerow(result)
    require(counts == {"chage.04": 35, "chage.06": 31, "UTC": 64, "EST5": 2,
                       "1001": 60, "997": 6}, "wrong age coverage")
    with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="age-controls-") as directory:
        controls(bindir, Path(directory).resolve())
    return output.getvalue().encode("ascii")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--tsv", action="store_true")
    options = parser.parse_args()
    data = replay(options.bin.resolve())
    if options.tsv:
        sys.stdout.buffer.write(data)
    else:
        require(data == TABLE.read_bytes(), "age comparison changed")
        print("66 read-only age queries matched: UTC=64 EST5=2; 2 UTC checks and 7 preview rejections")
