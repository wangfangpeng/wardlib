"""Replay only the 14 one-sided-case supplements against disposable previews."""
import argparse
import csv
from hashlib import sha256
import io
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

from shadow_pairs import HERE, exercise, require

REFERENCE = HERE.parent / "acct/pre05_branches.tsv"
EFFECTS = HERE / "oracle_branch_effects.tsv"
CASES = HERE / "oracle_branches.sh"
RECIPE = "553653710df5e0da7d5fd66586cf03ce77c62f842f6419e5f2c9ee9e426e789a"
LOG = "49705ee509cdf8d2a946915649794784f592e97d46956739c06d2b370b09d5f1"


def recipe():
    # Same VM runner and fixture as the 119 existing samples. Check the fresh
    # guest before touching the synthetic tables. Never execute this on HOST.
    src = (HERE / "oracle_shadow.sh").read_bytes().split(b"start chage\n", 1)[0]
    src = src.replace(b"[[ -f /WARDLIB-VIRTUAL-MACHINE",
                      b"[[ ! -e /etc/passwd && ! -e /etc/shadow && ! -e /etc/group && ! -e /etc/gshadow &&\n"
                      b"   -f /WARDLIB-VIRTUAL-MACHINE")
    src = src.replace(b"    /bin/busybox umount /home", b"""    printf 'FIRST\\t%s\\t%s\\t' "$id" "$label"
    head -n 1 stderr
    printf '\\n'
    /bin/busybox umount /home""")
    raw = src + CASES.read_bytes()
    require(sha256(raw).hexdigest() == RECIPE, "review guest recipe")
    return raw


def inputs():
    recipe()
    plans = {}
    for line in CASES.read_text(encoding="ascii").splitlines():
        if line.startswith("start "):
            tool = line.split()[1]
        if line.startswith("one "):
            _, index, probe, *argv = shlex.split(line)
            plans[tool + "." + index, probe] = (tool, argv)
    require(len(plans) == 14 and len({k for k, _ in plans}) == 8, "wrong case count")
    for file, digest in [(REFERENCE, "fde70ae8ff453a1f1b5dfd7240dcb1e7fc649608ac2e5db272eb6200d8cb569d"),
                         (EFFECTS, "cfc21c42b5f6150ed11ab1efa7ea58628fd17d874a940740b25f5a7eeac9df7a")]:
        require(sha256(file.read_bytes()).hexdigest() == digest, "review " + file.name)
    def load(file):
        with file.open(encoding="ascii") as f:
            return {(r["case_id"], r["probe"]): r for r in csv.DictReader(f, delimiter="\t")}
    ref, effects = load(REFERENCE), load(EFFECTS)
    require(ref.keys() == effects.keys() == plans.keys(), "inconsistent paired inputs")
    for key, (tool, args) in plans.items():
        require(ref[key]["tool"] == tool and effects[key]["changed"] == "0", "wrong fixture")
        yield key, tool, args, ref[key]


def check_logs(a, b):
    data = a.read_bytes()
    require(not a.samefile(b) and data == b.read_bytes() and sha256(data).hexdigest() == LOG,
            "require two matching original captures")
    lines = data.decode("ascii").splitlines()
    require(lines[-3:] == ["PASS SHADOW-BRANCHES", "WARD-RC=0", "WARD-END"], "incomplete run")
    for prefix, file in (("OBS\t", REFERENCE), ("EFFECT\t", EFFECTS)):
        require([s[len(prefix):] for s in lines if s.startswith(prefix)] ==
                file.read_text(encoding="ascii").splitlines()[1:], "observation mismatch")


def compare(bindir):
    yield ("case_id", "probe", "exit", "changed", "stdout_equal", "stderr_equal",
           "preview_stderr_bytes", "preview_stderr_sha256")
    usage = subprocess.run([bindir / "useradd", "--help"], input=b"", capture_output=True,
                           timeout=10, check=True).stdout
    require(b"--workspace" in usage, "preview usage")
    for key, tool, argv, ref in inputs():
        with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="reject-") as d:
            p, mask = exercise(bindir, Path(d), tool, argv, key, read_only=True)
        require(str(p.returncode) == ref["exit"] and not mask, "status or writes " + str(key))
        same = []
        for field, raw in (("stdout", p.stdout), ("stderr", p.stderr)):
            same.append(int([str(len(raw)), sha256(raw).hexdigest()] ==
                            [ref[field + "_bytes"], ref[field + "_sha256"]]))
        if key[0] == "useradd.04":
            require(p.stderr == b"useradd: invalid home directory\n", "unredacted field")
        elif key[0] == "useradd.16":
            require(p.stderr == b"useradd: options -m and -M conflict\n" + usage, "usage drift")
        require(same == [1, int(key[0] not in ("useradd.04", "useradd.16"))], "stream drift " + str(key))
        yield (*key, p.returncode, mask, *same, len(p.stderr), sha256(p.stderr).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--emit", action="store_true", help="print guest fixture without executing it")
    mode.add_argument("--bin", type=Path)
    parser.add_argument("--logs", nargs=2, type=Path)
    parser.add_argument("--tsv", action="store_true")
    args = parser.parse_args()
    if args.logs:
        check_logs(*args.logs)
    if args.emit:
        sys.stdout.buffer.write(recipe())
    else:
        output = io.StringIO()
        csv.writer(output, delimiter="\t", lineterminator="\n").writerows(compare(args.bin.resolve()))
        if args.tsv:
            sys.stdout.write(output.getvalue())
        else:
            require(output.getvalue().encode("ascii") == (HERE / "branch_pairs.tsv").read_bytes(),
                    "replay drift")
            print("8 IDs, 14 negative probes: 14 same exits, 0 writes, 10 same full diagnostics")
