"""Compare two cold boots of oracle_shadow.sh with the frozen observation tables."""
import argparse
import csv
from hashlib import sha256
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
SCHEMA = ("case_id probe tool upstream build actor binary_sha256 exit stdout_bytes "
          "stdout_sha256 stderr_bytes stderr_sha256").split()


def check(cond, problem):
    if not cond:
        raise ValueError(problem)


def read(path):
    lines = path.read_text(encoding="ascii").splitlines()
    check(lines.count("WARD-BEGIN") == 1 and lines.count("WARD-END") == 1 and
          lines[-3:] == ["PASS SHADOW-PRE05", "WARD-RC=0", "WARD-END"], "incomplete boot")
    expected = {}
    with (HERE.parent / "acct/pre05_commands.tsv").open(encoding="utf-8") as source:
        for case in csv.DictReader(source, delimiter="\t"):
            if case["upstream"] == "shadow-4.14.3" and (case["build"] == "pending" or
                    "pre05_shadow.tsv#" in case["positive"] + case["negative"]):
                expected[case["case_id"]] = case["tool"]
    check(len(expected) == 59, "unexpected baseline")
    obs, effects, binaries = {}, {}, {}
    for text in lines:
        if not text.startswith(("OBS\t", "EFFECT\t")):
            continue
        kind, *cells = text.split("\t")
        key = tuple(cells[:2])
        if kind == "OBS":
            check(len(cells) == len(SCHEMA) and key not in obs, "duplicate or malformed row")
            name, probe, tool, baseline, build, actor, binary, code, out, oh, err, eh = cells
            check(expected.get(name) == tool and re.fullmatch("[a-z]+", probe), "unexpected key")
            check(baseline == "shadow-4.14.3" and actor == "guest-uid0" and
                  build == "A3-arm64-noPAM-shadowgrp-noSELinux-noNLS-subid-on", "wrong context")
            check(binaries.setdefault(tool, binary) == binary and
                  all(re.fullmatch("[a-f0-9]{64}", d) for d in (binary, oh, eh)), "bad digest")
            check(all(re.fullmatch("0|[1-9][0-9]*", v) for v in (code, out, err)) and
                  int(code) < 124, "abnormal exit or length")
            for n, h in ((out, oh), (err, eh)):
                check((n == "0") == (h == sha256(b"").hexdigest()), "inconsistent stream")
            obs[key] = cells
        else:
            check(len(cells) == 3 and key in obs and key not in effects and
                  cells[2] in {str(i) for i in range(32)}, "bad effect")
            effects[key] = cells
    check(len(obs) == 119 and len(binaries) == 8 and obs.keys() == effects.keys() and
          all(sum(k[0] == name for k in obs) == (3 if name == "chage.01" else 2)
              for name in expected), "incomplete observations")
    return obs, effects


def encode(head, data):
    return "".join("\t".join(row) + "\n" for row in [head, *data.values()]).encode("ascii")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("first", type=Path)
    cli.add_argument("second", type=Path)
    cli.add_argument("--export", type=Path, help="write two new files under an existing directory")
    args = cli.parse_args()
    check(not args.first.samefile(args.second), "need two distinct logs")
    a, b = read(args.first), read(args.second)
    check(a == b, "cold boots disagree")
    for p, blob in [(HERE.parent / "acct/pre05_shadow.tsv", encode(SCHEMA, a[0])),
                    (HERE / "oracle_shadow_effects.tsv", encode(["case_id", "probe", "changed"], a[1]))]:
        if args.export:
            with (args.export / p.name).open("xb") as output:
                output.write(blob)
        else:
            check(p.read_bytes() == blob, "mismatch in " + p.name)
    print("shadow 4.14.3: 59 IDs, 119 probes and paired effects, two consistent cold boots")
