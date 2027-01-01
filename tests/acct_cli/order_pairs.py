"""Compare the standard gshadow preview with isolated shadow 4.14.3 row ordering."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
import io
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "oracle_order.sh"
TABLE = HERE / "order_pairs.tsv"
SCRIPT_SHA = "8353e304380a0ba949707cac7b1d7baecd227380c43962e025e2fdaf63695f8f"
LOG_SHA = "ac2b3102e7cb642a3ca279e29a2ee9c9576cdfbfb0145fa162157b5787911e1c"
ORIGINAL_SHA = "41eaec8e0f27a3f5ed2d064f9f1929580e9eaebda4f4aa0bbd1ddbd26253966c"
NAMES = {"root": "r", "base": "b", "panel": "p", "board": "q", "trail": "t"}
FIELDS = ("exit group gshadow passwd_order shadow_order primary "
          "stdout_bytes stdout_sha256 stderr_bytes stderr_sha256").split()
HEADER = ["width", "action"] + [p + f for p in ("ref_", "preview_") for f in FIELDS]


def check(value, message):
    if not value:
        raise ValueError(message)


def plans():
    # Never execute the original script or run unreviewed file contents.
    body = SCRIPT.read_bytes()
    check(sha256(body).hexdigest() == SCRIPT_SHA, "guest script changed")
    calls = {}
    for line in body.decode("ascii").splitlines():
        if line.startswith("    probe "):
            _, action, tool, *args = shlex.split(line)
            check(action not in calls and tool in {"groupmod", "gpasswd", "usermod"}, "invalid case")
            calls[action] = (tool, *args)
    check(len(calls) == 13, "operation count")
    return {(n, name): args for n in "012" for name, args in calls.items()}


def upstream(logs, keys):
    if logs:
        first, second = logs
        raw = first.read_bytes()
        check(not first.samefile(second) and raw == second.read_bytes() and
              sha256(raw).hexdigest() == LOG_SHA, "cold boots disagree or unreviewed")
        lines = raw.decode("ascii").splitlines()
        check(lines[-3:] == ["PASS-ORDER-ORACLE", "WARD-RC=0", "WARD-END"], "incomplete run")
        rows = [line.split("\t")[1:] for line in lines if line.startswith("ORDER\t")]
    else:
        with TABLE.open(encoding="ascii") as f:
            reader = csv.reader(f, delimiter="\t")
            check(next(reader) == HEADER, "schema")
            rows = [line[:12] for line in reader]
    check([tuple(row[:2]) for row in rows] == list(keys), "wrong keys")
    frozen = "".join("\t".join(row) + "\n" for row in rows).encode("ascii")
    check(sha256(frozen).hexdigest() == ORIGINAL_SHA, "wrong original records")
    return rows


def identifiers(names):
    if not names:
        return "-"
    check(re.fullmatch("u[1-8](,u[1-8])*", names), "unexpected label")
    return names.replace("u", "").replace(",", "")


def project(root):
    def rows(table):
        for line in (root / table).read_text(encoding="ascii").splitlines():
            yield line.split(":")

    def order(table):
        labels = [r[0] for r in rows(table)]
        check(labels[0] == "root" and len(set(labels)) == len(labels) == 8, "account order")
        return "r" + identifiers(",".join(labels[1:]))

    group = []
    protected = []
    members = {}
    for label, _, gid, names in rows("group"):
        check(label in NAMES and gid.isdecimal(), "wrong group")
        tags = identifiers(names)
        group.append(NAMES[label] + gid + ":" + tags)
        members[label] = members.get(label, "") + tags
    for label, _, admins, names in rows("gshadow"):
        tags = identifiers(names)
        check(members.pop(label, None) == tags, "unsynchronized membership")
        protected.append(NAMES[label] + ":" + identifiers(admins) + ":" + tags)
    primary = [r[3] for r in rows("passwd") if r[0] == "u7"]
    check(not members and len(primary) == 1 and primary[0].isdecimal(), "unpaired tables")
    return [",".join(group), ",".join(protected), order("passwd"), order("shadow"), primary[0]]


def preview(bindir, root, key, argv):
    def invoke(tool, *args):
        result = subprocess.run([bindir / tool, "--workspace", root, *args],
                                cwd=root, input=b"", capture_output=True, timeout=15,
                                env={**os.environ, "LC_ALL": "C", "TZ": "UTC"})
        check(not result.returncode, f"{key} {tool} exit {result.returncode}")
        return result

    width, action = key
    invoke("acct-init")
    login = root / "login.defs"
    login.write_text(f"MAX_MEMBERS_PER_GROUP {width}\n", encoding="ascii")
    login.chmod(0o600)
    invoke("groupadd", "-g", "2000", "base")
    for i in range(1, 8):
        invoke("useradd", "-M", "-N", "-g", "base", "-u", str(2100 + i), f"u{i}")
    invoke("groupadd", "-g", "2200", "-U", "u1,u2,u3,u4,u5", "panel")
    invoke("usermod", "-g", "panel", "u7")
    invoke("gpasswd", "-A", "u6,u4,u2", "panel")
    invoke("groupadd", "-g", "1800", "trail")
    parts = {"0": ["12345"], "1": list("12345"), "2": ["12", "34", "5"]}[width]
    body = "".join(f"p2200:{s}," for s in parts)
    before = [f"r0:-,b2000:-,{body}t1800:-", "r:-:-,b:-:-,p:642:12345,t:-:-",
              "r1234567", "r1234567", "2200"]
    check(project(root) == before, "unexpected initial state")
    result = invoke(*argv)
    current = project(root)
    if action in {"member-same", "group-same"}:
        check(before == current, "same name moved a row or reference")
    for t in ("passwd", "shadow", "group", "gshadow"):
        check((root / t).read_bytes() == (root / (t + "-")).read_bytes(),
              f"{key} unexpected backup")
    streams = []
    for stream in (result.stdout, result.stderr):
        streams.extend((str(len(stream)), sha256(stream).hexdigest()))
    return [str(result.returncode), *current, *streams]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--logs", type=Path, nargs=2, metavar=("FIRST", "SECOND"))
    parser.add_argument("--export", action="store_true")
    args = parser.parse_args()
    check(not args.export or args.logs, "two original logs required for export")
    cases = plans()
    source = upstream(args.logs, cases)
    out = io.StringIO(newline="")
    writer = csv.writer(out, delimiter="\t", lineterminator="\n")
    writer.writerow(HEADER)
    matches = Counter()
    for row in source:
        key = tuple(row[:2])
        with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="order-") as space:
            result = preview(args.bin.resolve(), Path(space).resolve(), key, cases[key])
        target = row[2:]
        if key[1] in {"group-append", "group-all"}:
            # AG-01 keeps the appended member in the companion as well.
            check(target[2].endswith("q:642:12345"), "unexpected reference companion")
            target[2] += "6"
        for field, actual, expected in zip(FIELDS, result, target):
            check(actual == expected, f"{key}: unexpected {field}")
        writer.writerow([*row, *result])
        matches.update(f for f, x, y in zip(FIELDS, row[2:], result) if x == y)
    encoded = out.getvalue().encode("ascii")
    if args.export:
        sys.stdout.buffer.write(encoded)
    else:
        check(encoded == TABLE.read_bytes(), "ordering changed")
        print("39 order comparisons", *(f"{k}={matches[k]}" for k in FIELDS))


if __name__ == "__main__":
    main()
