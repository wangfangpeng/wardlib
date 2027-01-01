"""Compare physical group fragments with two isolated shadow 4.14.3 runs.

Only run the private standard+gshadow preview here. The pinned guest script is
parsed for literal arguments. Do not source it or run an upstream binary.
"""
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
SCRIPT = HERE / "oracle_split.sh"
TABLE = HERE / "split_pairs.tsv"
SCRIPT_SHA = "633d5cc7985a660b17a54a8aca5a1de60693ba3ba43fd4cc37665cbcda7bca84"
LOG_SHA = "56615f58df172bda98bd053b24315a89df157e10df64e718fdbc9accb542c3fd"
ORIGINAL_SHA = "4066e11b46834e45cf3302d41b0fdc4cff9b3cbd3d402a70147a2ad98ce19c34"
FIELDS = "exit group gshadow primary stdout_bytes stdout_sha256 stderr_bytes stderr_sha256".split()
HEADER = ["initial", "effective", "action"] + [p + f for p in ("ref_", "preview_") for f in FIELDS]
CODES = {"root": "r", "base": "b", "panel": "p", "board": "q", "trail": "t"}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def cases():
    script = SCRIPT.read_bytes()
    check(sha256(script).hexdigest() == SCRIPT_SHA, "review guest script")
    for n in range(3):
        for line in script.decode("ascii").splitlines():
            if not line.startswith("    probe "):
                continue
            _, action, tool, *args = shlex.split(line)
            check(tool in {"groupadd", "groupmod", "gpasswd", "usermod", "grpck"}, "unknown tool")
            width = n
            if action in ("metadata", "collapse"):
                if not n:
                    continue
                width = 0
            elif action == "resize":
                width = 2 if n == 1 else 1
            yield (str(n), str(width), action), (tool, *args)


def upstream(first, second, expected):
    check(not first.samefile(second), "need independent boots")
    raw = first.read_bytes()
    check(raw == second.read_bytes() and sha256(raw).hexdigest() == LOG_SHA, "guest log mismatch")
    lines = raw.decode("ascii").splitlines()
    check(lines[-3:] == ["PASS-SPLIT-ORACLE", "WARD-RC=0", "WARD-END"], "incomplete run")
    records = [x.split("\t")[1:] for x in lines if x.startswith("SPLIT\t")]
    check([tuple(r[:3]) for r in records] == list(expected), "guest inventory")
    check(all(len(r) == 11 and r[3] == ("10" if r[2] == "collapse" else "0")
              for r in records), "wrong original exit")
    return [tuple(r) for r in records]


def projection(root, table):
    items = []
    for row in (root / table).read_text(encoding="ascii").splitlines():
        name, _, key, members = row.split(":")
        check(name in CODES and ((table == "group" and key.isdecimal()) or
                                 (table == "gshadow" and not key)), "unexpected group")
        check(not members or re.fullmatch("u[1-8](,u[1-8])*", members), "unexpected membership")
        marker = members.replace("u", "").replace(",", "") or "-"
        items.append(f"{CODES[name]}{key}:{marker}")
    return ",".join(items)


def primary(root):
    gids = [row.split(":")[3] for row in (root / "passwd").read_text().splitlines()
            if row.startswith("u7:")]
    check(len(gids) == 1 and gids[0].isdecimal(), "wrong primary reference")
    return gids[0]


def preview(bindir, root, key, argv):
    initial, width, action = key

    def run(*args):
        return subprocess.run([bindir / args[0], "--workspace", root, *args[1:]],
                              input=b"", cwd=root, capture_output=True, timeout=15,
                              env={**os.environ, "LC_ALL": "C", "TZ": "UTC"})

    def setup(*args):
        check(run(*args).returncode == 0, "failed setup " + args[0])

    def limit(value):
        login = root / "login.defs"
        login.write_text("MAX_MEMBERS_PER_GROUP " + value + "\n", encoding="ascii")
        login.chmod(0o600)

    setup("acct-init")
    limit(initial)
    setup("groupadd", "-g", "2000", "base")
    for i in range(1, 8):
        setup("useradd", "-M", "-N", "-g", "base", "-u", str(2100 + i), f"u{i}")
    if action != "create":
        setup("groupadd", "-g", "2200", "-U", "u1,u2,u3,u4,u5", "panel")
        setup("usermod", "-g", "panel", "u7")
    setup("groupadd", "-g", "1800", "trail")
    start = {"0": "12345", "1": "1 2 3 4 5", "2": "12 34 5"}[initial]
    body = "".join("p2200:" + s + "," for s in start.split()) if action != "create" else ""
    paired = "p:12345," if body else ""
    check(projection(root, "group") == f"r0:-,b2000:-,{body}t1800:-" and
          projection(root, "gshadow") == f"r:-,b:-,{paired}t:-", "wrong initial group rows")
    check(primary(root) == ("2000" if action == "create" else "2200"), "wrong initial primary")
    if initial != width:
        limit(width)
    p = run(*argv)
    check(p.returncode == 0, f"{key}: unexpected exit {p.returncode}")
    for name in ("passwd", "shadow", "group", "gshadow"):
        check((root / name).read_bytes() == (root / (name + "-")).read_bytes(),
              f"{key}: divergent companion")
    group, paired = (projection(root, name) for name in ("group", "gshadow"))
    check([s[0] for s in paired.split(",")] == list(dict.fromkeys(s[0] for s in group.split(","))),
          f"{key}: wrong gshadow layout")
    for record in paired.split(","):
        letter, members = record.split(":")
        fragments = [s.split(":")[1] for s in group.split(",") if s[0] == letter]
        check("".join(fragments) == members, f"{key}: inconsistent membership")
    return (str(p.returncode), group, paired, primary(root), str(len(p.stdout)), sha256(p.stdout).hexdigest(),
            str(len(p.stderr)), sha256(p.stderr).hexdigest())


def encode(data):
    buf = io.StringIO(newline="")
    csv.writer(buf, delimiter="\t", lineterminator="\n").writerows([HEADER, *data])
    return buf.getvalue().encode("ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True, help="standard with gshadow enabled")
    parser.add_argument("--logs", type=Path, nargs=2, metavar=("FIRST", "SECOND"))
    parser.add_argument("--export", action="store_true", help="write a new comparison to stdout")
    args = parser.parse_args()
    expected = dict(cases())
    check(len(expected) == 37, "wrong case inventory")
    if args.logs:
        originals = upstream(*args.logs, expected)
    else:
        check(not args.export, "export requires the two logs")
        with TABLE.open(encoding="ascii") as src:
            reader = csv.reader(src, delimiter="\t")
            check(next(reader) == HEADER, "schema")
            originals = [tuple(line[:11]) for line in reader]
        check([r[:3] for r in originals] == list(expected), "case identity")
    raw = "".join("\t".join(row) + "\n" for row in originals).encode("ascii")
    check(sha256(raw).hexdigest() == ORIGINAL_SHA, "review upstream split rows")
    rows = []
    matched = Counter()
    for old in originals:
        key = old[:3]
        with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="split-") as space:
            current = preview(args.bin.resolve(), Path(space).resolve(), key, expected[key])
        target = list(old[3:])
        # Preserve AG-01 for groupadd/groupmod. Switching to unlimited width
        # on an actual edit also regroups the existing logical members.
        if key[2] == "create":
            target[2] = "r:-,b:-,t:-,p:12345"
        elif key[2] == "append":
            target[2] = "r:-,b:-,p:123456,t:-"
        elif key[2] == "collapse":
            target[:3] = ["0", "r0:-,b2000:-,p2200:123456,t1800:-", "r:-,b:-,p:123456,t:-"]
            target[6:] = ["0", sha256(b"").hexdigest()]
        for field, actual, wanted in zip(FIELDS, current, target):
            check(actual == wanted, f"{key}: unexpected {field}")
        rows.append(old + current)
        matched.update(k for k, a, b in zip(FIELDS, old[3:], current) if a == b)
    output = encode(rows)
    if args.export:
        sys.stdout.buffer.write(output)
    else:
        check(output == TABLE.read_bytes(), "group split comparison changed")
        print("37 split comparisons", *(f"{k}={matched[k]}" for k in FIELDS))


if __name__ == "__main__":
    main()
