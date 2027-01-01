"""Replay the ordinary workspace CLI against the older PRE-05 group evidence."""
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
SOURCE = HERE.parent / "acct"
sys.path.insert(0, str(SOURCE))
from pre05 import select  # Same one-specification-per-observation rule.

TABLE = HERE / "group_pairs.tsv"
SERIES = "edits keys lists combined help ranges sysgid numeric rename paths".split()
FILES = (["group_vectors.inc"] + [f"group_{s}.tsv" for s in SERIES] +
         ["group_streams.tsv", "option_observations.tsv", "dir_fields.tsv"])
REFERENCE = "f9c4bcda02bc13785e418cbb4a1016663f632478444f0344aaf0882d1a9ceff4"
TOOLS = ("groupadd", "groupmod", "groupdel")
PEOPLE = ("alice", "bob", "cara", "dan")
FILES_MASK = {"passwd": "P", "shadow": "H", "group": "G", "gshadow": "S"}
HEADER = ("sample case_id route exit preview_exit stdout preview_stdout stderr preview_stderr "
          "primary group gshadow tables preview_tables backups preview_backups preview_projection_sha256").split()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def rows(name):
    with (SOURCE / name).open(encoding="ascii", newline="") as stream:
        return list(csv.DictReader(stream, delimiter="\t", strict=True))


def inventory():
    digest = sha256(b"".join(sha256((SOURCE / f).read_bytes()).digest() for f in FILES))
    require(digest.hexdigest() == REFERENCE, "review change to frozen group observations")
    streams = {r["sample"]: r for r in rows("group_streams.tsv")}
    fields = {(r["case_id"], r["probe"]): r for r in rows("dir_fields.tsv")}
    items = []
    # Parse GROUP as data. The fourth column is the old model expectation.
    source = (SOURCE / "group_vectors.inc").read_text(encoding="ascii")
    for body in re.findall(r"^GROUP\(([^)]+)\)", source, re.MULTILINE):
        c, = csv.reader([body.replace("\n", " ")], skipinitialspace=True, strict=True)
        items.append(("vectors", dict(sample=c[0], preset=c[1], exit=c[2], vector=c[4:12],
                                      command=shlex.join(c[12:]))))
    for series in SERIES:
        items.extend((series, r) for r in rows(f"group_{series}.tsv"))
    for row in rows("option_observations.tsv"):
        if row["case_id"].split(".")[0] in TOOLS:
            row["sample"] = row["case_id"] + "/" + row["probe"]
            row["fields"] = fields.get((row["case_id"], row["probe"]))
            items.append(("options", row))

    require(len({r["sample"] for _, r in items}) == len(items) == 411, "group inventory")
    for series, row in items:
        sample = row["sample"]
        if series in ("paths", "vectors"):
            old = streams.pop(sample)
            require(all(row.get(k, v) == v for k, v in old.items()), sample)
            row.update(old)
        row["case_id"] = select("group_" + series, row)
        args = ["" if s == "<empty>" else s for s in shlex.split(row["command"])]
        args[0] = args[0].removeprefix("./tools/")
        require(args[0] in TOOLS and row["case_id"].startswith(args[0] + "."), sample)
        yield series, row, args
    require(not streams, "unused stream samples")


def route(series, row):
    if row.get("preset") in ("SINGLE", "REVERSE"):
        return row["preset"].lower()
    if series in ("numeric", "rename") and row["preset"] != "none":
        return "legacy-id"
    if row["case_id"] in ("groupadd.06", "groupmod.06"):
        return "provider"
    if row["case_id"] in ("groupadd.08", "groupmod.07", "groupdel.03"):
        return "root"
    if row["case_id"] in ("groupadd.09", "groupmod.08", "groupdel.04"):
        return "prefix"
    return "ordinary"


def run(bindir, root, *args):
    return subprocess.run([bindir / args[0], "--workspace", root, *args[1:]], cwd=root,
                          env={**os.environ, "LC_ALL": "C", "TZ": "UTC"},
                          capture_output=True, input=b"", timeout=12)


def prepare(bindir, root, *args):
    p = run(bindir, root, *args)
    require(not p.returncode and not p.stdout and not p.stderr, "fixture " + args[0])


def seed(bindir, root, row):
    def stage(*args):
        prepare(bindir, root, *args)

    stage("acct-init")
    stage("groupadd", "-g", "1000", "base")
    for uid, user in enumerate(PEOPLE, 1001):
        stage("useradd", "-M", "-u", str(uid), "-g", "base", user)
    preset = row.get("preset")
    members = "" if preset == "EMPTY" else "alice"
    stage("groupadd", "-U", members, "-g", "1002", "aux")
    stage("gpasswd", "-A", "dan", "aux")
    extras = []
    if preset in ("edge", "full"):
        extras.append(("edge", 1005))
    if preset in ("system", "sysfull"):
        extras.append(("sysgrp", 998))
    for i in range(5):
        if int(row.get("occupied_mask", "0")) & (1 << i):
            extras.append((f"sys{995 + i}", 995 + i))
    for name, gid in extras:
        stage("groupadd", *(("-r",) if gid < 1000 else ()), "-g", str(gid), name)
    group = f"root:x:0:\nbase:x:1000:\naux:x:1002:{members}\n"
    companion = f"root:!::\nbase:!::\naux:!:dan:{members}\n"
    for name, gid in extras:
        group += f"{name}:x:{gid}:\n"
        companion += f"{name}:!::\n"
    for file, data in (("group", group), ("gshadow", companion)):
        initial = (root / file).read_bytes()
        require(initial == data.encode("ascii"), "fixture " + file)
        previous = row.get(file + "_backup_sha256", "-")
        require(previous in ("-", sha256(initial).hexdigest()), row["sample"] + " initial " + file)
    limits = {"gid_min": "1002" if preset == "FULL" else "1000",
              "gid_max": "1002" if preset in ("NARROW", "FULL") else "1010",
              "sys_gid_min": "995", "sys_gid_max": "999"}
    values = "".join(f"{k.upper()} {row.get(k, v)}\n" for k, v in limits.items() if row.get(k) != "-")
    config = root / "login.defs"
    config.write_bytes(values.encode("ascii"))
    config.chmod(0o600)


def snapshot(root):
    return {p.name: (p.stat().st_ino, p.stat().st_mode, p.stat().st_mtime_ns, p.read_bytes())
            for p in root.iterdir() if p.is_file()}


def seed_prefix(bindir, outer, args):
    prepare(bindir, outer, "acct-init")
    prepare(bindir, outer, "useradd", "-M", "-U", "-u", "1001", "outer")
    path = args[1].split("=", 1)[1] if args[1].startswith("--prefix=") else args[2]
    require(path in ("/work/view", "/work/absent", "view"), "prefix shape")
    if path != "view":
        args = [v.replace(path, "/image") for v in args]
    if path == "/work/absent":
        return None, args
    inner = outer / "image" / "etc"
    inner.parent.mkdir(mode=0o700)
    inner.mkdir(mode=0o700)
    prepare(bindir, inner, "acct-init")
    prepare(bindir, inner, "groupadd", "-g", "2000", "base")
    prepare(bindir, inner, "useradd", "-M", "-g", "base", "-u", "2000", "inner")
    prepare(bindir, inner, "groupadd", "-g", "2002", "aux")
    return inner, args


def primary(state):
    return [line.split(":")[3] for line in state["passwd"][-1].decode("ascii").splitlines()[1:]]


def compare(series, row, before, after):
    """Project only fields captured by that particular upstream observation."""
    def lines(name):
        return after[name][-1].decode("ascii").splitlines()[1:]

    def same(ok):
        return "yes" if ok else "no"

    group, companion = lines("group"), lines("gshadow")
    gids = primary(after)
    if series in ("edits", "keys"):
        return (same(",".join(gids) == row["primary_gids"]),
                same(";".join(group) == row["group_rows"]),
                same(";".join(companion) == row["gshadow_rows"]))
    if series == "combined":
        ordered = ["root"] + [r.split(":", 1)[0] for r in group]
        return (same(",".join(gids) == row["primary_gids"]),
                same(set(group) == {row["base_group"], row["aux_group"]} and
                     ",".join(ordered) == row["group_order"]),
                same(set(companion) == {row["base_gshadow"], row["aux_gshadow"]}))
    if series == "vectors":
        base, aux, extra, members, shadow, added, other, _ = row["vector"]
        expected, paired = {}, {}

        def names(code):
            return ",".join(PEOPLE[ord(x) - ord("a")] for x in code)

        for name, gid, m, s in (("base", base, "", ""), ("aux", aux, members, shadow),
                                ("extra", extra, added, other)):
            if gid != "0":
                expected[name] = gid, names(m)
                paired[name] = names(s)
        a = {n: (g, m) for n, _, g, m in (line.split(":") for line in group)}
        b = {n: m for n, _, _, m in (line.split(":") for line in companion)}
        return (same(gids == [base if base != "0" else "1000"] * 4),
                same(a == expected), same(b == paired))
    if series == "lists":
        def target(rows):
            return next((r for r in rows if r.startswith(row["target"] + ":")), "-")
        return ("-", same(target(group) == row["group_after_row"]),
                same(target(companion) == row["gshadow_after_row"]))
    if series in ("ranges", "sysgid"):
        def check(key):
            initial = before[key][-1]
            if row[key + "_added"] != "-":
                initial += (row[key + "_added"] + "\n").encode("ascii")
            return same(after[key][-1] == initial)
        return "-", check("group"), check("gshadow")
    if series in ("numeric", "rename"):
        skip = 2 if series == "numeric" else 1
        return ("-", same((";".join(group[skip:]) or "-") == row["group_after_rows"]),
                same((";".join(companion[skip:]) or "-") == row["gshadow_after_rows"]))
    if series == "paths":
        return "-", same(group[-1] == row["target_last_group"]), "-"
    if series == "options" and row["fields"]:
        g = ",".join(n + "/gid-" + k for n, _, k, _ in (line.split(":") for line in group[1:]))
        s = ",".join(n + "/blocked" for n, flag, _, _ in (line.split(":") for line in companion[1:])
                     if flag == "!")
        return (same(gids == ["2000"]), same((g or "-") == row["fields"]["group"]),
                same((s or "-") == row["fields"]["gshadow"]))
    return "-", "-", "-"


def mask(names):
    names = set(names)
    return "".join(bit for name, bit in FILES_MASK.items() if name in names) or "-"


def effects(row, is_prefix):
    if "vector" in row:
        return "?", row["vector"][-1].replace("L", "") or "-"
    changed = row.get("changed_files") or row.get("target_changes") or row["target" if is_prefix else "outer"]
    files = set(changed.split(","))
    return mask(files), mask(n for n in FILES_MASK if n + "-" in files)


def stream(row, name):
    size = row[name + "_bytes"]
    digest = row.get(name + "_sha256", "-")
    return "0" if size == "0" else size + ":" + (digest if digest != "-" else "?")


def inspect(data):
    return str(len(data)) + ":" + sha256(data).hexdigest() if data else "0"


def members(state, name):
    result = {}
    for row in state[name][-1].decode("ascii").splitlines():
        key, _, _, names = row.split(":")
        values = names.split(",") if names else []
        require(key not in result and len(values) == len(set(values)), "duplicate group or member")
        result[key] = set(values)
    return result


def exercise(bindir, directory, series, row, args, mode):
    label = row["sample"]
    if mode == "prefix":
        root, args = seed_prefix(bindir, directory, args)
        outer = snapshot(directory)
    else:
        root = directory
        seed(bindir, root, row)
    before = snapshot(root) if root else {}
    require(not root or primary(before) == (["2000"] if mode == "prefix" else ["1000"] * 4), label)
    p = run(bindir, directory, *args)
    require(p.returncode in (0, 2, 3, 4, 6, 8, 9, 10), "unexpected exit " + label)
    if mode == "prefix":
        require(outer == snapshot(directory), "outer changed " + label)
    if not root:
        require(p.returncode and not (directory / "image").exists(), label)
        return p, ("-", "-", "-"), "-", "-", "-"
    after = snapshot(root)
    require(set(before) == set(after) and before["shadow"][-1] == after["shadow"][-1], label)
    require(not p.returncode or (p.stderr and not p.stdout), "refusal streams " + label)
    require(members(after, "group") == members(after, "gshadow"), "AG-01 " + label)
    require(row["exit"] == "0" or p.returncode, "unexpectedly accepted " + label)
    if p.returncode or series == "help" or p.stdout:
        require(before == after, "read or refusal changed data " + label)
    delta = mask(n for n in FILES_MASK if before[n][-1] != after[n][-1])
    backups = mask(n for n in FILES_MASK if before[n + "-"] != after[n + "-"])
    if delta != "-":
        require(backups == "PHGS" and all(after[n][-1] == after[n + "-"][-1] for n in FILES_MASK),
                "backup " + label)
    projection = (",".join(primary(after)).encode("ascii") + b"\n" +
                  after["group"][-1] + after["gshadow"][-1])
    return p, compare(series, row, before, after), delta, backups, sha256(projection).hexdigest()


def replay(bindir):
    for name in (*TOOLS, "acct-init", "useradd", "gpasswd"):
        path = bindir / name
        require(path.is_file() and not path.is_symlink(), "require private preview " + name)
    output = io.StringIO()
    writer = csv.writer(output, delimiter="\t", lineterminator="\n")
    writer.writerow(HEADER)
    routes = Counter()
    for series, row, args in inventory():
        mode = route(series, row)
        routes[mode] += 1
        start = [row["sample"], row["case_id"], mode, row["exit"]]
        if mode not in ("prefix", "ordinary"):
            writer.writerow(start + ["-"] * (len(HEADER) - len(start)))
            continue
        with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="group-pair-") as directory:
            p, fields, delta, backups, digest = exercise(bindir, Path(directory).resolve(), series, row, args, mode)
        old_tables, old_backups = effects(row, mode == "prefix")
        writer.writerow([*start, p.returncode, stream(row, "stdout"), inspect(p.stdout),
                         stream(row, "stderr"), inspect(p.stderr), *fields,
                         old_tables, delta, old_backups, backups, digest])
    require(routes == {"ordinary": 341, "prefix": 16, "single": 4, "reverse": 1, "legacy-id": 29,
                       "root": 16, "provider": 4}, f"coverage changed {routes}")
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
        require(data == TABLE.read_bytes(), "group comparison changed")
        print("357 group CLI replays, 54 explicitly excluded from 411 original observations")
