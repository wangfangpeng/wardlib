"""PRE-05 login.defs evidence for synthetic HOST inputs, never device signoff."""

import argparse
import csv
from collections import Counter
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
import catalog

TABLE = Path(__file__).with_suffix(".tsv")
FIELDS = "key condition source_fragment manual_refs standard_refs core_refs host reason upstream device".split()
READ = set(catalog.CORE) | {"SYS_GID_MIN", "SYS_GID_MAX", "HOME_MODE", "MAX_MEMBERS_PER_GROUP"}
CORE = set(catalog.SCOPE["P0-2"].split())
STANDARD = CORE | {"gpasswd", "pwck", "grpck"}


def reason(key, condition, refs):
    if key in READ:
        return "host-value-and-origin"
    if not refs:
        return "no-stage2-manual-reference"
    if condition in ("tcb", "subids"):
        return "host-feature-off-" + condition
    if key in {"MAIL_DIR", "MAIL_FILE"}:
        return "mail-effects-pending"
    return {"LASTLOG_UID_MAX": "login-records-pending", "USERDEL_CMD": "hook-policy-pending",
            "NONEXISTENT": "device-path-policy-pending",
            "MD5_CRYPT_ENAB": "no-new-legacy-format"}[key]


def build_rows():
    rows = list(catalog.load("settings.tsv", "key type condition manual_group_refs source"))
    seen, sources = set(), set()
    for row in rows:
        key = row["key"]
        source = row["source"].removeprefix(catalog.MAN + "login.defs.d/")
        if (not re.fullmatch(r"[A-Z][A-Z0-9_]*", key) or key in seen
                or source == row["source"] or not re.fullmatch(r"[A-Z][A-Z0-9_]*\.xml", source)):
            raise ValueError("invalid setting or source")
        seen.add(key)
        sources.add(source)
        refs = row["manual_group_refs"]
        tools = set(refs.split(","))
        stage = tools & STANDARD
        yield [key, row["condition"], source, refs,
               ",".join(sorted(stage)) or "-", ",".join(sorted(tools & CORE)) or "-",
               "read" if key in READ else "unsupported", reason(key, row["condition"], stage),
               "pending", "pending"]
    if len(seen) != 79 or len(sources) != 67 or not READ <= seen:
        raise ValueError("check frozen upstream inventory")


def verify(rows, expected):
    if rows != expected:
        raise ValueError("stale or incomplete settings evidence")
    stage = [row for row in rows if row[4] != "-"]
    if ({row[0] for row in stage if row[5] == "-"} != {"NONEXISTENT"}
            or len(stage) != 34 or Counter(row[6] for row in stage) != {"read": 19, "unsupported": 15}
            or sum(row[6] == "read" for row in rows) != 19):
        raise ValueError("check phase two settings scope")


def compare_output(lines, rows):
    # A set comparison alone would lose duplicate reports.
    observed = Counter(lines)
    expected = Counter(row[0] + "\t" + row[6] for row in rows)
    if observed != expected:
        raise ValueError("HOST parser probe mismatch")


def negative_checks(rows):
    def reject(check, actual, message):
        try:
            check(actual, rows)
        except ValueError as exc:
            if str(exc) == message:
                return
            raise
        raise ValueError("negative setting evidence was accepted")

    invalid = "stale or incomplete settings evidence"
    reject(verify, rows[:-1], invalid)
    reject(verify, rows[:-1] + rows[:1], invalid)
    for column, value in (("condition", "unknown"), ("source_fragment", "-"),
                          ("standard_refs", "unverified"), ("core_refs", "unverified"),
                          ("host", "unverified"), ("upstream", "pass"), ("device", "pass")):
        changed = [row.copy() for row in rows]
        changed[0][FIELDS.index(column)] = value
        reject(verify, changed, invalid)
    lines = [row[0] + "\t" + row[6] for row in rows]
    for output in (lines[:-1], lines + lines[:1], lines[1:] + [rows[0][0] + "\tunknown"]):
        reject(compare_output, output, "HOST parser probe mismatch")


def check_probe(exe, rows):
    # Only catalog keys, no paths, settings from the environment or account data.
    args = [str(exe.resolve())] + [row[0] for row in rows if row[6] == "unsupported"]
    run = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         encoding="ascii", timeout=10, check=True)
    compare_output(run.stdout.splitlines(), rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--render", action="store_true", help="emit a review candidate to stdout")
    actions.add_argument("--probe", type=Path, help="run the local synthetic parser test executable")
    args = parser.parse_args()
    expected = list(build_rows())
    if args.render:
        csv.writer(sys.stdout, delimiter="\t", lineterminator="\n").writerows([FIELDS, *expected])
        return
    with TABLE.open(encoding="utf-8", newline="") as stream:
        reader = csv.reader(stream, delimiter="\t", strict=True)
        if next(reader, None) != FIELDS:
            raise ValueError("settings evidence header")
        rows = list(reader)
    verify(rows, expected)
    negative_checks(rows)
    if args.probe:
        check_probe(args.probe, rows)
    print("PRE-05 settings: 79 keys, 34 referenced, 19 HOST read, 60 HOST unsupported,"
          " upstream/device pending, " + ("C probe passed" if args.probe else "inventory only"))


if __name__ == "__main__":
    main()
