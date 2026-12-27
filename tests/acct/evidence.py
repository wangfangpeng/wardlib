"""Read-only AC-11 inventory. Never sign, release or execute any account operation."""

import argparse
import csv
import re
import sys
from collections import Counter
from datetime import date
from pathlib import Path

sys.dont_write_bytecode = True
import catalog
import command_scope

TEST = Path(__file__).resolve().parent
ROOT = TEST.parents[1]
DEV = ROOT / "docs/development"
DESIGN = ROOT / "docs/design/libacct"
REVIEWS = DEV / "reviews"
REGISTER = DEV / "templates/libacct-entry.csv"
MANIFEST = REVIEWS / "acct-evidence.md"
COLUMNS = "条目 时点 责任 提交材料 状态 适用版本 签署人 日期 证据".split()
PENDING = {"待补", "待签", "待验", "待复核", "保留两支", "首版关闭"}
RECORDED = {"已签", "已签署", "已验", "已验收", "已批准", "已确认"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(path):
    return path.read_text(encoding="utf-8")


def rows(text, key, width):
    for line in text.splitlines():
        if line.startswith("| "):
            fields = [s.strip() for s in line.strip("|").split("|")]
            if re.fullmatch(key, fields[0]):
                require(len(fields) == width and all(fields), f"incomplete row {fields[0]}")
                yield fields


def links(base, text):
    for raw in re.findall(r"\[[^]]+\]\(([^)]+)\)", text):
        name = raw.partition("#")[0]
        if not name or "://" in name:
            continue
        path = (base / name).resolve()
        require(path.is_relative_to(ROOT) and path.is_file() and path.stat().st_size,
                f"missing or non-local file {name}")
        yield path


def batches(manifest):
    plan = read(DEV / "libacct-plan.md")
    planned = [r[0] for r in rows(plan, r"AC-\d+", 4)]
    require(planned == [f"AC-{i:02}" for i in range(len(planned))] and "AC-11" in planned,
            "review the AC batch sequence")
    index = list(rows(manifest, r"AC-\d+", 5))
    require(planned == [r[0] for r in index], "batch index and development plan disagree")
    covered = set()
    for batch, implementation, tests, docs, _ in index:
        for cell, base in ((implementation, ROOT), (tests, TEST), (docs, ROOT / "docs")):
            files = set(links(REVIEWS, cell))
            require(files and all(f.is_relative_to(base) for f in files),
                    f"missing evidence link for {batch}")
            covered.update(files)
    expected = set((ROOT / "src/libacct").glob("*.c")) | set(TEST.rglob("*.c"))
    expected.update(TEST.glob("*.py"))
    expected.update(REVIEWS.glob("acct-*.md"))
    expected.discard(MANIFEST)
    missing = sorted(p.relative_to(ROOT) for p in expected - covered)
    require(not missing, f"unindexed files {missing}")
    design = set(links(DESIGN, read(DESIGN / "README.md")))
    require((set(DESIGN.glob("*.md")) - {DESIGN / "README.md"}) <= design,
            "incomplete libacct design index")
    require({DEV / "libacct-plan.md", REGISTER} <= design, "missing plan or register link")
    require(REGISTER in set(links(DEV, plan)), "plan does not link entry register")
    return len(planned), len(covered)


def milestones(manifest):
    result = {}
    for stage, timing, keys in rows(manifest, "准入|后置|条件", 3):
        for key in keys.split():
            require(key not in result, f"duplicate milestone {key}")
            result[key] = stage, timing
    require({"准入", "后置", "条件"} == {s for s, _ in result.values()}, "missing milestone class")
    return result


def register(stream, expected):
    """Classify explicit status only. Even complete fields convey no approval."""
    reader = csv.DictReader(stream, strict=True)
    require(reader.fieldnames == COLUMNS, "register columns changed")
    result = {}
    placeholders = {"", "-", "–", "—", "待定", "待填", "无", "N/A", "TBD"} | PENDING
    for row in reader:
        require(None not in row and all(v is not None and v.strip() == v for v in row.values()),
                f"malformed register line {reader.line_num}")
        key, state = row["条目"], row["状态"]
        require(key in expected and key not in result, f"review register line {reader.line_num}")
        stage, timing = expected[key]
        require(row["时点"] == timing and all(row[c] not in placeholders for c in COLUMNS[2:4]),
                f"timing, owner or deliverable missing at {key}")
        require(state in PENDING | RECORDED, f"unclassified status at {key}")
        complete = all(row[c] not in placeholders for c in COLUMNS[5:])
        if state in RECORDED:
            require(complete, f"missing supporting fields at {key}")
            try:
                date.fromisoformat(row["日期"])
            except ValueError:
                raise ValueError(f"invalid recorded date at {key}") from None
        result[key] = stage, timing, state, complete
    require(set(result) == set(expected), f"missing register items {set(expected)-set(result)}")
    return result


def declarations(text, probe=False):
    """Small grammar for the simple prototypes in the current design."""
    pattern = (r"(\w+)\s*\(\*check_(acct_\w+)\)\s*\(([^();]*)\)\s*=\s*\2\s*;" if probe else
               r"(\w+)\s+(acct_\w+)\s*\(([^();]*)\)\s*;")
    result = {}
    for rc, name, params in re.findall(pattern, text):
        require(name not in result, f"duplicate prototype {name}")
        signature = [rc]
        for param in params.split(","):
            part = re.fullmatch(r"\s*(const\s+)?(acct_\w+)\s*(\*{0,2})\s*(\w*)\s*", param)
            require(part and bool(part[4]) != probe, f"unrecognized parameter in {name}")
            signature.append(("const " if part[1] else "") + part[2] + part[3])
        result[name] = signature
    references = re.findall(r"\bcheck_(acct_\w+)\)" if probe else r"\b(acct_\w+)\s*\(", text)
    # Count pointer declarators, excluding their (void) uses.
    require(result and Counter(references) == Counter(result.keys()), "unparsed prototype")
    return result


def contract(framework, header, test):
    blocks = re.findall(r"^```c\n(.*?)^```", framework, flags=re.M | re.S)
    require(len(blocks) == 1, "review interface section")
    spec = declarations(blocks[0])
    for label, actual in (("header", declarations(header)), ("test", declarations(test, True))):
        for name in sorted(set(spec) | set(actual)):
            require(spec.get(name) == actual.get(name), f"candidate {label} mismatch at {name}")
    return len(spec)


def commands():
    table = list(catalog.load("commands.tsv", "case_id command scope form effect condition manual"))
    config = list(catalog.load("settings.tsv", "key type condition manual_group_refs source"))
    counts = catalog.validate(table, config, read(DESIGN / "compatibility.md"))
    scope = command_scope.audit()
    require({r["case_id"] for r in table if r["command"] in command_scope.CASES} ==
            {r["case_id"] for r in scope}, "command coverage mismatch")
    return counts, Counter(r["status"] for r in scope)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="show register IDs and status only")
    args = parser.parse_args()
    manifest = read(MANIFEST)
    batch_count, link_count = batches(manifest)
    with REGISTER.open(encoding="utf-8", newline="") as stream:
        items = register(stream, milestones(manifest))
    api = contract(read(DESIGN / "framework.md"), read(TEST / "contract/ward/acct.h"),
                   read(TEST / "contract.c"))
    counts, scope = commands()
    print("HOST inventory only. No signoff, admission, compatibility or release verdict.")
    print(f"batches={batch_count} referenced_files={link_count} candidate_prototypes={api}")
    print("commands=%d rows=%d settings=%d project_cases=%d" % counts)
    print("AC-09/10", dict(sorted(scope.items())))
    print("faillock", ", ".join(command_scope.FAILL), "see command_scope.py --list")
    for stage in ("准入", "后置", "条件"):
        states = [state for group, _, state, _ in items.values() if group == stage]
        print(stage, len(states), dict(sorted(Counter(states).items())))
    if args.list:
        for key, (stage, timing, state, complete) in items.items():
            print(key, stage, timing, state, "字段齐备" if complete else "字段未齐", sep="\t")


if __name__ == "__main__":
    main()
