"""Reconcile HOST configurations, product input references and the E05 proposal."""

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import io
from pathlib import Path
import sys

sys.dont_write_bytecode = True
import pre05
import pre06

TEMPLATES = Path(__file__).resolve().parents[2] / "docs/development/templates"
PROFILES = TEMPLATES / "acct-e01-profiles.csv"
PLAN = TEMPLATES / "acct-e05-plan.csv"
KEYS = {(profile, flag) for profile in ("core", "standard") for flag in ("ON", "OFF")}
FIXED = {
    "WARD_BUILD_ROLE": "HOST", "CMAKE_BUILD_TYPE": "Release", "BUILD_TESTING": "ON",
    "WARD_ACCT_MODEL": "ON", "WARD_DEV08_PREVIEW": "ON", "WARD_BUILD_STATIC": "ON",
    "WARD_BUILD_SHARED": "ON", "ENABLE_PAM_DLOPEN": "ON", "ENABLE_CRACKLIB_COMPAT": "ON",
    "ENABLE_PWQUALITY_COMPAT": "ON", "ENABLE_IPMI_CRED": "OFF",
    "WARD_BUILD_PRODUCT": "OFF", "WARD_ENABLE_INSTALL": "OFF",
}
CORE = "chage chpasswd groupadd groupdel groupmod useradd userdel usermod".split()
P1 = "gpasswd grpck pwck".split()
PROFILE = "profile gshadow role shadow_tools shadow_rows faillock required reject binary_device".split()
BUDGET = "scenario mount points power watchdog process total status".split()
DETAIL = "scenario mount fault point trials status".split()


def require(test, message):
    if not test:
        raise ValueError(message)


def encode(header, rows):
    buf = io.StringIO()
    out = csv.writer(buf, lineterminator="\n")
    out.writerow(header)
    out.writerows(rows)
    return buf.getvalue().encode("ascii")


def reviewed_cases():
    pre05.freshness(pre05.fingerprints())
    cases = pre05.inventory()
    reviewed = pre05.render(cases, pre05.observations(cases))
    require(pre05.TABLE.read_bytes() == pre05.encode(reviewed).encode(), "stale PRE-05 inventory")
    return reviewed


def callers(cases):
    """An empty M15 worksheet, never a list of observed product dependencies."""
    columns = "案例编号 批次 命令与形式 条件 standard core 对照版本".split()
    fields = "实际构建 调用方编号及版本 用途 依赖选项组合 输出及退出码依赖 副作用依赖 适用性与依据 复验记录 责任人".split()
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(columns + fields)
    for r in cases:
        writer.writerow([r["case_id"], r["batch"], r["tool"] + " " + r["form"], r["condition"],
                         r["standard"], r["core"], r["upstream"]] + [""] * len(fields))
    return buf.getvalue().encode("utf-8-sig")


def profiles(reviewed):
    for profile, flag in sorted(KEYS):
        core = profile == "core"
        rows = [r for r in reviewed if not core or r["core"] == "required"]
        shadow = [r["tool"] for r in rows if r["tool"] != "faillock"]
        fl = sorted(r["case_id"] for r in rows if r["tool"] == "faillock")
        require(sorted(set(shadow)) == sorted(CORE if core else CORE + P1), "R1 tool list")
        require(len(shadow) == (112 if core else 134), "R1 shadow cases")
        require(fl == [f"FL0{i}" for i in range(1, 3 if core else 6)], "R1 faillock cases")
        yield (profile, flag, "HOST", "+".join(sorted(set(shadow))), len(shadow),
               "+".join(fl), len(rows), len(reviewed) - len(rows), "pending")


def read_cache(root):
    data = {}
    for line in (root / "CMakeCache.txt").read_text(encoding="utf-8").splitlines():
        if not line or line.startswith(("#", "//")):
            continue
        name, eq, value = line.partition("=")
        name = name.partition(":")[0]
        if name in FIXED or name in ("CLI_PROFILE", "ENABLE_GSHADOW"):
            require(eq and name not in data, "invalid CMake cache option")
            data[name] = value
    return data


def check_caches(records):
    seen = set()
    for row in records:
        key = (row.get("CLI_PROFILE"), row.get("ENABLE_GSHADOW"))
        require(key in KEYS and key not in seen, "unknown or duplicate profile")
        seen.add(key)
        for name, value in FIXED.items():
            require(row.get(name) == value, f"{key}: missing or unexpected {name}")
    require(seen == KEYS, "incomplete profile matrix")


def schedule():
    cases = pre06.scenarios()
    pre06.check_gates()
    require(pre06.TABLE.read_bytes() == pre06.encode(cases, pre06.FIELDS).encode(), "stale PRE-06")
    pre06.verify_model()
    budgets = pre06.allocations(cases)
    pre06.check_budget(cases, budgets)
    matrix = pre06.expand(cases)
    pre06.check_matrix(matrix, budgets, cases)
    # A single injection can have different observations. Never assign a quota
    # to an observed outcome, or count recoveries as additional trials.
    points = defaultdict(set)
    for row in matrix:
        if row["budget_key"] != "extra":
            points[row["scenario"], row["mount"], row["fault"]].add(row["point"])
    summary, detail = [], []
    for b in budgets:
        key = b["scenario"], b["mount"]
        basis = points[key + ("power",)]
        n = len(basis)
        require(n == {"failure-temp": 2, "create-home": 49}.get(key[0], 42), "cut count")
        counts = [int(b[fault]) for fault in pre06.TYPES]
        summary.append((*key, n, *counts, sum(counts), "proposed"))
        for fault, quota in zip(pre06.TYPES, counts):
            require(points[key + (fault,)] == basis, "incomplete fault points")
            base, extra = divmod(quota, n)
            # Give the remainder to decision/recovery points first.
            order = sorted(basis, key=lambda p: (not p.startswith(("C.", "recover.")), p))
            for i, point in enumerate(order):
                detail.append((*key, fault, point, base + int(i < extra), "proposed"))
    return summary, detail, points


def check_distribution(summary, detail, points):
    planned = {}
    for scenario, mount, n, power, watchdog, process, total, status in summary:
        require((power, watchdog, process, total, status) == (400, 300, 300, 1000, "proposed"),
                "unsigned B7.1 proposal")
        for fault, amount in zip(pre06.TYPES, (power, watchdog, process)):
            key = scenario, mount, fault
            require(key not in planned and len(points.get(key, ())) == n, "plan dimension")
            planned[key] = amount
    require(len(summary) == 23 and set(planned) == set(points), "budget keys")
    totals = Counter()
    seen = set()
    for scenario, mount, fault, point, count, status in detail:
        key = scenario, mount, fault
        require(key in planned and point in points[key] and (key, point) not in seen, "cut key")
        require(count > 0 and status == "proposed", "invalid trial")
        seen.add((key, point))
        totals[key] += count
    require(totals == planned and len(seen) == sum(map(len, points.values())), "point coverage")


def negatives(summary, detail, points):
    def reject(fn, *args):
        try:
            fn(*args)
        except ValueError:
            return
        raise ValueError("accepted invalid input")

    caches = [dict(FIXED, CLI_PROFILE=p, ENABLE_GSHADOW=g) for p, g in sorted(KEYS)]
    check_caches(caches)
    reject(check_caches, caches[1:])
    reject(check_caches, caches + caches[:1])
    for key in FIXED:
        reject(check_caches, [{**caches[0], key: "other"}] + caches[1:])
    reject(check_distribution, summary[1:], detail, points)
    reject(check_distribution, [(*summary[0][:-1], "signed")] + summary[1:], detail, points)
    for altered in (detail[1:], detail + detail[:1],
                    [(*detail[0][:3], "other", 1, "proposed")] + detail[1:],
                    [(*detail[0][:4], 0, "proposed")] + detail[1:]):
        reject(check_distribution, summary, altered, points)


def records(name, columns):
    with (TEMPLATES / name).open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f, strict=True)
        names = reader.fieldnames
        require(names and names[:len(columns)] == columns and all(names)
                and len(names) == len(set(names)), "unexpected columns in " + name)
        result = {}
        for row in reader:
            key = row[columns[0]]
            require(None not in row and None not in row.values() and key and key not in result,
                    "invalid record in " + name)
            result[key] = row
        return result


def route_identity(routes):
    # Reviewed routing keys are independent of row order and explanatory prose.
    return sorted((r["编号"], r["问题"], r["提供方"],
                   *(tuple(sorted(r[c].split())) for c in ("关联登记", "本次关联表项", "后续关联表项")))
                  for r in routes.values())


def check_owners(name, fields):
    if name == "e04-recovery":
        expected = {"F": "B1", "L": "B4.1", "T": "B4.2"}
        for key, row in fields.items():
            owner = ("B3.1" if key <= "R06" else "B3.2") if key.startswith("R") else expected[key[0]]
            require(row.get("门禁") == owner, "recovery gate " + key)
    if name == "e05-device":
        nodes = ["A3"] + ["B1+B7"] * 5 + ["B7.1"] * 2 + ["TST-05"] * 2
        for n, node in enumerate(nodes, 1):
            require(fields[f"D{n:02d}"].get("节点") == node, "device milestone " + str(n))


def check_routes():
    """All workbook references must resolve. No field content counts as approval."""
    forms = records("acct-e01-input.csv", ["编号", "问题"])
    routes = records("acct-e06-routing.csv",
                     "编号 问题 提供方 关联登记 本次关联表项 后续关联表项 核对重点".split())
    gates = records("libacct-entry.csv", ["条目", "时点"])
    require(routes.keys() == forms.keys() == {f"M{i:02d}" for i in range(1, 20)}, "input inventory")
    topics = set()
    for name, groups in (("e03-service", {"S": 11}), ("e03-channel", {"C": 8, "I": 5}),
                         ("e04-recovery", {"F": 2, "R": 9, "L": 4, "T": 5}),
                         ("e05-device", {"D": 10})):
        fields = records(f"acct-{name}.csv", ["编号"])
        expected = {f"{k}{i:02d}" for k, n in groups.items() for i in range(1, n + 1)}
        require(fields.keys() == expected, "unexpected items in " + name)
        check_owners(name, fields)
        topics.update(expected)
    later = {"D06", "D09", "D10"}
    seen = set()
    for key, route in routes.items():
        require(all(route[col] == forms[key][col] for col in ("问题", "提供方"))
                and route["核对重点"].strip(), "input owner or scope " + key)
        for field, valid in (("关联登记", gates.keys()), ("本次关联表项", topics - later),
                             ("后续关联表项", later)):
            ids = route[field].split()
            require((ids or field == "后续关联表项") and len(ids) == len(set(ids))
                    and set(ids) <= valid, "invalid reference or timing " + key + " " + field)
            if field != "关联登记":
                seen.update(ids)
    require(seen == topics, "unreferenced work items")
    digest = hashlib.sha256(repr(route_identity(routes)).encode()).hexdigest()
    require(digest == "8a7fe7f76539514ce6a918020f5ef70eafecf298614f2ccd0f775363c9b4f07d",
            "review changed associations for M01-M19")
    # Only the headings, case identifiers, links and instructions are fixed.
    # Leave all fields intended for actual observations outside the fingerprint.
    worksheets = {
        "workload": ("输入项", "c934efab5879f5a324373696f67403d9c6d9316a35bc8f53c5d1ec5e405824e5"),
        "time": ("对应表项", "8aa377cb4cbdea00094ec2f929da0998ac5662f31d0f840781b2d0f09557e1dd"),
    }
    for name, (column, expected) in worksheets.items():
        sheet = records(f"acct-e06-{name}.csv", ["样本类型", column])
        require(sheet, "empty worksheet " + name)
        header = list(next(iter(sheet.values())))
        keys = sorted([row[c] for c in header[:3]] for row in sheet.values())
        require(hashlib.sha256(repr((header, keys)).encode()).hexdigest() == expected,
                "review changed columns or case references in " + name)
    return len(forms), len(topics - later), len(later)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--caches", nargs=4, type=Path, metavar="BUILD")
    parser.add_argument("--render", choices=("profiles", "plan", "points", "callers"))
    args = parser.parse_args()
    cases = reviewed_cases()
    builds = encode(PROFILE, profiles(cases))
    if args.render == "callers":
        sys.stdout.buffer.write(callers(cases))
        return
    summary, detail, points = schedule()
    check_distribution(summary, detail, points)
    negatives(summary, detail, points)
    plan = encode(BUDGET, summary)
    if args.caches:
        check_caches(map(read_cache, args.caches))
    if args.render:
        sys.stdout.buffer.write({"profiles": builds, "plan": plan, "points": encode(DETAIL, detail)}[args.render])
        return
    forms, current, later = check_routes()
    print(f"R2-R4: {forms} inputs, {current} review references and {later} later device items")
    require(PROFILES.read_bytes() == builds, "R1 profile drift")
    require(PLAN.read_bytes() == plan, "B7.1 schedule drift")
    print("R1: 4 configurations,", "caches checked" if args.caches else "inventory only")
    print(f"B7.1: {len(summary)} proposed combinations, {len(detail)} point allocations, no signoff")


if __name__ == "__main__":
    main()
