"""Reconcile R1 HOST configurations and the proposed E05 schedule. Never sign a gate."""

import argparse
from collections import Counter, defaultdict
import csv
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


def profiles():
    pre05.freshness(pre05.fingerprints())
    cases = pre05.inventory()
    reviewed = pre05.render(cases, pre05.observations(cases))
    require(pre05.TABLE.read_bytes() == pre05.encode(reviewed).encode(), "stale PRE-05 inventory")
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--caches", nargs=4, type=Path, metavar="BUILD")
    parser.add_argument("--render", choices=("profiles", "plan", "points"))
    args = parser.parse_args()
    builds = encode(PROFILE, profiles())
    summary, detail, points = schedule()
    check_distribution(summary, detail, points)
    negatives(summary, detail, points)
    plan = encode(BUDGET, summary)
    if args.caches:
        check_caches(map(read_cache, args.caches))
    if args.render:
        sys.stdout.buffer.write({"profiles": builds, "plan": plan, "points": encode(DETAIL, detail)}[args.render])
        return
    require(PROFILES.read_bytes() == builds, "R1 profile drift")
    require(PLAN.read_bytes() == plan, "B7.1 schedule drift")
    print("R1: 4 configurations,", "caches checked" if args.caches else "inventory only")
    print(f"B7.1: {len(summary)} proposed combinations, {len(detail)} point allocations, no signoff")


if __name__ == "__main__":
    main()
