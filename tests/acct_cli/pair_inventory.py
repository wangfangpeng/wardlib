"""Link each PRE-05 observation to one replay, a reused result or an explicit exclusion."""
import argparse
from collections import Counter
import csv
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "acct"))
import pre05

# Counts are historical observations, independent HOST replays, reused
# results against a second upstream build, and explicit exclusions.
SCOPE = {
    "group": (411, 357, 0, 54),
    "age": (66, 66, 0, 0),
    "home": (88, 86, 0, 2),
    "option": (92, 56, 10, 26),
    "shadow": (119, 119, 0, 0),
    "pam": (13, 13, 0, 0),
    "branch": (14, 14, 0, 0),
}
EXCLUDED = {"group": {"root", "provider", "legacy-id", "single", "reverse"},
            "home": {"other-owner"},
            "option": {"skip-root", "skip-batch-prefix", "skip-provider"}}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def source_key(row):
    source, label = row["fixture"].split("#")
    if source == "option_observations.tsv" and row["case_id"].startswith(("groupadd.", "groupdel.", "groupmod.")):
        return "group", label
    if source in ("option_observations.tsv", "subid_disabled.tsv"):
        return "option", ("baseline/" if source.startswith("option") else "subid-off/") + label
    family = {"pre05_shadow.tsv": "shadow", "pre05_pam.tsv": "pam",
              "pre05_branches.tsv": "branch", "age_observations.tsv": "age"}.get(source)
    if family is None:
        require(source.startswith(("group_", "home_")), source)
        family = source.split("_")[0]
    return family, label


def load():
    table = {}
    for family in SCOPE:
        with (HERE / (family + "_pairs.tsv")).open(encoding="ascii", newline="") as f:
            for row in csv.DictReader(f, delimiter="\t", strict=True):
                label = row.get("sample") or row["case_id"] + "/" + row["probe"]
                if family == "option":
                    label = row["source"] + "/" + label
                key = family, label
                require(key not in table, "duplicate " + label)
                table[key] = row
    return table


def reconcile(table):
    upstream = pre05.observations(pre05.inventory())
    pre05.verify_probes(upstream)
    result = []
    for (family, label), row in table.items():
        if family != "option" or row["source"] != "subid-off":
            continue
        src = table.get(("option", "baseline/" + label.partition("/")[2]))
        fields = [k for k in row if k.startswith("preview_")] + ["stderr_sha256"]
        require(src is not None and src["route"] == row["route"] == "subid" and
                all(row[k] == src[k] for k in fields), "inconsistent reused result " + label)
    for ref in upstream:
        key = source_key(ref)
        family, label = key
        require(key in table, "missing " + ref["fixture"])
        row = table.pop(key)
        route = row.get("route", row.get("mapping", family))
        require(ref["case_id"] == row["case_id"], "wrong ID " + label)
        original = row.get("original_exit", row.get("ref_exit", row.get("exit")))
        if family == "age":
            # age_pairs asserts zero exit for every original and replay.
            original = "0"
        require(original == ref["exit"], "wrong baseline " + label)
        preview = row.get("preview_exit", row.get("exit"))
        if route in EXCLUDED.get(family, ()):
            require(preview == ("n/a" if family == "option" else "-"), "unexpected replay " + label)
            mode = "excluded"
        else:
            require(preview.isdecimal() and int(preview) < 124, "bad preview " + label)
            mode = "reuse" if family == "option" and row["source"] == "subid-off" else "replay"
        result.append((ref["case_id"], ref["fixture"], family, label, route, mode, original, preview))
    require(not table, "unlinked preview row")
    require(len(result) == 803 and len({r[0] for r in result}) == 139, "PRE-05 scope")
    for family, scope in SCOPE.items():
        modes = Counter(r[5] for r in result if r[2] == family)
        require((sum(modes.values()), modes["replay"], modes["reuse"], modes["excluded"]) == scope, family)
    executed = [r for r in result if r[5] == "replay"]
    require(len({r[0] for r in executed}) == 121 and sum(r[6] == r[7] for r in executed) == 495,
            "review replay coverage")
    reasons = Counter(r[4] for r in result if r[5] == "excluded")
    require(reasons == {"legacy-id": 29, "skip-root": 16, "root": 16, "skip-provider": 8,
                        "provider": 4, "single": 4, "skip-batch-prefix": 2,
                        "other-owner": 2, "reverse": 1}, "review exclusion reasons")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tsv", action="store_true")
    args = parser.parse_args()
    records = reconcile(load())
    if args.tsv:
        writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
        writer.writerow(("case_id", "fixture", "family", "label", "route", "mode", "exit", "preview_exit"))
        writer.writerows(records)
    else:
        for field in ("preview_exit", "preview_tables", "preview_state", "stderr_sha256", "route"):
            altered = load()
            altered["option", "subid-off/useradd.08/primary"][field] += "!"
            try:
                reconcile(altered)
            except ValueError as exc:
                require(str(exc).startswith("inconsistent reused result"), "wrong error")
            else:
                raise ValueError("undetected reused-result drift " + field)
        for family in SCOPE:
            items = [r for r in records if r[2] == family and r[5] == "replay"]
            print(family, "replays", len(items), "same exit", sum(r[6] == r[7] for r in items))
        print("803 observations across 139 IDs:", dict(Counter(r[5] for r in records)))
        print("No product or device verdict.")
