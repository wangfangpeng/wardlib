"""Cross-check the 64 previously unobserved command IDs against both paired ledgers."""
import argparse
from collections import Counter, defaultdict
import csv
from hashlib import sha256
import io
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
REF = HERE.parent / "acct"
REPORT = HERE.parents[1] / "docs/development/reviews/acct-pre05-pairs.csv"
# The R15 ledgers stay at the paths cited by the original review. The two
# actual observations in BRIDGE are the only changed row between the runs.
BRIDGE = REPORT.with_name("acct-pre05-r17.csv")
SHADOW = HERE / "shadow_pairs.tsv"
OLD_ID = ("useradd.32", "short")
R15_SHA = "7305f31951c72de7d240cf384660b50b1518a3d93988f1416f84e826e2cd04d0"
R17_SHA = "4f0881d59671090f9a5f8acbe76089af7a00b4900d586161bdde8f108622cff0"
COLUMNS = ("编号", "批次", "规格", "适用条件", "core 配置要求", "实测预览构建", "样例数", "退出码同", "变化文件集合同", "标准输出同",
           "标准错误同", "所比字段全同", "仍有差异的样例", "差异原因或边界")
REASONS = {
    "chage.01": {"rollover": "拒绝无效日历日"},
    "gpasswd.02": {"invalid": "失败不提前打印移除提示，标准错误相同"},
    "useradd.14": {"short": "跳过登录记录须另行授权", "existing": "授权检查优先"},
    "useradd.20": {"short": "系统账号主组范围"},
    "useradd.32": {"short": "默认值相同不重写文件"},
    "FL01": {"query-unknown": "固定工具名，原版含客体程序路径"},
    "FL02": {"reset-unknown": "固定工具名，原版含客体程序路径"},
    "FL03": {"list-empty": "状态摘要格式", "list-absent": "无记录与目录缺失条件不同"},
    "FL04": {"reset-all-absent": "无记录与目录缺失条件不同"},
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def shadow_bytes(r15=False):
    current = SHADOW.read_bytes()
    require(sha256(current).hexdigest() == R17_SHA, "review R17 shadow observations")
    with BRIDGE.open(encoding="utf-8-sig", newline="") as f:
        header, previous, latest = csv.reader(f, strict=True)
    require(header == ["version", *current.splitlines()[0].decode("ascii").split("\t")] and
            len(previous) == len(latest) == len(header), "bad R17 evidence columns")
    require(previous[:3] == ["R15", *OLD_ID] and latest[:3] == ["R17", *OLD_ID],
            "bad R17 evidence key")
    column = header.index("preview_changed")
    require(previous[column] == "0" and latest[column] == "16" and
            [i for i in range(1, len(header)) if previous[i] != latest[i]] == [column],
            "unexpected change beyond the defaults mask")
    before = ("\t".join(previous[1:]) + "\n").encode("ascii")
    after = ("\t".join(latest[1:]) + "\n").encode("ascii")
    require(current.count(after) == 1, "missing R17 measurement")
    history = current.replace(after, before)
    require(sha256(history).hexdigest() == R15_SHA, "R15 archive drift")
    return history if r15 else current


def table(path, count, spec=False, *, r15=False):
    data = shadow_bytes(r15) if path == SHADOW else path.read_bytes()
    source = io.StringIO(data.decode("utf-8"), newline="")
    rows = list(csv.DictReader(source, delimiter="\t", strict=True))
    indexed = {r["case_id"] if spec else (r["case_id"], r["probe"]): r for r in rows}
    require(len(indexed) == len(rows) == count, f"duplicate or missing row in {path.name}")
    return indexed


def reason(spec, probe):
    key, tool = spec["case_id"], spec["tool"]
    if probe in REASONS.get(key, {}):
        return REASONS[key][probe]
    if "--help" in spec["form"]:
        return "预览帮助列出工作区和受限选项"
    if key == "FL05":
        return "只接受同域选择器"
    if tool in ("pwck", "grpck") and probe == "invalid":
        return "只读定位坏行，不回显原行或提示修复"
    if key in ("useradd.03", "useradd.23", "useradd.32", "usermod.03", "usermod.17") and probe == "invalid":
        return "不回显注释或非法路径"
    if (tool in ("chage", "chpasswd") and probe == "invalid") or probe == "conflict" or (key, probe) == ("usermod.00", "existing"):
        return "错误前缀相同，附工作区帮助"
    raise ValueError(f"unclassified difference {key} {probe}")


def render(r15=False):
    specs = table(REF / "pre05_commands.tsv", 139, True)
    effects = table(HERE / "oracle_shadow_effects.tsv", 119)
    totals = Counter()
    by_spec = defaultdict(list)
    for name, n, size in (("shadow", 119, 59), ("pam", 13, 5)):
        shadow = name == "shadow"
        observed = table(REF / f"pre05_{name}.tsv", n)
        replay = table(HERE / f"{name}_pairs.tsv", n, r15=r15)
        keys = {key for key, _ in observed}
        require(observed.keys() == replay.keys() and len(keys) == size and not keys.intersection(by_spec),
                f"bad {name} scope")
        if shadow:
            require(observed.keys() == effects.keys(), "effect rows do not cover shadow")
        for k, ref in observed.items():
            key, probe = k
            row, spec = replay[k], specs[key]
            original = row["original_exit" if shadow else "ref_exit"]
            require(ref["tool"] == spec["tool"] and ref["exit"] == original, f"source drift {k}")
            exit_ok = original == row["preview_exit"]
            files_ok = None
            if shadow:
                require(effects[k]["changed"] == row["original_changed"], f"effect drift {k}")
                files_ok = row["original_changed"] == row["preview_changed"]
            streams = []
            for field in ("stdout", "stderr"):
                length = field + "_bytes"
                if not shadow:
                    require(ref[length] == row["ref_" + length], f"length drift {k}")
                same = all(ref[field + suffix] == row["preview_" + field + suffix]
                           for suffix in ("_bytes", "_sha256"))
                require(str(int(same)) == row[field + "_equal"], f"stream verdict drift {k}")
                streams.append(same)
            good = exit_ok and files_ok is not False and all(streams)
            by_spec[key].append((probe, exit_ok, files_ok, *streams, good))
            totals[name, "match"] += good
            totals[name, "exit"] += exit_ok
    require(len(by_spec) == 64, "unexpected overlap")
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(COLUMNS)
    for key, spec in specs.items():
        if key not in by_spec:
            continue
        rows = by_spec[key]
        remainder = [r[0] for r in rows if not r[-1]]
        causes = dict.fromkeys(reason(spec, tag) for tag in remainder)
        counts = [sum(items) if items[0] is not None else "不比较" for items in list(zip(*rows))[1:]]
        totals["all_cases"] += not remainder
        totals["same_exit"] += counts[0] == len(rows)
        form = spec["tool"] + (" -D " if spec["condition"] == "-D" else " ") + spec["form"]
        writer.writerow([key, spec["batch"], form, spec["condition"], spec["core"],
                         "standard / gshadow ON", len(rows), *counts, "、".join(remainder), "、".join(causes)])
    return out.getvalue().encode("utf-8-sig"), totals


def checked(r15=False):
    archived = render(True)
    require(archived[0] == REPORT.read_bytes(), "stale R15 PRE-05 summary")
    current = render(False)
    old, new = [list(csv.reader(io.StringIO(data.decode("utf-8-sig"))))
                for data, _ in (archived, current)]
    require(len(old) == len(new) == 65 and
            [a[0] for a, b in zip(old, new) if a != b] == [OLD_ID[0]], "unexpected summary drift")
    require(current[1] == archived[1] + Counter({("shadow", "match"): 1}), "R17 totals changed")
    return archived if r15 else current


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", action="store_true")
    parser.add_argument("--r15", action="store_true", help="select the archived R15 comparison")
    parser.add_argument("--r15-shadow-tsv", action="store_true", help="export the original 119 R15 rows")
    args = parser.parse_args()
    if args.r15_shadow_tsv and (args.csv or args.r15):
        parser.error("use --r15-shadow-tsv alone")
    data, totals = checked(args.r15)
    if args.r15_shadow_tsv:
        sys.stdout.buffer.write(shadow_bytes(True))
    elif args.csv:
        sys.stdout.buffer.write(data)
    else:
        print("R15" if args.r15 else "R17", "64 IDs, 132 pairs. All selected fields match on every sample of",
              totals["all_cases"], "IDs. All exits match on", totals["same_exit"], "IDs.")
        for family in ("shadow", "pam"):
            print(family, "same exit", totals[family, "exit"], "all compared fields", totals[family, "match"])
