"""Cross-check the 64 previously unobserved command IDs against both paired ledgers."""
import argparse
from collections import Counter, defaultdict
import csv
import io
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
REF = HERE.parent / "acct"
REPORT = HERE.parents[1] / "docs/development/reviews/acct-pre05-pairs.csv"
COLUMNS = ("编号", "批次", "规格", "适用条件", "core 配置要求", "实测预览构建", "样例数", "退出码同", "变化文件集合同", "标准输出同",
           "标准错误同", "所比字段全同", "仍有差异的样例", "差异原因或边界")
REASONS = {
    "chage.01": {"rollover": "拒绝无效日历日"},
    "gpasswd.00": {"eof": "未开放组口令交互"},
    "gpasswd.02": {"invalid": "未提前打印移除提示，先报账号不存在"},
    "useradd.14": {"short": "跳过登录记录须另行授权", "existing": "授权检查优先"},
    "useradd.20": {"short": "系统账号主组范围"},
    "useradd.32": {"short": "默认值相同不重写文件"},
    "FL01": {"query-empty": "状态摘要格式", "query-unknown": "缺失目标不回显名称"},
    "FL02": {"reset-unknown": "缺失目标不回显名称"},
    "FL03": {"list-empty": "状态摘要格式", "list-absent": "无记录与目录缺失条件不同"},
    "FL04": {"reset-all-absent": "无记录与目录缺失条件不同"},
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def table(path, count, spec=False):
    with path.open(encoding="utf-8", newline="") as source:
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
        return "已提交表状态核验先于格式检查"
    if tool == "chpasswd":
        return "入口和提供方受限"
    if key in ("useradd.03", "useradd.23", "useradd.32", "usermod.03", "usermod.17") and probe == "invalid":
        return "不回显注释或非法路径"
    if (tool == "chage" and probe == "invalid") or probe == "conflict" or (key, probe) == ("usermod.00", "existing"):
        return "用法与错误提示不同"
    raise ValueError(f"unclassified difference {key} {probe}")


def render():
    specs = table(REF / "pre05_commands.tsv", 139, True)
    effects = table(HERE / "oracle_shadow_effects.tsv", 119)
    totals = Counter()
    by_spec = defaultdict(list)
    for name, n, size in (("shadow", 119, 59), ("pam", 13, 5)):
        shadow = name == "shadow"
        observed = table(REF / f"pre05_{name}.tsv", n)
        replay = table(HERE / f"{name}_pairs.tsv", n)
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", action="store_true")
    args = parser.parse_args()
    data, totals = render()
    if args.csv:
        sys.stdout.buffer.write(data)
    else:
        require(data == REPORT.read_bytes(), "stale PRE-05 preview summary")
        print("64 IDs, 132 pairs. All selected fields match on every sample of",
              totals["all_cases"], "IDs. All exits match on", totals["same_exit"], "IDs.")
        for family in ("shadow", "pam"):
            print(family, "same exit", totals[family, "exit"], "all compared fields", totals[family, "match"])
