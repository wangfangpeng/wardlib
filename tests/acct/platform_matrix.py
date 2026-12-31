"""Check offline A1/E04 candidates and export a blank copy for one architecture.

No runtime probes, approvals or device data. Keep both CRYPT meanings separate.
"""

import argparse
from collections import Counter
import csv
import hashlib
import io
from pathlib import Path
import sys

TEMPLATES = Path(__file__).resolve().parents[2] / "docs/development/templates"
ARCHES = ("ARM32", "ARM64", "RISC-V", "x86_64")
A1 = ("需求编号 接口、宏或约束（族名再拆） 头文件或来源 需求优先级 架构 就绪节点提示（待核） "
      "适用构建 使用方 实现状态 最迟就绪日期 责任人 交付版本 探针计划 证据位置 备注或不适用依据 基线链接").split()
E04 = ("架构 A1需求编号 A1候选条数 优先级 适用判据 重点复验 目标构建及SDK 适用条目和裁剪依据 "
       "A1逐项索引 C库与依赖版本 头及特性宏证据 链接与符号归属 运行及错误语义 适用文件系统组合 "
       "探针版本与结论 缺口及交付日期 责任人 联签记录").split()
FIXED = ["稳定键", "架构", "需求编号", A1[1], A1[2], "优先级", A1[5], A1[-1], "适用判据", "重点复验"]
FILL = ("实际构建及SDK 使用方 适用性 适用或裁剪依据 C库与依赖版本 头及特性宏证据 静动态链接与符号归属 "
        "目标运行及错误语义 测试索引 证据位置 缺口及交付日期 责任人").split()
# Each architecture has the same reviewed fixed fields. Exclude all writable columns.
A1_PIN = "de1cce6bc1c0e9cbd2a8f9f678c01ed31cb4f59b3a111a3c3a27a51c7687b011"
E04_PIN = "2680420daa2357a0e4822c370cceb945fcc07cb6b2b5322676dd60d684ae4687"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read(name, columns):
    with (TEMPLATES / name).open(encoding="utf-8-sig", newline="") as f:
        reader = csv.reader(f, strict=True)
        require(next(reader, None) == columns, name + ": invalid header")
        rows = list(reader)
    require(all(len(r) == len(columns) for r in rows), name + ": invalid row width")
    return rows


def pin(rows):
    return hashlib.sha256(repr(sorted(rows)).encode()).hexdigest()


def matrix(a1, e04):
    items = {arch: {} for arch in ARCHES}
    groups = {arch: {} for arch in ARCHES}
    for r in a1:
        req, name, source, priority, arch, due = r[:6]
        if not req.startswith(("LIBC-NSS-", "LIBC-CRYPT-", "LIBC-FILE-")) or req == "LIBC-CRYPT-03":
            continue
        key = req, name
        require(arch in items and key not in items[arch], "A1: unknown architecture or duplicate")
        items[arch][key] = (req, name, source, priority, due, r[-1])
    for r in e04:
        arch, req = r[:2]
        require(arch in groups and req not in groups[arch], "E04: unknown architecture or duplicate")
        groups[arch][req] = tuple(r[1:6])

    sheets = {}
    for arch in ARCHES:
        detail, summary = items[arch], groups[arch]
        counts = Counter(req for req, _ in detail)
        require(counts.keys() == summary.keys() and len(summary) == 14, "A1/E04: family mismatch")
        require(all(str(n) == summary[k][1] for k, n in counts.items()), "A1/E04: candidate count")
        require(Counter(r[3] for r in detail.values()) == {"P0": 88, "P1": 6}, "A1: priority totals")
        require(all(r[3] == summary[r[0]][2] for r in detail.values()), "A1/E04: priority mismatch")
        require(pin(detail.values()) == A1_PIN and pin(summary.values()) == E04_PIN,
                "A1/E04: fixed fields changed, review baseline")
        sheets[arch] = [(f"{arch}/{req}/{name}", arch, *detail[req, name], *summary[req][3:])
                        for req, name in sorted(detail)]
    return sheets


def encode(rows):
    buf = io.StringIO(newline="")
    out = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\n")
    out.writerow(FIXED + FILL)
    for row in rows:
        out.writerow([*row] + [""] * len(FILL))
    return buf.getvalue().encode("utf-8-sig")


def negatives(a1, e04, sheets):
    def reject(left, right):
        try:
            matrix(left, right)
        except ValueError:
            return
        raise ValueError("accepted invalid matrix")

    # Same counts, different meaning. A name-only join would lose the extension.
    i = next(i for i, r in enumerate(a1) if r[:2] == ["LIBC-CRYPT-02", "crypt"])
    others = a1[:i] + a1[i + 1:]
    reject(others, e04)
    reject(a1 + [a1[i]], e04)
    for col, value in ((0, "LIBC-CRYPT-01"), (1, "other"), (3, "P1"), (4, "other")):
        changed = a1[i].copy()
        changed[col] = value
        reject(others + [changed], e04)
    reject(a1, e04[1:])
    reject(a1, e04 + e04[:1])
    for col, value in ((2, "0"), (3, "P2"), (4, "")):
        changed = e04[0].copy()
        changed[col] = value
        reject(a1, [changed] + e04[1:])

    filled = [r[:6] + ["private"] * (len(A1) - 7) + r[-1:] for r in reversed(a1)]
    receipts = [r[:6] + ["private"] * (len(E04) - 6) for r in reversed(e04)]
    require(matrix(filled, receipts) == sheets, "private fields or row order affect the export")
    for rows in sheets.values():
        data = list(csv.reader(io.StringIO(encode(rows).decode("utf-8-sig"))))
        require(data[0] == FIXED + FILL and len(data) == 95 and
                all(r[len(FIXED):] == [""] * len(FILL) for r in data[1:]), "invalid worksheet")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--export", choices=ARCHES)
    args = parser.parse_args()
    a1, e04 = read("a1-libc.csv", A1), read("acct-e04-platform.csv", E04)
    sheets = matrix(a1, e04)
    if args.export:
        sys.stdout.buffer.write(encode(sheets[args.export]))
    else:
        negatives(a1, e04, sheets)
        print("A1/E04: 4 architectures x 14 families = 56 summaries")
        print("4 x 94 candidates (88 P0 + 6 conditional P1) = 376 candidates, no signoff")


if __name__ == "__main__":
    try:
        main()
    except (OSError, UnicodeError, csv.Error):
        sys.exit("A1/E04: cannot read or write CSV")
    except ValueError as error:
        sys.exit(str(error))
