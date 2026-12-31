"""Offline R2–R4 worksheet intake. Only user-supplied copies are merged.

Paths are repository-relative. No cell is executed or dereferenced. Results
describe missing fields and provenance, never approvals or product capability.
"""

import argparse
from contextlib import contextmanager
import csv
from dataclasses import dataclass
import io
import os
import secrets
import sys
import unicodedata

sys.dont_write_bytecode = True
import admission

ROOT = admission.evidence.ROOT
TEMPLATE = admission.TEMPLATES / "acct-e01-input.csv"
COLUMNS = "编号 问题 填报项 口径或单位 提供方 适用机型与构建 实际值或清单编号 来源及时间窗 责任人 证据位置 复核记录".split()
FIXED, INPUT = COLUMNS[:5], COLUMNS[5:]
BUILD = INPUT[0]
GROUPS = {f"M{n:02}": "R2" if n <= 13 else "R3" if n <= 16 else "R4" for n in range(1, 20)}
# Pin the five published columns independently of any fillable template fields.
PIN = "e3c924edb61533c69876080c77b0c3571530c860e3ae81b62ce30aa4e4338c85"
PENDING = {"未确认", "待指定", "待测", "未测", "待验收", "未验", "待补充", "暂缺", "未指定", "host"}


class IntakeError(ValueError):
    """Only constant text, validated identifiers, column names and ordinals."""


def normalized(value):
    return unicodedata.normalize("NFKC", value).strip().casefold()


def missing(value):
    return admission.blank(value) or normalized(value) in PENDING


def parse(text, source, template=None):
    """Require a complete sheet. Allow reordered rows and quoted multiline data."""
    text = text.removeprefix("\ufeff")
    # strict=True still accepts a bare quote in the middle of an unquoted
    # field. Paired quotes within a quoted field toggle twice.
    quoted, prev = False, ","
    for char in text:
        if char == '"':
            if not quoted and prev not in ',\r\n"':
                raise IntakeError(f"副本{source} CSV 引号未转义")
            quoted = not quoted
        prev = char
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    rows = {}
    try:
        if next(reader, None) != COLUMNS:
            raise IntakeError(f"副本{source} 表头不符")
        for fields in reader:
            if not fields:
                continue
            if len(fields) != len(COLUMNS):
                raise IntakeError(f"副本{source} 第{reader.line_num}行列数不符")
            key = fields[0]
            if key not in GROUPS:
                raise IntakeError(f"副本{source} 第{reader.line_num}行编号不符")
            if key in rows:
                raise IntakeError(f"副本{source} {key} 编号重复")
            row = dict(zip(COLUMNS, fields))
            for col in FIXED:
                if template is not None and row[col] != template[key][col]:
                    raise IntakeError(f"副本{source} {key} {col} 固定列不符")
            for col in INPUT:
                value = row[col]
                if any(c not in "\r\n\t" and unicodedata.category(c).startswith("C") for c in value):
                    raise IntakeError(f"副本{source} {key} {col} 包含控制字符")
                if normalized(value).startswith(("=", "+", "-", "@")):
                    raise IntakeError(f"副本{source} {key} {col} 疑似表格公式，需人工复核")
            rows[key] = row
    except csv.Error:
        raise IntakeError(f"副本{source} 第{reader.line_num}行 CSV 格式不符") from None
    absent = GROUPS.keys() - rows.keys()
    if absent:
        raise IntakeError(f"副本{source} 缺少编号 " + "、".join(sorted(absent)))
    if template is None and (admission.pin(rows.values(), FIXED) != PIN or
                             any(rows[k]["问题"] != v for k, v in GROUPS.items())):
        raise IntakeError("模板固定列与收件基线不一致")
    return rows


@dataclass
class Sheet:
    rows: dict
    sources: dict

    def gaps(self, key):
        return [col for col in INPUT if missing(self.rows[key][col])]


def merge(copies):
    """Only blanks can be filled. Retain every source of a matching value."""
    if not copies:
        raise IntakeError("没有可检查的表格")
    rows, sources = {}, {}
    build = None
    for key in GROUPS:
        row = {col: copies[0][key][col] for col in FIXED}
        row.update(dict.fromkeys(INPUT, ""))
        by_col = {col: [] for col in INPUT}
        for number, copy in enumerate(copies, 1):
            other = copy[key]
            if len(copies) > 1 and missing(other[BUILD]) and any(other[c].strip() for c in INPUT[1:]):
                raise IntakeError(f"副本{number} {key} 缺少{BUILD}，禁止跨副本推定")
            if not missing(other[BUILD]):
                if build is None:
                    build = other[BUILD], number, key
                elif build[0] != other[BUILD]:
                    raise IntakeError(f"副本{build[1]} {build[2]} 与副本{number} {key} {BUILD} 不一致")
            for col in INPUT:
                value = other[col]
                if not value.strip():
                    continue
                if by_col[col] and row[col] != value:
                    raise IntakeError(f"副本{by_col[col][0]} 与副本{number} {key} {col} 冲突")
                row[col] = value
                by_col[col].append(number)
        rows[key], sources[key] = row, by_col
    return Sheet(rows, sources)


def render(rows):
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=COLUMNS)
    writer.writeheader()
    writer.writerows(rows[key] for key in GROUPS)
    return stream.getvalue().encode("utf-8-sig")


def destination(root, name):
    path = admission.parts(root, name)
    if (len(path) < 2 or path[0] != "build" or not path[-1].endswith(".csv")
            or any(p.startswith(".") for p in path)):
        raise IntakeError("输出仅允许仓库 build 下的新 CSV 文件")
    return path


@contextmanager
def output_dir(root, path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
    fd = os.open(root, flags)
    try:
        for piece in path[:-1]:
            child = os.open(piece, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        try:
            os.stat(path[-1], dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            yield fd
        else:
            raise IntakeError("输出文件已存在，禁止覆盖")
    finally:
        os.close(fd)


def publish(directory, leaf, data):
    """Install a complete, private file without replacing a concurrent writer."""
    stage = ".intake-" + secrets.token_hex(16)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
    fd = os.open(stage, flags, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(stage, leaf, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
    finally:
        os.unlink(stage, dir_fd=directory)


def report(sheet):
    print("R2～R4 收件核对。副本按输入顺序编号，仅列字段，不判签署或准入。")
    for group in ("R2", "R3", "R4"):
        keys = [key for key in GROUPS if GROUPS[key] == group]
        done = sum(not sheet.gaps(key) for key in keys)
        print(f"{group} 字段齐全 {done}/{len(keys)}")
        for key in keys:
            grouped = {}
            for col, numbers in sheet.sources[key].items():
                if numbers:
                    grouped.setdefault(tuple(numbers), []).append(col)
            parts = ["副本" + "+".join(map(str, nums)) + " " + "、".join(cols)
                     for nums, cols in grouped.items()]
            gaps = sheet.gaps(key)
            parts.append("缺 " + "、".join(gaps) if gaps else "待人工复核")
            print(key, *parts, sep="\t")


def run(root, paths, output=None, strict=False):
    template = parse(admission.canonical(root, TEMPLATE), 0)
    copies = []
    for number, path in enumerate(paths, 1):
        try:
            text = admission.canonical(root, path)
        except (OSError, ValueError, OverflowError):
            raise IntakeError(f"副本{number} 无法读取仓库内的 UTF-8 普通文件") from None
        copies.append(parse(text, number, template))
    sheet = merge(copies or [template])
    incomplete = any(sheet.gaps(key) for key in GROUPS)
    blocked = strict and incomplete
    if output is not None:
        path = destination(root, output)
        with output_dir(root, path) as fd:
            if not blocked:
                publish(fd, path[-1], render(sheet.rows))
    report(sheet)
    if output is not None:
        print("严格模式缺项，未生成文件" if blocked else "已生成新副本，须人工复核")
    return int(blocked)


def self_test():
    """Positive and negative cases use in-memory copies only."""
    from copy import deepcopy

    template = parse(admission.canonical(ROOT, TEMPLATE), 0)

    def check(cond):
        if not cond:
            raise IntakeError("合成收件用例未通过")

    base = {key: {**r, **dict.fromkeys(INPUT, "")} for key, r in template.items()}
    left, right = deepcopy(base), deepcopy(base)
    for row in (left["M01"], right["M01"]):
        row[BUILD] = "B"
    left["M01"][INPUT[1]] = '甲,乙"组"\r\n第二行\n第三行'
    right["M01"][INPUT[2]] = "窗口,01"
    right["M01"][INPUT[3]] = "角色"
    right["M01"][INPUT[4]] = "参考"
    right["M01"][INPUT[5]] = "待复核"
    content = render(left).decode("utf-8")
    check(parse(content, 1, template) == left)
    check(parse(content.removeprefix("\ufeff") + "\r\n", 1, template) == left)
    check(merge([left, right]).gaps("M01") == [INPUT[5]])
    right["M01"][INPUT[5]] = "记录"
    sheet = merge([left, right])
    check(not sheet.gaps("M01") and len(sheet.gaps("M02")) == 6)
    check(sheet.sources["M01"][BUILD] == [1, 2] and sheet.sources["M01"][INPUT[1]] == [1])
    check(sheet.sources["M01"][INPUT[2]] == [2])
    check(sheet.rows == merge([right, left]).rows)
    check(parse(render(sheet.rows).decode("utf-8"), 1, template) == sheet.rows)
    complete = {key: {**r, **dict.fromkeys(INPUT, "1")} for key, r in base.items()}
    complete["M17"][INPUT[1]] = "0"
    full = merge([complete])
    check(not any(full.gaps(key) for key in GROUPS))
    unbound = deepcopy(right)
    unbound["M01"][BUILD] = " "
    check(merge([unbound]).gaps("M01") == [BUILD, INPUT[1]])

    count = 0

    def reject(fn, *args):
        nonlocal count
        try:
            fn(*args)
        except ValueError:
            count += 1
        else:
            raise IntakeError("合成收件反例未拒绝")

    lines = render(base).decode("utf-8-sig").splitlines()
    check(parse("\n".join(lines[:1] + lines[:0:-1]), 1, template) == base)
    for bad in (lines[1:], lines[:-1], lines + lines[1:2], lines + ["M01,M02"],
                [lines[0].replace("编号", "X")] + lines[1:],
                [lines[0], '"'] + lines[1:], [lines[0], lines[1] + 'x"y'] + lines[2:]):
        reject(parse, "\n".join(bad), 1, template)
    for col in FIXED:
        changed = deepcopy(left)
        changed["M01"][col] = "X"
        reject(parse, render(changed).decode("utf-8"), 1, template)
    for value in ("=x", "+x", "-x", "@x", " \t＝x", "\n＠x", "\x00", "\u200b"):
        changed = deepcopy(right)
        changed["M01"][INPUT[-1]] = value
        reject(parse, render(changed).decode("utf-8"), 1, template)
    reject(merge, [left, unbound])
    for value in ("N/A", "—", "无", "待签", "未确认", "待验", "待测", "暂缺"):
        changed = deepcopy(complete)
        for row in changed.values():
            row[BUILD] = row["责任人"] = row["证据位置"] = value
        check(merge([changed]).gaps("M01") == [BUILD, "责任人", "证据位置"])
        reject(merge, [changed, changed])
    for col in INPUT:
        changed = deepcopy(right)
        changed["M01"][col] = "X"
        reject(merge, [sheet.rows, changed])
    changed = deepcopy(right)
    changed["M19"][BUILD] = "C"
    reject(merge, [changed])
    changed["M01"] = base["M01"]
    reject(merge, [left, changed])
    for name in ("new.csv", "../build/new.csv", "build/../new.csv", "build/.git/new.csv",
                 "build/new.py", "build/dir\\new.csv", "docs/new.csv"):
        reject(destination, ROOT, name)
    return count


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "收件参数错误，请参阅 --help。\n")


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("files", nargs="*", help="仓库内的完整 CSV 副本，默认检查原模板")
    parser.add_argument("--output", help="仅写入仓库 build 下已有目录中的新 .csv 文件")
    parser.add_argument("--strict", action="store_true", help="字段未齐返回 1 并阻止输出")
    parser.add_argument("--self-test", action="store_true", help="运行内存合成用例")
    args = parser.parse_intermixed_args()
    try:
        if args.self_test:
            if args.files or args.output is not None or args.strict:
                parser.error("exclusive")
            print(f"R2～R4 合成合并与 {self_test()} 项反例通过，未核验签署。")
            return 0
        return run(ROOT, args.files, args.output, args.strict)
    except IntakeError as exc:
        print(exc, file=sys.stderr)
    except (OSError, ValueError, OverflowError, csv.Error):
        print("请核对仓库内模板及输出目录的路径和权限。", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
