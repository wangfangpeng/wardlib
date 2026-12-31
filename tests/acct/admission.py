"""E06 offline precheck. No material content, signatory or file name in reports.

--strict checks local dossier completeness only, never authorization. Remote
and controlled archives always require a human review. No URL dereferencing.
"""

import argparse
import csv
from dataclasses import dataclass, field
from datetime import date
import hashlib
import io
import os
from pathlib import Path
import re
import stat
import sys
import unicodedata

sys.dont_write_bytecode = True
import evidence

TEMPLATES = Path("docs/development/templates")
REGISTER = TEMPLATES / "libacct-entry.csv"
INDEX = TEMPLATES / "acct-e06-materials.csv"
TRACKER = TEMPLATES / "gate-a-tracker.csv"
COLUMNS = "条目 分项 登记证据 适用版本 材料类型 材料位置 文件SHA256 分支".split()
GATE_COLUMNS = "签署项 时点 建议责任团队 依据 交付物 签署人 签署日期 适用版本 构建 证据位置 状态 遗留事项".split()
DIRECT = "A B1 B2 B3.1 B3.2 B4.1 B4.2 B5.1 B5.2 B7.1 LIBC".split()
SCHEDULE = {
    **dict.fromkeys(DIRECT, ("准入", "阶段二前")),
    "B2": ("准入", "阶段一中期应签且欠签阻断阶段二"),
    "CLI": ("后置", "非PAM命令联调前"),
    "B1+B7": ("后置", "AT-16正式采样前"),
    "B5.3": ("后置", "相应模块前"),
    "B7.2": ("后置", "第三层开工前"),
    "B6": ("条件", "选用IPMI时"),
}
A_KEYS = ("A1", "A2", "A3", "A4")
EXIT = "阶段一退出"
PARTS = {k: A_KEYS + (EXIT,) if k == "A" else (k,) for k in SCHEDULE}
# SHA-256 over repr(sorted(tuple(row[:N]) ...)) for fixed columns only.
# Independently pin the owners and required deliverables at the reviewed baseline.
REG_PIN = "83b1ea24c05d73c38808aabc6967f294ab5f6deab7d76d7c13e2372f56543cfb"
A_PIN = "4eec4b08bdd03805893d0877512bfd4b99b7296999a8cbe88c0b86545ec8b568"
SAMPLING = "§8.3 / §9 / AT-16"
SIGNED = {"已签", "已签署", "已批准"}
MISSING = {"", "-", "–", "—", "无", "待填", "待定", "未填", "未定", "未签", "不适用",
           "待提供", "无数据", "n/a", "na", "tbd", "tbc", "todo", "none", "null", "pending",
           "unknown", "未提供", "未知", "待签署", "待确认", "未签署", "待验证"} | evidence.PENDING


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def blank(value):
    return unicodedata.normalize("NFKC", value).strip().casefold() in MISSING


def host_only(value):
    return bool(re.search(r"(?<![a-z0-9])host(?![a-z0-9])|宿主|仅预研",
                          unicodedata.normalize("NFKC", value).casefold()))


def parts(root, name, relative=False):
    """Lexical containment first. Never resolve a supplied symlink."""
    raw = os.fspath(name)
    require(raw and "\\" not in raw and ":" not in raw and
            not any(unicodedata.category(c).startswith("C") for c in raw), "invalid path")
    p = Path(raw)
    if p.is_absolute():
        require(not relative and p.is_relative_to(root), "outside repository")
        p = p.relative_to(root)
    require(p.parts and all(s not in ("", ".", "..") and s.casefold() != ".git"
                            for s in p.parts), "invalid path component")
    return p.parts


def consume(root, path, digest=False):
    """Pin the parent chain and refuse links, non-files and mutable snapshots."""
    directory = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(root, directory)
    try:
        for piece in path[:-1]:
            child = os.open(piece, directory, dir_fd=fd)
            os.close(fd)
            fd = child
        leaf = path[-1]
        initial = os.stat(leaf, dir_fd=fd, follow_symlinks=False)
        require(stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1 and initial.st_size > 0,
                "not a private regular file")
        with os.fdopen(os.open(leaf, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                               dir_fd=fd), "rb") as f:
            def identity(s):
                return (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size,
                        s.st_mtime_ns, s.st_ctime_ns)

            before = identity(initial)
            require(identity(os.fstat(f.fileno())) == before, "file changed")
            if digest:
                h = hashlib.sha256()
                for data in iter(lambda: f.read(65536), b""):
                    h.update(data)
                result = h.hexdigest()
            else:
                result = f.read().decode("utf-8-sig")
            require(f.tell() == initial.st_size and identity(os.fstat(f.fileno())) == before
                    and identity(os.stat(leaf, dir_fd=fd, follow_symlinks=False)) == before,
                    "file changed")
            return result
    finally:
        os.close(fd)


def read_rows(text, columns):
    reader = csv.DictReader(io.StringIO(text, newline=""), strict=True)
    require(reader.fieldnames == columns, "unexpected columns")
    records = list(reader)
    for r in records:
        require(None not in r and all(v is not None and v == v.strip()
                                      and not any(unicodedata.category(c).startswith("C") for c in v)
                                      for v in r.values()), "malformed row")
    return records


def pin(rows, fields):
    fixed = sorted(tuple(r[k] for k in fields) for r in rows)
    return hashlib.sha256(repr(fixed).encode()).hexdigest()


def fixed(registry, index, tracker):
    require(len(registry) == 16 and pin(registry, evidence.COLUMNS[:4]) == REG_PIN,
            "register definition changed")
    require(len(index) == 20 and {(r["条目"], r["分项"]) for r in index} ==
            {(k, part) for k in PARTS for part in PARTS[k]}, "material index changed")
    active = [r for r in tracker if r["签署项"] != "后续"]
    require(len(active) == 14 and len(tracker) == 19 and pin(tracker, GATE_COLUMNS[:5]) == A_PIN,
            "A obligations or subsequent milestones changed")
    # The original register grammar remains authoritative. Unrecognized
    # wording is reported for review, not silently promoted to a signature.
    stream = io.StringIO()
    writer = csv.DictWriter(stream, fieldnames=evidence.COLUMNS)
    writer.writeheader()
    for r in registry:
        state = r["状态"]
        if state not in evidence.RECORDED | evidence.PENDING:
            state = "待复核"
        writer.writerow({**r, "状态": state})
    stream.seek(0)
    evidence.register(stream, SCHEDULE)
    return active


@dataclass
class Finding:
    gaps: set = field(default_factory=set)
    indexed: set = field(default_factory=set)
    verified: set = field(default_factory=set)
    inactive: bool = False

    def complete(self, key):
        return not self.gaps and self.verified == set(PARTS[key])


def valid_date(value):
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        return False
    try:
        return date.fromisoformat(value) <= date.today()
    except ValueError:
        return False


def signature(r, item, part=None):
    key = part or r["条目"]
    prefix = part + "/" if part else ""
    allowed = SIGNED
    if key == "A":
        allowed = {"已验收"}
    elif key == "LIBC":
        allowed = {"已验", "已验收"}
    if r["状态"] not in allowed:
        item.gaps.add(prefix + "状态待核")
    for col in ("签署人", "适用版本", "证据位置" if part else "证据"):
        if blank(r[col]):
            item.gaps.add(prefix + "缺" + col)
        elif host_only(r[col]):
            item.gaps.add(prefix + "仅HOST")
    value = r["签署日期" if part else "日期"]
    if not valid_date(value):
        item.gaps.add(prefix + ("缺日期" if not value else "日期需核"))


def associate(r, parent, item, lookup):
    """Return a duplicate-detection token only. Contents are never interpreted."""
    key, part = r["条目"], r["分项"]
    prefix = part + "/" if key == "A" else ""
    kind, location, digest = r["材料类型"], r["材料位置"], r["文件SHA256"]
    if key == "B2" and (r["分支"] not in ("A", "B") or parent["状态"] == "保留两支"):
        item.gaps.add("缺唯一分支")
        if not any(r[c] for c in COLUMNS[2:7]):
            item.gaps.add("缺索引")
        return None
    if key != "B2" and r["分支"]:
        item.gaps.add("非B2分支")
        return None
    if not any(r[c] for c in COLUMNS[2:7]):
        item.gaps.add(prefix + "缺索引")
        return None
    if kind == "HOST" or any(host_only(r[c]) for c in COLUMNS[2:6]):
        item.gaps.add(prefix + "仅HOST")
        return None
    if blank(r["登记证据"]) or r["登记证据"] != parent["证据"]:
        item.gaps.add(prefix + "登记未关联")
        return None
    if blank(r["适用版本"]) or r["适用版本"] != parent["适用版本"]:
        item.gaps.add(prefix + "版本不符")
        return None
    if blank(location) or kind not in ("本地", "远程", "档案"):
        item.gaps.add(prefix + "索引待核")
        return None
    if digest and not re.fullmatch(r"[0-9a-f]{64}", digest):
        item.gaps.add(prefix + "摘要格式")
        return None
    if kind != "本地":
        item.indexed.add(part)
        item.gaps.add(prefix + "仅索引需人工核验")
        return None
    try:
        components = parts(Path("/"), location, relative=True)
        actual = lookup(components)
    except (ValueError, OSError, OverflowError):
        item.gaps.add(prefix + "本地副本不可核")
        return None
    item.indexed.add(part)
    if not actual:
        item.gaps.add(prefix + "未提供材料目录")
    elif not digest:
        item.gaps.add(prefix + "本地副本未比摘要")
    elif digest != actual:
        item.gaps.add(prefix + "摘要不符")
    else:
        item.verified.add(part)
    return actual


def inspect(registry, index, tracker, lookup):
    active = fixed(registry, index, tracker)
    by_id = {r["条目"]: r for r in registry}
    result = {key: Finding() for key in SCHEDULE}
    a, perf = by_id["A"], by_id["B1+B7"]
    for key, row in by_id.items():
        if key == "B6" and row["状态"] == "首版关闭":
            result[key].inactive = True
            continue
        signature(row, result[key])
        if (key in DIRECT or key == "B1+B7") and not blank(row["适用版本"]) and (
                row["适用版本"] != a["适用版本"]):
            result[key].gaps.add("批次版本需映射")
    links = {r["分项"]: {r["登记证据"], r["材料位置"]} for r in index if r["条目"] == "A"}
    if len({r["构建"] for r in active if not blank(r["构建"])}) > 1:
        result["A"].gaps.add("首发构建需映射")
    for row in active:
        key = row["签署项"]
        signature(row, result["A"], key)
        if blank(row["构建"]):
            result["A"].gaps.add(key + "/缺构建")
        elif host_only(row["构建"]):
            result["A"].gaps.add(key + "/仅HOST")
        if not blank(row["适用版本"]) and row["适用版本"] != a["适用版本"]:
            result["A"].gaps.add(key + "/版本需映射")
        if valid_date(row["签署日期"]) and valid_date(a["日期"]) and row["签署日期"] > a["日期"]:
            result["A"].gaps.add(key + "/晚于退出")
        if (row["依据"] == SAMPLING and valid_date(row["签署日期"]) and
                valid_date(perf["日期"]) and row["签署日期"] > perf["日期"]):
            result["A"].gaps.add("A3/测量方法晚于B1+B7")
        if not blank(row["证据位置"]) and row["证据位置"] not in links[key]:
            result["A"].gaps.add(key + "/证据需映射")
        if row["遗留事项"].casefold() not in {"", "无", "无遗留", "不适用", "n/a"}:
            result["A"].gaps.add(key + "/遗留待核")
    seen = {}
    for r in index:
        key, part = r["条目"], r["分项"]
        if result[key].inactive:
            if any(r[c] for c in COLUMNS[2:]):
                result[key].gaps.add("条件未触发但索引待核")
            continue
        token = associate(r, by_id[key], result[key], lookup)
        if token and (key in DIRECT or key == "B1+B7"):
            # A1–4 may share the signed package, never the exit report.
            label = (key, "联签" if part in A_KEYS else part)
            other = seen.setdefault(token, label)
            if other != label:
                for owner in (key, other[0]):
                    result[owner].gaps.add("重复材料待核")
    if not result["B1+B7"].complete("B1+B7"):
        result["A"].gaps.add("B1+B7先决材料待核")
    if valid_date(a["日期"]) and valid_date(perf["日期"]) and perf["日期"] > a["日期"]:
        result["A"].gaps.add("B1+B7晚于退出")
    return result


def canonical(root, path):
    return consume(root, parts(root, path))


def scan(root, register, index, materials_dir, gate_a=TRACKER):
    root = Path(root)
    manifest = canonical(evidence.ROOT, evidence.MANIFEST)
    require(evidence.milestones(manifest) == SCHEDULE, "milestone drift")
    registry = read_rows(canonical(root, register), evidence.COLUMNS)
    index_rows = read_rows(canonical(root, index), COLUMNS)
    tracker = read_rows(canonical(root, gate_a), GATE_COLUMNS)
    base = parts(root, materials_dir) if materials_dir is not None else None
    return inspect(registry, index_rows, tracker,
                   lambda name: consume(root, base + name, digest=True) if base else None)


def ready(result):
    return all(result[key].complete(key) for key in DIRECT)


def report(result):
    print("E06 仅核登记与本地材料，不能自动签署或授权准入。")
    for stage in ("准入", "后置", "条件"):
        keys = [k for k, (s, _) in SCHEDULE.items() if s == stage]
        items = sum(len(PARTS[k]) for k in keys)
        indexed = sum(len(result[k].indexed) for k in keys)
        verified = sum(len(result[k].verified) for k in keys)
        print(f"{stage} {len(keys)} 项，材料分项 {items}，已关联索引 {indexed}，摘要相符 {verified}")
        for key in keys:
            row = result[key]
            empty = "首版关闭，条件未触发" if row.inactive else "待人工核验"
            print(key, "、".join(sorted(row.gaps)) or empty, sep="\t")
    print("本地材料齐备，仍需逐项人工核验" if ready(result) else "本地材料预检未齐，保持 PRE")



def self_test():
    """Local synthetic assertions only. The official CSVs are never changed."""
    from copy import deepcopy

    def token(path):
        return hashlib.sha256("/".join(path).encode()).hexdigest()

    registry = read_rows(canonical(evidence.ROOT, REGISTER), evidence.COLUMNS)
    index = read_rows(canonical(evidence.ROOT, INDEX), COLUMNS)
    tracker = read_rows(canonical(evidence.ROOT, TRACKER), GATE_COLUMNS)
    required = DIRECT + ["B1+B7"]
    for r in registry:
        key = r["条目"]
        r.update(状态="首版关闭" if key == "B6" else "待复核", 适用版本="", 签署人="", 日期="", 证据="")
        if key in required:
            r.update(状态={"A": "已验收", "LIBC": "已验"}.get(key, "已签"),
                     适用版本="V1", 签署人="T", 日期="2025-01-01", 证据=key + "-ref")
    for r in index:
        key, part = r["条目"], r["分项"]
        r.update(dict.fromkeys(COLUMNS[2:], ""))
        if key in required:
            name = "package" if part in A_KEYS else part
            r.update(材料类型="本地", 材料位置=name, 文件SHA256=token((name,)),
                     登记证据=key + "-ref", 适用版本="V1", 分支="A" if key == "B2" else "")
    for r in tracker:
        if r["签署项"] in A_KEYS:
            r.update(状态="已签", 签署日期="2025-01-01", 签署人="T", 适用版本="V1",
                     构建="S1", 证据位置="A-ref", 遗留事项="")
    original = (registry, index, tracker)
    baseline = inspect(*original, token)
    require(ready(baseline) and baseline["B6"].inactive, "synthetic baseline")
    count = 0
    for table, ident, col, value in (
            (0, "B1", "日期", "2025-02-29"), (0, "B2", "签署人", ""),
            (0, "B2", "时点", "阶段二前"), (0, "B2", "责任", "T"),
            (0, "B2", "状态", "保留两支"), (0, "B5.2", "状态", "首版关闭"),
            (0, "A", "状态", "已确认"), (0, "LIBC", "状态", "已确认"),
            (0, "A", "状态", "已签"), (0, "LIBC", "状态", "已签"),
            (0, "B3.2", "状态", "待复核"), (0, "B1+B7", "状态", "待签"),
            (0, "B1+B7", "日期", "2025-01-02"), (0, "CLI", "时点", "阶段二前"),
            (0, "B4.2", "证据", "n/a"), (0, "B3.1", "日期", "9999-01-01"),
            (1, "B2", "分支", ""), (1, "B2", "分支", "A/B"), (1, "B1", "分支", "B"),
            (1, "A2", "适用版本", "V2"), (1, "A3", "登记证据", "other"),
            (1, "B1", "材料类型", "HOST"), (1, "B1", "材料位置", "HOST/only"),
            (1, "B1", "材料位置", "TBD"), (1, "B3.1", "文件SHA256", "0"*64),
            (1, "B3.2", "文件SHA256", "bad"), (1, "B5.2", "材料位置", "../deny"),
            (1, "B4.1", "材料位置", "/deny"), (1, "B4.2", "材料位置", "https://deny"),
            (1, "B3.2", "分项", "B3.1"), (2, "A2", "签署人", "待签"),
            (2, "A3", "签署日期", "2025-01-02"), (2, "A1", "适用版本", "V2"),
            (2, "A4", "状态", "待确认"), (2, "A1", "构建", "HOST-only"),
            (2, "A4", "构建", "S2"), (2, "后续", "时点", "阶段二前"),
            (2, "A2", "证据位置", "TBD"), (2, "A2", "证据位置", "unrelated"),
            (2, "A1", "遗留事项", "open"), (2, "A1", "遗留事项", "待复核"),
            (2, "A1", "遗留事项", "TBD")):
        changed = deepcopy(original)
        field_name = ("条目", "分项", "签署项")[table]
        row = next(r for r in changed[table] if r[field_name] == ident)
        row[col] = value
        try:
            blocked = not ready(inspect(*changed, token))
        except ValueError:
            blocked = True
        require(blocked, "missed mutation")
        count += 1
    for table in range(3):
        for mutation in ("missing", "duplicate"):
            changed = deepcopy(original)
            rows = changed[table]
            rows.remove(next(r for r in rows if r.get("签署项") != "后续"))
            if mutation == "duplicate":
                rows.append(rows[0])
            try:
                inspect(*changed, token)
            except ValueError:
                count += 1
            else:
                raise ValueError("changed scope")
    for ident in ("B1+B7", "B1"):
        changed = deepcopy(original)
        for table in changed[:2]:
            next(r for r in table if r["条目"] == ident)["适用版本"] = "V2"
        require(not ready(inspect(*changed, token)), "mixed versions")
        count += 1
    changed = deepcopy(original)
    next(r for r in changed[0] if r["条目"] == "A")["日期"] = "2025-01-03"
    next(r for r in changed[2] if r["依据"] == "CMP-05")["签署日期"] = "2025-01-02"
    require(ready(inspect(*changed, token)), "unrelated A3 date")
    next(r for r in changed[2] if r["依据"] == SAMPLING)["签署日期"] = "2025-01-02"
    require(not ready(inspect(*changed, token)), "late method")
    count += 1
    b2 = next(r for r in index if r["条目"] == "B2")
    b2["分支"] = "B"
    require(ready(inspect(*original, token)), "second branch")
    require(not ready(inspect(*original, lambda path: None)), "missing directory")
    count += 1
    # Distinct file names cannot stand in for independent exit material.
    exit_row = next(r for r in index if r["分项"] == EXIT)
    exit_row["文件SHA256"] = token(("package",))
    same = inspect(*original, lambda path: token(("package",)) if path == (EXIT,) else token(path))
    require("重复材料待核" in same["A"].gaps, "identical package")
    count += 1
    exit_row["文件SHA256"] = ""
    for kind in ("本地", "远程", "档案"):
        exit_row["材料类型"] = kind

        def lookup(path):
            require(kind == "本地" or path != (EXIT,), "remote dereferenced")
            return token(path)

        f = inspect(*original, lookup)["A"]
        require(EXIT in f.indexed and EXIT not in f.verified, "index only")
        count += 1
    return count


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "E06 参数错误，请参阅 --help。\n")


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--register", default=REGISTER, help="登记副本，路径相对仓库根目录")
    parser.add_argument("--index", default=INDEX, help="材料索引副本")
    parser.add_argument("--gate-a", default=TRACKER, help="A1～4 签署明细副本")
    parser.add_argument("--materials-dir", help="仓库内的离线材料目录，材料位置相对此目录")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--strict", action="store_true", help="仅查本地材料及摘要齐备性，缺项返回 1")
    mode.add_argument("--self-test", action="store_true", help="仅运行内存反例")
    args = parser.parse_args()
    try:
        if args.self_test:
            print(f"E06 内存反例 {self_test()} 项通过，未核验签署。")
            return 0
        found = scan(evidence.ROOT, args.register, args.index, args.materials_dir, args.gate_a)
    except (ValueError, OSError, OverflowError, csv.Error):
        print("E06 请核对仓库内副本、表结构、时点及已登记的签署字段。", file=sys.stderr)
        return 2
    report(found)
    return int(args.strict and not ready(found))


if __name__ == "__main__":
    sys.exit(main())
