"""Cross-check the R15 and R17 HOST exceptions, without writing a controlled CMP-05 ledger."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
import io
import shlex
import sys

import pair_coverage as pairs
from pair_coverage import HERE, REF, require, table
from pam_pairs import plans as pam_plans
from shadow_pairs import plans as shadow_plans

OUT = pairs.REPORT.with_name("acct-pre05-deltas.csv")
BUILD = "{} HOST standard / gshadow ON"
PENDING = "未准入，待测试团队独立复核、产品负责人逐项终审"
FORMAL = ("设备镜像及架构 设备包及补丁 候选构建及链接 适用性与实际调用方 研发影响记录 独立复核人及依据 "
          "终审结论 产品负责人签名 批准日期 批准记录 正式差分日期 设备复测结果 设备复测证据").split()
FIELDS = ("差异编号 编号 合成样本 批次 命令规格 合成参数 参照版本 参照构建 参照身份 HOST候选版本 "
          "对照条件 参照退出码 HOST退出码 参照变化文件 HOST变化文件 "
          "参照stdout字节 HOSTstdout字节 参照stderr字节 HOSTstderr字节 差异字段 "
          "已有选择 差异原因 可能受影响调用方 调用影响及风险 产品预期与处置建议 回归用例 证据 准入状态 "
          "参照stdout_SHA256 HOSTstdout_SHA256 参照stderr_SHA256 HOSTstderr_SHA256").split() + FORMAL
# Any new behavior requires a deliberate review of the projections and the dispositions.
FROZEN = {
    REF / "pre05_shadow.tsv": "1f1980e1c63c0b40d0185589155f6b5485aac5150fc5980c64dc97ef22b251fc",
    REF / "pre05_pam.tsv": "6bb9d401c2dfdabf9676eafc7b135f826d87f0d9f2f720da91403ad3d3f1438d",
    HERE / "oracle_shadow.sh": "973fc6bb372e7f49408aece9d39def15794411b140de492f45314c10dc99ea62",
    HERE / "oracle_shadow_effects.tsv": "6fd47c817abf1e3436530b4ea943dc238f81db51f117f5126e6e3c211b487b3a",
    HERE / "usage_parts.tsv": "89b65c7f65cfdc81fc047c92abd39431d72d04c8a1dac99d348830fe661817e2",
    HERE / "pam_pairs.tsv": "9e6430829b447e05b92306d4e69113bef79564f37ff8bf2aa60bff9687ef9d6d",
}
FILES = ("passwd", "shadow", "group", "gshadow", "default/useradd")
SELECTORS = {
    "dir-empty": ("上游目录有空记录", "指定计数目录的查询程序", "无法读取指定目录的空记录"),
    "conf-empty": ("上游配置指向空记录", "显式指定配置的运维工具", "按配置查询未得到空表头"),
    "dir-conf-empty": ("上游目录和配置合用", "同时指定目录和配置的管理脚本", "无法沿用两项联合选择"),
    "dir-absent": ("上游目录缺失", "区分参数和目录错误的巡检程序", "同为退出 2，按目录故障处理会误判"),
    "conf-absent": ("上游配置缺失", "按配置错误码分派的脚本", "配置缺失与选择器拒绝进入不同分支"),
}


def pam_impact(case, probe):
    if case in {"FL01", "FL02"}:
        action = "定向查询" if case == "FL01" else "定向清除"
        return ("上游错误带客体调用路径，预览用命令短名", action + "的诊断解析器",
                "按程序绝对路径匹配会漏掉未知目标",
                "保留原始两种长度。另按短名复测，不折算为本例一致。确认拒绝无写入")
    if probe == "list-empty":
        return ("原版可列出空记录表头，预览全域列举保留内部编号和状态", "全域锁定状态报表",
                "按名称和表头分列的解析器可能错配目标", "保留授权范围，复核单目标、全域列举与非空记录的格式")
    if probe == "list-absent":
        return ("物理目录缺失与有效空计数簿不等价", "按退出码探测目录的巡检程序",
                "把空集成功误作物理目录健康", "分测缺失目录和有效空簿，核实设备存储及故障检测，查询不新建记录")
    if probe == "reset-all-absent":
        return ("原版缺目录，预览对有效空簿确认未变并写操作回执", "批量清除及重试程序",
                "退出成功或回执写入可能被误作已清除记录", "分测缺失目录和有效空簿。核对原操作号、OLD 及无新增记录或通知")
    require(case == "FL05" and probe in SELECTORS, "unclassified faillock case")
    condition, caller, risk = SELECTORS[probe]
    return (condition + "，预览先拒绝域外选择器", caller, risk,
            "不放宽路径范围。分测许可目录、配置、组合及缺失条件，拒绝时原域不变")


def impact(case, probe, tool, prefix):
    """Record engineering recommendations separately from formal dispositions."""
    if case.startswith("FL"):
        return pam_impact(case, probe)
    if (case, probe) == ("chage.01", "rollover"):
        return ("上游接受非闰年 2 月 29 日并改表，预览拒绝无效日历日", "通过日期设置期限的迁移脚本",
                "原先自动顺延的日期将被拒绝，账户期限不更新", "继续严格校验。分别核对非法日不写入和合法闰日成功")
    if prefix:
        return (f"错误前缀一致（{prefix['ref_prefix_bytes']} 字节），后缀改用工作区帮助",
                tool + " 的错误解析或参数检查脚本", "按完整错误文本或行号匹配会漏判参数错误",
                "保持拒绝和工作区说明。分核前缀、帮助后缀及整段错误，不能用前缀通过代替完整输出")
    if case in {"chage.03", "chpasswd.03", "gpasswd.03", "grpck.01", "pwck.02", "useradd.11", "userdel.02"}:
        return ("帮助列出工作区入口、实际支持的选项和权限限制", tool + " 的能力探测脚本或操作手册",
                "按原版帮助行序或选项全集判断能力会出错", "保留限制说明，两种帮助拼写分别核对。不得初始化或写入目录")
    if case == "gpasswd.02":
        return ("原版在拒绝前打印移除提示，预览仅在提交成功后打印", "根据移除提示更新清单的管理程序",
                "失败提示可能被误认成成功修改", "失败保持静默标准输出。分别验证已提交和已拒绝时的双流与成员表")
    if tool in {"pwck", "grpck"}:
        return ("原版回显坏行并提示删除，预览只向标准错误报告位置", tool + " 的交互驱动或文件巡检脚本",
                "只检查标准输出会漏报，等待删除提示会失效", "只读定位且不回显原行。按退出 2 核对位置和表、备份、状态文件均不变")
    if case == "useradd.14":
        existing = probe == "existing"
        return ("预览先校验独立授权，普通入口无跳过登录记录初始化的权限", "带 -l 的装机或批量建号脚本",
                "重名退出码被授权拒绝替代" if existing else "建号中止，后续步骤可能找不到账号",
                "维持授权前置条件。分测专用授权和普通入口，拒绝不建号，不以重名检查替代授权")
    if case == "useradd.20":
        return ("系统账号使用普通默认主组，预览要求系统组范围", "服务账号初始化程序",
                "依赖普通默认组的建号流程中止", "先核实设备系统号段与主组配置，正测合法系统组，反测普通组拒绝")
    if (case, probe) == ("useradd.32", "short"):
        return ("同值 shell 设置下原版补写默认文件，预览不重写", "依赖配置重写触发后续动作的部署脚本",
                "退出成功但没有文件变化事件", "区分同值与真正变更。核对有效值、备份和回执，确认调用方是否依赖重写")
    require(case in {"useradd.03", "useradd.23", "useradd.32", "usermod.03", "usermod.17"}
            and probe == "invalid", f"unclassified case {case}/{probe}")
    field = "注释" if case.endswith(".03") else "shell 路径"
    return ("预览不回显不合规的" + field, tool + " 的输入纠错界面或日志解析器",
            "不能从错误消息提取原输入", "保留脱敏，核验退出 3 和无写入，按字段定位错误")


def decision(key, fields):
    # A development choice never changes the reference outcome or signs a row.
    case, probe = key
    if key == ("chage.01", "rollover"):
        return "既有选择，严格校验日历日"
    if key == ("useradd.32", "short"):
        return "同值不轮换配置，现有工程行为，未单独决策"
    if case in {"useradd.14", "useradd.20"}:
        return "R15-02 A，跳过登录记录初始化须独立授权，系统账号主组须在系统组范围"
    if case.startswith("FL"):
        return "R15-03 A，保留受控计数域，按 B4 适配"
    require(set(fields) <= {"stdout", "stderr"}, f"unexpected non-display difference {case}/{probe}")
    return "R15-01 A，保留自研帮助、脱敏诊断和提交后提示"


def changes(mask):
    bits = int(mask)
    require(0 <= bits < 1 << len(FILES), "bad five-file mask")
    return "、".join(f for i, f in enumerate(FILES) if bits & (1 << i)) or "五表无变化"


def render(r15=False):
    for path, digest in FROZEN.items():
        require(sha256(path.read_bytes()).hexdigest() == digest, "review paired inputs " + path.name)
    # The summary independently checks all source/effect joins, lengths, digests
    # and equality flags. Recompute the fields again here for the individual rows.
    summary, _ = pairs.checked(r15)
    build = BUILD.format("R15" if r15 else "R17")
    ids = list(csv.DictReader(io.StringIO(summary.decode("utf-8-sig"))))
    scope = {(s["编号"], p) for s in ids for p in s["仍有差异的样例"].split("、") if p}
    specs = table(REF / "pre05_commands.tsv", 139, True)
    prefixes = table(HERE / "usage_parts.tsv", 14)
    commands = shadow_plans()
    pam = {(r["case_id"], r["probe"]): (mode, args) for r, mode, _, args in pam_plans()}
    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_ALL, lineterminator="\n")
    writer.writerow(FIELDS)
    emitted = set()
    totals = Counter()
    choices = Counter()
    mismatched_exit = set()
    for family, count in (("shadow", 119), ("pam", 13)):
        ref = table(REF / f"pre05_{family}.tsv", count)
        host = table(HERE / f"{family}_pairs.tsv", count, r15=r15)
        shadow = family == "shadow"
        require(ref.keys() == (commands if shadow else pam).keys(), "missing command")
        for key, a in ref.items():
            case, probe = key
            b, spec = host[key], specs[case]
            tool = spec["tool"]
            require(all(spec[c] == a[c] for c in ("tool", "upstream", "build", "actor")), "unknown build")
            fields = []
            if a["exit"] != b["preview_exit"]:
                fields.append("退出码")
                mismatched_exit.add(case)
            if shadow:
                _, args = commands[key]
                condition = "仅比 passwd、shadow、group、gshadow、default/useradd 内容变化集合"
                old, current = changes(b["original_changed"]), changes(b["preview_changed"])
                if old != current:
                    fields.append("变化文件")
            else:
                mapping, args = pam[key]
                require(mapping == b["mapping"] and b["state_changed"] in {"0", "1"}, "bad state")
                condition = {"selector": "按原客体参数检查选择器",
                             "zero-record": "零计数记录夹具",
                             "no-record": "缺目录与有效空簿的替代对照"}[mapping] + "，文件集合不可比"
                old = "未作同口径文件比较"
                current = ".acct.state（含操作回执）" if b["state_changed"] == "1" else "私有工作区文件无变化"
            sizes, hashes = [], []
            for stream in ("stdout", "stderr"):
                length, digest = stream + "_bytes", stream + "_sha256"
                sizes.extend((a[length], b["preview_" + length]))
                hashes.extend((a[digest], b["preview_" + digest]))
                if sizes[-2] != sizes[-1] or hashes[-2] != hashes[-1]:
                    fields.append(stream)
            if not fields:
                continue
            require(key in scope and key not in emitted, "unlisted or duplicate delta")
            emitted.add(key)
            totals.update([family, *fields])
            form = tool + (" -D " if spec["condition"] == "-D" else " ") + spec["form"]
            sample = shlex.join([tool, *("<不合规字段>" if v == "bad:field" else v for v in args)])
            policy = decision(key, fields)
            choices[policy.split("，")[0]] += 1
            tests = f"workspace.{family}_pairs · {case}/{probe}"
            report = "acct-pam-pairs.md"
            if shadow:
                report = "acct-shadow-pairs.md"
                if key in prefixes or "--help" in spec["form"]:
                    tests += "、workspace.usage_pairs"
                    report = "acct-cli-observations.md"
                elif tool in {"pwck", "grpck"}:
                    tests += "、workspace.read_checks"
                elif case in {"useradd.14", "useradd.20", "useradd.32"}:
                    tests += "、workspace." + {"useradd.14": "no_log", "useradd.20": "system_ids",
                                             "useradd.32": "configuration"}[case]
            else:
                tests += "、workspace.fail_admin"
            evidence = (f"../../../tests/acct/pre05_{family}.tsv · "
                        f"../../../tests/acct_cli/{family}_pairs.tsv · {report}")
            row = [f"R15-STD-GS/{case}/{probe}", case, probe, spec["batch"], form, sample,
                   a["upstream"], a["build"], a["actor"], build, condition, a["exit"],
                   b["preview_exit"], old, current, *sizes, "、".join(fields), policy,
                   *impact(case, probe, tool, prefixes.get(key)), tests, evidence, PENDING,
                   *hashes, *([""] * len(FORMAL))]
            require(len(row) == len(FIELDS), "wrong schema")
            writer.writerow(row)
    policies = {"R15-01 A": 40, "R15-02 A": 3, "R15-03 A": 10, "既有选择": 1}
    if r15:
        policies["同值不轮换配置"] = 1
    require(choices == policies, "decision mapping changed")
    require(emitted == scope and len(emitted) == 54 + int(r15) and len({c for c, _ in emitted}) == 40 and
            prefixes.keys() <= emitted and len(mismatched_exit) == 6, "exception set changed")
    require(totals == {"shadow": 44 + int(r15), "pam": 10, "退出码": 10,
                       "变化文件": 3 + int(r15), "stdout": 25, "stderr": 38}, "field totals changed")
    return output.getvalue().encode("utf-8-sig")


def checked(r15=False):
    archive = render(True)
    require(archive == OUT.read_bytes(), "stale, missing or annotated R15 exceptions")
    current = render(False)
    # Preserve the original exception IDs for audit. Only the measurement
    # version changes on surviving rows, including all empty approval fields.
    rows = list(csv.reader(io.StringIO(archive.decode("utf-8-sig"))))
    expected = [rows[0]]
    for row in rows[1:]:
        if tuple(row[1:3]) != pairs.OLD_ID:
            row[FIELDS.index("HOST候选版本")] = BUILD.format("R17")
            expected.append(row)
    require(list(csv.reader(io.StringIO(current.decode("utf-8-sig")))) == expected,
            "R17 changed another exception or disposition")
    return archive if r15 else current


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", action="store_true")
    parser.add_argument("--r15", action="store_true", help="select the archived R15 comparison")
    args = parser.parse_args()
    data = checked(args.r15)
    if args.csv:
        sys.stdout.buffer.write(data)
    else:
        print("R15" if args.r15 else "R17", "standard with gshadow,", 55 if args.r15 else 54,
              "differences on 40 IDs, 10 different exits on 6 IDs, no signoff")
