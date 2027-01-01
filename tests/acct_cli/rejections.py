"""One independent rejection or verified exclusion per PRE-05 command row."""
import argparse
import csv
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from matrix import cases, observation, require

LEDGER = Path(__file__).resolve().parents[2] / "docs/development/reviews/acct-workspace-rejections.csv"
OMITTED = {"gpasswd", "pwck", "grpck"}
HEADER = ("编号 批次 工具 PRE05规格 条件 原矩阵standard开启观测 原样例范围或拒绝原因 "
          "反例输入条件 standard开启预期退出 standard关闭预期退出 core开启预期退出 "
          "core关闭预期退出 裁剪范围").split()

# Frozen ordinal within each PRE-05 family. No shell expansion, stdin content
# or credential value. Paths are syntax probes under the --workspace contract.
HELP = ("--help extra", "帮助带多余参数", 2)
ROOT = ("--root invalid", "未开放切根", 2)
PREFIX = ("--prefix /other", "未授权前缀", 2)
PASSWORD = ("--password= leaf", "无导入授权，显式空参数", 2)
NAME = ("--badname leaf", "禁止名称例外", 2)
DUPLICATE = ("-o -u 3101 leaf", "禁止共享 UID", 2)
TAGS = [("-Z fixture leaf", "无标签后端", 2),
        ("--selinux-range fixture leaf", "无标签后端", 2)]
TESTS = {
    "chage": [("", "缺少账号", 2), ("-d 2031-02-29 leaf", "无效改密日期", 2),
              ("-E 2030-13-01 leaf", "无效到期日期", 2), HELP,
              ("-i leaf", "缺少列表选项", 2), ("-I -2 leaf", "宽限期超界", 2),
              ("--list absent", "账号缺失", 1), ("-m -2 leaf", "最短期限超界", 2),
              ("-M -2 leaf", "最长期限超界", 2), ROOT, PREFIX,
              ("-W -2 leaf", "警告期超界", 2)],
    "chpasswd": [("extra", "不接受位置参数", 2), ("-c", "缺少方法值", 2),
                 ("-e -e", "重复导入选项", 2), HELP, ("--md5", "禁止旧算法新写", 2),
                 ROOT, PREFIX, ("-s", "缺少轮数", 2)],
    "gpasswd": [("", "缺少目标组", 2), ("-a leaf absent", "添加成员时目标组缺失", 6),
                ("-d leaf absent", "移除成员时目标组缺失", 6), HELP,
                ("-Q invalid team", "未开放切根", 2),
                ("-r -R team", "清空与限制冲突", 2), ("-R -r team", "限制与清空冲突", 2),
                ("-A leaf absent", "管理员目标组缺失优先", 6),
                ("-M leaf absent", "名单目标组缺失", 6)],
    "groupadd": [("team", "组名已用", 9), ("-f -K GID_MIN=4200 team", "同名组超出收窄范围", 4),
                 ("-g 4100 fresh", "组号已用", 4), HELP,
                 ("-K GID_MIN=1 fresh", "试图放宽范围", 4),
                 ("-o -g 4100 fresh", "禁止共享 GID", 2),
                 ("--password= fresh", "无导入授权，显式空参数", 2),
                 ("-r -f fresh", "无独立系统强制许可", 2), ROOT, PREFIX,
                 ("-U absent fresh", "成员不存在", 10)],
    "groupdel": [("team", "主组在用", 8), ("--force team", "禁止强删组", 2), HELP, ROOT, PREFIX],
    "groupmod": [("", "缺少组名和变更", 2), ("-a team", "追加未给成员", 2),
                 ("-g 4101 team", "新组号已用", 4), ("--help aux extra", HELP[1], 2),
                 ("-n aux team", "新组名已用", 9),
                 ("-o -g 4101 team", "禁止共享 GID", 2),
                 ("--password= team", "无导入授权，显式空参数", 2), ROOT, PREFIX,
                 ("-U absent team", "成员不存在", 10)],
    "grpck": [("extra", "未声明只读便指定文件", 2), HELP, ("-r -r", "重复只读", 2),
              ROOT, ("-s -r", "排序与只读冲突", 1), ("-S -S", "重复静默", 2)],
    "pwck": [("extra", "未声明只读便指定文件", 2), ("--badname", "禁止名称例外", 2),
             HELP, ("-q -q", "重复静默", 2), ("-r -r", "重复只读", 2), ROOT,
             ("-s -r", "排序与只读冲突", 1)],
    "useradd": [("leaf", "账号名已用", 9), NAME, ("-b relative fresh", "相对基目录", 2),
                ("-c bad:value fresh", "注释含分隔符", 3), ("-d relative fresh", "相对家目录", 3),
                ("-D fresh", "默认模式带账号", 2), ("-e 2031-02-29 fresh", "无效到期日", 2),
                ("-f -2 fresh", "宽限期超界", 2), ("-F fresh", "无子 ID 后端", 2),
                ("-g absent fresh", "主组缺失", 6), ("-G absent fresh", "附属组缺失", 6), HELP,
                ("-k /etc/skel fresh", "缺少创建目录选项", 2),
                ("-K UID_MIN=1 fresh", "试图放宽范围", 4),
                ("--no-log-init fresh", "普通入口无独立许可", 2),
                ("-m -M fresh", "建树与禁建冲突", 2), ("-M -m fresh", "禁建与建树冲突", 2),
                ("-N -U fresh", "私组开关冲突", 2), ("-o -u 3100 fresh", "禁止共享 UID", 2),
                ("--password= fresh", "无导入授权，显式空参数", 2),
                ("-r -m fresh", "系统账号不交付目录", 2), ROOT, PREFIX,
                ("-s relative fresh", "相对登录程序", 2), ("-u 3100 fresh", "UID 已用", 4),
                ("-U -g team fresh", "私组与显式主组冲突", 2), *TAGS,
                ("-D -b relative", "默认基目录为相对路径", 3),
                ("-D -e 2031-02-29", "默认到期日无效", 3), ("-D -f -2", "默认宽限超界", 3),
                ("-D -g absent", "默认主组缺失", 6), ("-D -s relative", "默认登录程序相对路径", 3)],
    "userdel": [("absent", "账号缺失", 6), ("--force leaf", "禁止强删账号", 2), HELP,
                ("-r absent", "移除对象缺失", 6), ROOT, PREFIX, ("-Z leaf", "无标签后端", 2)],
    "usermod": [("", "缺少账号和变更", 2), ("-a leaf", "追加未给附属组", 2), NAME,
                ("-c bad:value leaf", "注释含分隔符", 3), ("-d relative leaf", "相对家目录", 3),
                ("-e 2031-02-29 leaf", "无效到期日", 2), ("-f -2 leaf", "宽限期超界", 2),
                ("-g absent leaf", "主组缺失", 6), ("-G absent leaf", "附属组缺失", 6),
                ("-l peer leaf", "新名称已用", 9), ("-L -U leaf", "锁定与解锁冲突", 2),
                ("-m leaf", "缺少目标目录", 2), DUPLICATE, PASSWORD,
                ("-r leaf", "移除未给附属组", 2), ROOT, PREFIX,
                ("-s relative leaf", "相对登录程序", 2), ("-u 3101 leaf", "新 UID 已用", 4),
                ("-U -L leaf", "解锁与锁定冲突", 2),
                *((f"-{flag} 5000-5001 leaf", "无子 ID 后端", 2) for flag in "vVwW"), *TAGS],
    "faillock": [("--user absent", "查询对象缺失", 1),
                 ("--user absent --reset", "定向清除对象缺失", 1),
                 ("extra", "位置参数非法或核心版不列举", 2),
                 ("--reset --reset", "重复重置或核心版未开放", 2),
                 ("--conf /other --user leaf", "非绑定来源或核心版未开放", 2)],
}


def state(space):
    snapshot = {}
    for p in [space, *space.rglob("*")]:
        st = p.lstat()
        require(stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode), "unexpected workspace entry")
        snapshot[p.relative_to(space)] = (st.st_mode, st.st_ino, st.st_nlink, st.st_mtime_ns,
                                          st.st_ctime_ns, p.read_bytes() if p.is_file() else None)
    return snapshot


def invoke(bindir, space, tool, *args):
    return subprocess.run([bindir / tool, "--workspace", space, *args],
                          cwd=space, input=b"", capture_output=True, timeout=20)


def exercise(bindir, space, core, gs):
    rows = []
    checked = 0
    catalog, examples = cases()
    require(sum(map(len, TESTS.values())) == 139, "unexpected rejection count")

    for tool, args in (("acct-init", ""), ("groupadd", "-g 4100 team"),
                       ("groupadd", "-g 4101 aux"), ("useradd", "-M -u 3100 -g team leaf"),
                       ("useradd", "-M -u 3101 -g aux peer")):
        require(invoke(bindir, space, tool, *args.split()).returncode == 0, f"bad setup for {tool}")
    require((space / "gshadow").is_file() == gs, "wrong gshadow profile")
    (space / "default").mkdir(mode=0o700)
    initial = space / "default/useradd"
    initial.write_bytes(b"LOG_INIT=no\n")
    initial.chmod(0o600)
    initial_state = state(space)
    for case in catalog:
        key = case["case_id"]
        tool, n, form = examples[key]
        args, reason, expected = TESTS[tool][n]
        spec = case["form"]
        if spec != "<base>":
            flags = {arg.split("=")[0] for arg in args.split()}
            require(any(word.rstrip(",") in flags for word in spec.split()
                        if word.startswith("-")), key + " option mismatch")
        if tool == "useradd":
            require(("-D" in args.split()) == (n == 5 or n >= 28), key + " wrong defaults mode")
        if key == "FL02":
            require("--reset" in args.split(), key + " not a directed reset")

        limits = []
        omitted = tool in OMITTED
        if omitted:
            require(case["core"] == "reject", key + " wrong exclusion")
            limits.append("core 不构建该工具")
        elif case["core"] == "reject":
            require(key in {"FL03", "FL04", "FL05"}, key + " wrong core limit")
            limits.append("core 保留工具但拒绝扩展")
        if key in {"gpasswd.05", "gpasswd.06", "gpasswd.07"}:
            limits.append("无 gshadow 不开放此变更")
        main_result = observation(key, tool, n, form, True, False)
        reduced = "入口关闭" if omitted else expected
        rows.append([key, case["batch"], tool, spec, case["condition"], *main_result, reason,
                     expected, expected, reduced, reduced, "，".join(limits) or "同一反例"])
        if core and omitted:
            require(not os.path.lexists(bindir / tool), key + " absent tool expected")
            continue
        checked += 1
        p = invoke(bindir, space, tool, *args.split())
        require(p.returncode == expected, f"{key} expected {expected} got {p.returncode}")
        require(not p.stdout and p.stderr, key + " unexpected streams")
        require(initial_state == state(space), key + " unexpected side effect")
    require(checked == (117 if core else 139), "unexpected active row count")
    return rows, checked


def membership(bindir, space, gs):
    """Additional standard-only cases outside the 139 rows."""
    def run(tool, *args, code=0):
        proc = invoke(bindir, space, tool, *args)
        require(proc.returncode == code, f"{tool} expected {code} got {proc.returncode}")
        if code:
            message = (b"Workspace or transaction check failed.\n" if code == 1 else
                       b"gpasswd: user 'absent' is not a member of 'team'\n"
                       if code == 3 and args[0] in ("-d", "--delete") else
                       b"gpasswd: user 'absent' does not exist\n" if code == 3 else
                       b"Invalid arguments or unsupported operation.\n")
            require(not proc.stdout and proc.stderr == message, "member diagnostic")
        else:
            require(not proc.stderr, tool + " unexpected diagnostic")
        return proc.stdout

    def acknowledge():
        event = run("acct-events")
        require(b" epoch=" in event, "expected notification")
        run("acct-events", "--ack", event[:32].decode("ascii"))
        require(not run("acct-events"), "extra notification")

    def change(args, members, admins=""):
        expected = b"Adding user leaf to group team\n" if args == ["-a", "leaf"] else b""
        require(run("gpasswd", *args, "team") == expected, "unexpected gpasswd output")
        for table in (["group", "gshadow"] if gs else ["group"]):
            rows = [line.split(":") for line in (space / table).read_text().splitlines()
                    if line.startswith("team:")]
            require(len(rows) == 1 and rows[0][-1] == members, table + " member list")
            if table == "gshadow":
                require(rows[0][-2] == admins, "administrator list")
        acknowledge()

    def reject(*args):
        before = state(space)
        run("gpasswd", *args, "team", code=2 if not gs and "-A" in args else 3)
        require(before == state(space), "changed before reservation")

    def cancel(*args):
        # No operation ID is exposed here. Compare only observable effects.
        report = run("acct-preflight")
        before = state(space)
        run("gpasswd", *args, "team", code=1)
        after = state(space)
        changes = {p for p in before.keys() | after.keys() if before.get(p) != after.get(p)}
        changes.discard(Path("."))
        private = Path(".acct.state")
        require(changes == {private} and before[private][-1] != after[private][-1],
                "expected private state change only")
        require(report == run("acct-preflight") and not run("acct-events"),
                "unexpected transaction or notification")

    run("acct-init")
    for command in (("groupadd", "team"), ("useradd", "-M", "leaf"), ("useradd", "-M", "peer")):
        run(*command)
        acknowledge()
    for flag in ("-a", "-d", "-A", "-M"):
        reject(flag, "absent")
    reject("-A", "absent,peer")
    reject("-M", "leaf,absent")
    reject("-A", "leaf", "-M", "peer,absent")
    reject("-M", "leaf", "-A", "absent,peer")
    cancel("-d", "peer")
    change(["-a", "leaf"], "leaf")
    cancel("-a", "leaf")
    if gs:
        change(["-A", "peer", "-M", "leaf,peer"], "leaf,peer", "peer")
        change(["-A", ""], "leaf,peer")
    else:
        reject("-A", "peer", "-M", "leaf,peer")
        reject("-A", "")
    change(["-M", ""], "")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--core", action="store_true")
    parser.add_argument("--gshadow", action="store_true")
    parser.add_argument("--csv", action="store_true")
    args = parser.parse_args()
    bindir = args.bin.resolve()
    with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="negative-") as tmp:
        rows, checked = exercise(bindir, Path(tmp).resolve(), args.core, args.gshadow)
    if not args.core:
        with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="member-") as tmp:
            membership(bindir, Path(tmp).resolve(), args.gshadow)
    stream = io.StringIO(newline="")
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerows([HEADER, *rows])
    raw = stream.getvalue().encode("utf-8-sig")
    if args.csv:
        sys.stdout.buffer.write(raw)
    else:
        require(raw == LEDGER.read_bytes(), "rejection fixture mismatch")
        print(f"139 rejection cases: checked={checked} absent={139-checked} "
              f"core={args.core} gshadow={args.gshadow}")


if __name__ == "__main__":
    main()
