"""Run one synthetic HOST example per PRE-05 row. This is not a differential verdict.

No system executables, ordinary account data, credential material or external services.
The 139 rows share setup and run sequentially in one temporary workspace. Later
rows can depend on earlier edits. Reports carry IDs and observations only.
"""
import argparse
from collections import Counter
import csv
import hashlib
import io
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "acct"))
from entry import reviewed_cases

# Index by the published ".NN" suffix (one-based for FL). Rows run in their
# reviewed order in one fresh workspace. @ follows the fixture across rename.
# No diagnostic, field, argv or stdin contents are copied into the CSV.
PLANS = {
    "chage": ["@", "-d 2024-02-29 @", "-E 2029-12-01 @", "--help", "-i -l @",
              "-I 2 @", "--list @", "-m 2 @", "-M 60 @", "-R missing @", "-P missing @", "-W 3 @"],
    "chpasswd": ["", "-c unsupported", "-e", "--help", "-m", "-R missing", "-P missing", "-s 1"],
    "gpasswd": ["ops", "-a @ ops", "-d @ ops", "--help", "-Q missing ops", "-r ops", "-R ops",
                "-A @ ops", "-M @ ops"],
    "groupadd": ["NEW", "-f team", "-g 5550 NEW", "--help", "-K GID_MIN=5600 NEW",
                 "-o -g 2000 NEW", "-p", "-r NEW", "-R missing NEW", "-P missing NEW", "-U @ NEW"],
    "groupdel": ["dropgroup", "-f team", "--help", "-R missing team", "-P missing team"],
    "groupmod": ["team", "-a -U @ xtest", "-g 2222 xtest", "--help", "-n ytest xtest",
                 "-o -g 2000 ytest", "-p", "-R missing ytest", "-P missing ytest", "-U guest ytest"],
    "grpck": ["", "--help", "-r", "-R missing -r", "-s", "-r -S"],
    "pwck": ["", "--badname -r", "--help", "-q -r", "--read-only", "-R missing -r", "-s"],
    "useradd": ["NEW", "--badname NEW", "-b /unused NEW", "-c Test NEW", "-d /private/demo NEW",
                "-D", "-e 2030-01-23 NEW", "-f 7 NEW", "-F NEW", "-g team NEW", "-G ops NEW",
                "--help", "-m -k /etc/skel NEW", "-K UID_MIN=2300 NEW", "-l NEW", "-m NEW",
                "-M NEW", "-N -g team NEW", "-o -u 1400 NEW", "-p", "-r NEW", "-R missing NEW",
                "-P missing NEW", "-s /bin/sh NEW", "-u 4444 NEW", "-U NEW",
                "-Z unused NEW", "--selinux-range unused NEW", "-D -b /unused", "-D -e 2030-01-23",
                "-D -f 7", "-D -g team", "-D -s /bin/sh"],
    "userdel": ["dropuser", "-f @", "--help", "-r useraddx12", "-R missing @", "-P missing @", "-Z @"],
    "usermod": ["@", "-a -G ytest @", "-b @", "-c Test @", "-d /private/fixture @",
                "-e 2031-11-12 @", "-f 5 @", "-g ops @", "-G ytest @", "-l theta @",
                "-L @", "-m -d /home/moved useraddx15", "-o -u 1400 @", "-p", "-r -G ytest @",
                "-R missing @", "-P missing @", "-s /bin/sh @", "-u 1888 @", "-U @",
                "-v 5000-5001 @", "-V 5000-5001 @", "-w 5000-5001 @", "-W 5000-5001 @",
                "-Z unused @", "--selinux-range unused @"],
    "faillock": ["--user @", "--user @ --reset", "", "--reset", "--dir missing --user @"],
}
HELP = {f"{name}.{idx:02d}" for name, opts in PLANS.items()
        for idx, x in enumerate(opts) if x == "--help"}
SUPPORTED = {
    "chage": [1, 2, 4, 5, 6, 7, 8, 11], "groupmod": [1, 2, 4, 9],
    "groupadd": [0, 1, 2, 4, 10], "groupdel": [0], "gpasswd": [1, 2, 7, 8],
    "useradd": [0, 2, 3, 4, 6, 7, 9, 10, 13, 16, 17, 23, 24, 25],
    "userdel": [0], "usermod": [1, 3, 4, 5, 6, 7, 8, 9, 14, 17, 18],
    "pwck": [0, 3, 4], "grpck": [0, 2, 5], "faillock": [0, 1],
}
UNCHANGED = {"chage.04", "chage.06", "groupadd.01", "pwck.00", "pwck.03", "pwck.04",
             "grpck.00", "grpck.02", "grpck.05", "FL01", "FL02"}

HEADER = ("编号 批次 工具 PRE05规格 条件 core 档位 gshadow 观测 范围或原因 退出码 标准表变化 "
          "stdout字节 stderr字节 映像SHA256 证据范围").split()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def cases():
    catalog = reviewed_cases()
    examples = {}
    for tool, plans in PLANS.items():
        for n, form in enumerate(plans):
            key = f"FL{n + 1:02d}" if tool == "faillock" else f"{tool}.{n:02d}"
            examples[key] = (tool, n, form)
    require(len(catalog) == len(examples) == 139 and
            set(examples) == {c["case_id"] for c in catalog}, "case set differs from PRE-05")
    for row in catalog:
        key = row["case_id"]
        tool, n, form = examples[key]
        require(tool == row["tool"], key + " tool mismatch")
        if key.startswith("FL"):
            expected = {"FL01": "--user @", "FL02": "--user @ --reset", "FL03": "",
                        "FL04": "--reset", "FL05": "--dir missing --user @"}
            require(form == expected[key], key + " unexpected scope")
            continue
        spec = row["form"]
        options = [word.rstrip(",") for word in spec.split() if word.startswith("-")]
        require(spec == "<base>" or any(s in form.split() for s in options),
                key + " fixture omits the selected option")
        flags = form.split()
        require(("-D" in flags) == (tool == "useradd" and (n == 5 or n >= 28)),
                key + " wrong defaults mode")
        if row["condition"] == "-D":
            require(len(flags) == 3 and flags[0] == "-D" and flags[1] in options,
                    key + " missing defaults edit or value")
    return catalog, examples


def observation(key, tool, n, form, enabled, core):
    if key in HELP:
        return "帮助", "私有目录用法，未逐字对照"
    if key == "chage.00":
        return "受限写入", "交互输入六项合成期限，另测取消与并发"
    if key in ("useradd.12", "useradd.15"):
        return "受限写入", "工作区内预建父目录与模板，矩阵使用空模板"
    if key == "userdel.03":
        return "受限写入", "已交付目录隔离留存，核原目录对象和账号移除"
    if key == "usermod.11":
        return "受限写入", "同卷已交付目录迁移，核旧对象和新路径"
    if tool == "useradd" and n >= 28:
        return "默认值写回", "核受控配置字节、回执及账号表不变"
    if key in ("useradd.20", "groupadd.07"):
        return "受限写入", "仅合成系统号段 995～999，禁止强制或改段"
    if key == "useradd.05":
        return "只读", "预置 LOG_INIT=no，另测文件缺失和显式覆盖"
    if key in ("gpasswd.05", "gpasswd.06", "gpasswd.07") and not enabled:
        return "拒绝", "gshadow 关闭"
    if key in ("gpasswd.05", "gpasswd.06"):
        return "受限写入", "仅核合成组的空值与禁用标记"
    if key in ("pwck.06", "grpck.04"):
        return "受限写入", "按 UID 或 GID 重排及配对"
    if key == "usermod.10":
        return "未变", "已锁定，核回执"
    if key == "usermod.19":
        return "拒绝", "合成账号只有锁定标记，不可解锁"
    if form == "-p":
        return "仅缺参拒绝", "未提供凭据，不验证带值导入"
    if key == "chpasswd.00":
        return "未变", "零字节文件，无更新或回执"
    if key == "chpasswd.02":
        return "空输入拒绝", "空标准输入，不验证更新能力"
    if n in SUPPORTED.get(tool, []):
        if key in UNCHANGED:
            if key.startswith("FL"):
                return ("定向清除", "空计数、核回执") if key == "FL02" else ("只读", "定向状态摘要")
            if key == "groupadd.01":
                return "未变", "已存在同名组，复核同代"
            if tool == "chage":
                return "只读", "UTC 期限显示"
            return "只读", "整组一致性检查，无修复或交互"
        if tool in ("useradd", "userdel", "usermod"):
            return "受限写入", "合成账号与组表，目录和 shell 仅作字段"
        if tool == "chage":
            return "受限写入", "合成期限字段"
        return "受限写入", "合成组表，按构建联动 gshadow"
    if tool == "faillock":
        if key == "FL05":
            return "拒绝", "未授权目录，另测固定同域 --dir 与 --conf，core 均拒绝"
        if core:
            return "拒绝", "core 不开放全域操作"
        if key == "FL03":
            return "只读", "全域列出一条合成记录"
        return "全域清除", "独立授权，核回执及标准表不变"
    if tool == "chpasswd":
        return "拒绝", "未选受支持的受控导入模式"
    if set(form.split()) & {"-R", "-P", "-Q"} and key != "gpasswd.06":
        if "-P" in form.split() and tool != "chpasswd":
            return "拒绝", "矩阵测未授权前缀，另验固定 /image"
        return "拒绝", "不接受切根或外部前缀"
    if key in ("groupdel.01", "userdel.01"):
        return "拒绝", "无强制删除"
    if tool == "gpasswd":
        return "拒绝", "无交互输入"
    if tool in ("grpck", "pwck"):
        return "拒绝", "无交互、修复或特殊命名模式"
    if n == 0:
        return "拒绝", "未指定变更"
    if key == "useradd.14":
        return "拒绝", "未授予跳过登录记录初始化的独立许可"
    return "拒绝", "未开放共享 ID、特殊命名、子 ID 或安全标签"


def targets(key, tool, gshadow):
    # Exact tables expected to change for *this* sequence of fixtures.
    groups = {"group", "gshadow"} if gshadow else {"group"}
    if key in {"gpasswd.05", "gpasswd.06", "gpasswd.07"}:
        return {"gshadow"}
    if key == "groupmod.02":
        return {"group"}
    if tool == "chage" or key in {"usermod.05", "usermod.06"}:
        return {"shadow"}
    if key in {"useradd.09", "useradd.17", "userdel.00", "userdel.03", "pwck.06"}:
        return {"passwd", "shadow"}
    if tool == "useradd" or key == "usermod.09":
        return {"passwd", "shadow"} | groups
    if tool == "usermod" and key not in {"usermod.01", "usermod.08", "usermod.14"}:
        return {"passwd"}
    return groups


def check_rows(key, original, current):
    def rows(table):
        return {line.split(b":")[0]: line.split(b":") for line in current[table].splitlines()}

    if key in {"pwck.06", "grpck.04"}:
        main, paired = ("passwd", "shadow") if key == "pwck.06" else ("group", "gshadow")
        expected = sorted(original[main].splitlines(), key=lambda x: int(x.split(b":")[2]))
        require(current[main].splitlines() == expected, key + " numeric sort mismatch")
        if paired in current:
            require(list(rows(main)) == list(rows(paired)) and
                    sorted(original[paired].splitlines()) == sorted(current[paired].splitlines()),
                    key + " companion sort mismatch")
    elif key in {"gpasswd.05", "gpasswd.06"} and "gshadow" in current:
        expected = b"" if key == "gpasswd.05" else b"!"
        require(rows("gshadow")[b"ops"][1] == expected, key + " synthetic marker mismatch")
    elif key == "groupadd.07":
        require(rows("group")[b"groupaddx7"][2] == b"999", key + " system GID")
    elif key == "useradd.20":
        require(rows("passwd")[b"useraddx20"][2:4] == [b"999", b"998"], key + " system IDs")
        require(rows("group")[b"useraddx20"][2] == b"998", key + " private GID")
        require(not any(rows("shadow")[b"useraddx20"][3:8]), key + " ordinary aging leak")
    elif key == "groupmod.04":
        for name in {"group", "gshadow"} & current.keys():
            require(b"xtest" not in rows(name) and b"ytest" in rows(name), key + " rename")
        require(rows("group")[b"ytest"][2] == b"2222", key + " changed GID")
    elif key == "useradd.02":
        require(rows("passwd")[b"useraddx2"][5] == b"/unused/useraddx2", key + " home field")
    elif key == "usermod.09":
        for name in ("passwd", "shadow"):
            require(b"alpha" not in rows(name) and b"theta" in rows(name), key + " rename")
        for name in {"group", "gshadow"} & current.keys():
            members = rows(name)[b"ytest"][3].split(b",")
            require(b"theta" in members and b"alpha" not in members, key + " stale membership")


def observe(folder, sandbox, core, gshadow):
    catalog, examples = cases()
    cache = (folder.parents[1] / "CMakeCache.txt").read_text().splitlines()
    profile = "core" if core else "standard"
    gs = "ON" if gshadow else "OFF"
    for option in ("WARD_BUILD_ROLE:STRING=HOST", "WARD_ACCT_PREVIEW:BOOL=ON",
                   "WARD_BUILD_PRODUCT:BOOL=OFF", "WARD_ENABLE_INSTALL:BOOL=OFF",
                   "CLI_PROFILE:STRING=" + profile, "ENABLE_GSHADOW:BOOL=" + gs):
        require(option in cache, "unexpected build settings")
    hashes = {}
    for tool in [*PLANS, "acct-init", "acct-fsck"]:
        path = folder / tool
        if core and tool in ("gpasswd", "pwck", "grpck"):
            require(not path.exists() and not path.is_symlink(), tool + " present in core")
        else:
            require(path.is_file() and not path.is_symlink(), tool + " executable missing")
            hashes[tool] = hashlib.sha256(path.read_bytes()).hexdigest()

    def invoke(tool, args, data=b""):
        cmd = [folder / tool]
        if args != ["--help"]:
            cmd.extend(["--workspace", sandbox])
        return subprocess.run([*cmd, *args], cwd=sandbox.parent, input=data, capture_output=True,
                              timeout=15)

    def fixture(tool, args=""):
        require(invoke(tool, args.split()).returncode == 0, tool + " fixture failed")

    def tables():
        names = ("passwd", "shadow", "group", "gshadow") if gshadow else ("passwd", "shadow", "group")
        shown = {k: (sandbox / k).read_bytes() for k in names}
        require(shown == {k: (sandbox / (k + "-")).read_bytes() for k in names},
                "companion files differ from the active generation")
        return shown

    fixture("acct-init")
    for path in ("etc", "etc/skel", "home", "default"):
        (sandbox / path).mkdir(mode=0o700)
    homes = {}
    retired = {}
    defaults = sandbox / "default" / "useradd"
    config = b"LOG_INIT=no\n"
    defaults.write_bytes(config)
    defaults.chmod(0o600)
    backup, previous = sandbox / "default" / "useradd-", None
    edits = {28: b"HOME=/unused\n", 29: b"EXPIRE=2030-01-23\n", 30: b"INACTIVE=7\n",
             31: b"GROUP=2000\n", 32: b"SHELL=/bin/sh\n"}
    # Start out of ID order so -s must reorder both selected tables.
    for gid, group in ((2000, "team"), (5000, "ops"), (2002, "xtest"), (2003, "dropgroup")):
        fixture("groupadd", f"-g {gid} {group}")
    for uid, user in ((1400, "guest"), (1402, "alpha"), (1401, "dropuser")):
        fixture("useradd", f"-u {uid} -g team {user}")
    subject = "alpha"
    ledger = []
    state = sandbox / ".acct.state"
    for case in catalog:
        key = case["case_id"]
        tool, n, form = examples[key]
        prefix = [key, case["batch"], tool, case["form"], case["condition"], case["core"], profile, gs]
        if tool not in hashes:
            require(core and case["core"] == "reject", key + " missing command")
            ledger.append(prefix + ["构建关闭", "core 未生成该入口", "", "", "", "", "", "HOST 合成"])
            continue
        status, reason = observation(key, tool, n, form, gshadow, core)
        args = form.replace("@", subject).replace("NEW", f"{tool}x{n}").split()
        original = tables()
        receipt = state.read_bytes()
        answers = b"1\n75\n2024-01-01\n5\n4\n2029-10-15\n" if key == "chage.00" else b""
        p = invoke(tool, args, answers)
        current = tables()
        changes = [k for k, x in current.items() if x != original[k]]
        success = key in HELP or status in ("受限写入", "只读", "未变", "定向清除", "全域清除", "默认值写回")
        exit_code = 0 if success else (1 if key in ("usermod.19", "gpasswd.00") else 2)
        if key == "groupadd.09":  # AG-09 p08 shape: -P missing NEW
            exit_code = 3
            require(p.stderr == b"Invalid account or option value.\n", key + " relative prefix")
        require(p.returncode == exit_code, key + " unexpected exit")
        if key == "chpasswd.00":
            require(not p.stdout and not p.stderr, key + " unexpected output")
        expected = targets(key, tool, gshadow) if status == "受限写入" else set()
        require(set(changes) == expected, key + " unexpected account table changes")
        check_rows(key, original, current)
        if key in {"useradd.12", "useradd.15"}:
            name = f"useraddx{n}"
            home = sandbox / "home" / name
            require(not home.is_symlink() and home.is_dir() and not list(home.iterdir()) and
                    home.stat().st_mode & 0o7777 == 0o700, key + " missing private empty home")
            homes[name] = home.stat().st_ino
        if key == "userdel.03":
            held = list(sandbox.glob(".acct.retired.*"))
            require(len(held) == 1 and held[0].is_dir() and not held[0].is_symlink() and
                    all(not any(line.startswith(b"useraddx12:") for line in current[t].splitlines())
                        for t in ("passwd", "shadow")), key + " retirement or record mismatch")
            retired[held[0].name] = homes.pop("useraddx12")
        if key == "usermod.11":
            homes["moved"] = homes.pop("useraddx15")
            fields = [s.split(b":")[5] for s in current["passwd"].splitlines()
                      if s.startswith(b"useraddx15:")]
            require(fields == [b"/home/moved"], key + " move metadata")
        require({p.name: p.lstat().st_ino for p in (sandbox / "home").iterdir()} == homes and
                {p.name: p.lstat().st_ino for p in sandbox.glob(".acct.retired.*")} == retired,
                key + " unexpected home or quarantine object")
        if status == "默认值写回":
            previous = config
            config += edits[n]
        require((not backup.exists() if previous is None else
                 backup.read_bytes() == previous and backup.stat().st_mode & 0o7777 == 0o600),
                key + " unexpected defaults backup")
        require(defaults.read_bytes() == config and defaults.stat().st_mode & 0o7777 == 0o600,
                key + " unexpected useradd defaults")
        wrote_receipt = (status in ("受限写入", "定向清除", "全域清除", "默认值写回")
                         or key in {"usermod.10", "usermod.19"})
        require((receipt != state.read_bytes()) == wrote_receipt,
                key + " unexpected private state change")
        if not success:
            require(p.stderr and not p.stdout, key + " missing refusal")
        else:
            require(not p.stderr, key + " unexpected diagnostic")
        if key in HELP:
            require(b"--workspace" in p.stdout, key + " usage text")
        elif key == "chage.00":
            require(p.stdout.count(b"]: ") == 6 and b":1:75:5:4:" in current["shadow"],
                    key + " interactive fields")
        elif key in ("chage.04", "chage.06"):
            require(b"Last password change" in p.stdout, key + " missing age summary")
        elif key == "useradd.05":
            require(b"HOME=/home\n" in p.stdout and b"GROUP=1000\n" in p.stdout and
                    b"SKEL=/etc/skel\nUSRSKEL=/usr/etc/skel\n" in p.stdout and
                    b"LOG_INIT=no\n" in p.stdout, key + " defaults")
        elif tool in ("pwck", "grpck") and status == "只读":
            require(not p.stdout, key + " unexpected read-only output")
        elif key == "FL01":
            require(p.stdout.startswith(b"count=0 locked=0"), key + " state query")
        elif key == "FL03" and not core:
            require(p.stdout.startswith(b"account=") and p.stdout.count(b"\n") == 1 and
                    b" count=0 locked=0 " in p.stdout, key + " global summary")
        elif key == "FL04" and not core:
            require(not p.stdout, key + " unexpected reset output")
        elif key == "usermod.09":
            subject = "theta"
        ledger.append(prefix + [status, reason, p.returncode, ",".join(changes) or "无", len(p.stdout),
                                len(p.stderr), hashes[tool], "HOST 合成"])
    fixture("acct-fsck")
    for tool, digest in hashes.items():
        require(hashlib.sha256((folder / tool).read_bytes()).hexdigest() == digest,
                tool + " binary changed during run")
    return ledger


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--core", action="store_true")
    parser.add_argument("--gshadow", action="store_true")
    parser.add_argument("--csv", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="acct-matrix-") as tmp:
        sandbox = Path(tmp).resolve() / "workspace"
        sandbox.mkdir(mode=0o700)
        ledger = observe(args.bin.resolve(), sandbox, args.core, args.gshadow)
    if args.csv:
        buf = io.StringIO(newline="")
        writer = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\n")
        writer.writerow(HEADER)
        writer.writerows(ledger)
        sys.stdout.buffer.write(buf.getvalue().encode("utf-8-sig"))
    else:
        print("139 HOST cases only:", dict(Counter(row[8] for row in ledger)))


if __name__ == "__main__":
    main()
