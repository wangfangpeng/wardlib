"""Measure isolated HOST settings. The CSV is a regression fixture, not signoff."""
import argparse
from datetime import date
import csv
import io
from pathlib import Path
import subprocess
import sys
import tempfile

DOCS = Path(__file__).resolve().parents[2] / "docs"
LEDGER = DOCS / "development/reviews/acct-workspace-settings.csv"
RANGES = {"UID": (4050, 4053), "GID": (4150, 4153),
          "SYS_UID": (996, 997), "SYS_GID": (996, 997)}
ACTIVE = {
    "PASS_MIN_DAYS": ("4", "建号时写入最短期限"),
    "PASS_MAX_DAYS": ("41", "建号时写入最长期限"),
    "PASS_WARN_AGE": ("9", "建号时写入警告期"),
    "CREATE_HOME": ("yes", "未指定 -m 时仍创建工作区目录"),
    "UMASK": ("027", "无 HOME_MODE 时目录模式为 0750"),
    "HOME_MODE": ("0710", "优先于 UMASK，目录模式为 0710"),
    "USERGROUPS_ENAB": ("no", "采用默认主组，不创建私组"),
    "MAX_MEMBERS_PER_GROUP": ("1", "两位成员拆成同名同号两行"),
}
CHECKED = {"ENCRYPT_METHOD": "SHA512", "SHA_CRYPT_MIN_ROUNDS": "6000",
           "SHA_CRYPT_MAX_ROUNDS": "8000", "SM3_CRYPT_ROUNDS": "5100"}
DEFAULTS = {
    "GROUP": ("4150", "-g", "主组引用"),
    "GROUPS": ("4151,4152", "", "两个附属组增加成员"),
    "HOME": ("/other", "-b", "账号家目录字段"),
    "INACTIVE": ("6", "-f", "失效宽限期"),
    "EXPIRE": ("2032-02-29", "-e", "闰日换算为绝对日"),
    "SHELL": ("/bin/sh", "-s", "登录程序字段"),
    "SKEL": ("/etc/alt", "", "复制工作区内的主模板标记"),
    "USRSKEL": ("/usr/etc/alt", "", "显示逻辑路径，自定义路径阻止建树"),
    "CREATE_MAIL_SPOOL": ("no", "", "请求创建邮箱时拒绝"),
    "LOG_INIT": ("no", "", "请求初始化日志时普通入口拒绝"),
}


def require(condition, description):
    if not condition:
        raise AssertionError(description)


def exercise(bindir, root, gs):
    count = 0
    login, user = root / "login.defs", root / "default/useradd"
    tables = ("passwd", "shadow", "group") + (("gshadow",) if gs else ())

    def frozen():
        paths = [root / f"{t}{suffix}" for t in tables for suffix in ("", "-")]
        paths += [root / ".acct.state", login, user, root / "default/useradd-"]
        return [(p.stat().st_ino, p.read_bytes()) if p.exists() else None for p in paths]

    def run(tool, *args, code=0, diag=b""):
        nonlocal count
        count += 1
        query = args == ("-D",)
        before = frozen() if query or code else None
        p = subprocess.run([bindir / tool, "--workspace", root, *args],
                           cwd=root, input=b"", capture_output=True, timeout=10)
        require(p.returncode == code, f"{tool} {count} expected {code} got {p.returncode}")
        if before is not None:
            require(before == frozen(), f"query or refusal changed files at {count}")
        if tool != "acct-init":
            require(bool(p.stdout) == (query and not code) and
                    bool(p.stderr) == bool(code or diag) and diag in p.stderr,
                    f"wrong diagnostic channel or reason at {count}")
        return p.stdout

    def settings(path, data):
        path.write_text(data, encoding="ascii")
        path.chmod(0o600)

    def row(table, name):
        matches = [r.split(":") for r in (root / table).read_text().splitlines()
                   if r.startswith(name + ":")]
        require(len(matches) == 1, f"missing or duplicate {table} row")
        return matches[0]

    run("acct-init")
    for d in ("default", "home", "etc", "etc/alt"):
        (root / d).mkdir(mode=0o700)
    settings(root / "etc/alt/marker", "fixture\n")
    base = run("useradd", "-D")
    require(len(base.splitlines()) == 10, "unexpected default display")
    with (DOCS / "design/libacct/settings.tsv").open(encoding="utf-8", newline="") as src:
        spec = list(csv.DictReader(src, delimiter="\t"))
    keys = {r["key"] for r in spec}
    require(len(keys) == len(spec) == 79 and "TCB_SYMLINKS" in keys, "upstream keys")
    rows = []
    extra = (("SM3_CRYPT_ROUNDS", "number", "产品扩展"),
             ("TCB_SYMLINK", "boolean", "另一拼写"),
             ("WARD_UNUSED_FIXTURE", "number", "未知键样例"))
    require(not keys.intersection(k for k, _, _ in extra), "unclassified key")
    catalog = [(r["key"], r["type"], r["condition"]) for r in spec] + list(extra)
    paired = {kind + "_" + side: kind for kind in RANGES for side in ("MIN", "MAX")}
    require((set(paired) | set(ACTIVE) | set(CHECKED)) <= keys | {"SM3_CRYPT_ROUNDS"},
            "supported key missing")
    for key, typ, condition in catalog:
        code, diag = 0, b""
        if key in paired:
            kind = paired[key]
            low, high = RANGES[kind]
            content = f"{kind}_MIN {low}\n{kind}_MAX {high}\n"
            value = str(low if key.endswith("_MIN") else high)
            tool = "useradd" if kind.endswith("UID") else "groupadd"
            effect = "低于下界返回 4" if key.endswith("_MIN") else "高于上界返回 4"
            status = "取值生效"
        elif key in ACTIVE:
            value, effect = ACTIVE[key]
            tool = "groupadd" if key == "MAX_MEMBERS_PER_GROUP" else "useradd"
            status = "取值生效"
        elif key in CHECKED:
            value, tool = CHECKED[key], "useradd -D"
            status, effect = "仅校验", "拒绝非法值，本项不执行算法"
        elif key == "WARD_UNUSED_FIXTURE":
            value, tool, diag = "1", "useradd -D", b"1 unknown settings, first at line 1"
            status, effect = "告警忽略", "只提示数量和行号，显示不变"
        else:
            value = {"boolean": "yes", "string": "fixture", "number": "1"}[typ]
            code, tool, diag = 1, "useradd -D", b"unsupported setting at line 1"
            status, effect = "已知拒绝", "读取时拒绝，不改动账号表或回执"
        if key not in paired:
            content = f"{key} {value}\n"
        settings(login, content)
        require(run("useradd", "-D", code=code, diag=diag) == (b"" if code else base),
                f"unexpected display for {key}")
        if key in paired or key in ACTIVE or key in CHECKED:
            settings(login, content + f"{key} {value}\n")
            run("useradd", "-D", code=1, diag=b"duplicate")
        if key in CHECKED:
            settings(login, f"{key} invalid\n")
            run("useradd", "-D", code=1)
        rows.append(["login.defs", key, condition, value, code, status, tool, effect, "—"])

    # Probe both limits of each configured pair in real command execution.
    settings(login, "".join(f"{k}_MIN {a}\n{k}_MAX {b}\n" for k, (a, b) in RANGES.items()))
    for i, name in enumerate(("anchor", "staff", "extra")):
        run("groupadd", "-g", str(4150 + i), name)
    run("groupadd", "-r", "-g", "996", "service")
    for kind, (low, high) in RANGES.items():
        system = kind.startswith("SYS_")
        flags = ["-r"] if system else []
        for value in (low - 1, high + 1):
            if kind.endswith("UID"):
                run("useradd", *flags, "-g", "service" if system else "anchor",
                    "-u", str(value), "outside", code=4)
            else:
                run("groupadd", *flags, "-g", str(value), "outside", code=4)
    run("useradd", "-r", "-g", "service", "-u", "997", "system")
    run("useradd", "-g", "anchor", "-u", "4050", "initial")
    require(row("passwd", "system")[2:4] == ["997", "996"] and
            row("passwd", "initial")[2:4] == ["4050", "4150"], "within range")
    settings(login, "".join(f"{k} {v}\n" for k, (v, _) in ACTIVE.items()))
    profiles = "".join(f"{k}={v}\n" for k, (v, _, _) in DEFAULTS.items())
    settings(user, profiles)
    require(run("useradd", "-D") == profiles.encode(), "ten displayed values")
    run("useradd", "-m", "unavailable", code=2, diag=b"USRSKEL")
    run("useradd", "-M", "subject")
    require(row("passwd", "subject")[3:] == ["4150", "", "/other/subject", "/bin/sh"],
            "primary or metadata projection")
    require(row("shadow", "subject")[3:8] ==
            ["4", "41", "9", "6", str((date(2032, 2, 29) - date(1970, 1, 1)).days)], "age")
    groups = ("group", "gshadow") if gs else ("group",)
    require(all("subject" in row(t, name)[3].split(",") for t in groups
                for name in ("staff", "extra")), "supplementary groups")
    run("groupadd", "-U", "initial,subject", "parts")
    require(sum(line.startswith("parts:") for line in (root / "group").read_text().splitlines())
            == 2, "group split")
    run("useradd", "-D", "-g", "4152", "-b", "/home", "-f", "7", "-e", "", "-s", "/bin/false")
    overrides = {"GROUP": "4152", "HOME": "/home", "INACTIVE": "7", "EXPIRE": "",
                 "SHELL": "/bin/false"}
    expected = "".join(f"{k}={overrides.get(k, v)}\n" for k, (v, _, _) in DEFAULTS.items())
    require(user.read_text() == expected and (root / "default/useradd-").read_text() == profiles,
            "five editable keys or backup")
    for refused in ("LOG_INIT", "CREATE_MAIL_SPOOL"):
        settings(user, profiles.replace(refused + "=no", refused + "=yes"))
        run("useradd", "-M", "unsupported", code=2, diag=b"login-record")
    settings(user, "GROUP=4150\nSKEL=/etc/alt\nLOG_INIT=no\n")
    for name, mode in (("explicit", 0o710), ("masked", 0o750)):
        if name == "masked":
            settings(login, "CREATE_HOME yes\nUMASK 027\nUSERGROUPS_ENAB no\n")
        run("useradd", name)
        home = root / "home" / name
        require(home.stat().st_mode & 0o7777 == mode and
                (home / "marker").read_bytes() == b"fixture\n", "template or mode")
    for name in ("subject", "explicit", "masked"):
        require(row("passwd", name)[3] == "4150" and
                not any(line.startswith(name + ":") for t in groups
                        for line in (root / t).read_text().splitlines()), "private group policy")
    for key, (value, option, effect) in DEFAULTS.items():
        rows.append(["default/useradd", key, "—", value, 0, "显示及行为", "useradd",
                     effect, option or "—"])
    require(len(rows) == len({(r[0], r[1]) for r in rows}) == 92, "settings row count")
    return rows, count


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin", type=Path, required=True)
    ap.add_argument("--core", action="store_true")
    ap.add_argument("--gshadow", action="store_true")
    ap.add_argument("--csv", action="store_true")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="settings-") as tmp:
        rows, count = exercise(args.bin.resolve(), Path(tmp).resolve(), args.gshadow)
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(["配置源", "键", "清单条件或来源", "样例值", "显示退出码", "观测类别",
                     "复核入口", "行为断言", "可编辑选项"])
    writer.writerows(rows)
    payload = output.getvalue().encode("utf-8-sig")
    if args.csv:
        sys.stdout.buffer.write(payload)
    else:
        require(LEDGER.read_bytes() == payload, "settings ledger changed")
        print(f"settings: {count} processes, {len(rows)} rows, core={args.core}, gshadow={args.gshadow}")


if __name__ == "__main__":
    main()
