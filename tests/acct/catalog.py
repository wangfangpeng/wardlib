"""Offline coverage check. No system accounts, commands or network access."""

import argparse
import csv
import re
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2] / "docs/design/libacct"
MAN = "https://github.com/shadow-maint/shadow/blob/eae0b027962c6a6013ff693eeb6db86d81c6f4f6/man/"
SCOPE = {
    "P0-2": "useradd usermod userdel groupadd groupmod groupdel chpasswd chage",
    "P0-3": "passwd login su",
    "P1-2": "gpasswd",
    "P1": "pwck grpck lastlog",
    "P2": "newgrp sg newuidmap newgidmap newusers chfn chsh expiry vipw vigr",
    "OUT": ("chgpasswd faillog getsubids groupmems groups id logoutd nologin "
            "pwconv pwunconv grpconv grpunconv sulogin"),
}
SCOPES = {cmd: scope for scope, group in SCOPE.items() for cmd in group.split()}
CORE = """UID_MIN UID_MAX GID_MIN GID_MAX SYS_UID_MIN SYS_UID_MAX PASS_MAX_DAYS
PASS_MIN_DAYS PASS_WARN_AGE ENCRYPT_METHOD SHA_CRYPT_MIN_ROUNDS SHA_CRYPT_MAX_ROUNDS
UMASK CREATE_HOME USERGROUPS_ENAB""".split()
ALIASES = {"vigr": "vipw", "grpconv": "pwconv", "grpunconv": "pwconv", "pwunconv": "pwconv"}


def require(value, key):
    if not value:
        raise ValueError(f"invalid catalog entry or missing coverage at {key}")


def load(name, columns):
    with (ROOT / name).open(encoding="utf-8", newline="") as f:
        table = csv.DictReader(f, delimiter="\t")
        require(table.fieldnames == columns.split(), name)
        for row in table:
            require(None not in row and all(v and v.strip() == v for v in row.values()),
                    (name, table.line_num))
            yield row


def validate(commands, settings, spec):
    counts = Counter()
    modes = set()
    forms = defaultdict(set)
    for row in commands:
        cmd, case = row["command"], row["case_id"]
        require(SCOPES.get(cmd) == row["scope"], case)
        require(case == f"{cmd}.{counts[cmd]:02}", case)
        require((row["form"] == "<base>") == (counts[cmd] == 0), case)
        require(row["condition"] in {"–", "tcb", "subids", "sha_crypt", "no_pam",
                                     "no_pam && sha_crypt", "gshadow", "synopsis",
                                     "-D", "description", "exit_values"}, case)
        mode = (cmd, row["form"], row["condition"])
        require(mode not in modes, case)
        modes.add(mode)
        stem = ALIASES.get(cmd, cmd)
        require(row["manual"] in (MAN + stem + ".1.xml", MAN + stem + ".8.xml"), case)
        counts[cmd] += 1
        forms[cmd].update(row["form"].split(", "))
    require(set(counts) == set(SCOPES) and sum(counts.values()) == 262, "command inventory")
    for cmd in SCOPE["P0-2"].split() + ["passwd"]:
        require({"-R", "-P"} <= forms[cmd], cmd)
    require({"-Q", "-R"} <= forms["gpasswd"] and "--" in forms["su"], "special options")
    keys = set()
    for row in settings:
        key = row["key"]
        require(key not in keys and re.fullmatch(r"[A-Z][A-Z0-9_]+", key), key)
        require(row["type"] in {"boolean", "number", "string"}, key)
        require(row["condition"] in {"–", "tcb", "subids", "no_pam", "sha_crypt"}, key)
        require(row["source"].startswith(MAN + "login.defs.d/"), key)
        refs = row["manual_group_refs"]
        require(refs == "–" or set(refs.split(",")) <= set(SCOPES), key)
        keys.add(key)
    require(len(keys) == 79 and set(CORE) <= keys and "SM3_CRYPT_ROUNDS" not in keys,
            "settings inventory")
    cases = re.findall(r"^\| ((?:AC|FL)\d\d) \| (.*)$", spec, flags=re.M)
    expected = {f"AC{i:02}" for i in range(1, 16)} | {f"FL{i:02}" for i in range(1, 6)}
    require(len(cases) == len(expected) and {k for k, _ in cases} == expected, "project IDs")
    for case, content in cases:
        fr = int(case[2:]) if case.startswith("AC") else (16 if case in ("FL01", "FL02") else 12)
        require(f"FR-A-{fr:02}" in content and "AT-" in content, case)
    return len(counts), len(modes), len(keys), len(cases)


def check_manuals(folder, commands, settings):
    """Optional comparison with the fixed public English man XML inputs."""
    def read(page):
        return re.sub(r"<!--.*?-->", "", page.read_text(encoding="utf-8"), flags=re.S)

    sources = {row["manual"][len(MAN):] for row in commands}
    require(sources == {f.name for f in folder.glob("*.[18].xml")}, "man 1/8")
    require(len(list(folder.glob("*.[35].xml"))) == 12, "man 3/5")
    for source in sources:
        page = read(folder / source)
        names = re.findall(r"<refname>([^<]+)</refname>", page)
        rows = [row for row in commands if row["manual"] == MAN + source]
        require(set(names) == {row["command"] for row in rows}, source)
        terms = re.findall(r"<term>(.*?)</term>", page, re.S)
        for name in names:
            actual = [r["form"] for r in rows if r["command"] == name]
            options = Counter()
            for term in terms:
                for option in re.findall(r"<option>(-[^<]*)</option>", term):
                    options[option.strip()] += 1
            for opt, n in options.items():
                require(sum(opt in f.replace(",", " ").split() for f in actual) >= n, (name, opt))
    keys = set()
    for source in (folder / "login.defs.d").glob("*.xml"):
        for key, kind in re.findall(r"<term><option>(\w+)</option> \((\w+)\)</term>", read(source)):
            keys.add((key, kind, MAN + "login.defs.d/" + source.name))
    require(keys == {(r["key"], r["type"], r["source"]) for r in settings}, "man settings")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manuals", type=Path, help="optional public man directory")
    args = parser.parse_args()
    rows = list(load("commands.tsv", "case_id command scope form effect condition manual"))
    conf = list(load("settings.tsv", "key type condition manual_group_refs source"))
    text = (ROOT / "compatibility.md").read_text(encoding="utf-8")
    summary = validate(rows, conf, text)
    if args.manuals:
        check_manuals(args.manuals, rows, conf)
    print("commands=%d rows=%d settings=%d project_cases=%d" % summary)
