"""Offline AC-09/10 spelling inventory. No C execution or compatibility verdict."""

import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src/libacct"
SPEC = ROOT / "docs/design/libacct"
REVIEW = ROOT / "docs/development/reviews/acct-command-scope.md"

# Pin the reviewed case -> parser key mapping independently of the forms in
# the TSV. The same spelling can occur twice in different command modes.
CASES = {
    "useradd": {3: "COMMENT", 4: "HOME_PATH", 6: "EXPIRE", 7: "INACTIVE", 9: "GID",
                10: "GROUPS", 23: "SHELL", 24: "UID"},
    "usermod": {1: "APPEND", 3: "COMMENT", 4: "HOME_PATH", 5: "EXPIRE", 6: "INACTIVE",
                7: "GID", 8: "GROUPS", 9: "RENAME", 14: "REMOVE", 17: "SHELL", 18: "UID"},
    "userdel": {},
    "groupadd": {2: "GID", 10: "MEMBERS"},
    "groupmod": {1: "GROUP_APPEND", 2: "GID", 4: "RENAME", 9: "MEMBERS"},
    "groupdel": {},
    "chage": {1: "LAST", 2: "EXPIRE", 4: "ISO", 5: "INACTIVE", 6: "LIST",
              7: "MINIMUM", 8: "MAXIMUM", 11: "WARNING"},
    "chpasswd": {1: "method", 7: "rounds"},
    "gpasswd": {1: "ADD_MEMBER", 2: "REMOVE_MEMBER", 7: "ADMINS", 8: "MEMBERS"},
    "pwck": {3: "QUIET", 4: "READ_ONLY", 6: "SORT"},
    "grpck": {2: "READ_ONLY", 4: "SORT", 5: "QUIET"},
}
HELP = {"chage": 3, "chpasswd": 3, "gpasswd": 3, "groupadd": 3, "groupdel": 2,
        "groupmod": 3, "grpck": 1, "pwck": 2, "useradd": 11, "userdel": 2}
CREATION = {"useradd": {2: "BASE_DIR", 13: "RANGE_KEY", 14: "NO_LOG_INIT", 16: "NO_HOME",
                        17: "NO_GROUP", 20: "SYSTEM", 25: "OWN_GROUP"},
            "groupadd": {1: "GROUP_FORCE", 4: "RANGE_KEY", 7: "SYSTEM"}}
DEFAULTS = {5: "DEFAULTS", 28: "AC_UD_HOME", 29: "AC_UD_EXPIRE", 30: "AC_UD_INACTIVE",
            31: "AC_UD_GROUP", 32: "AC_UD_SHELL"}
CONDITION = {"chpasswd.07": "sha_crypt", "gpasswd.07": "gshadow"}
CONDITION.update({f"useradd.{i}": "-D" for i in range(28, 33)})
BARE = {"userdel", "groupdel", "chpasswd"}
BOUND = {"useradd", "groupadd"}
FAILL = {"FL01": "--user NAME", "FL02": "--user NAME --reset", "FL03": "<base>",
         "FL04": "--reset", "FL05": "--dir DIR / --conf FILE"}
START = "<!-- command-scope:start -->"
END = "<!-- command-scope:end -->"
DIFF_START = "<!-- option-comparisons:start -->"
DIFF_END = "<!-- option-comparisons:end -->"


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def only(pattern, text):
    found = re.findall(pattern, text, re.S)
    check(len(found) == 1, f"expected one source block for {pattern}")
    return found[0]


def source(name):
    text = (SRC / name).read_text(encoding="utf-8")
    return re.sub(r"/\*.*?\*/|//[^\n]*", " ", text, flags=re.S)


def required(text, *snippets):
    text = re.sub(r"\s+", "", text)
    for phrase in snippets:
        check(re.sub(r"\s+", "", phrase) in text, f"review source contract for {phrase}")


def parse_options(cmd, header, batch, defaults, usage):
    """Fail closed if the option table layout or arity convention changes."""
    fields = only(r"typedef\s+enum\s*\{([^{}]+)\}\s*key\s*;", cmd)
    keys = [field.strip() for field in fields.split(",")]
    check(keys[-1] == "OPTIONS" and len(keys) == len(set(keys)), "key enum")
    required(cmd, "if (k < LIST)", 'if (k == OPTIONS) { if ((p->cmd == AC_TOOL_GROUPMOD || '
             'p->cmd == AC_TOOL_GROUPADD) && equals(token, "-N")) p->group_usage = 1; '
             'return ACCT_UNSUPPORTED; }',
             "if (p->opts[k].present && k != MAKE_HOME && k != SKEL && k != GROUP_APPEND) return ACCT_FORMAT;",
             'return cmd == AC_TOOL_GROUPMOD && equals(flag, "-aU");',
             'if (append_users(cmd, flag)) return 1;',
             'if (append_users(p->cmd, token)) { p->opts[GROUP_APPEND].present = 1; token = (ac_span){"-U", 2}; }',
             "if (p->planning && p->cmd == AC_TOOL_USERADD && k == OPTIONS)",
             """equals(spelling, "create-home") : token.data[1] == 'm') k = MAKE_HOME;""",
             """equals(spelling, "skel") : token.data[1] == 'k') k = SKEL;""",
             "if (k == SKEL && !ac_account_path(value)) return ACCT_FORMAT;",
             "return parse_request(argv, argc, out, binding, NULL, NULL, NULL);",
             "return parse_request(argv, argc, out, binding, NULL, list, error);",
             "return ac_cmd_parse_bound(argv, argc, out, NULL);",
             "if (!opt[UID].present || !opt[GID].present) { if (!p->binding) return ACCT_UNSUPPORTED;",
             "if (!opt[GID].present) { if (!p->binding) return ACCT_UNSUPPORTED;",
             "return p->opts[READ_ONLY].present ? ACCT_OK : ACCT_UNSUPPORTED;",
             "if (p->opts[SORT].present) return argc == 2 ? ACCT_OK : ACCT_FORMAT;",
             "if (p->opts[SORT].present) { r->kind = AC_CMD_EDIT; r->sort = 1;",
             "if (!p->opts[LOCK_USER].present) return ACCT_UNSUPPORTED;",
             "return r->count ? ACCT_OK : ACCT_UNSUPPORTED;")
    check(keys.index("SKEL") < keys.index("LIST") < keys.index("MAKE_HOME"),
          "creation planner option arity")
    tools = only(r"typedef\s+enum\s*\{([^{}]+)\}\s*ac_cmd_tool\s*;", header)
    names = only(r"names\[AC_TOOL_BOUND\]\s*=\s*\{([^{}]*)\}", cmd)
    commands = re.findall(r'"([a-z]+)"', names)
    check([x.strip() for x in tools.split(",")] ==
          ["AC_TOOL_" + x.upper() for x in commands] + ["AC_TOOL_BOUND"], "tool order")
    check(len(commands) == len(set(commands)) and
          set(commands) == (set(CASES) - {"chpasswd"}) | {"faillock"}, "command names")
    data = only(r"accepted\[\]\s*=\s*\{(.*?)\}\s*;", cmd)
    row = re.compile(r"""\{\s*AC_TOOL_([A-Z]+)\s*,\s*(0|'[A-Za-z]')\s*,\s*
                         "([a-z0-9-]+)"\s*,\s*([A-Z_]+)\s*\}""", re.X)
    check(not row.sub("", data).strip(" \n\r\t,"), "unknown accepted[] initializer")
    result = {}
    aliases = set()

    def add(tool, k, short, long_name, takes_value):
        check((tool, k) not in result, f"duplicate parser key {tool}/{k}")
        for alias in filter(None, (short, long_name)):
            check((tool, alias) not in aliases, f"duplicate option {tool}/{alias}")
            aliases.add((tool, alias))
        result[tool, k] = (short, long_name, takes_value)

    for name, flag, spelling, key in row.findall(data):
        check(key in keys and key != "OPTIONS", key)
        add(name.lower(), key, "" if flag == "0" else "-" + flag[1], "--" + spelling,
            keys.index(key) < keys.index("LIST"))
    # chpasswd has its own parser. Check both the spelling and the selected
    # destination, so swapping method and rounds cannot preserve the tally.
    required(batch, 'if (!equal(argv[0], "chpasswd")) return ACCT_UNSUPPORTED;',
             "method(m, p->scheme)", "rounds(r, p)", "acct_batch_update(")
    choices = re.findall(r"""option\(token,\s*'([A-Za-z])',\s*"(--[a-z-]+)",\s*&offset\)
                              \)\s*dest\s*=\s*&([mr]);""", batch, re.X)
    check(len(choices) == len(re.findall(r"\boption\(token,", batch)) == 2,
          "review chpasswd options")
    for flag, spelling, target in choices:
        add("chpasswd", {"m": "method", "r": "rounds"}[target], "-" + flag, spelling, True)
    # Check the separate defaults adapter without treating its five switches
    # as ordinary user creation options. The aliases share a different mode.
    required(defaults, 'equals(token, "-D") || equals(token, "--defaults")',
             "ac_user_defaults_command(", "AC_UD_SHOW", "AC_UD_EDIT",
             "return defaults ? AC_DEF_OK : AC_DEF_MISSING;")
    data = only(r"options\[\]\s*=\s*\{(.*?)\}\s*;", defaults)
    entry = re.compile(r"""\{\s*'([a-zA-Z])'\s*,\s*"([a-z-]+)"\s*,\s*(AC_UD_[A-Z_]+)\s*\}""")
    check(not entry.sub("", data).strip(" \n\r\t,"), "unknown defaults option")
    default_options = {("useradd", k): ("-" + flag, "--" + name, True)
                       for flag, name, k in entry.findall(data)}
    check(len(default_options) == len(entry.findall(data)) == 5, "defaults keys")
    default_options["useradd", "DEFAULTS"] = ("-D", "--defaults", False)
    check_help(usage, result, default_options)
    result.update(default_options)
    for tool in HELP:
        add(tool, "HELP", "-h", "--help", False)
    check(result.pop(("faillock", "LOCK_USER")) == ("", "--user", True) and
          result.pop(("faillock", "RESET")) == ("", "--reset", False), "FL01/02")
    return result


def check_help(usage, options, defaults):
    """Check every displayed option pair and argument marker against its parser."""
    required(usage, 'if (equal(arg, "-h") || equal(arg, "--help")) { help_at = i; break; }',
             'if (!help_at) return ACCT_NOT_FOUND;',
             'if (argc != 2) { if (argc != 3 || !equal(argv[0], "groupmod")) return ACCT_FORMAT;'
             ' ac_span other = argv[help_at == 1 ? 2 : 1];'
             ' if (!equal(other, "-a") && !equal(other, "--append")) return ACCT_FORMAT; }',
             '#define HELP "  -h, --help ', 'ac_usage_format(')
    body = only(r"pages\[\]\s*=\s*\{(.*?)\}\s*;", usage)
    page = re.compile(r'\{\s*"([a-z]+)"\s*,\s*((?:"[^"]*"\s*)+)HELP\s*\}')
    check(not page.sub("", body).strip(" \n\r\t,"), "unknown help page")
    pages = dict(page.findall(body))
    check(set(pages) == set(CASES) | {"faillock"} and
          len(pages) == len(page.findall(body)), "help page set")
    # The frozen inventory omits usermod help and assigns no FL ID for help.
    check(set(pages) - set(HELP) == {"usermod", "faillock"}, "extra help")

    def compare(tool, text, wanted):
        entries = re.findall(r'"  (?:(-[A-Za-z]), )?(--[a-z0-9-]+)(?: ([A-Z]+))?\s+', text)
        given = [(short, long_name, bool(value)) for short, long_name, value in entries]
        check(Counter(given) == Counter(wanted), f"help and parser disagree for {tool}")

    for tool, text in pages.items():
        wanted = [value for (name, _), value in options.items() if name == tool]
        if tool == "useradd":
            text, extra = text.split("Separate defaults adapter")
            compare("useradd -D", extra, defaults.values())
        compare(tool, text, wanted)


def catalog():
    with (SPEC / "commands.tsv").open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    check(len(rows) == 262 and len({r["case_id"] for r in rows}) == len(rows), "frozen inventory")
    subset = [r for r in rows if r["command"] in CASES]
    check({r["command"] for r in rows if r["scope"] in {"P0-2", "P1-2", "P1"}} ==
          set(CASES) | {"lastlog"}, "review phase assignment")
    check(len(subset) == 134, "AC-09/10 scope")
    return subset


def classify(rows, options):
    mapping = {(cmd, number): (key, "HOST_OPTION") for cmd, group in CASES.items()
               for number, key in group.items()}
    mapping.update({(cmd, number): (key, "HOST_CREATION") for cmd, group in CREATION.items()
                    for number, key in group.items()})
    mapping.update({(cmd, number): ("HELP", "HOST_HELP") for cmd, number in HELP.items()})
    mapping.update({("useradd", n): (key, "HOST_DEFAULTS") for n, key in DEFAULTS.items()})
    missing = {(cmd, key): f"{cmd}.{number:02}" for (cmd, number), (key, _) in mapping.items()}
    check(len(missing) == len(mapping), "duplicate parser key")
    check(set(options) == set(missing), f"review parser keys {set(options) ^ set(missing)}")
    counts = Counter()
    for row in rows:
        cmd, case = row["command"], row["case_id"]
        index = counts[cmd]
        check(case == f"{cmd}.{index:02}", case)
        counts[cmd] += 1
        check((index == 0) == (row["form"] == "<base>"), case)
        if index == 0:
            row["status"] = ("HOST_BASE" if cmd in BARE else
                             "HOST_BOUND" if cmd in BOUND else "NEEDS_OPTIONS")
        elif (cmd, index) in mapping:
            key, row["status"] = mapping[cmd, index]
            pair = cmd, key
            check(case == missing.pop(pair) and row["condition"] == CONDITION.get(case, "–"), case)
            short, long_name, value = options[pair]
            form = row["form"].split(", ")
            if case == "groupmod.01":
                # Freeze the published synopsis. The Linux 4.14.3 binary takes no
                # value for append (see the m01–m05 and m21–m22 observations).
                check(form == ["-a", "--append GID"] and not value, "groupmod.01 synopsis")
                form = ["-a", "--append"]
            check(len(form) == 2 and form[0] == short and form[1].split()[0] == long_name
                  and len(form[1].split()) == 1 + int(value), f"alias or arity drift at {case}")
        else:
            row["status"] = "NOT_MAPPED"
    check(not missing and set(counts) == set(CASES), f"unmatched case IDs {missing}")


def without_comments(data):
    """Ignore C comments but preserve literals such as fixture paths."""
    tokens = re.compile(r'''("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|//[^\n]*|/\*.*?\*/''',
                        re.S)
    return tokens.sub(lambda m: m[1] or (" " + "\n" * m[0].count("\n")), data)


def probe_argv(args):
    check(args and all(re.fullmatch(r"[a-zA-Z0-9_@=./+-]+", item) for item in args),
          "review argv before generating HOST inputs")
    return ", ".join(map(json.dumps, args))


def paired_probes(data):
    """Bind argv and observed status, independently of the candidate result."""
    lines = []
    for row in data:
        args = row["command"].split()
        columns = [json.dumps(row[k]) for k in ("case_id", "probe", "stdin", "outer", "target", "home")]
        columns += [row[k] for k in ("exit", "stdout_bytes", "stderr_bytes")]
        lines.append(f'PROBE({", ".join(columns)}, {probe_argv(args)})\n')
    return "".join(lines).encode("ascii")


def lifecycle_inputs(records):
    lines = []
    for row in records:
        args = probe_argv(row["command"].split())
        lines.append(f'LIFECYCLE("{row["sample"]}", "{row["preset"]}", {row["exit"]}, {args})\n')
    return "".join(lines).encode("ascii")


def check_option_observations(rows):
    """The original executable's output is evidence, never a HOST pass."""
    path = Path(__file__).with_name("option_observations.tsv")
    data = path.read_bytes()
    check(hashlib.sha256(data).hexdigest() ==
          "8747c71024ca98d6a725b0c68e235c1349a53ac2feaaa5a56db0cf67b293fc58",
          "review shadow 4.14.3 option observations")
    observations = list(csv.DictReader(data.decode("ascii").splitlines(), delimiter="\t"))
    # Freeze the d8d873e IDs independently of which HOST routes exist today.
    observed = {s["case_id"] for s in observations}
    expected = {r["case_id"]: r for r in rows if r["case_id"] in observed}
    seen = set()
    check(len(expected) == 52 and len(observations) == 104, "option probes")
    for sample in observations:
        case, probe = sample["case_id"], sample["probe"]
        check(case in expected and probe in ("primary", "alternate")
              and (case, probe) not in seen, case)
        seen.add((case, probe))
        row = expected[case]
        tool, *args = sample["command"].split()
        names = [s.split()[0] for s in row["form"].split(", ")]
        check(tool == row["command"] and any(arg.partition("=")[0] in names for arg in args),
              f"probe does not exercise {case}")
        check(all(sample[k].isdigit() for k in ("exit", "stdout_bytes", "stderr_bytes")),
              f"bad metadata at {case}")
        check(sample["stdin"] in ("empty", "inner-marker", "outer-marker"), case)
        if names[-1] in ("--root", "--prefix"):
            check(sample["outer"] == "-" and (int(sample["exit"]) == 0) == (probe == "primary"),
                  f"wrong path side effects or exit at {case}")
            check(probe == "primary" or sample["target"] == "-", case)
        else:
            check(sample["target"] == "-", f"unexpected inner mutation at {case}")
    check(all(s["exit"] != "0" and s["outer"] == s["target"] == "-"
              for s in observations if s["probe"] == "alternate"), "alternate effects")
    check(paired_probes(observations) == path.with_suffix(".inc").read_bytes(),
          "review measured argument replay")
    return observed


def check_home_lifecycle():
    path = Path(__file__).with_name("home_lifecycle.tsv")
    raw = path.read_bytes()
    check(hashlib.sha256(raw).hexdigest() ==
          "052b0d1ca90e31ea8a6b27f7777e3227fcd24f6ecd759da2499ae89714680b43",
          "review moving and removing home directories")
    records = list(csv.DictReader(raw.decode("ascii").splitlines(), delimiter="\t", strict=True))
    check([s["sample"] for s in records] == [f"{tool}{n:02}" for tool, size in
          (("mv", 12), ("rm", 6)) for n in range(1, size + 1)], "home lifecycle IDs")
    check(lifecycle_inputs(records) == path.with_suffix(".inc").read_bytes(),
          "review lifecycle arguments")
    for row in records:
        key = row["sample"]
        move = key.startswith("mv")
        tool, *args = row["command"].split()
        flags = {"-m", "--move-home"} if move else {"-r", "--remove"}
        check(tool == ("usermod" if move else "userdel") and
              bool(flags.intersection(args)) == (key not in ("mv12", "rm06")), key)
        if row["exit"] in ("2", "6"):
            check(row["changes"] == "-" and row["account_home"] == "/home/outer", key)
        if row["exit"] == "12":
            check(row["old_node"] != "absent" and "passwd," in row["changes"]
                  and row["account_home"] != "/home/outer", key)


def check_rejections(rows, observed):
    """Keep negative tests for all original calls lacking a dedicated route."""
    expected = {}
    for row in rows:
        if row["case_id"] not in observed:
            continue
        aliases = row["form"].split(", ")
        long_name, *value = aliases[-1].split()
        short = aliases[0] if len(aliases) == 2 else ""
        unit = "chpasswd" if row["command"] == "chpasswd" else "command"
        expected[row["case_id"]] = (unit, short, long_name, bool(value))

    entries = re.compile(r'^\s*REJECT_CASE\("([a-z]+\.\d+)",\s*"([^"]*)",\s*"([^"]+)",'
                         r'\s*"([^"]*)"\),?\s*$', re.M)
    actual = {}
    for unit in ("command", "chpasswd"):
        data = Path(__file__).with_name(unit + ".c").read_text(encoding="utf-8")
        data = without_comments(data)
        cases = entries.findall(data)
        check(len(cases) == len(re.findall(r'^\s*REJECT_CASE\(', data, re.M)),
              f"unrecognized rejection test format in {unit}")
        for case, short, long_name, value in cases:
            check(case not in actual, f"duplicate rejection {case}")
            actual[case] = (unit, short, long_name, bool(value))
    drift = sorted(k for k in actual.keys() | expected.keys() if actual.get(k) != expected.get(k))
    check(not drift, f"review rejected options {drift}")


def check_group_paths(rows):
    """Bind each isolated directory observation to its exact frozen option ID."""
    inventory = {r["case_id"]: r for r in rows if r["command"] in
                 ("groupadd", "groupdel", "groupmod") and
                 ("--prefix " in r["form"] or "--root " in r["form"])}
    with Path(__file__).with_name("group_paths.tsv").open(encoding="utf-8", newline="") as f:
        samples = list(csv.DictReader(f, delimiter="\t", strict=True))
    check([s["sample"] for s in samples] == [f"{v}{n:02}" for v in "pr" for n in range(1, 11)],
          "review isolated group directory cases")
    aliases = set()
    for s in samples:
        key = s["sample"]
        row = inventory.get(s["case_id"])
        check(row and None not in s and all(s.values()), f"invalid path observation {key}")
        tool, flag, rest = s["command"].split(" ", 2)
        option, separator, attached = flag.partition("=")
        short, long_form = row["form"].split(", ")
        check(tool == row["command"] and option in (short, long_form.split()[0]) and
              short == "-" + key[0].upper(), f"path option mismatch {key}")
        aliases.add((s["case_id"], option))
        index = int(key[1:])
        if index == 9:
            check(separator and attached and option.startswith("--"), f"attached path {key}")
            path = attached
        else:
            check(not separator and rest.split(), f"separate path {key}")
            path = rest.split()[0]
        check(path == {8: "view", 10: "/work/absent"}.get(index, "/work/view"),
              f"path fixture mismatch {key}")
        code = {5: "10", 7: "8", 8: "3", 10: "6" if key[0] == "p" else "3"}.get(index, "0")
        size = int(s["stderr_bytes"])
        check(s["outer"] == "unchanged" and s["exit"] == code and
              (size == 0 if code == "0" else size > 0), f"directory result drift {key}")
        changes = s["target_changes"].split(",")
        lock = key[0] == "r" and (code == "0" or index == 5)
        expected = [".pwd.lock"] if lock else []
        if code == "0":
            expected += ["group", "group-"]
            if index != 4:
                expected += ["gshadow", "gshadow-"]
        check(changes == (expected or ["-"]), f"directory write set drift {key}")
        last = {1: "extra:x:2003:", 2: "extra:x:2003:", 3: "extra:x:2002:",
                4: "aux:x:2002:inner", 6: "base:x:2000:", 9: "extra:x:2002:"}
        check(s["target_last_group"] == last.get(index, "aux:x:2002:"), f"target group {key}")
    check(len(inventory) == 6 and len(aliases) == 12, "missing group directory aliases")


def group_numeric_vectors(data):
    """Reconstruct the guest evidence without treating an operand as a GID."""
    reader = csv.DictReader(data.decode("ascii").splitlines(), delimiter="\t", strict=True)
    columns = ("sample preset command operand exact_name_gid gid42_name gid34_name exit "
               "changed_files group_before_rows group_after_rows gshadow_before_rows "
               "gshadow_after_rows group_backup_sha256 gshadow_backup_sha256 stdout_bytes "
               "stderr_bytes stderr_sha256 stderr_note")
    check(reader.fieldnames == columns.split(), "numeric group capture columns")
    rows = list(reader)
    check(len(rows) == 20, "numeric group capture count")
    fixtures = {"none": (), "gid": ("decimal",), "name": ("42",),
                "both": ("decimal", "42"), "padded": ("042",),
                "aliases": ("decimal", "octal", "42"), "all": ("decimal", "octal", "42", "042")}
    gids = {"decimal": "42", "octal": "34", "42": "1004", "042": "1005"}
    members = {"decimal": "cara", "octal": "alice", "42": "alice", "042": "alice,cara"}
    # The TSV omits these invariant rows. Each backup covers the entire original table.
    prefixes = {"group": "root:x:0:\nbase:x:1000:\naux:x:1002:alice\n",
                "gshadow": "root:!::\nbase:!::\naux:!:dan:alice\n"}
    lines = []
    for i, r in enumerate(rows, 1):
        case = f"n{i:02}"
        check(None not in r and all(r.values()) and r["sample"] == case and
              r["preset"] in fixtures, f"numeric group fixture {case}")
        names = fixtures[r["preset"]]
        operand = r["operand"]
        tool = "groupmod" if i <= 9 else "groupdel" if i <= 15 else "groupadd"
        args = [tool, "-a", "-U", "bob", operand] if tool == "groupmod" else [tool, operand]
        check(operand in ("42", "042") and r["command"] == "./tools/" + " ".join(args),
              f"numeric group command {case}")
        check(r["exact_name_gid"] == (gids[operand] if operand in names else "-") and
              r["gid42_name"] == ("decimal" if "decimal" in names else "-") and
              r["gid34_name"] == ("octal" if "octal" in names else "-"),
              f"numeric group name and GID bindings {case}")
        if tool == "groupadd":
            code, note = "3", f"groupadd: '{operand}' is not a valid group name"
        elif operand not in names:
            code, note = "6", f"{tool}: group '{operand}' does not exist"
        else:
            code, note = "0", "-"
        error = (note + "\n").encode("ascii") if code != "0" else b""
        check(r["exit"] == code and r["stdout_bytes"] == "0" and r["stderr_note"] == note and
              r["stderr_bytes"] == str(len(error)) and
              r["stderr_sha256"] == (hashlib.sha256(error).hexdigest() if error else "-"),
              f"numeric group diagnostics {case}")
        changed = [".pwd.lock"] if code == "0" else []
        for table, prefix in prefixes.items():
            before = {name: (f"{name}:x:{gids[name]}:" if table == "group" else f"{name}:!:dan:")
                      + members[name] for name in names}
            after = dict(before)
            if code == "0" and tool == "groupdel":
                del after[operand]
            elif code == "0" and table == "group":
                # In these captures groupmod -a -U did not update gshadow.
                after[operand] += ",bob"
            backup = "-"
            if before != after:
                changed.extend((table, table + "-"))
                original = prefix + "".join(line + "\n" for line in before.values())
                backup = hashlib.sha256(original.encode("ascii")).hexdigest()
            check(r[table + "_before_rows"] == (";".join(before.values()) or "-") and
                  r[table + "_after_rows"] == (";".join(after.values()) or "-") and
                  r[table + "_backup_sha256"] == backup, f"numeric group {table} {case}")
        check(r["changed_files"] == (",".join(changed) or "-"), f"numeric group effects {case}")
        fields = [json.dumps(case), r["preset"].upper(), code, *map(json.dumps, args)]
        lines.append("NUMERIC(" + ", ".join(fields) + ")\n")
    return "".join(lines).encode("ascii")


def check_group_numeric():
    data = Path(__file__).with_name("group_numeric.tsv").read_bytes()
    digest = "832af1f22b1732dbf4f1d07f1b47bddfcc3c11418213a3be578a84a3f895e575"
    check(hashlib.sha256(data).hexdigest() == digest, "review numeric group captures")
    vectors = Path(__file__).with_name("group_numeric_vectors.inc").read_bytes()
    check(vectors == group_numeric_vectors(data), "review numeric group invocation vectors")


def check_home_observations(rows):
    """The capture is an upstream baseline. It never grants HOST option coverage."""
    forms = {r["case_id"]: r["form"] for r in rows}
    for key, spelling in (("12", "-k, --skel SKEL_DIR"), ("15", "-m, --create-home"),
                          ("16", "-M, --no-create-home")):
        check(forms.get("useradd." + key) == spelling, f"useradd option drift {key}")
    text = Path(__file__).with_name("home_observations.tsv").read_text(encoding="ascii")
    # Two clean guest boots per batch gave identical argv, metadata and byte digests.
    digest = "f2512c57bdc2a487342cf785b0fe1a56dd5f6ef5dc83e1a74ab406b6f119c243"
    check(hashlib.sha256(text.encode("ascii")).hexdigest() == digest,
          "review useradd observations against two isolated guest runs")
    samples = list(csv.DictReader(text.splitlines(), delimiter="\t", strict=True))
    check([s["sample"] for s in samples] == [f"h{i:02}" for i in range(1, 31)],
          "missing useradd home case")
    vectors = Path(__file__).with_name("home_vectors.inc").read_text(encoding="ascii").splitlines()
    check(len(vectors) == len(samples), "review useradd planning vector count")
    for i, s in enumerate(samples, 1):
        line = vectors[i - 1]
        quoted = re.findall(r'"([^"]*)"', line)
        check(line.startswith("HOME_CASE(") and quoted[:5] ==
              [s[k] for k in ("sample", "create_home", "umask", "home_mode", "preset")] and
              "./tools/" + " ".join(quoted[7:]) == s["command"],
              f"check planner against captured arguments h{i:02}")
        refused = i in (6, 7, 8, 9, 17)
        existing = i in (14, 15, 24, 25, 26, 27, 29, 30)
        diagnostic = refused or i in (14, 15, 24, 25, 26)
        absent = refused or i in (1, 5, 18, 28)
        home = "/home/other" if i == 16 else "/home/sample"
        nodes = s["nodes_path_type_uid_gid_mode"]
        check(None not in s and all(s.values()) and s["stdout_bytes"] == "0" and
              s["exit"] == ("2" if refused else "12" if i == 26 else "0") and
              s["account_home"] == ("absent" if refused else home) and
              (int(s["stderr_bytes"]) > 0) == diagnostic and
              s["link_target"] == ("prior" if i in (25, 26) else "-") and
              (nodes == "-") == absent, f"useradd capture mismatch {i}")
        if existing:
            owner = ["1001", "1000"] if i in (24, 30) else ["0", "0"]
            check(all(n.split(":")[2:4] == owner for n in nodes.split(";")),
                  f"existing object changed owner {i}")
        elif not absent:
            mode = (int(s["home_mode"], 8) if s["home_mode"] != "-" else
                    0o777 & ~int(s["umask"], 8))
            check(nodes.split(";")[0] == f"{home[6:]}:d:1001:1000:{mode:04o}",
                  f"created directory mismatch {i}")


def check_home_overrides():
    """Do not infer a product precedence rule from successful upstream exits."""
    text = Path(__file__).with_name("home_overrides.tsv").read_text(encoding="ascii")
    digest = "28b4e45915f705d3c334ac17ef5e34ca7f942cef7bffa4646ce735e595d922c1"
    check(hashlib.sha256(text.encode("ascii")).hexdigest() == digest,
          "review duplicate settings against isolated guest captures")
    records = list(csv.DictReader(text.splitlines(), delimiter="\t", strict=True))
    check([r["sample"] for r in records] == [f"c{i:02}" for i in range(1, 17)],
          "incomplete duplicate-setting observations")
    path = Path(__file__).with_name("home_override_vectors.inc")
    vectors = path.read_bytes().splitlines(keepends=True)
    check(len(vectors) == len(records), "review duplicate-setting vector count")
    repeated = set()
    for r, vector in zip(records, vectors):
        check(r["exit"] == r["stdout_bytes"] == r["stderr_bytes"] == "0",
              f"unexpected duplicate-setting diagnostic {r['sample']}")
        # The TSV normalizes both formats to KEY=value. Keep order and every
        # occurrence so the parser gets the original one-based line numbers.
        fields = [r["sample"]]
        for name, separator in (("login_defs", " "), ("useradd", "=")):
            initial = r["initial_" + name].split(";")
            extra = r["append_" + name]
            appended = [] if extra == "-" else extra.split(";")
            initial_keys = {item.partition("=")[0] for item in initial}
            for item in appended:
                key = item.partition("=")[0]
                check(key in initial_keys, "expected repeat within a single source")
                repeated.add(key)
            fields.append("".join(item.replace("=", separator, 1) + "\n"
                                  for item in initial + appended))
        check(r["command"].startswith("./tools/useradd "), "review useradd command prefix")
        fields.extend(r["command"].removeprefix("./tools/").split(" "))
        expected = "HOME_OVERRIDE(" + ", ".join(map(json.dumps, fields)) + ")\n"
        check(vector == expected.encode("ascii"), f"review duplicate-setting inputs {r['sample']}")
    check(repeated == {"SKEL", "HOME", "HOME_MODE", "UMASK", "CREATE_HOME"},
          "review duplicate-setting scope")


def check_age_observations():
    """Bind the exact guest output bytes, raw fields and argv to dispatcher cases."""
    raw = Path(__file__).with_name("age_observations.tsv").read_bytes()
    digest = "1c255b2c6c9149cad80717e6768297848dac8467cf96cfc267f9d4f3610a985a"
    check(hashlib.sha256(raw).hexdigest() == digest, "review chage -l captures")
    rows = list(csv.DictReader(raw.decode("ascii").splitlines(), delimiter="\t", strict=True))
    vectors = Path(__file__).with_name("age_vectors.inc").read_bytes().splitlines(keepends=True)
    check(len(vectors) == len(rows) == len({r["sample"] for r in rows}) == 66, "chage count")
    labels = ("Last password change", "Password expires", "Password inactive", "Account expires",
              "Minimum number of days between password change",
              "Maximum number of days between password change",
              "Number of days of warning before password expires")
    for r, vector in zip(rows, vectors):
        case = r["sample"]
        args = r["command"].split()
        check(args[0] == "./tools/chage" and args[-1] == "sample" and r["exit"] == "0" and
              r["stderr_bytes"] == "0" and r["tz"] in ("UTC", "EST5"), f"chage query {case}")
        cells = [r[k] for k in ("last", "expires", "inactive", "account", "min", "max", "warn")]
        text = "".join(label + "\t" * tabs + ": " + value + "\n"
                       for label, tabs, value in zip(labels, (5, 5, 5, 6, 2, 2, 1), cells))
        check(len(text) == int(r["stdout_bytes"]) and
              hashlib.sha256(text.encode("ascii")).hexdigest() == r["stdout_sha256"],
              f"chage bytes {case}")
        fields = [field or "-1" for field in r["shadow_3_8"].split(":")]
        check(len(fields) == 6 and cells[4:] == fields[1:4], f"chage columns {case}")
        flags = args[1:-1]
        formats = {"-l": 0, "--list": 0, "-l -i": 1, "-i -l": 1,
                   "-il": 1, "-li": 1, "--list --iso8601": 1}
        spelling = " ".join(flags)
        check(spelling in formats, f"chage flags {case}")
        parts = [json.dumps(case), json.dumps(r["shadow_3_8"]), str(formats[spelling]),
                 *fields, *map(json.dumps, [*cells, *flags])]
        expected = "AGE_CASE(" + ", ".join(parts) + ")\n"
        check(vector == expected.encode("ascii"), f"chage invocation {case}")


def check_home_parents():
    """Bind the parent-directory captures to logical plans, including b11's failed mkdir."""
    data = Path(__file__).with_name("home_parents.tsv").read_bytes()
    digest = "f7bb9f2455a44c905eef55913ef1c229391c16c872aa8193d3305919c2a57aeb"
    check(hashlib.sha256(data).hexdigest() == digest, "review parent-directory captures")
    rows = list(csv.DictReader(data.decode("ascii").splitlines(), delimiter="\t", strict=True))
    path = Path(__file__).with_name("home_parent_vectors.inc")
    vectors = path.read_bytes().splitlines(keepends=True)
    check(len(vectors) == len(rows) == 24, "parent-directory vector count")
    for i, (r, vector) in enumerate(zip(rows, vectors), 1):
        case = f"b{i:02}"
        home = r["account_home"]
        check(r["sample"] == case and r["command"].startswith("./tools/useradd ") and
              home.startswith("/home/") and (i < 15 or home == "/home/other"),
              f"parent-directory account path {case}")
        check(r["exit"] == ("12" if i == 11 else "0") and r["stdout_bytes"] == "0" and
              r["stderr_bytes"] == ("55" if i == 11 else "0"), f"parent-directory output {case}")
        # The account field is observable even when a regular file blocks the parent.
        create = i not in (8, 9, 10, 12, 17, 18, 19, 20)
        mode = (int(r["home_mode"], 8) if r["home_mode"] != "-" else 0o777 & ~int(r["umask"], 8))
        skel = "/etc/alt" if i in (13, 24) else "/etc/skel"
        nodes = r["nodes_path_type_uid_gid_mode"].split(";")
        check((f"{home[6:]}:d:1001:1000:{mode:04o}" in nodes) == (create and i != 11),
              f"parent-directory creation {case}")
        check(("projects:f:0:0:0644" in nodes) == (r["preset"] == "file"),
              f"parent file changed {case}")
        fields = [r[k] for k in ("sample", "create_home", "umask", "home_mode", "preset")]
        argv = r["command"].removeprefix("./tools/").split(" ")
        args = [*map(json.dumps, fields), "OK", f"{mode:04o}" if create else "0",
                *map(json.dumps, [home, skel if create else "", *argv])]
        expected = "HOME_CASE(" + ", ".join(args) + ")\n"
        check(vector == expected.encode("ascii"), f"review parent-directory plan {case}")


def check_home_route(rows, observed):
    """Dedicated, pinned home operations are separate from ordinary edits."""
    required(source("command.c"), "ac_cmd_parse_creation(", "parse_request(argv, argc, out, binding, &intent, list, NULL)")
    required(source("archive_home.c"), "ac_archive_useradd(", "ac_home_preflight(", "ac_dispatch_checked(")
    required(source("archive_delivery.c"), "acct_archive_home_step(", "acct_archive_home_inspect(")
    required(source("archive_codec.c"), "ACCT_HOME_BIT", "U64(op->ticket)")
    replay = without_comments(Path(__file__).with_name("archive_home_vectors.c").read_text(encoding="utf-8"))
    required(replay, '#include "home_vectors.inc"', "ac_archive_useradd(", "home_step(", "home_inspect(")
    required(source("archive_lifecycle.c"), "ac_archive_lifecycle(")
    vectors = without_comments(Path(__file__).with_name("archive_lifecycle_vectors.c").read_text(encoding="utf-8"))
    fixture = without_comments(Path(__file__).with_name("archive_lifecycle_fixture.h").read_text(encoding="utf-8"))
    required(fixture, '#include "home_lifecycle.inc"')
    cross = without_comments(Path(__file__).with_name("archive_cross_restart.c").read_text(encoding="utf-8"))
    required(cross, '#include "archive_lifecycle_fixture.h"', '"mv11"', "ac_archive_lifecycle(",
             "acct_archive_attach_peer(", "home_step(", "home_release(", "acct_archive_home_retire(")
    required(vectors, '#include "archive_lifecycle_fixture.h"', '#include "option_probes.h"',
             "ac_archive_lifecycle(", "ac_archive_useradd(", "home_step(", "home_release(",
             "useradd.12", "useradd.15", "userdel.03", "usermod.11")
    required(Path(__file__).with_name("option_probes.h").read_text(encoding="utf-8"),
             '#include "option_observations.inc"')
    for key in ("useradd.12", "useradd.15", "userdel.03", "usermod.11"):
        item = next(r for r in rows if r["case_id"] == key)
        check(item["status"] == "NOT_MAPPED" and key in observed, f"duplicate route {key}")
        item["status"] = "HOST_HOME"


DENIALS = {
    "name": ("useradd.01", "usermod.02", "pwck.01"),
    "unique": ("useradd.18", "usermod.12", "groupadd.05", "groupmod.05"),
    "force": ("userdel.01", "groupdel.01"),
    "method": ("chpasswd.04",),
}
DISABLED = {
    "selinux": ("useradd.26", "useradd.27", "userdel.06", "usermod.24", "usermod.25"),
    "subids": ("useradd.08", "usermod.20", "usermod.21", "usermod.22", "usermod.23"),
}


def check_subids_off():
    path = Path(__file__).with_name("subid_disabled.tsv")
    raw = path.read_bytes()
    check(hashlib.sha256(raw).hexdigest() ==
          "4512d0570cde23bccb132235c14a1b9da5304221d707b70b4194290c2800e635",
          "review --disable-subordinate-ids observations")
    disabled = list(csv.DictReader(raw.decode("ascii").splitlines(), delimiter="\t", strict=True))
    with path.with_name("option_observations.tsv").open(encoding="ascii", newline="") as f:
        enabled = [r for r in csv.DictReader(f, delimiter="\t") if r["case_id"] in DISABLED["subids"]]
    check(len(enabled) == len(disabled) == 10, "subid sample count")
    for a, b in zip(enabled, disabled):
        check(all(a[k] == b[k] for k in ("case_id", "probe", "command")), "subid argv")
        check(a["stdin"] == "empty" and (a["exit"] == "0") == (a["probe"] == "primary"),
              "subid enabled control")
        check(b["exit"] == "2" and b["stdout_bytes"] == "0" and int(b["stderr_bytes"]) > 0 and
              b["outer"] == b["target"] == b["home"] == "-", "subid disabled control")


def register(rows, observed, key, status):
    row = next(r for r in rows if r["case_id"] == key)
    check(row["status"] == "NOT_MAPPED" and key in observed, f"duplicate route {key}")
    row["status"] = status


def check_policy(rows, observed):
    check_subids_off()
    rules = only(r"static\s+const\s+rule\s+rules\[\]\s*=\s*\{(.*?)\}\s*;", source("option_policy.c"))
    item = re.compile(r'\{\s*"([a-z]+\.\d\d)"\s*,\s*"(-[a-zA-Z]|)"\s*,\s*"(--[a-z0-9-]+)"\s*,'
                      r'\s*([01])\s*,\s*AC_OPTION_([A-Z0-9_]+)\s*\}')
    check(not item.sub("", rules).strip(" \t\r\n,"), "review HOST policy layout")
    choices = item.findall(rules)
    actual = {k: (flag, name, int(value), reason) for k, flag, name, value, reason in choices}
    check(len(actual) == len(choices) == 20, "review HOST policy count")
    replay = without_comments(Path(__file__).with_name("option_policy_vectors.c").read_text(encoding="utf-8"))
    required(replay, '#include "option_probes.h"', "ac_option_policy(", "probe_arguments(", "PROBE_COUNT")
    reasons = {"name": "BADNAME", "unique": "NON_UNIQUE", "force": "FORCE_DELETE",
               "method": "MD5", "subids": "SUBIDS", "selinux": "SELINUX"}
    for status, groups in (("HOST_REFUSED", DENIALS), ("HOST_DISABLED", DISABLED)):
        for reason, keys in groups.items():
            for key in keys:
                row = next(r for r in rows if r["case_id"] == key)
                aliases = row["form"].split(", ")
                name, *value = aliases[-1].split()
                short = aliases[0] if len(aliases) == 2 else ""
                check(actual.get(key) == (short, name, int(bool(value)), reasons[reason]),
                      f"policy rule drift at {key}")
                required(replay, f'{{"{key}", AC_OPTION_{reasons[reason]},')
                register(rows, observed, key, status)


ADMIN_FLAGS = ("usermod.10", "usermod.19", "gpasswd.05", "gpasswd.06")
IMPORT_FLAGS = ("useradd.19", "usermod.13", "groupadd.06", "groupmod.06", "chpasswd.02")


def field_probes(name, digest, keys):
    raw = Path(__file__).with_name(name + "_fields.tsv").read_bytes()
    check(hashlib.sha256(raw).hexdigest() == digest, f"review {name} fields")
    records = list(csv.DictReader(raw.decode("ascii").splitlines(), delimiter="\t", strict=True))
    fields = {(r["case_id"], r["probe"]): r for r in records}
    check(len(records) == len(fields) and fields.keys() == keys, f"field probes for {name}")
    return fields


def check_admin(rows, observed):
    fields = field_probes("adm", "2ab6f377046b2dce1a45398b2ea933608c9ade068697688a0224f66ef57f0da6",
                          {(k, sample) for k in (*ADMIN_FLAGS, *IMPORT_FLAGS)
                           for sample in ("primary", "alternate")})
    replay = without_comments(Path(__file__).with_name("archive_admin_vectors.c").read_text(encoding="utf-8"))
    required(replay, '#include "option_probes.h"', "ac_archive_admin_run(", "ac_dispatch_lookup(",
             "acct_notify_next(", "acct_audit_lookup(", "fixture_ledger(", "AC_TX_PUBLISH")
    required(source("archive_admin.c"), "ac_archive_admin_run(")
    markers = {"FIXTURE": "unmarked", "!FIXTURE": "marked", "!": "blocked", "": "empty"}
    pattern = (r'\{\s*"([a-z]+\.\d\d)",\s*ACCT_([A-Z_]+),\s*ACCT_AUDIT_([A-Z_]+),'
               r'\s*"(!?(?:FIXTURE)?)",\s*"(!?(?:FIXTURE)?)"\s*\}')
    modes = re.findall(pattern, replay)
    check(len(modes) == len(ADMIN_FLAGS) and {v[0] for v in modes} == set(ADMIN_FLAGS), "admin modes")
    for key, action, kind, before, after in modes:
        check(action == kind and before != after, f"audit or marker drift at {key}")
        user = key.startswith("usermod.")
        for probe, value in (("primary", after), ("alternate", before)):
            r = fields[key, probe]
            check(r["passwd"] == "outer/uid-1000-gid-1000" and r["group"] == "aux/gid-1002" and
                  r["shadow"] == "outer/" + (markers[value] if user else "marked") and
                  r["gshadow"] == "aux/" + ("blocked" if user else markers[value]), key)
        register(rows, observed, key, "HOST_ADMIN")


def check_imports(rows, observed):
    replay = without_comments(Path(__file__).with_name("archive_import_vectors.c").read_text(encoding="utf-8"))
    required(replay, '#include "option_probes.h"', "ac_archive_import_run(", "ac_dispatch_lookup(",
             "acct_notify_next(", "acct_audit_lookup(", "audit.unverified", "audit.exceptions",
             "AC_TX_PUBLISH", "wiped(&input)", 'equal(s.fields[1], imported ? "!IMPORT"')
    required(source("archive_import.c"), "ac_archive_import_run(")
    with Path(__file__).with_name("adm_fields.tsv").open(encoding="ascii", newline="") as f:
        fields = {(r["case_id"], r["probe"]): r for r in csv.DictReader(f, delimiter="\t")}
    for key in IMPORT_FLAGS:
        tool = key.split(".")[0]
        new = tool.endswith("add")
        group = tool.startswith("group")
        target = "extra" if new else "aux" if group else "outer"
        numeric = (1003 if new else 1002) if group else (1001 if new else 1000)
        required(replay, f'{{"{key}", "{target}", ACCT_IMPORT_{tool.upper()}, '
                 f'ACCT_AUDIT_IMPORT_{tool.upper()}, {numeric},')
        a, b = fields[key, "primary"], fields[key, "alternate"]
        data, protected = ("group", "gshadow") if group else ("passwd", "shadow")
        expected = target + "/imported" + ("" if group else "/dated")
        check(expected in a[protected].split(",") and "imported" not in b[protected],
              f"unexpected import effect at {key}")
        label = f"{target}/gid-{numeric}" if group else f"{target}/uid-{numeric}-gid-1000"
        check(label in a[data].split(",") and (label not in b[data].split(",")) == new, key)
        for k in (("passwd", "shadow") if group else ("group", "gshadow")):
            check(a[k] == b[k], f"changed unrelated field at {key}")
        register(rows, observed, key, "HOST_IMPORT")


def check_directories(rows, observed):
    """Pin the original table effects and bind the HOST replay to all 19 IDs."""
    path = Path(__file__).with_name("dir_fields.tsv")
    raw = path.read_bytes()
    check(hashlib.sha256(raw).hexdigest() ==
          "1630f18265c544e191134dbc26002500df85521f8e1744617e0c2c33f0b494c6",
          "review original directory field observations")
    fields = list(csv.DictReader(raw.decode("ascii").splitlines(), delimiter="\t", strict=True))
    names = {r["case_id"]: r["form"] for r in rows if r["case_id"] in observed and
             ("--root " in r["form"] or "--prefix " in r["form"])}
    check(len(names) == 19 and [f["case_id"] for f in fields] == sorted(names),
          "directory capture IDs")
    source_data = path.with_name("option_observations.tsv").read_text(encoding="ascii")
    data = {(s["case_id"], s["probe"]): s for s in
            csv.DictReader(source_data.splitlines(), delimiter="\t")}
    replay = without_comments(path.with_name("archive_path_vectors.c").read_text(encoding="utf-8"))
    required(replay, '#include "option_probes.h"', '#include "group_paths.inc"',
             "ac_archive_path_run(", "ac_dispatch_lookup(", "acct_audit_lookup(",
             "acct_notify_ack(", "outer_files(", "verify_fields(", "AC_TX_PUBLISH")
    required(source("archive_path.c"), "ac_archive_path_run(")
    operations = {"chage": ("AGE", "inner"), "chpasswd": ("IMPORT", "inner"),
                  "gpasswd": ("MEMBER", "aux"), "groupadd": ("CREATE_GROUP", "team"),
                  "groupdel": ("DROP_GROUP", "aux"), "groupmod": ("RENAME_GROUP", "aux"),
                  "grpck": ("CHECK_GROUPS", ""), "pwck": ("CHECK_USERS", ""),
                  "useradd": ("CREATE_USER", "extra"), "userdel": ("DROP_USER", "inner"),
                  "usermod": ("EDIT_USER", "inner")}
    for f in fields:
        key = f["case_id"]
        tool = key.split(".")[0]
        mode = "ROOT" if "--root " in names[key] else "PREFIX"
        flag = "-Q" if tool == "gpasswd" else "-R" if mode == "ROOT" else "-P"
        check(names[key] == flag + (", --root CHROOT_DIR" if mode == "ROOT" else
                                   ", --prefix PREFIX_DIR"), key)
        op, target = operations[tool]
        required(replay, f'{{"{key}", AC_PATH_{mode}, {op}, "{target}"}}')
        a, b = data[key, "primary"], data[key, "alternate"]
        code = "3" if mode == "ROOT" else {"chage": "15", "chpasswd": "1",
                                           "groupadd": "10"}.get(tool, "6")
        check(a["command"].replace("/work/view", "/work/absent") == b["command"] and
              a["stdin"] == b["stdin"] == ("inner-marker" if op == "IMPORT" else "empty") and
              a["exit"] == "0" and f["probe"] == "primary" and b["exit"] == code and
              b["stdout_bytes"] == "0" and int(b["stderr_bytes"]) > 0, key)
        user, protected = "inner/uid-2000-gid-2000", "inner/marked"
        group, aux = "aux/gid-2002", "aux/blocked"
        if op == "AGE":
            protected += "/min-3"
        elif op == "IMPORT":
            protected = "inner/imported/dated"
        elif op == "MEMBER":
            group += "-members-inner"
            aux += "/members-inner"
        elif op == "CREATE_GROUP":
            group += ",team/gid-2004"
            aux += ",team/blocked"
        elif op == "DROP_GROUP":
            group = aux = "-"
        elif op == "RENAME_GROUP":
            group, aux = "team/gid-2002", "team/blocked"
        elif op == "CREATE_USER":
            user += ",extra/uid-2004-gid-2000"
            protected += ",extra/blocked/dated"
        elif op == "DROP_USER":
            user = protected = "-"
        elif op == "EDIT_USER":
            user += "-set"
        check((f["passwd"], f["shadow"], f["group"], f["gshadow"]) ==
              (user, protected, group, aux), f"inner directory effect drift {key}")
        register(rows, observed, key, "HOST_PATH")

    with path.with_name("group_paths.tsv").open(encoding="ascii", newline="") as f:
        lines = [f'PATH_SAMPLE("{r["sample"]}", "{r["case_id"]}", {r["exit"]}, '
                 f'{r["stderr_bytes"]}, {probe_argv(r["command"].split())})\n'
                 for r in csv.DictReader(f, delimiter="\t", strict=True)]
    check(len(lines) == 20 and path.with_name("group_paths.inc").read_bytes() ==
          "".join(lines).encode("ascii"), "review 20 group path probes")
    counts = Counter(r["status"] for r in rows if r["case_id"] in observed)
    check(counts == {"HOST_PATH": 19, "HOST_IMPORT": 5, "HOST_ADMIN": 4, "HOST_HOME": 4,
                     "HOST_REFUSED": 10, "HOST_DISABLED": 10}, "review original 52 routes")


def table(rows):
    labels = {"HOST_OPTION": "常规选项编号", "HOST_CREATION": "受信创建",
              "HOST_HELP": "帮助", "HOST_DEFAULTS": "默认值适配器", "HOST_HOME": "目录任务",
              "HOST_ADMIN": "管理操作", "HOST_IMPORT": "授权导入", "HOST_PATH": "目录选择"}
    limited = {"HOST_REFUSED": "策略拒绝", "HOST_DISABLED": "条件裁剪"}
    groups = (*labels, *limited)
    lines = ["| 命令 | 基础行 .00 | " + " | ".join([*labels.values(), *limited.values()])
             + " | 有功能入口 | 待处理 | 选项总数 |",
             "| " + "--- | " * (len(groups) + 2) + "---: | ---: | ---: |"]
    for cmd in CASES:
        subset = [r for r in rows if r["command"] == cmd]
        ids = {s: [r["case_id"].split(".")[1] for r in subset if r["status"] == s] for s in groups}
        implemented = sum(len(ids[s]) for s in labels)
        pending = sum(r["status"] == "NOT_MAPPED" for r in subset)
        total = len(subset) - 1
        check(total == sum(map(len, ids.values())) + pending, f"unclassified options for {cmd}")
        base = {"HOST_BASE": "可用受限形式", "HOST_BOUND": "须受信配置",
                "NEEDS_OPTIONS": "须加选项"}[subset[0]["status"]]
        cells = " | ".join("、".join(ids[s]) or "无" for s in groups)
        lines.append(f"| {cmd} | {base} | {cells} | {implemented} | {pending} | {total} |")
    totals = Counter(r["status"] for r in rows)
    cells = " | ".join(str(totals[s]) for s in groups)
    implemented = sum(totals[s] for s in labels)
    pending = totals["NOT_MAPPED"]
    check(sum(totals[s] for s in groups) + pending == 123, "option total")
    lines.append(f"| 合计 | {len(CASES)} 行 | {cells} | {implemented} | {pending} | 123 |")
    return "\n".join(lines)


def group_range_vectors(data):
    """Bind the frozen groupadd -f observations to argv, without a HOST verdict."""
    reader = csv.DictReader(data.decode("ascii").splitlines(), delimiter="\t", strict=True)
    columns = ("sample preset command gid_min gid_max sys_gid_min sys_gid_max requested_gid "
               "requested_gid_owner name_gid_before exit name_gid_after changed_files "
               "group_added gshadow_added group_backup_sha256 gshadow_backup_sha256 "
               "stdout_bytes stderr_bytes stderr_sha256 stderr_note")
    check(reader.fieldnames == columns.split(), "group range capture columns")
    rows = list(reader)
    check(len(rows) == 24, "group range capture count")
    presets = ["std"] * 9 + ["edge", "edge", "full", "std", "std"] + ["system"] * 9 + ["sysfull"]
    # Automatic choices in these fixtures, including fallback on an occupied
    # explicit GID. In w15/18/20, 998 is taken but 999 is still free.
    allocated = {1: "1003", 2: "1005", 4: "1005", 10: "1006",
                 13: "999", 15: "997", 18: "997", 20: "997"}
    existing = {3: "aux", 9: "aux", 11: "edge", 14: "aux", 22: "sysgrp", 23: "aux"}
    lines = []
    for i, (r, preset) in enumerate(zip(rows, presets), 1):
        case = f"w{i:02}"
        check(None not in r and all(r.values()) and r["sample"] == case and
              r["preset"] == preset, f"group range fixture {case}")
        # These columns describe login.defs, before the command's -K override.
        regular = ("1005", "1005") if preset == "full" else ("1000", "1010")
        system = {"system": ("995", "999"), "sysfull": ("998", "998")}.get(preset, ("-", "-"))
        check((r["gid_min"], r["gid_max"]) == regular and
              (r["sys_gid_min"], r["sys_gid_max"]) == system, f"group range limits {case}")
        args = ["groupadd", "-f"] if i <= 12 else (
            ["groupadd", "-f", "-r"] if i <= 14 else ["groupadd", "-r", "-f"])
        if 2 <= i <= 11:
            args.extend(("-K", "GID_MIN=1005"))
        gid = r["requested_gid"]
        if gid != "-":
            check(re.fullmatch(r"[1-9][0-9]*", gid), f"group range explicit GID {case}")
            args.extend(("-g", gid))
        target = existing.get(i, "extra")
        args.append(target)
        check(r["command"] == "./tools/" + " ".join(args), f"group range invocation {case}")
        groups = {"root": "0", "base": "1000", "aux": "1002"}
        if preset in ("edge", "full"):
            groups["edge"] = "1005"
        if preset in ("system", "sysfull"):
            groups["sysgrp"] = "998"
        owner = next((name for name, value in groups.items() if value == gid), "-")
        old = groups.get(target, "-")
        check(r["requested_gid_owner"] == owner and r["name_gid_before"] == old,
              f"group range initial binding {case}")
        full = i in (12, 24)
        create = not full and old == "-"
        if create:
            # Unused explicit GIDs survived even outside the requested interval.
            check((i in allocated) == (gid == "-" or owner != "-"), f"group range choice {case}")
            final = allocated.get(i, gid)
            check(final != "-" and final not in groups.values(), f"group range new GID {case}")
        else:
            final = old
        code = "4" if full else "0"
        note = "groupadd: Can't get unique GID (no more available GIDs)" if full else "-"
        error = (note + "\n").encode("ascii") if full else b""
        check(r["name_gid_after"] == final and r["exit"] == code and r["stdout_bytes"] == "0" and
              r["stderr_note"] == note and r["stderr_bytes"] == str(len(error)) and
              r["stderr_sha256"] == (hashlib.sha256(error).hexdigest() if error else "-"),
              f"group range result {case}")
        changed = ".pwd.lock,group,group-,gshadow,gshadow-" if create else ".pwd.lock" if full else "-"
        check(r["changed_files"] == changed and
              r["group_added"] == (f"extra:x:{final}:" if create else "-") and
              r["gshadow_added"] == ("extra:!::" if create else "-"), f"group range writes {case}")
        for table in ("group", "gshadow"):
            backup = "-"
            if create:
                original = "".join(
                    f"{name}:x:{value}:{'alice' if name == 'aux' else ''}\n" if table == "group"
                    else f"{name}:!:{'dan:alice' if name == 'aux' else ':'}\n"
                    for name, value in groups.items())
                backup = hashlib.sha256(original.encode("ascii")).hexdigest()
            check(r[table + "_backup_sha256"] == backup, f"group range {table} backup {case}")
        fields = [json.dumps(case), preset.upper(), code, "0" if final == "-" else final,
                  *map(json.dumps, args)]
        lines.append("RANGE(" + ", ".join(fields) + ")\n")
    return "".join(lines).encode("ascii")


def check_group_ranges():
    data = Path(__file__).with_name("group_ranges.tsv").read_bytes()
    digest = "6c49e1e123d77ed76ded8edb428b9086dd81306652b3bb11662580e7b0a0600e"
    check(hashlib.sha256(data).hexdigest() == digest, "review group range captures")
    vectors = Path(__file__).with_name("group_range_vectors.inc").read_bytes()
    check(vectors == group_range_vectors(data), "review group range invocation vectors")


def group_rename_vectors(data):
    """Keep the existing source name separate from a requested new spelling."""
    reader = csv.DictReader(data.decode("ascii").splitlines(), delimiter="\t", strict=True)
    columns = ("sample preset command source_name requested_name source_gid_before "
               "requested_gid_before exit changed_files group_before_rows group_after_rows "
               "gshadow_before_rows gshadow_after_rows group_backup_sha256 gshadow_backup_sha256 "
               "stdout_bytes stderr_bytes stderr_sha256 stderr_note")
    check(reader.fieldnames == columns.split(), "group rename capture columns")
    rows = list(reader)
    check(len(rows) == 16, "group rename capture count")
    presets = "none gid name all none name padded all all gid none gid name all none all".split()
    prefixes = {"group": "root:x:0:\nbase:x:1000:\n", "gshadow": "root:!::\nbase:!::\n"}
    lines = []
    for i, (r, preset) in enumerate(zip(rows, presets), 1):
        case = f"v{i:02}"
        check(None not in r and all(r.values()) and r["sample"] == case and
              r["preset"] == preset, f"group rename fixture {case}")
        old, new = r["source_name"], r["requested_name"]
        if 11 <= i <= 15:
            check(old == "-" and new in ("42", "042"), f"numeric creation target {case}")
            args = ["groupadd", *(["-g", "1009"] if i == 15 else ["-f"]), new]
            code, note = "3", f"groupadd: '{new}' is not a valid group name"
        else:
            check(old in ("aux", "42", "042") and new in ("42", "042", "43", "renamed"),
                  f"group rename operands {case}")
            flags = {5: ["--new-name=" + new], 9: ["--new-name", new],
                     16: ["-aU", "bob", "-n", new]}.get(i, ["-n", new])
            args = ["groupmod", *flags, old]
            if i == 10:
                code, note = "6", f"groupmod: group '{old}' does not exist"
            elif i in (6, 8, 9):
                code, note = "0", "-"
            else:
                code, note = "3", f"groupmod: invalid group name '{new}'"
        check(r["command"] == "./tools/" + " ".join(args), f"group rename argv {case}")
        error = (note + "\n").encode("ascii") if code != "0" else b""
        check(r["exit"] == code and r["stdout_bytes"] == "0" and r["stderr_note"] == note and
              r["stderr_bytes"] == str(len(error)) and
              r["stderr_sha256"] == (hashlib.sha256(error).hexdigest() if error else "-"),
              f"group rename diagnostic {case}")
        # The TSV preserves order and all rows after root/base. Same-name v06
        # made a group backup despite leaving both current tables unchanged.
        group = [line.split(":") for line in r["group_before_rows"].split(";")]
        gids = {name: gid for name, _, gid, _ in group}
        check(gids.get(old, "-") == r["source_gid_before"] and
              gids.get(new, "-") == r["requested_gid_before"] and
              (old in gids) == (args[0] == "groupmod" and i != 10), f"group rename IDs {case}")
        changed = [".pwd.lock"] if code == "0" else []
        for table, prefix in prefixes.items():
            before = r[table + "_before_rows"].split(";")
            check([line.partition(":")[0] for line in before] == list(gids),
                  f"group rename paired rows {case}")
            after = dict(line.split(":", 1) for line in before)
            if code == "0" and old != new:
                check(new not in after, f"group rename destination {case}")
                after[new] = after.pop(old)
                changed.append(table)
            backup = "-"
            if code == "0" and (old != new or table == "group"):
                changed.append(table + "-")
                original = prefix + "\n".join(before) + "\n"
                backup = hashlib.sha256(original.encode("ascii")).hexdigest()
            check(r[table + "_after_rows"] == ";".join(k + ":" + v for k, v in after.items()) and
                  r[table + "_backup_sha256"] == backup, f"group rename {table} {case}")
        check(r["changed_files"] == (",".join(changed) or "-"), f"group rename effects {case}")
        fields = [json.dumps(case), preset.upper(), code, *map(json.dumps, args)]
        lines.append("RENAME(" + ", ".join(fields) + ")\n")
    return "".join(lines).encode("ascii")


def check_group_rename():
    data = Path(__file__).with_name("group_rename.tsv").read_bytes()
    digest = "8408c80501e693768fd04454a55de0b92d6a619d6abb99ec48a95b038b358ff4"
    check(hashlib.sha256(data).hexdigest() == digest, "review group rename captures")
    vectors = Path(__file__).with_name("group_rename_vectors.inc").read_bytes()
    check(vectors == group_rename_vectors(data), "review group rename invocation vectors")


def sysgid_vectors(data):
    """Preserve Linux observations independently of the HOST policy."""
    columns = ("sample occupied_mask command gid_min gid_max sys_gid_min sys_gid_max requested_gid "
               "requested_gid_owner name_gid_before exit name_gid_after changed_files "
               "group_added gshadow_added group_backup_sha256 gshadow_backup_sha256 "
               "stdout_bytes stderr_bytes stderr_sha256 stderr_note").split()
    rows = list(csv.reader(data.decode("ascii").splitlines(), delimiter="\t", strict=True))
    check(len(rows) == 57 and rows[0] == columns, "system GID captures")
    # Raw auto-allocation results, indexed by occupied_mask. Bit zero denotes 995.
    observed = (999, 999, 995, 999, 996, 999, 995, 999, 997, 999, 995, 999, 996, 999, 995, 999,
                998, 998, 995, 998, 996, 998, 995, 998, 997, 997, 995, 997, 996, 996, 995, 0)
    masks = [*range(32), 0, 1, 4, 16, 17, 21, 15, 31, 8, 8, 8, 17, 15, 31] + [8] * 10
    explicit = {41: 999, 42: 998, 43: 998, 44: 995, 45: 996, 46: 997, 49: 999, 51: 998,
                52: 1002, 53: 1003, 54: 994, 55: 999, 56: 1003}
    lines = []
    for i, (row, mask) in enumerate(zip(rows[1:], masks), 1):
        case = f"s{i:02}"
        used = [gid for gid in range(995, 1000) if mask & (1 << (gid - 995))]
        groups = {0: "root", 1000: "base", 1002: "aux", **{gid: f"sys{gid}" for gid in used}}
        target = "sys998" if i in (47, 48, 49, 56) else "aux" if i == 55 else "extra"
        old = next((str(k) for k, v in groups.items() if v == target), "-")
        args = ["groupadd", "-r"]
        if not (33 <= i <= 40 or i in (43, 48)):
            args.append("-f")
        if i in explicit:
            args.extend(("-g", str(explicit[i])))
        if i in (49, 50, 51):
            args.extend(("-U", "bob"))
        args.append(target)
        requested = explicit.get(i)
        owner = groups.get(requested, "-")
        final, changed, code, note = old, "-", "0", "-"
        group = shadow = backup = companion = "-"
        if i in (32, 40, 46):
            code, changed = "4", ".pwd.lock"
            note = "groupadd: Can't get unique GID (no more available GIDs)"
        elif i == 43:
            code, note = "4", "groupadd: GID '998' already exists"
        elif i == 48:
            code, note = "9", "groupadd: group 'sys998' already exists"
        elif old == "-":
            gid = requested if requested and owner == "-" else observed[mask]
            check(gid not in groups, f"system GID collision {case}")
            final = str(gid)
            changed = ".pwd.lock,group,group-,gshadow,gshadow-"
            group = f"extra:x:{final}:" + ("bob" if "-U" in args else "")
            shadow = "extra:!::"
            original = "root:x:0:\nbase:x:1000:\naux:x:1002:alice\n"
            paired = "root:!::\nbase:!::\naux:!:dan:alice\n"
            original += "".join(f"sys{g}:x:{g}:\n" for g in used)
            paired += "".join(f"sys{g}:!::\n" for g in used)
            backup = hashlib.sha256(original.encode("ascii")).hexdigest()
            companion = hashlib.sha256(paired.encode("ascii")).hexdigest()
        error = (note + "\n").encode("ascii") if note != "-" else b""
        expected = [case, str(mask), "./tools/" + " ".join(args), "1000", "1010", "995", "999",
                    str(requested or "-"), owner, old, code, final, changed, group, shadow, backup,
                    companion, "0", str(len(error)), hashlib.sha256(error).hexdigest() if error else "-", note]
        check(row == expected, f"review system GID capture {case}")
        fields = [json.dumps(case), str(mask), code, "0" if final == "-" else final, *map(json.dumps, args)]
        lines.append("SYS_GID(" + ", ".join(fields) + ")\n")
    check(len(lines) == 56, "system GID coverage")
    return "".join(lines).encode("ascii")


def check_sysgid():
    data = Path(__file__).with_name("group_sysgid.tsv").read_bytes()
    digest = "d79054d84a92e4b433e7c0e4d140b1cf1a39a7b77b5c2c169df88506d6a094c2"
    check(hashlib.sha256(data).hexdigest() == digest, "review system GID captures")
    vectors = Path(__file__).with_name("group_sysgid_vectors.inc").read_bytes()
    check(vectors == sysgid_vectors(data), "review system GID vectors")


def group_list_vectors(data):
    """Bind the three Linux list operations to exact inputs and observed member order."""
    columns = ("sample mode command target exit name_gid_after changed_files group_after_row "
               "gshadow_after_row group_backup_sha256 gshadow_backup_sha256 stdout_bytes "
               "stderr_bytes stderr_sha256 stderr_note").split()
    rows = list(csv.reader(data.decode("ascii").splitlines(), delimiter="\t", strict=True))
    check(len(rows) == 37 and rows[0] == columns, "group list captures")
    samples = ("bob,bob", "alice,alice,bob", "cara,bob,cara,dan", "bob,cara,bob,alice,cara",
               ",bob,cara", "bob,,cara", "bob,cara,", ",,,", "missing,bob,bob", "bob,bob,missing",
               "bob,cara -U dan", "bob,missing -U cara")
    # Empty string is an existing empty member list. A failed create has no target.
    observed = (("ab", "ab", "acbd", "abc", "abc", "abc", "abc", "a", "a", "a", "ad", "ac"),
                ("b", "ab", "cbd", "bca", "bc", "bc", "bc", "", "a", "a", "d", "c"),
                ("b", "ab", "cbd", "bca", "bc", "bc", "bc", "", "", "", "d", "c"))
    names = {"a": "alice", "b": "bob", "c": "cara", "d": "dan"}
    original = b"root:x:0:\nbase:x:1000:\naux:x:1002:alice\n"
    paired = b"root:!::\nbase:!::\naux:!:dan:alice\n"
    lines = []
    for i, row in enumerate(rows[1:]):
        mode, sample = divmod(i, 12)
        case = f"l{i + 1:02}"
        operation = ("append", "replace", "create")[mode]
        tool = ("groupmod -a", "groupmod", "groupadd -f")[mode]
        create, failed = mode == 2, sample in (8, 9)
        target = "extra" if create else "aux"
        command = f"{tool} -U {samples[sample]} {target}"
        members, companion = observed[mode][sample], "" if create else "a"
        users = ",".join(names[c] for c in members)
        gid = ("-" if failed else "1003") if create else "1002"
        group = "-" if gid == "-" else f"{target}:x:{gid}:{users}"
        shadow = ("-" if failed else "extra:!::") if create else "aux:!:dan:alice"
        code, note = ("10", "Invalid member username missing") if failed else ("0", "-")
        error = (note + "\n").encode("ascii") if failed else b""
        changes = ".pwd.lock"
        if not failed:
            changes += ",group-" if i == 7 else ",group,group-"
            if create:
                changes += ",gshadow,gshadow-"
        expected = [case, operation, "./tools/" + command, target, code, gid, changes, group, shadow,
                    "-" if failed else hashlib.sha256(original).hexdigest(),
                    hashlib.sha256(paired).hexdigest() if create and not failed else "-",
                    "0", str(len(error)), hashlib.sha256(error).hexdigest() if failed else "-", note]
        check(row == expected, f"review member list capture {case}")
        fields = [json.dumps(case), code, "0" if gid == "-" else gid, json.dumps(members),
                  json.dumps(companion), *map(json.dumps, command.split())]
        lines.append("LIST_CASE(" + ", ".join(fields) + ")\n")
    return "".join(lines).encode("ascii")


def check_group_lists():
    data = Path(__file__).with_name("group_lists.tsv").read_bytes()
    digest = "5331ed75024c0160614c7643eb27017023e6a386b041d6dd19249804bc58c65d"
    check(hashlib.sha256(data).hexdigest() == digest, "review group list captures")
    vectors = Path(__file__).with_name("group_list_vectors.inc").read_bytes()
    check(vectors == group_list_vectors(data), "review group list vectors")


def check_combined():
    """The empty marker represents one zero-byte argument, never a missing option."""
    data = Path(__file__).with_name("group_combined.tsv").read_bytes()
    digest = "8b960a6566d53c61e1449b1073c49ebdd05ea6792c1b7e5cc12297ef0862a278"
    check(hashlib.sha256(data).hexdigest() == digest, "review combined group edits")
    rows = list(csv.reader(data.decode("ascii").splitlines(), delimiter="\t", strict=True))
    columns = ("sample command exit changed_files primary_gids base_group base_gshadow "
               "aux_group aux_gshadow group_order passwd_backup_sha256 group_backup_sha256 "
               "gshadow_backup_sha256 stdout_bytes stderr_bytes").split()
    check(len(rows) == 13 and rows[0] == columns, "combined group columns")
    initial = (b"root:x:0:0::/root:/bin/sh\n" +
               b"".join(f"{u}:x:{i}:1000::/home/{u}:/bin/sh\n".encode("ascii")
                        for i, u in enumerate(("alice", "bob", "cara", "dan"), 1001)))
    passwd = hashlib.sha256(initial).hexdigest()
    group = hashlib.sha256(b"root:x:0:\nbase:x:1000:\naux:x:1002:alice\n").hexdigest()
    shadow = hashlib.sha256(b"root:!::\nbase:!::\naux:!:dan:alice\n").hexdigest()
    actions = ("-g 1004 base", "-n team aux", "-g 1004 -n mainteam base")
    forms = ("-a", "-a -U <empty>", "-a -U ,,,", "-U <empty>")
    lines = []
    for i, row in enumerate(rows[1:]):
        action, form = divmod(i, 4)
        case = f"q{i + 1:02}"
        cmd = f"groupmod {forms[form]} {actions[action]}"
        gid = "1000" if action == 1 else "1004"
        base = "mainteam" if action == 2 else "base"
        aux = "team" if action == 1 else "aux"
        members = "" if action == 1 and form == 3 else "alice"
        order = ("root,base,aux", "root,base,team", "root,aux,mainteam")[action]
        changes = ".pwd.lock,group,group-" + (",gshadow,gshadow-" if action else "")
        changes += ",passwd,passwd-" if action != 1 else ""
        expected = [case, "./tools/" + cmd, "0", changes, ",".join([gid] * 4),
                    f"{base}:x:{gid}:", f"{base}:!::", f"{aux}:x:1002:{members}",
                    f"{aux}:!:dan:alice", order, passwd if action != 1 else "-", group,
                    shadow if action else "-", "0", "0"]
        check(row == expected, f"review combined group edits {case}")
        args = ["" if a == "<empty>" else a for a in cmd.split()]
        fields = [json.dumps(case), "0", *map(json.dumps, args)]
        lines.append("COMBINED(" + ", ".join(fields) + ")\n")
    vectors = Path(__file__).with_name("group_combined_vectors.inc").read_bytes()
    check(vectors == "".join(lines).encode("ascii"), "review combined group vectors")


def group_edit_vectors():
    """Preserve empty arguments, original exit codes, snapshots and diagnostic checksums."""
    columns = ("sample command exit changed_files primary_gids group_rows gshadow_rows "
               "passwd_backup_sha256 group_backup_sha256 gshadow_backup_sha256 "
               "stdout_bytes stderr_bytes stderr_sha256 stderr_note").split()
    files = (
        ("edits", "e24d359c3234dbffa0c24800e8beb19a8ef1edd1535b629f56eb25630787d179",
         [("u", 48), ("i", 24)]),
        ("keys", "1674dc4da621e9390db0cf180d17584f9c6770db98eeda9adf7126a0117a9e90",
         [("k", 24)]))
    lines = []
    for name, digest, batches in files:
        data = Path(__file__).with_name(f"group_{name}.tsv").read_bytes()
        check(hashlib.sha256(data).hexdigest() == digest, f"review group {name} capture")
        ids = [f"{prefix}{i:02d}" for prefix, n in batches for i in range(1, n + 1)]
        rows = list(csv.reader(data.decode("ascii").splitlines(), delimiter="\t", strict=True))
        check(rows[0] == columns and len(rows) == len(ids) + 1, f"group {name} table")
        for sample, row in zip(ids, rows[1:]):
            check(len(row) == len(columns) and row[0] == sample, f"group edit row {sample}")
            case, command, code, changed, primary, group, shadow, *tail = row
            check(command.startswith(("./tools/groupadd ", "./tools/groupmod ")), case)
            args = ["" if a == "<empty>" else a for a in command[8:].split(" ")]
            check(len(args) < 12 and code in {"0", "3", "4", "6", "9", "10"}, case)
            error = (tail[6] + "\n").encode("ascii") if code != "0" else b""
            check(tail[3:6] == ["0", str(len(error)), hashlib.sha256(error).hexdigest()
                                if error else "-"] and (tail[6] == "-") == (not error), case)
            groups = [r.split(":") for r in group.split(";")]
            paired = [r.split(":") for r in shadow.split(";")]
            check([r[0] for r in groups] == [r[0] for r in paired], f"{case} row order")
            check(primary in ("1000,1000,1000,1000", "1004,1004,1004,1004") and
                  primary.split(",")[0] in {r[2] for r in groups}, f"{case} primary group")
            for k, table in enumerate(("passwd", "group", "gshadow")):
                check((tail[k] != "-") == (table + "-" in changed.split(",")), case)
            if error:
                check(changed in ("-", ".pwd.lock") and group == "base:x:1000:;aux:x:1002:alice"
                      and shadow == "base:!::;aux:!:dan:alice", f"{case} failure changed tables")
            fields = [json.dumps(case), code, *map(json.dumps, args)]
            lines.append("COMBINED(" + ", ".join(fields) + ")\n")
    return "".join(lines).encode("ascii")


def check_group_help():
    """Check command spelling, streams and changes without copying upstream help."""
    data = Path(__file__).with_name("group_help.tsv").read_bytes()
    digest = "7a88b41cbdfce6a7a61dd5edeef1697bbd39b05ee597740d8ddf32b6012e1f98"
    check(hashlib.sha256(data).hexdigest() == digest, "review groupmod help captures")
    rows = list(csv.reader(data.decode("ascii").splitlines(), delimiter="\t", strict=True))
    columns = "sample command exit stdout_bytes stdout_sha256 stderr_bytes stderr_sha256 changed_files"
    check(len(rows) == 16 and rows[0] == columns.split(), "groupmod help columns")
    help_hash = "0fcaa2a51735b8116faa308a461c82ec9103ac80bc1b8804f600a80f30a95cf6"
    help_flags, append_flags = ("-h", "--help"), ("-a", "--append")
    forms = [*help_flags, *(f"{a} {h}" for a in append_flags for h in help_flags),
             *(f"{h} {a}" for h in help_flags for a in append_flags),
             "-aU -h aux", "-U -h aux", "-U --help aux", "-a -h aux", "--help aux"]
    for i, args in enumerate(forms, 1):
        case = f"t{i:02}"
        if i in (11, 12, 13):
            error = f"Invalid member username {args.split()[1]}\n".encode("ascii")
            result = ["10", "0", "-", str(len(error)), hashlib.sha256(error).hexdigest(), ".pwd.lock"]
        else:
            result = ["0", "782", help_hash, "0", "-", "-"]
        check(rows[i] == [case, "./tools/groupmod " + args, *result], f"groupmod help {case}")

    vectors = "".join(f'TRANSCRIPT("{r[0]}", {r[2]}, {probe_argv(r[1][8:].split())})\n'
                      for r in rows[1:])
    check(vectors.encode("ascii") == Path(__file__).with_name("group_help_vectors.inc").read_bytes(),
          "review group help replay")


def check_group_errors():
    path = Path(__file__).with_name("group_errors.tsv")
    raw = path.read_bytes()
    check(hashlib.sha256(raw).hexdigest() ==
          "e5e49dc70bbca43ef809e32d8ede61e320b927862e95c71757a435d54eb0d757",
          "review group command stream metadata")
    errors = list(csv.DictReader(raw.decode("ascii").splitlines(), delimiter="\t", strict=True))
    text = without_comments(path.with_name("group_vectors.inc").read_text(encoding="ascii"))
    entries = re.findall(r'GROUP\(\s*"([dfgm]\d\d)"\s*,\s*[A-Z_]+,\s*(\d+)\s*,'
                         r'(?:[^,]+,){8}\s*"([A-Z]*)"\s*,', text)
    check(len(entries) == len({s for s, _, _ in entries}) == 94, "review original group cases")
    first = {s: (code, str(int("L" in files))) for s, code, files in entries if code != "0"}
    with path.with_name("group_paths.tsv").open(encoding="ascii", newline="") as f:
        paths = {r["sample"]: r for r in csv.DictReader(f, delimiter="\t") if r["exit"] != "0"}
    check(len(first) == 21 and len(paths) == 8 and len(errors) == 29, "group errors")
    check([r["sample"] for r in errors] == sorted([*first, *paths]), "group error IDs")
    for r in errors:
        k = r["sample"]
        check(r["stdout_bytes"] == "0" and int(r["stderr_bytes"]) > 0 and r["changes"] == "-" and
              re.fullmatch("[0-9a-f]{64}", r["stderr_sha256"]), k)
        if k in first:
            check((r["exit"], r["lock"]) == first[k], f"group status or lock: {k}")
        else:
            check(r["exit"] == paths[k]["exit"] and r["stderr_bytes"] == paths[k]["stderr_bytes"] and
                  r["lock"] == str(int(k == "r05")), f"group path status or stream: {k}")
    groups = without_comments(path.with_name("groups.c").read_text(encoding="utf-8"))
    required(groups, '#include "group_help_vectors.inc"', "ac_group_cli_run(", "AC_GROUP_CLI_POLICY",
             "AC_GROUP_CLI_MISSING_MEMBER", "AC_GROUP_CLI_NUMERIC_NAME", "ac_dispatch_lookup(")
    required(source("group_cli.c"), "ac_group_cli_run(", "ac_dispatch_group_exit(")


def audit(check_review=True):
    cmd = source("command.c")
    rows = catalog()
    classify(rows, parse_options(cmd, source("command.h"), source("chpasswd.c"),
                                 source("user_defaults.c"), source("usage.c")))
    observed = check_option_observations(rows)
    check_rejections(rows, observed)
    check_home_lifecycle()
    check_group_paths(rows)
    check_group_numeric()
    check_group_rename()
    check_group_ranges()
    check_sysgid()
    check_group_lists()
    check_combined()
    check(group_edit_vectors() == Path(__file__).with_name("group_edit_vectors.inc").read_bytes(),
          "review group edit vectors")
    check_group_help()
    check_group_errors()
    check_home_observations(rows)
    check_home_route(rows, observed)
    check_policy(rows, observed)
    check_admin(rows, observed)
    check_imports(rows, observed)
    check_directories(rows, observed)
    check_home_overrides()
    check_home_parents()
    check_age_observations()
    # Confirm the named paths exist. C tests own runtime and authorization assertions.
    required(source("dispatch.c"), "AC_CMD_LIST_AGE", "AC_CMD_CHECK_USERS", "AC_CMD_CHECK_GROUPS",
             "AC_CMD_QUERY_FAILURE", "AC_CMD_RESET_FAILURE", "acct_apply_checked(",
             "ac_dispatch_checked(", "ac_cmd_parse_creation(",
             "AC_CMD_HELP", "ac_usage(", "local.quiet = r->quiet;",
             "ac_age_display(", "acct_prepare_sort(", "p->sort_tools",
             "ac_cmd_parse_dispatch(", "ac_defaults_allocate(", "resolve_group(",
             "AC_DEF_PASS_MIN + i")
    required(source("chpasswd.c"), "ac_usage(")
    for name in ("command.c", "image.c"):
        required(source(name), "AC_USER_COMMENT", "AC_GROUP_ADD_MEMBER", "AC_GROUP_REMOVE_MEMBER",
                 "AC_USER_HOME", "AC_USER_SHELL", "AC_USER_GROUPS", "AC_USER_APPEND_GROUPS",
                 "AC_USER_REMOVE_GROUPS", "AC_GROUP_APPEND_MEMBERS")
    required(source("failcmd.c"), "ac_ledger_admin(")
    required(source("domain.c"), "acct_prepare_sort(", "ac_sort_image(")
    required(source("sort.c"), "ac_sort_image(", "ac_id_projection(", "ac_image_check(")
    spec = (SPEC / "compatibility.md").read_text(encoding="utf-8")
    check(re.findall(r"^\| (FL\d\d) \|", spec, re.M) == list(FAILL), "FL01..05 inventory")
    if check_review:
        review = REVIEW.read_text(encoding="utf-8")
        check(only(re.escape(START) + "(.*?)" + re.escape(END), review).strip() == table(rows),
              "stale review table, compare --table")
        check(only(re.escape(DIFF_START) + "(.*?)" + re.escape(DIFF_END), review).strip() ==
              comparisons(rows), "stale option comparisons, compare --comparisons")
    return rows


def comparisons(rows):
    """Report the assertions made by C tests. This function never runs them."""
    with Path(__file__).with_name("option_observations.tsv").open(encoding="ascii", newline="") as f:
        reference = {(s["case_id"], s["probe"]): s["exit"] for s in csv.DictReader(f, delimiter="\t")}
    evidence = {
        "HOST_PATH": ("目录选择", "archive_path_vectors"),
        "HOST_IMPORT": ("授权导入", "archive_import_vectors"),
        "HOST_ADMIN": ("标记管理", "archive_admin_vectors"),
        "HOST_HOME": ("目录任务", "archive_lifecycle_vectors"),
        "HOST_REFUSED": ("策略拒绝", "option_policy_vectors"),
        "HOST_DISABLED": ("配置裁剪", "option_policy_vectors"),
    }
    lines = ["| 选项 ID | 选项 | 原版主例 / 对照 | HOST 主例 / 对照 | 断言出处 |",
             "| --- | --- | ---: | ---: | --- |"]
    for row in rows:
        key, status = row["case_id"], row["status"]
        if (key, "primary") not in reference:
            continue
        tool = row["command"]
        a, b = reference[key, "primary"], reference[key, "alternate"]
        label, test = evidence[status]
        if status in ("HOST_REFUSED", "HOST_DISABLED"):
            expected = "2 / 2"
        elif status == "HOST_HOME":
            expected = {"useradd": "完成 / 格式拒绝", "usermod": "完成 / 2",
                        "userdel": "完成 / 6"}[tool]
        elif status == "HOST_PATH":
            value = 3 if "--root " in row["form"] else {"groupadd": 10, "chpasswd": 1,
                                                       "chage": 15}.get(tool, 6)
            expected = f"0 / {value}"
        else:
            expected = "0 / 2"
        lines.append(f'| {key} | `{row["form"]}` | {a} / {b} | {expected} | '
                     f'[{label}](../../../tests/acct/{test}.c) |')
    check(len(lines) == 54, "52 comparisons")
    return "\n".join(lines)


def selected_probes(rows):
    """List original observations beside reviewed routing, never infer parity."""
    headings = ("case_id", "form", "status", "primary_exit", "alternate_exit", "primary_changes",
                "primary_home")
    print("\t".join(headings))
    with Path(__file__).with_name("option_observations.tsv").open(encoding="ascii", newline="") as f:
        records = {(r["case_id"], r["probe"]): r for r in csv.DictReader(f, delimiter="\t")}
    for row in rows:
        key = row["case_id"]
        if (key, "primary") in records:
            a, b = records[key, "primary"], records[key, "alternate"]
            changes = f'target={a["target"]}' if a["target"] != "-" else a["outer"]
            print("\t".join((key, row["form"], row["status"], a["exit"], b["exit"], changes,
                             a["home"])))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--list", action="store_true", help="show each catalog ID and its status")
    group.add_argument("--probes", action="store_true", help="show routing and original exits for 52 IDs")
    group.add_argument("--table", action="store_true", help="print the review table")
    group.add_argument("--comparisons", action="store_true", help="show original exits and C test expectations")
    args = parser.parse_args()
    rows = audit(check_review=not (args.table or args.comparisons))
    if args.comparisons:
        print(comparisons(rows))
        return
    if args.table:
        print(table(rows))
        return
    if args.probes:
        selected_probes(rows)
        return
    if args.list:
        print("case_id\tcommand\tstatus\tform\tcondition")
        for row in rows:
            print("\t".join(row[k] for k in ("case_id", "command", "status", "form", "condition")))
        for key, form in FAILL.items():
            state = "HOST_RESTRICTED" if key in ("FL01", "FL02") else "CORE_REJECT"
            print(f"{key}\tfaillock\t{state}\t{form}\t–")
    else:
        print("Static spelling audit only, no target or upstream verdict")
        print(dict(Counter(r["status"] for r in rows)))
        print("faillock is separate: FL01/02 restricted, FL03..05 core rejection")


if __name__ == "__main__":
    main()
