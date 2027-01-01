"""PRE-05 stage-two case ledger. Static evidence only, never invoke a CLI.

The compact table indexes cases. --probes expands the exact original fixtures
without copying argv, stdin or field contents. Positive/negative labels mean
zero/nonzero reference exits, never equivalence to a HOST assertion.
"""

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import io
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
import command_scope as scope

HERE = Path(__file__).resolve().parent
TABLE = HERE / "pre05_commands.tsv"
PILOTS = ("groupadd.01", "groupdel.01", "useradd.05", "chage.10", "chage.09", "FL01", "FL02")
PENDING = "pending"
HEADER = ("case_id batch tool form condition standard core upstream build actor "
          "positive negative stdout stderr host_route host_source host_actor host_test "
          "host_positive host_negative host_streams candidate_cli device_cli raw_stream_pair").split()
DETAIL = ("case_id upstream build actor fixture branch exit stdout stderr fields test").split()
NEW_HEADER = ("case_id probe tool upstream build actor binary_sha256 exit "
              "stdout_bytes stdout_sha256 stderr_bytes stderr_sha256").split()
LEGACY = 657
LEGACY_SHA = "5eb9dd91770e604503862bfbb9c3d33eff33e3ea774bbc13e9b3eeefaafdd874"
ENRICHED_SHA = "aa0988f4a240562ddf0c03fb41bc4437b13522991f0e825cfca363960a783c13"
EMPTY_SHA = hashlib.sha256(b"").hexdigest()
TARGET = "shadow-4.14.3"
PAM = "Linux-PAM-1.5.3"
ORIGINAL = "A3-arm64-noPAM-shadowgrp-noSELinux-noNLS"
# These are separately reviewed guest runs, not HOST / candidate executions.
RUNS = {
    "pre05_shadow": (TARGET, ORIGINAL + "-subid-on", "guest-uid0", 119),
    "pre05_pam": (PAM, "pam153-aarch64-gcc12-noaudit-nonls", "guest-uid1001", 13),
    "pre05_branches": (TARGET, ORIGINAL + "-subid-on", "guest-uid0", 14),
}
ORACLES = HERE.parent / "acct_cli"
EFFECTS = ORACLES / "oracle_shadow_effects.tsv"
BRANCH_EFFECTS = ORACLES / "oracle_branch_effects.tsv"
BRANCH_COUNTS = {"chage.04": 2, "chage.06": 2, "groupadd.04": 2, "useradd.00": 1,
                 "useradd.04": 2, "useradd.16": 2, "userdel.00": 1, "usermod.04": 2}
SOURCES = {
    "group_streams": "033b010ebb75db5d8d0d50d3225f3f367b8ba6659bed96dd6c0f03ac81e1126d",
    "pre05_branches": "fde70ae8ff453a1f1b5dfd7240dcb1e7fc649608ac2e5db272eb6200d8cb569d",
    "branch_arguments": "9c6d45e03f19bdeab71280b93be44b357a424c72d4dd10286f008ec968a06bdb",
    "branch_effects": "cfc21c42b5f6150ed11ab1efa7ea58628fd17d874a940740b25f5a7eeac9df7a",
    "oracle_inputs": "cc825ff34e878440f390a74be778dc0c3b2c9b525fcad6e465438452929d6253",
    "pre05_shadow": "1f1980e1c63c0b40d0185589155f6b5485aac5150fc5980c64dc97ef22b251fc",
    "pre05_pam": "6bb9d401c2dfdabf9676eafc7b135f826d87f0d9f2f720da91403ad3d3f1438d",
    "reference": "d86ab9b75fba3c5d6568c3b9df0c0945b8bf1a342b878e116401b7b76fca97d7",
    "host": "bf4787f0dbb1d4abdac4d38a461922a2446f0056f22ec848b180abb9709270dd",
}
BATCHES = {
    "AC-09b": ("groupadd", "groupmod", "groupdel"),
    "AC-09c": ("useradd", "usermod", "userdel"),
    "AC-09d": ("chage", "chpasswd"),
    "AC-10a": ("gpasswd", "pwck", "grpck"),
}
TESTS = {
    "HOST_OPTION": "command.c,dispatch.c", "HOST_CREATION": "command.c,dispatch.c",
    "HOST_BOUND": "command.c,dispatch.c", "HOST_BASE": "command.c,dispatch.c",
    "NEEDS_OPTIONS": "command.c", "HOST_HELP": "usage.c",
    "HOST_DEFAULTS": "user_defaults.c", "HOST_PATH": "archive_path_vectors.c",
    "HOST_ADMIN": "archive_admin_vectors.c", "HOST_IMPORT": "archive_import_vectors.c",
    "HOST_HOME": "archive_lifecycle_vectors.c", "HOST_REFUSED": "option_policy_vectors.c",
    "HOST_DISABLED": "option_policy_vectors.c",
    "HOST_RESTRICTED": "failcmd.c,archive_failcmd.c", "CORE_REJECT": "command.c",
}
# Every frozen observation is assigned one primary case. Keys and field
# supplements reference the same observation, never a second test run.
SETS = {
    "option_observations": 104, "subid_disabled": 10, "group_paths": 20,
    "group_ranges": 24, "group_sysgid": 56, "group_edits": 72, "group_keys": 24,
    "group_combined": 12, "group_lists": 36, "group_numeric": 20,
    "group_rename": 16, "group_help": 15, "age_observations": 66,
    "home_lifecycle": 18, "home_observations": 30, "home_overrides": 16,
    "home_parents": 24,
}
# Explicit allowlists keep unrelated experiments and untracked sources out.
# The HOST pin covers the reviewed private model and its fixture definitions,
# not a compiled executable, system dependency or toolchain.
MODEL = """age_display archive archive_admin archive_book archive_codec archive_compensate
archive_cross archive_failcmd archive_home archive_import archive_ledger archive_lifecycle
archive_path archive_peer archive_release archive_retire archive_seal batch batch_failure
chpasswd command credential defaults diagnose dispatch domain executor failcmd failure
group_cli home home_gate home_plan home_stage identity image inventory journal ledger
option_policy policy preflight records sort storage transaction usage user_defaults""".split()
EXTRA_MODEL = """archive_admin_internal.h archive_delivery.c archive_peer_internal.h
domain_internal.h domain_state.h home_tree.h journal_io.h ledger_internal.h verify.c""".split()
FIXTURES = """age_vectors.inc archive_batch_fixture.h archive_cross_fault.h
archive_failcmd_fixture.h archive_fault.h archive_fixture.h archive_home_fixture.h
archive_ledger_fixture.h archive_lifecycle_fixture.h archive_peer_fixture.h
archive_release_fixture.h group_combined_vectors.inc group_edit_vectors.inc
group_help_vectors.inc group_list_vectors.inc group_numeric_vectors.inc group_paths.inc
group_range_vectors.inc group_rename_vectors.inc group_sysgid_vectors.inc group_vectors.inc
home_lifecycle.inc home_override_vectors.inc home_parent_vectors.inc home_vectors.inc
option_observations.inc option_probes.h""".split()


def require(value, reason):
    if not value:
        raise ValueError(reason)


def fingerprints():
    paths = [HERE / (f + ".tsv") for f in (*SETS, "group_errors", "adm_fields", "dir_fields")]
    paths.extend([HERE / "group_vectors.inc", scope.SPEC / "commands.tsv",
                  scope.ROOT / "docs/development/templates/a3-environments.csv"])
    tests = {f for names in TESTS.values() for f in names.split(",")}
    tests.update(("groups.c", "chpasswd.c", "archive_home_vectors.c", "home_plan.c",
                  "archive_cross_restart.c", "archive_restart.c", "command_scope.py"))
    host = [HERE / t for t in (*tests, *FIXTURES)]
    host.extend(scope.SRC / (m + suffix) for m in MODEL for suffix in (".c", ".h"))
    host.extend(scope.SRC / name for name in EXTRA_MODEL)

    def fingerprint(files):
        digest = hashlib.sha256()
        for path in sorted(files):
            digest.update(path.relative_to(scope.ROOT).as_posix().encode() + b"\0")
            digest.update(hashlib.sha256(path.read_bytes()).digest())
        return digest.hexdigest()
    result = {"reference": fingerprint(paths), "host": fingerprint(host)}
    result["group_streams"] = hashlib.sha256((HERE / "group_streams.tsv").read_bytes()).hexdigest()
    result["branch_arguments"] = hashlib.sha256((ORACLES / "oracle_branches.sh").read_bytes()).hexdigest()
    result["branch_effects"] = hashlib.sha256(BRANCH_EFFECTS.read_bytes()).hexdigest()
    result["oracle_inputs"] = fingerprint([ORACLES / "oracle_shadow.sh",
                                           ORACLES / "oracle_faillock.sh", EFFECTS])
    for name in RUNS:
        result[name] = hashlib.sha256((HERE / (name + ".tsv")).read_bytes()).hexdigest()
    return result


def freshness(actual):
    for k, expected in SOURCES.items():
        require(actual.get(k) == expected, f"stale {k} baseline, review --fingerprints")


def rows(name):
    with (HERE / (name + ".tsv")).open(encoding="ascii", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t", strict=True))


def index(records, field):
    result = {r[field]: r for r in records}
    require(len(records) == len(result), "duplicate " + field)
    return result


def inventory():
    result = scope.audit()
    require(len(result) == 134, "shadow catalog size")
    for k, form in scope.FAILL.items():
        core = k in ("FL01", "FL02")
        result.append(dict(case_id=k, command="faillock", form=form, condition="–",
                           scope="P0-2" if core else "P1",
                           status="HOST_RESTRICTED" if core else "CORE_REJECT"))
    require(len(result) == 139, "stage two case count")
    return index(result, "case_id")


def group_baseline():
    # The shadowgrp-off repeat of the same 94 vectors is documented separately
    # in acct-shadow-groups.md. SINGLE denotes a missing table in the on build.
    text = scope.without_comments((HERE / "group_vectors.inc").read_text(encoding="ascii"))
    groups = re.findall(r'GROUP\("(\w+)",\s*\w+,\s*(\d+),.+?("group(?:add|del|mod)".*?)\)', text, re.S)
    require(len(groups) == 94, "group baseline")
    for sample, code, args in groups:
        yield {"sample": sample, "exit": code, "command": " ".join(re.findall(r'"([^"]*)"', args))}


def select(name, row):
    """Assign the tested behavior, not every flag in a multi-option command."""
    if "case_id" in row:
        return row["case_id"]
    case = row["sample"]
    tool, *args = row["command"].removeprefix("./tools/").split()
    if name == "group_vectors":
        # Unknown -N is a command-level negative control. m26 targets help.
        if case[0] == "g":
            n = (0, 2, 5, 3, 4, 3, 0, 7, 4, 5)[int(case[1:]) - 1]
        elif case[0] == "d":
            n = 1 if case in ("d04", "d05", "d08") else 2 if case == "d06" else 0
        elif case[0] == "m":
            n = {"m12": 9, "m26": 3, "m29": 0, "m30": 9, "m31": 9, "m39": 0}.get(case, 1)
        else:
            n = {"f06": 2, "f07": 0, "f13": 0, "f14": 10, "f24": 5}.get(case, 1)
    elif name == "group_help":
        n = 9 if case in ("t11", "t12", "t13") else 3  # -h consumed by -U
    elif name == "group_lists":
        n = 10 if tool == "groupadd" else 1 if "-a" in args else 9
    elif name == "group_combined":
        n = 1 if "-a" in args else 9
    elif name == "group_keys":
        n = 4 if "-n" == args[0] else 2
    elif name == "group_edits":
        n = 10 if case.startswith("u") else 2
    elif name == "group_rename":
        n = 4 if tool == "groupmod" else 2 if case == "v15" else 1
    elif name == "group_numeric":
        n = 1 if tool == "groupmod" else 0
    elif name == "group_sysgid":
        n = 7
    elif name == "group_ranges":
        n = 1
    elif name == "age_observations":
        n = 6 if args[0] == "-l" and len(args) == 2 else 4
    elif name == "home_lifecycle":
        n = 4 if case == "mv12" else 0 if case == "rm06" else 3 if tool == "userdel" else 11
    elif name in ("home_observations", "home_overrides", "home_parents"):
        n = 0  # default, neither explicitly requested nor suppressed
        for spelling, number in (("-k", 12), ("--skel", 12), ("-d", 4), ("--home-dir", 4),
                                 ("-b", 2), ("--base-dir", 2), ("-m", 15), ("--create-home", 15),
                                 ("-M", 16), ("--no-create-home", 16)):
            if any(a.startswith(spelling) for a in args):
                n = number
                break
    else:
        raise ValueError("unreviewed fixture " + name)
    return f"{tool}.{n:02}"


def stream(row, channel):
    length = row.get(channel + "_bytes")
    if length is None:
        return PENDING
    require(length.isdecimal(), "stream length")
    digest = row.get(channel + "_sha256", "-")
    if digest != "-":
        require(re.fullmatch("[a-f0-9]{64}", digest), "stream digest")
        return f"bytes={length}+sha256"
    return f"bytes={length}"


def legacy(cases):
    errors = index(rows("group_errors"), "sample")
    fields = {}
    for name in ("dir_fields", "adm_fields"):
        for row in rows(name):
            key = (row["case_id"], row["probe"])
            require(key not in fields, "duplicate field supplement")
            fields[key] = name + ".tsv"
    result = []
    for name, count in {**SETS, "group_vectors": 94}.items():
        base = name == "group_vectors"
        samples = list(group_baseline()) if base else rows(name)
        require(len(samples) == count, "changed count " + name)
        for r in samples:
            k = select(name, r)
            case = cases[k]
            require(r["command"].split()[0].split("/")[-1] == case["command"], k + " tool")
            sample = r["sample"] if "sample" in r else k + "/" + r["probe"]
            supplement = "-"
            if name == "option_observations":
                supplement = fields.pop((k, r["probe"]), "-")
            if (base or name == "group_paths") and sample in errors:
                extra = errors.pop(sample)
                require(extra["exit"] == r["exit"], "error supplement " + sample)
                r.update(extra)
                supplement = "group_errors.tsv"
            build = ORIGINAL
            actor = "guest-uid0"
            if name == "age_observations":
                actor, test = "guest-admin", "dispatch.c"
            elif name in ("subid_disabled", "option_observations"):
                test = TESTS[case["status"]]
                build += "-subid-off" if name == "subid_disabled" else "-subid-on"
            elif name == "home_lifecycle":
                test = "archive_cross_restart.c" if sample == "mv11" else "archive_lifecycle_vectors.c"
            elif name.startswith("home_"):
                test = "archive_home_vectors.c" if name == "home_observations" else "home_plan.c"
            else:
                test = "archive_path_vectors.c" if name == "group_paths" else "groups.c"
            require(r["exit"].isdecimal(), "exit " + sample)
            result.append(dict(case_id=k, upstream=TARGET, build=build, actor=actor,
                               fixture=name + (".inc#" if base else ".tsv#") + sample,
                               branch="positive" if r["exit"] == "0" else "negative",
                               exit=r["exit"], stdout=stream(r, "stdout"), stderr=stream(r, "stderr"),
                               fields=supplement, test=test))
    require(not fields and not errors, "unlinked supplementary evidence")
    return result


def canonical(path, header):
    raw = path.read_bytes()
    reader = csv.DictReader(io.StringIO(raw.decode("ascii")), delimiter="\t", strict=True)
    data = list(reader)
    require(reader.fieldnames == header and all(None not in r for r in data) and
            raw == encode(data, header).encode("ascii"), "noncanonical " + path.name)
    if path.stem in RUNS:
        require(hashlib.sha256(raw).hexdigest() == SOURCES[path.stem], "stale " + path.stem)
    return data


def read_run(name):
    return canonical(HERE / (name + ".tsv"), NEW_HEADER)


def added(name, data, missing):
    upstream, build, actor, count = RUNS[name]
    binaries = {}
    seen = set()
    result = []
    for r in data:
        k, p, tool = r["case_id"], r["probe"], r["tool"]
        require(k in missing and missing[k] == tool, "wrong case or tool")
        require((r["upstream"], r["build"], r["actor"]) == (upstream, build, actor),
                "wrong upstream provenance")
        require(re.fullmatch("[a-z]+(?:-[a-z]+)*", p), "invalid probe")
        require(re.fullmatch("0|[1-9][0-9]{0,2}", r["exit"]) and int(r["exit"]) < 124,
                "unexpected guest exit")
        require((k, p) not in seen, "duplicate probe")
        seen.add((k, p))
        binary = r["binary_sha256"]
        require(re.fullmatch("[0-9a-f]{64}", binary) and binary != EMPTY_SHA and
                binaries.setdefault(tool, binary) == binary, "binary digest")
        for channel in ("stdout", "stderr"):
            size, sha = r[channel + "_bytes"], r[channel + "_sha256"]
            require(re.fullmatch("0|[1-9][0-9]*", size), "stream size")
            require(re.fullmatch("[0-9a-f]{64}", sha) and
                    (size == "0") == (sha == EMPTY_SHA), "stream digest")
        # Probe names identify inputs. Only observed exits determine the branch.
        result.append(dict(case_id=k, upstream=upstream, build=build, actor=actor,
                           fixture=f"{name}.tsv#{k}/{p}",
                           branch="positive" if r["exit"] == "0" else "negative",
                           exit=r["exit"], stdout=stream(r, "stdout"), stderr=stream(r, "stderr"),
                           fields="-", test="-"))
    expected = {k: {"chage.01": 3, "FL05": 5}.get(k, 2) for k in missing}
    if name == "pre05_branches":
        expected = BRANCH_COUNTS
    require(len(result) == count and Counter(k for k, _ in seen) == expected, "incomplete " + name)
    return result


def pair_effects(data, effects):
    pairs = [(r["case_id"], r["probe"]) for r in effects]
    require(len(set(pairs)) == len(pairs) and
            set(pairs) == {(r["case_id"], r["probe"]) for r in data}, "unpaired effects")
    for r in effects:
        require(re.fullmatch("0|[1-9][0-9]?", r["changed"] or "") and
                int(r["changed"]) < 32, "invalid effects mask")


def gaps(cases, baseline, name):
    if name == "pre05_branches":
        # Supplement previously one-sided IDs. Never repurpose a positive as a negative.
        for key in BRANCH_COUNTS:
            require({r["branch"] for r in baseline if r["case_id"] == key} == {"positive"},
                    "unexpected existing branch " + key)
        return {key: cases[key]["command"] for key in BRANCH_COUNTS}
    done = {r["case_id"] for r in baseline}
    return {k: c["command"] for k, c in cases.items()
            if k not in done and (k in scope.FAILL) == (RUNS[name][0] == PAM)}


def with_group_streams(baseline):
    # Check the unchanged legacy projection before attaching observations
    # recovered from the same archived runs. No new observation is counted.
    require(hashlib.sha256(encode(baseline, DETAIL).encode("ascii")).hexdigest() == LEGACY_SHA,
            "legacy projection")
    header = "sample exit stdout_bytes stdout_sha256 stderr_bytes stderr_sha256".split()
    streams = index(canonical(HERE / "group_streams.tsv", header), "sample")
    result = []
    for row in baseline:
        name, _, sample = row["fixture"].partition("#")
        if name not in ("group_vectors.inc", "group_paths.tsv"):
            result.append(row)
            continue
        capture = streams.pop(sample, None)
        require(capture and capture["exit"] == row["exit"], "group stream association " + sample)
        item = row.copy()
        for field in ("stdout", "stderr"):
            value = stream(capture, field)
            require(value.endswith("+sha256") and row[field] in
                    (PENDING, value.removesuffix("+sha256"), value), "group stream size " + sample)
            item[field] = value
        item["fields"] = ("group_streams.tsv" if row["fields"] == "-" else
                          row["fields"] + ",group_streams.tsv")
        result.append(item)
    require(not streams, "orphan group stream")
    return result


def observations(cases):
    baseline = legacy(cases)
    require(len(baseline) == LEGACY, "legacy count")
    result = with_group_streams(baseline)
    for name in RUNS:
        data = read_run(name)
        extra = added(name, data, gaps(cases, baseline, name))
        if name in ("pre05_shadow", "pre05_branches"):
            effect_file = EFFECTS if name == "pre05_shadow" else BRANCH_EFFECTS
            effects = canonical(effect_file, ["case_id", "probe", "changed"])
            pair_effects(data, effects)
            if name == "pre05_branches":
                require(all(row["branch"] == "negative" for row in extra) and
                        all(row["changed"] == "0" for row in effects), "branch outcome changed")
            for r in extra:
                r["fields"] = "../acct_cli/" + effect_file.name
        result.extend(extra)
    return result


def verify_probes(probes):
    keys = set()
    sources = set()
    for r in probes:
        key = tuple(r[k] for k in DETAIL[:6])
        require(key not in keys, "duplicate evidence")
        keys.add(key)
        require(r["fixture"] not in sources, "fixture reused under another key")
        sources.add(r["fixture"])
        require(all(key), "missing evidence dimension")
        require(r["branch"] in ("positive", "negative"), "unknown branch")
        require(re.fullmatch(r"0|[1-9][0-9]{0,2}", r["exit"]) and int(r["exit"]) <= 255,
                "invalid exit")
        require((r["exit"] == "0") == (r["branch"] == "positive"), "branch mismatch")
        for stream_name in ("stdout", "stderr"):
            value = r[stream_name]
            require(value == PENDING or re.fullmatch(r"bytes=(0|[1-9][0-9]*)(\+sha256)?", value),
                    "unverified stream")
    require(len(sources) == LEGACY + sum(run[-1] for run in RUNS.values()), "observation count")
    require(all(row["stdout"] != PENDING and row["stderr"] != PENDING for row in probes),
            "missing stream metadata")
    enriched = encode(probes[:LEGACY], DETAIL).encode("ascii")
    require(hashlib.sha256(enriched).hexdigest() == ENRICHED_SHA, "legacy projection")


def host(case):
    """Reviewed HOST expectations, never recorded as product executions."""
    k, route = case["case_id"], case["status"]
    if k == "groupadd.01":
        return ("ACCT_ADMIN", "f01+f03+f08+w01=ACCT_OK", "f20+w12=ACCT_LIMIT", PENDING)
    if k == "useradd.05":
        return ("adapter-only", "operations/SHOW/source8/login9=AC_UD_SHOW",
                "failures/repeat=AC_DEF_DUPLICATE", "show-buffer")
    if k == "FL01":
        return "ACCT_ADMIN", "lifecycle/query/locked", "lifecycle/clear-grant=DENIED", "state-only"
    if k == "FL02":
        return "ACCT_ADMIN", "lifecycle/clear/retry", "lifecycle/query-grant=DENIED", "state-only"
    if route == "CORE_REJECT":
        return "parser", PENDING, "core=ACCT_UNSUPPORTED", PENDING
    if route in ("HOST_REFUSED", "HOST_DISABLED"):
        return "parser", PENDING, "primary+alternate=2", PENDING
    if route == "HOST_PATH":
        code = 3 if "--root " in case["form"] else {"groupadd": 10, "chpasswd": 1,
                                                    "chage": 15}.get(case["command"], 6)
        return "ACCT_ADMIN", "writer/primary=0", f"writer/alternate={code}", "presence-only"
    if route in ("HOST_ADMIN", "HOST_IMPORT"):
        return "ACCT_ADMIN", "writer/primary=0", "writer/alternate=2", PENDING
    if route == "HOST_HOME":
        error = {"useradd": "format", "usermod": "2", "userdel": "6"}[case["command"]]
        return "ACCT_ADMIN", "primary=completed", "alternate=" + error, PENDING
    return (PENDING,) * 4


def aggregate(group, channel):
    kinds = {PENDING if r[channel] == PENDING else "bytes+sha256" if "+" in r[channel] else "bytes"
             for r in group}
    return ",".join(sorted(kinds)) if kinds else PENDING


def render(cases, probes):
    verify_probes(probes)
    by_case = defaultdict(list)
    for r in probes:
        by_case[r["case_id"]].append(r)
    result = []
    for k, case in cases.items():
        group = by_case[k]
        tool, route = case["command"], case["status"]
        core = "required" if case["scope"] == "P0-2" else "reject"
        if k in scope.FAILL:
            batch = "AC-10b" if core == "reject" else "AC-09d"
        else:
            batch = next(b for b, commands in BATCHES.items() if tool in commands)
        tests = set(TESTS[route].split(","))
        if k == "FL02":
            tests.add("archive_restart.c")
        if tool == "chpasswd" and route in ("HOST_BASE", "HOST_OPTION"):
            tests = {"chpasswd.c"}
        tests.update(r["test"] for r in group if r["test"] != "-")
        require(all((HERE / t).is_file() for t in tests), "missing host test " + k)
        actor, pos, neg, streams = host(case)
        def fixtures(branch):
            return ",".join(r["fixture"] + "=" + r["exit"] for r in group
                            if r["branch"] == branch) or PENDING
        result.append(dict(case_id=k, batch=batch, tool=tool, form=case["form"],
                           condition=case["condition"], standard=case["scope"], core=core,
                           upstream=PAM if tool == "faillock" else TARGET,
                           build=",".join(sorted({r["build"] for r in group})) or PENDING,
                           actor=",".join(sorted({r["actor"] for r in group})) or PENDING,
                           positive=fixtures("positive"), negative=fixtures("negative"),
                           stdout=aggregate(group, "stdout"), stderr=aggregate(group, "stderr"),
                           host_route=route, host_source="static-" + SOURCES["host"][:16],
                           host_actor=actor, host_test=",".join(sorted(tests)),
                           host_positive=pos, host_negative=neg, host_streams=streams,
                           candidate_cli=PENDING, device_cli=PENDING, raw_stream_pair=PENDING))
    require(Counter(r["batch"] for r in result) ==
            {"AC-09b": 26, "AC-09c": 66, "AC-09d": 22, "AC-10a": 22, "AC-10b": 3},
            "AC workload")
    require(sum(r["core"] == "reject" for r in result) == 25, "core rejection obligations")
    return result


def encode(records, header=HEADER):
    lines = ["\t".join(header)]
    for r in records:
        require(all(r[k] and not re.search(r"[\t\n\r]", r[k]) for k in header), "missing or unsafe field")
        lines.append("\t".join(r[k] for k in header))
    return "\n".join(lines) + "\n"


def audit(actual, expected):
    seen = index(actual, "case_id")
    require(set(seen) == {r["case_id"] for r in expected}, "case inventory")
    for r in expected:
        key = r["case_id"]
        for field in HEADER:
            require(seen[key].get(field) == r[field], f"{key} stale {field}")
    require(actual == expected, "unexpected order or field")


def negative(cases, records, probes):
    count = 0
    def reject(reason, check, *args):
        nonlocal count
        try:
            check(*args)
        except ValueError as exc:
            require(reason in str(exc), f"wrong rejection {exc}")
            count += 1
        else:
            raise ValueError("accepted invalid " + reason)
    reject("case inventory", audit, records[:-1], records)
    reject("duplicate case_id", audit, records + records[:1], records)
    reject("duplicate evidence", verify_probes, probes + probes[:1])
    reject("fixture reused", verify_probes, probes + [dict(probes[0], actor="other")])
    for channel in ("stdout", "stderr"):
        reject("missing stream metadata", verify_probes, [dict(probes[0], **{channel: PENDING}), *probes[1:]])
    reject("branch mismatch", verify_probes, [dict(probes[0], branch="negative")])
    bad = next(r for r in probes if r["branch"] == "negative")
    reject("unknown branch", verify_probes, [dict(bad, branch="missed")])
    for value in ("", "non-decimal", "02", "256"):
        reject("invalid exit", verify_probes, [dict(bad, exit=value)])
    for channel in ("stdout", "stderr"):
        reject("unverified stream", verify_probes, [{**bad, channel: "exact"}])
    for key in SOURCES:
        reject("stale " + key, freshness, dict(SOURCES, **{key: "old"}))
    reject("legacy projection", verify_probes, [dict(probes[0], actor="other"), *probes[1:]])
    for name in RUNS:
        prior = gaps(cases, probes[:LEGACY], name)
        data = read_run(name)
        reject("incomplete", added, name, data[:-1], prior)
        reject("duplicate probe", added, name, data + data[:1], prior)

        def alter(reason, **columns):
            reject(reason, added, name, [dict(data[0], **columns), *data[1:]], prior)

        alter("wrong case", case_id="absent.99")
        alter("wrong case", tool="other")
        alter("invalid probe", probe="a/b")
        alter("unexpected guest exit", exit="124")
        for key in ("build", "actor", "upstream"):
            alter("wrong upstream", **{key: "other"})
        alter("binary digest", binary_sha256=EMPTY_SHA)
        alter("binary digest", binary_sha256="1" * 64)
        for channel in ("stdout", "stderr"):
            alter("stream size", **{channel + "_bytes": "01"})
            alter("stream digest", **{channel + "_sha256": "-"})
            alter("stream digest", **{channel + "_bytes": "1", channel + "_sha256": EMPTY_SHA})
            alter("stream digest", **{channel + "_bytes": "0", channel + "_sha256": "1" * 64})
    effects = canonical(EFFECTS, ["case_id", "probe", "changed"])
    runs = read_run("pre05_shadow")
    reject("unpaired effects", pair_effects, runs, effects[:-1])
    reject("unpaired effects", pair_effects, runs, effects + effects[:1])
    reject("invalid effects", pair_effects, runs, [dict(effects[0], changed="32"), *effects[1:]])
    for field in HEADER[1:]:
        changed = [dict(r) for r in records]
        item = next(r for r in changed if r["case_id"] == "chage.10")
        item[field] = "unverified" if field != "stdout" else "raw-compared"
        reject("stale " + field, audit, changed, records)
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    for flag in ("render", "probes", "fingerprints", "list"):
        modes.add_argument("--" + flag, action="store_true")
    args = parser.parse_args()
    actual = fingerprints()
    if args.fingerprints:
        for k, v in actual.items():
            print(k, v)
        return
    freshness(actual)
    cases = inventory()
    probes = observations(cases)
    records = render(cases, probes)
    if args.render:
        print(encode(records), end="")
        return
    with TABLE.open(encoding="utf-8", newline="") as f:
        audit(list(csv.DictReader(f, delimiter="\t", strict=True)), records)
    require(TABLE.read_bytes() == encode(records).encode(), "noncanonical TSV")
    count = negative(cases, records, probes)
    if args.probes:
        print(encode(probes, DETAIL), end="")
    elif args.list:
        by_id = index(records, "case_id")
        print(encode([by_id[k] for k in PILOTS]), end="")
    else:
        linked = len({r["case_id"] for r in probes})
        print(f"PRE-05: 134 shadow + 5 faillock IDs, 114 core + 25 core rejections required")
        print(f"{len(probes)} upstream observations linked to {linked} IDs, {139-linked} pending")
        for batch in sorted({r["batch"] for r in records}):
            counts = Counter((r["positive"] != PENDING, r["negative"] != PENDING)
                             for r in records if r["batch"] == batch)
            print(batch, f"both={counts[True, True]} zero_only={counts[True, False]}",
                  f"nonzero_only={counts[False, True]} neither={counts[False, False]}")
        print("Missing original samples by exit branch:",
              *(f"{k}={sum(r[k] == PENDING for r in records)}" for k in ("positive", "negative")))
        print("Missing original stream metadata by sample:",
              *(f"{k}={sum(r[k] == PENDING for r in probes)}" for k in ("stdout", "stderr")))
        print(f"139 candidate CLI, device and raw stream comparisons pending. {count} mutations rejected.")


if __name__ == "__main__":
    main()
