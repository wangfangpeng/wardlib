"""PRE-03. Offline candidate contract and proposed ownership checks only.

No signing, product headers, C linkage or execution. host_probe names related
HOST tests, not tests of a production ABI. The narrow C grammar below accepts
only the declaration and adapter forms used in this review.
"""

import argparse
import csv
import re
import sys
from collections import Counter

sys.dont_write_bytecode = True
from evidence import DESIGN, ROOT, TEST, contract, declarations, read, require

SOURCE = ROOT / "src/libacct"
HEADER = "tests/acct/contract/ward/acct.h"
CLIENT = "tests/acct/pre03_consumer.c"
DOMAIN = "src/libacct/domain.h"
PKG = "cmake/pkgconfig/libacct.pc.in"
API = "tests/acct/pre03.tsv"
TYPES = "tests/acct/pre03_types.tsv"
DEPS = "tests/acct/pre03_dependencies.tsv"
COLUMNS = {
    API: "name signature host_signature mapping boundary binding ownership release "
         "on_failure batch host_probe",
    TYPES: "type origin access end review proposal",
    DEPS: "source dependency layer policy next_step",
}

# Independent, reviewable policy checks. Do not infer ownership from const
# alone: even a mutable domain is borrowed and apply consumes on error.
BINDINGS = {
    "open": ("00", "pinned-domain"),
    "issue_op": ("03", "actor-session-scope"),
    "cancel_op": ("03", "original-reservation"),
    "merge_failure": ("06", "final-event-mode-generation"),
    "snapshot": ("01", "authorized-query"),
    "status": ("01", "view-summary"),
    "check_secret": ("05", "verify-only-view"),
    "prepare": ("07", "view-intent-issued-id"),
    "apply": ("07", "revalidated-plan"),
    "lookup": ("03", "original-receipt"),
    "verify": ("01", "authorized-view"),
    "preflight": ("05", "migration-view"),
    "recover": ("03", "maintenance-domain"),
    "verify_storage": ("03", "maintenance-without-view"),
    "notify_next": ("07", "registered-recipient"),
    "notify_ack": ("07", "recipient-event-id"),
    "plan_drop": ("00", "unused-plan"),
    "view_drop": ("00", "owned-view"),
    "close": ("00", "domain-after-children"),
}
PUBLIC = {"snapshot", "status", "verify", "view_drop"}
RELATED = {
    "merge_failure": "archive_ledger.c#acct_archive_ledger",
    "check_secret": "credential.c#ac_cred_prepare",
    "verify_storage": "diagnose.c#ac_diagnose_files",
}
CREATES = {"open": "acct_close", "snapshot": "acct_view_drop",
           "prepare": "acct_apply-or-acct_plan_drop"}
DROPS = {"close": "domain", "plan_drop": "plan", "view_drop": "view"}


def obligations(op, params):
    ownership = ["borrow"] * len(params)
    release = "caller"
    if op in CREATES:
        ownership[-1] = "create"
        release = CREATES[op]
        failures = {"null-output", "wipe-partial"}
        if op == "prepare":
            failures.add("cancel-unused")
    elif op in DROPS:
        ownership[0] = "consume"
        release = "consume-always"
        failures = {"null-safe", "wipe-" + DROPS[op], "null-" + DROPS[op]}
    elif op == "notify_ack":
        failures = {"no-premature-ack", "redeliver-if-unconfirmed"}
    else:
        ownership[-1] = "out"
        if op == "issue_op":
            release = "cancel-or-receipt"
            failures = {"clear-id", "no-dispatch"}
        elif op in {"cancel_op", "lookup", "merge_failure", "apply"}:
            failures = {"unknown-result", "keep-id",
                        "no-rollback" if op == "cancel_op" else "no-resubmit"}
            if op == "apply":
                ownership[-2] = "consume"
                release = "consume-always"
                failures.update({"wipe-plan", "null-plan"})
        elif op in {"verify", "verify_storage"}:
            failures = {"initialize-issues", "truncated-fails"}
            if op == "verify_storage":
                failures.add("restrict-domain")
        elif op == "check_secret":
            release = "caller-wipes-input"
            failures = {"undecided", "wipe-workspace", "no-accounting"}
        else:
            failures = {
                "status": {"clear-summary"},
                "preflight": {"clear-on-limit", "no-partial-pass", "no-disclosure"},
                "recover": {"unknown-result", "restrict-domain"},
                "notify_next": {"clear-event", "keep-pending"},
            }[op]
    return ",".join(ownership), release, failures


def records(files, name):
    rows = csv.DictReader(files[name].splitlines(), delimiter="\t", quoting=csv.QUOTE_NONE)
    require(rows.fieldnames == COLUMNS[name].split(), f"columns {name}")
    for row in rows:
        require(None not in row and all(v and v.strip() == v for v in row.values()),
                f"incomplete {name} row {rows.line_num}")
        yield row


def strip_comments(code):
    return re.sub(r"/\*.*?\*/|//[^\n]*", " ", code, flags=re.S)


def signature(parts):
    return parts[0] + "(" + ",".join(parts[1:]) + ")"


def host_signatures(files):
    # Preserve the private array form in the map. Compare the type and extent
    # in the declaration with the definition before classifying the surface.
    def collect(paths, suffix):
        result = {}
        pattern = r"^(\w+)\s+acct_(\w+)\s*\(([^();{}]*)\)\s*" + suffix
        for path in paths:
            for rc, op, args in re.findall(pattern, strip_comments(files[path]), re.M):
                if op not in BINDINGS:
                    continue
                require(op not in result, f"duplicate HOST declaration {op}")
                parts = [rc]
                for arg in args.split(","):
                    part = re.fullmatch(r"\s*(const\s+)?(\w+)(?:\s*(\*{1,2})\s*|\s+)"
                                        r"\w+(\[\w+\])?\s*", arg)
                    require(part, f"unsupported HOST parameter {op}")
                    parts.append(("const " if part[1] else "") + part[2] +
                                 (part[3] or "") + (part[4] or ""))
                result[op] = signature(parts)
        return result

    headers = collect([DOMAIN, "src/libacct/preflight.h"], ";")
    definitions = collect(["src/libacct/domain.c", "src/libacct/preflight.c"], r"\{")
    require(headers == definitions and set(headers) == set(BINDINGS) - set(RELATED),
            "private declarations and definitions")
    return headers


def check_api(files):
    header = strip_comments(files[HEADER])
    contract(files["framework"], header, strip_comments(files["tests/acct/contract.c"]))
    spec = declarations(header)
    host = host_signatures(files)
    rows = list(records(files, API))
    require([r["name"] for r in rows] == list(spec) == ["acct_" + op for op in BINDINGS],
            "missing, repeated or reordered API")
    for row in rows:
        name = row["name"]
        op = name.removeprefix("acct_")
        expected = signature(spec[name])
        actual = host.get(op, "-")
        kind = "absent" if actual == "-" else "shape-only" if actual == expected else "changed"
        require(row["signature"] == expected and row["host_signature"] == actual
                and row["mapping"] == kind, f"signature or mapping {name}")
        batch, binding = BINDINGS[op]
        stage = "public-candidate" if op in PUBLIC else "executor"
        require((row["boundary"], row["binding"], row["batch"]) == (stage, binding, "AC-" + batch),
                f"authority or batch {name}")
        ownership, release, failures = obligations(op, spec[name][1:])
        require(row["ownership"] == ownership, f"ownership {name}")
        require(row["release"] == release, f"release {name}")
        require(Counter(row["on_failure"].split(",")) == Counter(failures), f"failure exits {name}")
        source = "preflight.c" if op == "preflight" else "domain.c"
        probe = RELATED.get(op, source + "#" + name)
        filename, symbol = probe.split("#")
        require(row["host_probe"] == probe and re.search(
            rf"\b{symbol}\s*\(", strip_comments(files["tests/acct/" + filename])),
            f"missing related HOST probe {name}")
    require(Counter(r["mapping"] for r in rows) == {"absent": 3, "changed": 12, "shape-only": 4},
            "mapping distribution")
    return rows


# 15 incomplete struct types and four value types. An origin here is the
# proposed trusted producer, not a constructor exported by the current header.
LIFECYCLE = {
    "domain": ("acct_open", "domain-handle", "acct_close", "B3"),
    "actor": ("trusted-executor", "identity-handle", "revoke-session", "B2"),
    "config": ("trusted-startup", "config-builder", "drop-config", "B3"),
    "view": ("acct_snapshot", "purpose-view", "acct_view_drop", "B2,B3"),
    "plan": ("acct_prepare", "single-use-plan", CREATES["prepare"], "B3,B5"),
    "query": ("trusted-executor", "query-builder", "release-request", "B2"),
    "scope": ("trusted-executor", "scope-builder", "release-request", "B2,B3"),
    "intent": ("trusted-executor", "intent-builder", "wipe-request", "B2,B5"),
    "failure": ("trusted-finalizer", "event-builder", "release-request", "B2,B4"),
    "summary": ("caller-buffer", "summary-reader", "reset-buffer", "B2"),
    "issues": ("caller-buffer", "bounded-issue-reader", "reset-buffer", "B3"),
    "inventory": ("caller-buffer", "bounded-inventory-reader", "reset-buffer", "B3,B5"),
    "event": ("caller-buffer", "redacted-event-reader", "reset-buffer", "B3"),
    "event_id": ("registered-recipient", "event-id-accessor", "release-after-ack", "B3"),
    "result": ("caller-buffer", "decision-reader", "reset-buffer", "B3"),
    "id": ("acct_issue_op", "opaque-value-16", "retain-for-lookup", "B3"),
    "secret_span": ("caller", "borrowed-bytes", "wipe-on-return", "B2,B5"),
    "verdict": ("caller", "tri-state", "reset-value", "B2"),
    "rc": ("function", "execution-status", "value", "B3"),
}


def check_types(files):
    header = strip_comments(files[HEADER])
    opaque = re.findall(r"typedef\s+struct\s+acct_(\w+)\s+acct_\1\s*;", header)
    values = re.findall(r"}\s*acct_(\w+)\s*;", header)
    require(set(values) == {"id", "secret_span", "rc", "verdict"} and
            Counter(opaque + values) == Counter(LIFECYCLE.keys()), "candidate type coverage")
    require(re.search(r"unsigned\s+char\s+bytes\[16\]\s*;\s*}\s*acct_id\s*;", header),
            "candidate ID width")
    rows = list(records(files, TYPES))
    require(Counter(r["type"] for r in rows) == Counter("acct_" + t for t in LIFECYCLE),
            "missing or repeated lifecycle")
    for row in rows:
        name = row["type"]
        actual = tuple(row[k] for k in ("origin", "access", "end", "review"))
        require(actual == LIFECYCLE[name.removeprefix("acct_")] and row["proposal"] != "-",
                f"type lifecycle {name}")


# Audit the observed HOST edges separately from the future product boundary.
# These are direct dependencies only; AC-00 and AC-11 must check linked objects.
PRIVATE = {
    "domain_internal.h": ("dispatch.h", "split"),
    "dispatch.h": ("command.h", "outside"),
    "command.h": ("domain.h", "outside"),
    "credential.h": ("check.h", "replace"),
    "policy.c": ("text.h", "replace"),
}
MUST_INCLUDE = {
    CLIENT: "<ward/acct.h>",
    HEADER: "<stddef.h> <stdint.h>",
}
FIXTURES = {"archive.c": "archive_failcmd.h", "archive_failcmd.h": "dispatch.h"}


def include_list(code):
    code = strip_comments(code.replace("\\\n", ""))
    return re.findall(r"^\s*#\s*include\s*([^\n]+)", code, re.M)


def check_dependencies(files):
    required = {}
    for path, headers in MUST_INCLUDE.items():
        require(include_list(files[path]) == headers.split(), f"isolated includes {path}")
        for token in headers.split():
            required[path, token[1:-1]] = ("candidate", "compile-only" if path == CLIENT else "allow")
    for path, (header, action) in PRIVATE.items():
        required["src/libacct/" + path, header] = ("private", action)
    required["src/libacct/domain.c", "ward_common.h"] = ("private", "internal")
    required["src/libacct/domain.c", "age_display.h"] = ("private", "split")
    for path, header in FIXTURES.items():
        required["src/libacct/" + path, header] = ("fixture", "host-only")
    for (path, header), (layer, _) in required.items():
        if layer != "candidate":
            require(f'"{header}"' in include_list(files[path]), f"missing HOST edge {path}")
    for item in ("CLI", "PAM", "compat", "tests", "archive"):
        required["libacct", item] = ("proposed", "forbid")
    required[PKG, "libward"] = ("package", "requires-private")
    for item in ("-lcrypt", "-pthread"):
        required[PKG, item] = ("package", "libs-private")
    package = re.findall(r"^(?:Requires|Libs|Cflags)[^:\n]*:.*$", files[PKG], re.M)
    require(package == ["Requires.private: libward", "Libs: -L${libdir} -lacct",
                        "Libs.private: -lcrypt -pthread", "Cflags: -I${includedir}"],
            "package dependency boundary")
    rows = list(records(files, DEPS))
    require(Counter((r["source"], r["dependency"]) for r in rows) == Counter(required.keys()),
            "dependency inventory")
    for row in rows:
        key = row["source"], row["dependency"]
        require(required[key] == (row["layer"], row["policy"]) and row["next_step"] != "-",
                f"dependency policy {key}")


# Keep the sample small enough to audit the exact significant call order.
# This gate is a source-level tripwire, not a C control-flow verifier.
def check_client(files):
    code = strip_comments(files[CLIENT])
    require(not re.search(r"\bmain\s*\(|\b(?:goto|return)\s+\*", code), "consumer entry")
    calls = re.findall(r"\b(acct_(?!rc\b)\w+|resolve|deliver|bind|pending)\s*\(", code)
    require(calls == [
        "acct_open", "acct_snapshot", "acct_status", "acct_view_drop", "acct_close",
        "resolve", "pending", "acct_lookup", "pending",
        "acct_open", "acct_issue_op", "deliver", "acct_snapshot", "bind", "acct_prepare",
        "acct_view_drop", "acct_cancel_op", "resolve", "acct_apply", "resolve",
        "acct_plan_drop", "acct_close",
    ], "consumer call order or cleanup")
    compact = re.sub(r"\s+", "", code)
    # A new early return or goto can leave the expected calls in place but
    # jump around cancellation or cleanup. Pin all exits of this small sample.
    exits = re.findall(r"\b(?:return|goto)\b[^;]*;", code)
    require([re.sub(r"\s+", " ", e) for e in exits] == [
        "return rc;", "return ACCT_UNKNOWN;", "return rc;",
        "return ACCT_INVALID;", "goto done;", "return rc;",
    ], "consumer exit paths")
    for clause in (
        "if(rc==ACCT_OK)rc=acct_snapshot(domain,actor,query,&view);"
        "if(rc==ACCT_OK)rc=acct_status(view,summary);acct_view_drop(&view);"
        "acct_close(&domain);returnrc;",
        "if(issued)*issued=(acct_id){{0}};if(!adapter",
        "if(rc==ACCT_OK)rc=acct_issue_op(domain,actor,scope,issued);"
        "if(rc!=ACCT_OK)gotodone;rc=adapter->deliver(issued,&query);",
        "if(rc==ACCT_OK&&!query)rc=ACCT_INVALID;"
        "if(rc==ACCT_OK)rc=acct_snapshot(domain,actor,query,&view);"
        "if(rc==ACCT_OK)rc=adapter->bind(issued,view,&intent);",
        "if(rc==ACCT_OK&&!intent)rc=ACCT_INVALID;",
        "if(rc==ACCT_OK)rc=acct_prepare(domain,actor,view,intent,&plan);",
        "acct_view_drop(&view);if(rc!=ACCT_OK){acct_rccancel=acct_cancel_op(domain,actor,issued,result);",
        "cancel=resolve(domain,actor,adapter,issued,result,cancel);if(cancel!=ACCT_OK)rc=cancel;",
        "}else{rc=acct_apply(domain,actor,&plan,result);rc=resolve(domain,actor,adapter,issued,result,rc);}",
        "done:acct_plan_drop(&plan);acct_close(&domain);returnrc;",
        "if(rc==ACCT_UNKNOWN||rc==ACCT_IO||(rc==ACCT_OK&&adapter->pending(result))){",
        "rc=acct_lookup(domain,actor,issued,result);if(rc!=ACCT_OK||adapter->pending(result))"
        "returnACCT_UNKNOWN;",
    ):
        require(clause in compact, "consumer branch or original ID")


def inputs():
    files = {key: read(ROOT / key) for key in COLUMNS}
    files["framework"] = read(DESIGN / "framework.md")
    files[PKG] = read(ROOT / PKG)
    for name in ("contract/ward/acct.h", "contract.c", "pre03_consumer.c", "domain.c",
                 "preflight.c", "archive_ledger.c", "diagnose.c", "credential.c"):
        files["tests/acct/" + name] = read(TEST / name)
    for name in (*PRIVATE, *FIXTURES, "domain.h", "domain.c", "preflight.h", "preflight.c"):
        files["src/libacct/" + name] = read(SOURCE / name)
    return files


def audit(files):
    check_dependencies(files)
    check_types(files)
    check_client(files)
    return check_api(files)


def negative_checks(files):
    """Corrupt copies in memory. Require rejection by the intended rule."""
    first = files[API].splitlines(keepends=True)[1]
    tests = [
        (API, first, "", "missing, repeated or reordered API"),
        (API, first, first + first, "missing, repeated or reordered API"),
        (API, "const acct_config*", "acct_config*", "signature or mapping"),
        (API, "ac_span[AC_TABLES]", "ac_span*", "signature or mapping"),
        (API, "shape-only", "changed", "signature or mapping"),
        (API, "pinned-domain", "caller-domain", "authority"),
        (API, "executor", "public-candidate", "authority"),
        (API, "AC-07", "AC-00", "authority"),
        (API, "borrow,create", "consume,create", "ownership"),
        (API, "consume,out", "borrow,out", "ownership"),
        (API, "acct_apply-or-acct_plan_drop", "acct_apply", "release"),
        (API, ",wipe-partial", "", "failure exits"),
        (API, ",cancel-unused", "", "failure exits"),
        (API, ",wipe-plan,null-plan", ",null-plan", "failure exits"),
        (API, ",keep-id", "", "failure exits"),
        (API, "domain.c#acct_open", "domain.c#acct_close", "missing related HOST probe"),
        (DOMAIN, "uint64_t until", "uint32_t until", "private declarations"),
        (TYPES, "trusted-executor", "caller", "type lifecycle"),
        (TYPES, "wipe-on-return", "keep", "type lifecycle"),
        (TYPES, "B3,B5", "B3", "type lifecycle"),
        (HEADER, "bytes[16]", "bytes[8]", "candidate ID width"),
        (HEADER, "#include <stddef.h>", '#include "domain.h"', "isolated includes"),
        (CLIENT, "#include <ward/acct.h>", '#include "preflight.h"', "isolated includes"),
        (CLIENT, "acct_close(&domain);", "", "consumer call order"),
        (CLIENT, "acct_plan_drop(&plan);", "", "consumer call order"),
        (CLIENT, "acct_cancel_op(", "acct_apply(", "consumer call order"),
        (CLIENT, "rc = adapter->deliver(issued, &query);",
         "rc = adapter->deliver(issued, &query); if (rc != ACCT_OK) goto done;",
         "consumer exit paths"),
        (CLIENT, "rc = acct_status(view, summary);",
         "rc = acct_status(view, summary); if (rc != ACCT_OK) return rc;",
         "consumer exit paths"),
        (CLIENT, "actor, query, &view);", "actor, NULL, &view);", "consumer branch"),
        (CLIENT, "rc == ACCT_IO", "rc == ACCT_BUSY", "consumer branch"),
        (CLIENT, "actor, issued, result);", "actor, NULL, result);", "consumer branch"),
        (CLIENT, "&& !intent", "&& intent", "consumer branch"),
        (DEPS, "dispatch.h\tprivate\tsplit", "dispatch.h\tprivate\tallow", "dependency policy"),
        (DEPS, "proposed\tforbid", "proposed\tallow", "dependency policy"),
        (DEPS, "libacct\tarchive", "libacct\tarchive-new", "dependency inventory"),
        (PKG, "-lcrypt", "-lcrypt -lpam", "package dependency"),
        ("src/libacct/credential.h", '"check.h"', '"other.h"', "missing HOST edge"),
    ]
    for path, before, after, reason in tests:
        require(before in files[path], f"stale negative input for {reason}")
        sample = files.copy()
        sample[path] = files[path].replace(before, after, 1)
        try:
            audit(sample)
        except ValueError as error:
            require(str(error).startswith(reason), f"expected {reason}, got {error}")
        else:
            raise ValueError(f"missed negative input for {reason}")
    return len(tests)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true", help="list proposed interfaces by batch")
    args = parser.parse_args()
    files = inputs()
    rows = audit(files)
    count = negative_checks(files)
    print(f"PRE-03 HOST only: {len(rows)} interfaces, {len(LIFECYCLE)} types, "
          f"{len(list(records(files, DEPS)))} dependencies, {count} mutations rejected")
    if args.list:
        for row in rows:
            print(*(row[k] for k in ("batch", "name", "boundary", "mapping")), sep="\t")


if __name__ == "__main__":
    main()
