"""PRE-06 symbolic HOST recovery expectations. No device or fault injection.

Each proposed TST-05 allocation is per business scenario and applicable signed
mount combination. Cuts divide that allocation. No row is an observed result.
"""

import argparse
import csv
import io
from collections import Counter
from dataclasses import replace
from pathlib import Path
import sys

sys.dont_write_bytecode = True
import evidence
import recovery as model

HERE = Path(__file__).resolve().parent
TABLE = HERE / "pre06_scenarios.tsv"
ENTRY = HERE.parents[1] / "docs/development/templates/libacct-entry.csv"
FIELDS = ("scenario at phase protocol mounts participants old_identity new_identity "
          "old_history new_history old_count new_count external gate device").split()
MATRIX = ("scenario mount point fault boot evidence action generation backup receipt identity "
          "history count directory service audit budget_key").split()
BUDGET = "scenario mount power watchdog process total gate status".split()
TYPES = ("power", "watchdog", "process")
PROPOSAL = (400, 300, 300)
OLD, NEW = "OLD", "NEW"
PENDING = "pending"
EMPTY = model.Evidence()
PREPARED = replace(EMPTY, prepared=True, redo=True)
VISIBLE = replace(PREPARED, published=True)
COMMITTED = replace(VISIBLE, durable=True)
FULL = (1, 1, 1)
APPLIED = replace(COMMITTED, participants=FULL, backups=FULL)
EPOCH = replace(APPLIED, epoch=1)
RECEIPT = replace(EPOCH, terminal="new")
RETIRED = replace(RECEIPT, active=False)
ABORT = replace(PREPARED, terminal="old")
# Symbolic owner/account-generation/credential-generation; T is boot-scoped,
# D persistent. The count includes the evidence needed to deduplicate a retry.
A = "A/1/v1"
B = "B/2/v1"
SAME = "same,cross"


def require(value, reason):
    if not value:
        raise ValueError(reason)


def scenarios():
    result = []

    def add(name, parts, old=A, new=A, histories=("A:h1", "A:h1"),
            counts=("D2", "D2"), task="-", protocol="wal", at="AT-01", phase="II"):
        gate = "B3.1+B7.1"
        mounts = SAME
        if protocol == "volatile":
            mounts = "boot-local"
        if protocol == "maintenance":
            gate = "B3.1+B3.2"
            old = new = "untrusted"
            histories = counts = ("verify", "verify")
        result.append(dict(zip(FIELDS, (name, at, phase, protocol, mounts, parts, old, new,
                                        *histories, *counts, task, gate, PENDING))))

    add("rename", "names+four-tables+map+ownership+notify")
    add("password", "shadow+day+credential-generation+history+required-channels",
        new="A/1/v2", histories=("A:h1", "A:h2"))
    add("group", "group+gshadow+primary-gids+membership+notify")
    # Deletion and reuse are independent decisions, not a compound transaction.
    add("delete", "four-tables+tombstone+history+counter+revoke", new="A/1/revoked",
        histories=("A:h1", "retired-A"), counts=("D2", "revoked-A"))
    add("recreate", "same-name+same-uid+fresh-generation+reject-old-tickets",
        old="A/1/revoked", new=B, histories=("retired-A", "B:empty"), counts=("revoked-A", "D0"))
    add("failure", "event+lock+revision+watermark+dedup", counts=("D2", "D3"), at="AT-01+04")
    add("rename-temp", "names+map+boot-link+ownership", counts=("T2", "T2"))
    add("recreate-temp", "same-name+same-uid+stale-boot-link+reject-A",
        old="A/1/revoked", new=B, histories=("retired-A", "B:empty"), counts=("T2-revoked-A", "T0"))
    add("promote", "mode+config+all-valid-events+dedup", counts=("T2", "D2"), at="AT-01+04")
    add("demote", "mode+config+boot-link+dedup", counts=("D2", "T2"), at="AT-01+04")
    add("create-home", "four-tables+map+held+bound-task", old="absent", new=B,
        histories=("absent", "B:empty"), counts=("absent", "D0"), task="install")
    add("failure-temp", "boot-id+revision+event+dedup", counts=("T2", "T3"),
        protocol="volatile", at="AT-04")
    for damage in ("primary", "backup", "both", "pam", "both+pam"):
        add("damage-" + damage, damage, protocol="maintenance", at="AT-15",
            phase="III" if "pam" in damage else "II")
    return result


def allocations(cases):
    result = []
    for case in cases:
        if case["protocol"] == "maintenance":
            continue
        for mount in case["mounts"].split(","):
            values = (case["scenario"], mount, *PROPOSAL, sum(PROPOSAL), "B7.1", "proposed")
            result.append(dict(zip(BUDGET, map(str, values))))
    return result


def review_dependencies(stream):
    """Validate the register without treating a newer approval as a model result."""
    items = evidence.register(stream, evidence.milestones(evidence.read(evidence.MANIFEST)))
    changed = []
    for gate in ("B3.1", "B3.2", "B7.1"):
        stage, _, state, _ = items[gate]
        require(stage == "准入" and state not in {"首版关闭", "保留两支"}, "review gate " + gate)
        if state != "待签":
            changed.append(gate)
    return changed


def check_gates():
    # The PRE-06 allocation remains a proposal even when the register advances.
    with ENTRY.open(encoding="utf-8-sig", newline="") as f:
        changed = review_dependencies(f)
    if changed:
        print("Review current records against PRE-06 before use:", ", ".join(changed),
              "(HOST proposal only)", file=sys.stderr)


def check_register_transitions():
    """Exercise partial sign-off in memory, without changing the real register."""
    with ENTRY.open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f, strict=True))
    gates = ("B3.1", "B3.2", "B7.1")
    targets = {r["条目"]: r for r in rows if r["条目"] in gates}

    def review(records):
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=evidence.COLUMNS)
        writer.writeheader()
        writer.writerows(records)
        buf.seek(0)
        return review_dependencies(buf)

    for row in targets.values():
        row.update(状态="待签", 适用版本="", 签署人="", 日期="", 证据="")
    require(not review(rows), "unexpected change before review")
    for n, key in enumerate(gates, 1):
        row = targets[key]
        row.update(状态="已签", 适用版本="fixture", 签署人="fixture", 日期="2026-01-01", 证据="fixture")
        require(review(rows) == list(gates[:n]), "missed gate transition " + key)
        for field, value in (("适用版本", ""), ("日期", "2026-02-30"), ("状态", "首版关闭")):
            invalid = [{**r, field: value} if r is row else r for r in rows]
            try:
                review(invalid)
            except ValueError as exc:
                require(key in str(exc), "wrong register rejection")
            else:
                raise ValueError("accepted invalid gate " + key)


def partial(n):
    return replace(COMMITTED, participants=FULL[:n] + (0,) * (3 - n))


def backup(n):
    return replace(partial(3), backups=FULL[:n] + (0,) * (3 - n))


# Each point is classified by verified evidence, never inferred from errno.
# A point refers to the just-completed action. Bind each abstract file sync,
# replacement and barrier to every applicable participant on the signed image.
CUTS = (
    ("R.expired-proved", replace(EMPTY, active=False), OLD),
    ("P.begin", EMPTY, OLD), ("P.log-file", EMPTY, OLD), ("P.log-dir", EMPTY, OLD),
    ("P.stage-file", EMPTY, OLD), ("P.stage-dir", EMPTY, OLD),
    ("P.prepare", PREPARED, OLD), ("P.busy-rename", PREPARED, OLD),
    ("P.busy-sync", PREPARED, OLD), ("C.before", PREPARED, OLD),
    ("C.published", VISIBLE, "VISIBLE"), ("C.synced", COMMITTED, NEW),
    ("A.before-first", COMMITTED, NEW), ("A.replace-1", partial(1), NEW),
    ("A.sync-1", partial(1), NEW), ("A.between-1-2", partial(1), NEW),
    ("A.replace-2", partial(2), NEW), ("A.sync-2", partial(2), NEW),
    ("A.remaining", partial(3), NEW), ("A.backup-1", backup(1), NEW),
    ("A.backup-sync", backup(2), NEW), ("A.audit-outbox", APPLIED, NEW),
    ("A.epoch", EPOCH, NEW), ("F.receipt", RECEIPT, NEW),
    ("F.retire", RETIRED, NEW), ("F.stable-sync", RETIRED, NEW),
    ("reply.lost", RETIRED, NEW), ("reply.delivered", RETIRED, NEW),
    ("G.stage", replace(RETIRED, redo=False), NEW),
    ("G.prepare", replace(RETIRED, redo=False, prepared=False), NEW),
    ("G.marker", replace(RETIRED, redo=False, prepared=False, published=False, durable=False), NEW),
    ("G.dir", model.Evidence(active=False, terminal="new", epoch=1,
                             participants=FULL, backups=FULL), NEW),
    ("recover.C.before-sync", VISIBLE, "VISIBLE"), ("recover.C.after-sync", COMMITTED, NEW),
    ("recover.A.partial", partial(1), NEW), ("recover.F.old", ABORT, OLD),
    ("recover.F.new", RECEIPT, NEW), ("recover.G.old", replace(ABORT, active=False), OLD),
    ("recover.G.new", RETIRED, NEW),
)
# An authenticated successor must never be rolled back by the original log.
SUCCESSOR = replace(RETIRED, successor=True, epoch=2, participants=(2,) * 3, backups=(2,) * 3)
BLOCKS = {
    "mount-unavailable": (replace(COMMITTED, available=False), "RESTRICT"),
    "mount-replaced": (replace(COMMITTED, bound=False), "MAINTENANCE"),
    "identity-missing": (replace(COMMITTED, bound=False), "MAINTENANCE"),
    "identity-conflict": (replace(COMMITTED, bound=False), "MAINTENANCE"),
    "unbound-operation": (replace(COMMITTED, reservation=False), "MAINTENANCE"),
    "changed-without-decision": (replace(EMPTY, participants=(1, 0, 0)), "MAINTENANCE"),
    "redo-unrecoverable": (replace(COMMITTED, redo=False), "MAINTENANCE"),
    "old-receipt-conflict": (replace(COMMITTED, terminal="old"), "MAINTENANCE"),
    "unknown-copy": (replace(COMMITTED, backups=(0, 2, 0)), "MAINTENANCE"),
    "unproven-successor": (replace(SUCCESSOR, successor=False), "MAINTENANCE"),
}


def retained(state, fault):
    if state == VISIBLE and fault in TYPES[:2]:
        yield "lost", model.restart(state, False), OLD
        yield "retained", model.restart(state, True), NEW
    elif state == VISIBLE:
        yield "visible-unsynced", state, NEW  # Only after successful re-sync.
    else:
        yield "bound", state, None


def check_cuts(cuts):
    # Independent name and decision inventory. Generating and replaying a
    # shortened template must not silently reduce the obligations.
    before = """R.expired-proved P.begin P.log-file P.log-dir P.stage-file P.stage-dir
                P.prepare P.busy-rename P.busy-sync C.before recover.F.old recover.G.old"""
    after = """C.synced A.before-first A.replace-1 A.sync-1 A.between-1-2 A.replace-2
               A.sync-2 A.remaining A.backup-1 A.backup-sync A.audit-outbox A.epoch
               F.receipt F.retire F.stable-sync reply.lost reply.delivered G.stage
               G.prepare G.marker G.dir recover.C.after-sync recover.A.partial
               recover.F.new recover.G.new"""
    expected = {**dict.fromkeys(before.split(), OLD), **dict.fromkeys(after.split(), NEW),
                "C.published": "VISIBLE", "recover.C.before-sync": "VISIBLE"}
    require(len(cuts) == len(expected) == 39 and
            {point: decision for point, _, decision in cuts} == expected, "cut inventory")


def verify_model():
    """Check both outcomes of a second reboot at every modeled recovery step."""
    check_cuts(CUTS)
    checks = 0
    for point, initial, decision in CUTS:
        for fault in TYPES:
            for _, state, outcome in retained(initial, fault):
                expected = outcome or decision
                if state == VISIBLE:
                    require(model.decide(state) == model.Action.SYNC and
                            model.step(state, False) == model.Action.RESTRICT, point + " sync")
                elif state.terminal:
                    require(model.decide(state) == model.Action.CLEAN, point + " terminal")
                else:
                    action = model.Action.OLD if expected == OLD else model.Action.REDO
                    require(model.decide(state) == action, point + " action")
                model.finish(state, int(expected == NEW))
                for _ in range(24):
                    for keep in (False, True):
                        again = model.restart(state, keep)
                        redo = keep if state == VISIBLE else expected == NEW
                        model.finish(again, int(redo))
                        checks += 1
                    following = model.step(state)
                    if state.terminal:
                        require((following.participants, following.backups, following.epoch,
                                 following.terminal) == (state.participants, state.backups,
                                                        state.epoch, state.terminal), point + " cleanup")
                    if following == state:
                        break
                    state = following
                else:
                    raise ValueError(point + " did not converge")
    for name, (s, answer) in BLOCKS.items():
        require(model.decide(s).name == answer and model.step(s).name == answer, name)
    require(model.decide(SUCCESSOR) == model.Action.CLEAN and
            model.step(SUCCESSOR).participants == (2, 2, 2), "successor")
    require(checks == 1730, "review second-restart coverage")
    return checks


def expectation(case, mount, point, fault, evidence, action, outcome,
                service=None, directory=None, receipt=None):
    reboot = fault in ("power", "watchdog")
    volatile = case["protocol"] == "volatile"
    key = case["scenario"]
    settled = outcome in (OLD, NEW)
    phase = outcome.lower()
    if settled:
        identity = case[phase + "_identity"]
        history = case[phase + "_history"]
        count = case[phase + "_count"]
        if count.startswith("T") and reboot:
            count = "T0/reject-prior-boot"
        copies = "unchanged" if volatile else outcome + "/verify-same-epoch"
        receipt = receipt or outcome
        service = service or "wait-or-deny-until-verified"
        if case["external"] != "-":
            if outcome == NEW:
                directory = directory or "pending-independent-result"
                service = "held-until-separate-release"
            else:
                directory = "no-delivery/prove-or-isolate-stage"
        audit = "no-new-event" if outcome == OLD else "same-id/dedup-each-recipient"
    else:
        identity = history = copies = count = "verify-before-use"
        receipt = receipt or "unknown"
        service = service or "restricted"
        audit = "no-unproven-delivery"
    if volatile:
        audit = "reject-old-boot" if reboot else "event+dedup-atomic"
        if reboot:
            outcome = "reset-on-boot"
    if case["protocol"] == "maintenance":
        audit = "cause+actor+actions+exit"
    budget = f"{key}/{mount}" if fault in TYPES else "extra"
    values = (key, mount, point, fault, "new" if reboot else "same", evidence, action,
              outcome, copies, receipt, identity, history, count, directory or "-", service, audit, budget)
    return dict(zip(MATRIX, values))


def persistent(case, mount):
    def row(point, fault, evidence, action, outcome, **kwargs):
        return expectation(case, mount, point, fault, evidence, action, outcome, **kwargs)

    for fault in TYPES:
        yield row("R.before", fault, "no-issued-id/no-effect", "no-replay", OLD, receipt="none")
        # An unused, valid, delivered general reservation is not a cancelled one.
        yield row("R.live", fault, "valid/no-active/no-change", "retain-reservation",
                  OLD, receipt="reserved")
        yield row("R.reply-lost", fault, "valid/no-active/no-change", "lookup-original-binding",
                  OLD, receipt="reserved")
        for point, initial, expected in CUTS:
            for proof, state, override in retained(initial, fault):
                action = model.decide(state).name
                if state == VISIBLE:
                    yield row(point, fault, proof, "SYNC-before-use", "undecided")
                    yield row(point, fault, "sync-failed", "RESTRICT", "undecided")
                    proof, action = "resync-ok", "REDO"
                elif point in ("F.receipt", "F.retire", "recover.F.new", "recover.F.old"):
                    # The symbolic model has no page. Termination there does
                    # not authorize reply until real retirement and page sync.
                    action = "finish-F-before-CLEAN"
                elif point.startswith("reply."):
                    action = "lookup-original-id/no-reissue"
                yield row(point, fault, proof, action, override or expected)
        if case["external"] != "-":
            for point, proof, task in (
                    ("task.ready", "ready", "separate-authorization"),
                    ("task.no-effect", "proven-no-effect", "retry-with-authority"),
                    ("task.in-flight", "no-result", "unknown/no-redispatch"),
                    ("task.installed", "no-result", "unknown/no-redispatch"),
                    ("task.proved", "independent-applied", "revalidate-then-done"),
                    ("task.failed", "independent-failure", "isolate-and-compensate"),
                    ("task.done", "verified-done", "await-release")):
                yield row(point, fault, proof, "lookup-task-by-id", NEW, directory=task)
    # Faults with a surviving writer are additional trials. The observation
    # explicitly fixes the re-read evidence, not the effect of a failed call.
    for fault in ("live-EIO", "live-ENOSPC", "live-EROFS"):
        yield row("P.io", fault, "no-decision/old-proven", "cancel-after-barriers", OLD)
        yield row("C.io", fault, "cannot-prove-sync", "RESTRICT", "undecided")
        yield row("A.io", fault, "durable/incomplete", "RESTRICT-then-REDO", NEW)
        yield row("F.io", fault, "durable/unstable-page", "RESTRICT-then-finish-F", NEW)
        yield row("G.io", fault, "stable/receipt", "CLEAN/no-slot-reuse", NEW)
    yield row("C.io", "live-EIO", "absence-proven/old-intact", "cancel-after-barriers", OLD)
    yield row("C.io", "live-EIO", "visible/resync-ok", "SYNC-then-REDO", NEW)
    yield row("P.busy", "concurrent", "busy", "deny-read/recover-before-next-writer", OLD)
    yield row("A.partial", "concurrent", "durable", "deny-read/recover-before-next-writer", NEW)
    yield row("G.successor", "stale-log", "verified-successor", "CLEAN/no-target-change",
              "successor", receipt="original-result", service="verified-successor-only")
    for name, (_, action) in BLOCKS.items():
        yield row("verify", "evidence", name, action, "unresolved")
    if "T" in (case["old_count"][:1], case["new_count"][:1]):
        yield row("verify", "evidence", "same-boot-link-missing", "RESTRICT", "unresolved")


def temporary(case, mount):
    for fault in TYPES:
        for point, outcome in (("before-replace", OLD), ("after-replace", NEW)):
            reboot = fault in ("power", "watchdog")
            yield expectation(case, mount, point, fault, "boot-scoped",
                              "clear-on-reboot" if reboot else "recover-event+dedup",
                              outcome, receipt="unknown-prior-boot" if reboot else "same-boot/" + outcome)
    yield expectation(case, mount, "replace", "live-EIO", "unproved", "RESTRICT", "undecided")


def maintenance(case, mount):
    if case["participants"] in ("primary", "backup"):
        yield expectation(case, mount, "repair-copy", "damage", "same-epoch-proof",
                          "recover-and-reverify", "recheck-required")
    for point, evidence, action in (
            ("detect", "unproven-integrity", "restrict-and-verify-all"),
            ("source", "remote-or-unproven-console", "deny/escalate"),
            ("identity", "no-independent-maintainer", "deny/escalate"),
            ("repair", "physical-console+independent-maintainer", "time-limited-repair"),
            ("exit", "timeout-or-recheck-failed", "revoke/escalate"),
            ("exit", "accounts+applicable-PAM-rechecked", "revoke-then-resume")):
        ok = action == "revoke-then-resume"
        yield expectation(case, mount, point, "damage", evidence, action,
                          "revalidated" if ok else "unresolved",
                          service="resume-after-revocation" if ok else "restricted")


def expand(cases):
    routes = {"wal": persistent, "volatile": temporary, "maintenance": maintenance}
    return [r for c in cases for m in c["mounts"].split(",") for r in routes[c["protocol"]](c, m)]


def check_budget(cases, budgets):
    required = {(r["scenario"], m) for r in cases if r["protocol"] != "maintenance"
                for m in r["mounts"].split(",")}
    keys = {(b["scenario"], b["mount"]) for b in budgets}
    require(len(keys) == len(budgets) and keys == required, "per-scenario allocation")
    for r in budgets:
        counts = tuple(int(r[k]) for k in TYPES)
        require(counts == (400, 300, 300) and sum(counts) == int(r["total"]) == 1000,
                "fault allocation")
        require(r["gate"] == "B7.1" and r["status"] == "proposed", "unsigned allocation")


def check_matrix(matrix, budgets, cases):
    source = {r["scenario"]: r for r in cases}
    keys = set()
    coverage = set()
    for r in matrix:
        key = tuple(r[k] for k in ("scenario", "mount", "point", "fault", "evidence"))
        require(key not in keys, "duplicate evidence")
        keys.add(key)
        scenario, mount, point, fault, evidence = key
        case = source[scenario]
        expected = r["generation"]
        if fault in TYPES:
            require(r["budget_key"] == f"{scenario}/{mount}", "wrong allocation key")
            coverage.add((scenario, mount, fault))
        else:
            require(r["budget_key"] == "extra", "extra charged to allocation")
        require((r["boot"] == "new") == (fault in ("watchdog", "power")), "boot mismatch")
        if point in ("C.published", "recover.C.before-sync"):
            if fault == "process":
                require((r["action"], expected) == {
                    "visible-unsynced": ("SYNC-before-use", "undecided"),
                    "sync-failed": ("RESTRICT", "undecided"),
                    "resync-ok": ("REDO", NEW),
                }.get(evidence), "live publication barrier")
            else:
                require(expected == {"lost": OLD, "retained": NEW}.get(evidence), "publication window")
        if expected in (OLD, NEW):
            if mount != "boot-local":
                require(r["backup"] == expected + "/verify-same-epoch", "wrong backup")
                if point not in ("R.before", "R.live", "R.reply-lost"):
                    require(r["receipt"] == expected, "wrong receipt")
            for field in ("identity", "history", "count"):
                reference = case[expected.lower() + "_" + field]
                if field == "count" and fault in ("power", "watchdog") and reference.startswith("T"):
                    require(r[field] == "T0/reject-prior-boot", "old boot retained")
                else:
                    require(r[field] == reference, "wrong " + field)
        if point in ("R.live", "R.reply-lost"):
            require(r["receipt"] == "reserved" and expected == OLD, "premature cancellation")
        if point.startswith("reply."):
            require(r["action"] == "lookup-original-id/no-reissue", "reply retry")
        if point.startswith("G.") or point.startswith("recover.G."):
            require(r["action"].startswith("CLEAN"), "business redo during cleanup")
        if r["boot"] == "new" and r["count"].startswith("T"):
            require(r["count"] == "T0/reject-prior-boot", "old boot retained")
        if mount == "boot-local" and r["boot"] == "new":
            require(expected == "reset-on-boot" and r["receipt"] == "unknown-prior-boot"
                    and r["count"] == "T0/reject-prior-boot",
                    "old temporary receipt")
        if scenario == "create-home" and expected == NEW:
            require(r["service"] == "held-until-separate-release", "early release")
            if point.startswith("task."):
                require(r["directory"] == {
                    "ready": "separate-authorization", "proven-no-effect": "retry-with-authority",
                    "no-result": "unknown/no-redispatch", "independent-applied": "revalidate-then-done",
                    "independent-failure": "isolate-and-compensate", "verified-done": "await-release",
                }.get(evidence), "unproven task")
        if fault == "damage" and r["service"] != "restricted":
            require(point == "exit" and evidence == "accounts+applicable-PAM-rechecked"
                    and r["action"] == "revoke-then-resume", "unverified maintenance exit")
    require(coverage == {(b["scenario"], b["mount"], kind) for b in budgets for kind in TYPES},
            "missing interruption class")
    # Rebuild the exact cut/branch inventory from the verified scenario
    # templates. A remaining point of the same fault class cannot mask a gap.
    wanted = expand(cases)
    require(len(matrix) == len(wanted), "missing cut")
    require(matrix == wanted, "changed projection")
    require(Counter(source[r["scenario"]]["phase"] for r in matrix) == {"II": 3705, "III": 24},
            "stage size")


def encode(records, fields):
    return "\n".join(["\t".join(fields)] + ["\t".join(r[k] for k in fields) for r in records]) + "\n"


def audit(records, expected):
    names = {r["scenario"] for r in records}
    require(len(records) == len(names), "duplicate scenario")
    require(names == {r["scenario"] for r in expected}, "scenario inventory")
    for a, b in zip(records, expected):
        for field in FIELDS:
            require(a.get(field) == b[field], "scenario " + field)


def mutations(cases, matrix, budgets):
    count = 0

    def reject(reason, check, *args):
        nonlocal count
        try:
            check(*args)
        except ValueError as exc:
            require(reason in str(exc), f"wrong rejection {exc}")
            count += 1
        else:
            raise ValueError("accepted " + reason)

    reject("scenario inventory", audit, cases[1:], cases)
    reject("duplicate scenario", audit, cases + cases[:1], cases)
    for omit in ("A.before-first", "A.sync-2", "recover.C.after-sync", "F.stable-sync"):
        reject("cut inventory", check_cuts, [row for row in CUTS if row[0] != omit])
    reject("cut inventory", check_cuts, [("R.expired-proved", EMPTY, NEW), *CUTS[1:]])
    for field in FIELDS[1:]:
        reject("scenario " + field, audit, [{**cases[0], field: "unverified"}] + cases[1:], cases)
    reject("per-scenario", check_budget, cases, budgets + budgets[:1])
    reject("per-scenario", check_budget, cases, budgets[1:])
    for changes, reason in (({"total": "40000"}, "fault allocation"),
                            ({"power": "0", "process": "700"}, "fault allocation"),
                            ({"status": "signed"}, "unsigned allocation")):
        reject(reason, check_budget, cases, [{**budgets[0], **changes}] + budgets[1:])
    reject("duplicate evidence", check_matrix, matrix[:1] * 2, budgets, cases)
    for scenario, point, proof in (("rename", "C.synced", "bound"),
                                   ("group", "C.published", "lost"),
                                   ("group", "C.published", "retained"),
                                   ("damage-both", "exit", "accounts+applicable-PAM-rechecked")):
        selected = next(r for r in matrix if r["scenario"] == scenario and
                        r["point"] == point and r["evidence"] == proof)
        reject("missing cut", check_matrix, [r for r in matrix if r is not selected], budgets, cases)
    for filters, changes, reason in (
            ({"point": "P.io"}, {"budget_key": "rename/same"}, "extra charged"),
            ({"fault": "power"}, {"boot": "same"}, "boot mismatch"),
            ({"point": "C.published", "evidence": "lost"}, {"generation": NEW}, "publication window"),
            ({"point": "C.published", "fault": "process"}, {"action": "REDO"}, "live publication"),
            ({"point": "R.live"}, {"receipt": "OLD"}, "premature cancellation"),
            ({"point": "A.between-1-2"}, {"backup": "OLD"}, "wrong backup"),
            ({"point": "reply.lost"}, {"receipt": "unknown"}, "wrong receipt"),
            ({"point": "reply.lost"}, {"action": "re-issue"}, "reply retry"),
            ({"scenario": "password", "point": "F.retire"}, {"identity": A}, "wrong identity"),
            ({"scenario": "password", "point": "F.retire"}, {"history": "A:h1"}, "wrong history"),
            ({"scenario": "recreate", "point": "F.retire"}, {"count": "D2"}, "wrong count"),
            ({"point": "G.stage"}, {"action": "REDO"}, "business redo"),
            ({"scenario": "demote", "fault": "power", "point": "A.epoch"}, {"count": "T2"}, "old boot"),
            ({"point": "task.installed"}, {"service": "ready"}, "early release"),
            ({"point": "task.installed"}, {"directory": "redispatch"}, "unproven task"),
            ({"scenario": "failure-temp", "fault": "power"}, {"receipt": "NEW"}, "old temporary"),
            ({"point": "repair"}, {"service": "open"}, "maintenance exit")):
        row = next(r for r in matrix if all(r[k] == v for k, v in filters.items()))
        reject(reason, check_matrix, [{**row, **changes}], budgets, cases)
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    for flag in ("render", "list", "budget"):
        modes.add_argument("--" + flag, action="store_true")
    args = parser.parse_args()
    check_gates()
    check_register_transitions()
    cases = scenarios()
    if not args.render:
        with TABLE.open(encoding="utf-8", newline="") as f:
            actual = list(csv.DictReader(f, delimiter="\t", strict=True))
            audit(actual, cases)
            cases = actual
        require(TABLE.read_bytes() == encode(cases, FIELDS).encode(), "noncanonical scenarios")
    checks = verify_model()
    budgets = allocations(cases)
    matrix = expand(cases)
    check_budget(cases, budgets)
    check_matrix(matrix, budgets, cases)
    rejected = mutations(cases, matrix, budgets)
    if args.render:
        print(encode(cases, FIELDS), end="")
    elif args.list:
        print(encode(matrix, MATRIX), end="")
    elif args.budget:
        print(encode(budgets, BUDGET), end="")
    else:
        stages = {r["scenario"]: r["phase"] for r in cases}
        print("PRE-06 obligations by stage:", dict(Counter(stages.values())))
        print("Expanded expectations:", dict(Counter(stages[r["scenario"]] for r in matrix)))
        print(f"{len(budgets)} proposed allocation keys, shared across points, proposal only")
        print(f"{checks} symbolic second restarts, {rejected} negative checks, no device runs")


if __name__ == "__main__":
    main()
