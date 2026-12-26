"""Executable PRE model, with symbolic generations instead of real account data."""

from dataclasses import dataclass, replace
from enum import Enum, auto


class Action(Enum):
    UNKNOWN = auto()
    RECEIPT = auto()
    RESERVE = auto()
    RESTRICT = auto()
    MAINTENANCE = auto()
    REJECT = auto()
    OLD = auto()
    SYNC = auto()
    REDO = auto()
    CLEAN = auto()


@dataclass(frozen=True)
class Evidence:
    # Received under the writer lock. A newer epoch requires verified succession.
    reservation: bool = True
    active: bool = True
    prepared: bool = False
    published: bool = False
    durable: bool = False
    terminal: str = ""
    participants: tuple = (0, 0, 0)
    backups: tuple = (0, 0, 0)
    redo: bool = False
    epoch: int = 0
    bound: bool = True
    available: bool = True
    successor: bool = False


def lookup(known, authorized, expired, bound):
    return Action.RECEIPT if known and authorized and not expired and bound else Action.UNKNOWN


def admit(slots, issued, fresh):
    return Action.RESERVE if slots > 0 and fresh and not issued else Action.REJECT


def decide(s):
    if not s.bound or not s.reservation:
        return Action.MAINTENANCE
    if not s.available:
        return Action.RESTRICT
    copies = s.participants + s.backups
    if len(s.participants) != 3 or len(s.backups) != 3:
        return Action.MAINTENANCE
    if s.terminal:
        if s.terminal not in ("old", "new"):
            return Action.MAINTENANCE
        if s.terminal == "old" and (s.published or s.durable):
            return Action.MAINTENANCE
        generation = int(s.terminal == "new")
        if s.epoch > generation and s.successor:
            # All synthetic participants are rewritten in every generation.
            return Action.CLEAN if all(x == s.epoch for x in copies) else Action.MAINTENANCE
        if s.epoch != generation or any(x != generation for x in copies):
            return Action.MAINTENANCE
        return Action.CLEAN
    if not s.active and (s.prepared or s.published or s.durable or s.redo):
        return Action.MAINTENANCE
    if not s.published:
        if s.durable or s.epoch or any(copies):
            return Action.MAINTENANCE
        return Action.OLD
    if not s.prepared or not s.redo or s.epoch not in (0, 1) or not set(copies) <= {0, 1}:
        return Action.MAINTENANCE
    if not s.durable:
        return Action.MAINTENANCE if s.epoch or any(copies) else Action.SYNC
    if s.epoch and 0 in copies:
        return Action.MAINTENANCE
    return Action.REDO


def step(s, sync_ok=True):
    action = decide(s)
    if action == Action.SYNC:
        return replace(s, durable=True) if sync_ok else Action.RESTRICT
    if action == Action.OLD:
        return replace(s, terminal="old")
    if action == Action.REDO:
        for key in ("participants", "backups"):
            items = getattr(s, key)
            if 0 in items:
                i = items.index(0)
                return replace(s, **{key: items[:i] + (1,) + items[i + 1:]})
        if not s.epoch:
            return replace(s, epoch=1)
        return replace(s, terminal="new")
    if action == Action.CLEAN:
        # Interruptible cleanup. The receipt survives every step.
        for key in ("active", "redo", "prepared", "durable", "published"):
            if getattr(s, key):
                return replace(s, **{key: False})
        return s
    return action


def restart(s, retained):
    if s.published and not s.durable and not s.terminal:
        return replace(s, published=retained, durable=retained)
    return s


def check(b, label):
    if not b:
        raise AssertionError(label)


def finish(s, expected):
    for _ in range(24):
        t = step(s)
        check(isinstance(t, Evidence), "unexpected block")
        if t == s:
            check(not t.active and t.terminal == ("new" if expected else "old"), "receipt")
            check(t.epoch == expected and set(t.participants + t.backups) == {expected}, "generation")
            return
        s = t
    raise AssertionError("recovery did not converge")


def main():
    empty = Evidence()
    prepared = replace(empty, prepared=True, redo=True)
    visible = replace(prepared, published=True)
    committed = replace(visible, durable=True)
    check(decide(visible) == Action.SYNC and step(visible, False) == Action.RESTRICT, "flush")
    check(decide(replace(empty, reservation=False)) == Action.MAINTENANCE, "orphan")
    check(decide(replace(empty, active=False)) == Action.OLD, "reservation only")
    check(decide(replace(committed, available=False)) == Action.RESTRICT, "mount missing")
    for bad in (replace(committed, bound=False), replace(committed, redo=False),
                replace(committed, terminal="old"), replace(committed, prepared=False),
                replace(empty, participants=(0, 1, 0)), replace(committed, epoch=2),
                replace(committed, participants=(0, 2, 0)), replace(visible, epoch=1),
                replace(empty, active=False, redo=True), replace(committed, epoch=1),
                replace(committed, participants=(1, 1, 1), epoch=1),
                replace(committed, participants=())):
        check(decide(bad) == Action.MAINTENANCE, "contradictory evidence")
    later = replace(committed, terminal="new", epoch=2, successor=True,
                    participants=(2, 2, 2), backups=(2, 2, 2))
    check(decide(later) == Action.CLEAN and step(later).participants == (2, 2, 2), "successor")
    check(decide(replace(later, successor=False)) == Action.MAINTENANCE, "unknown epoch")
    for stale in (replace(later, backups=(1, 2, 2)), replace(later, participants=(2, 0, 2))):
        check(decide(stale) == Action.MAINTENANCE, "stale successor copy")
    check(lookup(True, True, False, True) == Action.RECEIPT, "bound receipt")
    check(admit(1, False, True) == Action.RESERVE, "admission")
    check(lookup(False, True, False, True) == lookup(True, False, False, True)
          == lookup(True, True, True, True) == lookup(True, True, False, False)
          == Action.UNKNOWN, "disclosure")
    check(admit(0, False, True) == admit(1, True, True) == admit(1, False, False)
          == Action.REJECT, "slot reuse")

    # First interruption at each forward transition. For an unsynced marker,
    # both outcomes after reboot are possible. Live recovery must sync it.
    samples = [(empty, 0), (prepared, 0), (restart(visible, False), 0),
               (restart(visible, True), 1), (visible, 1)]
    s = committed
    while True:
        samples.append((s, 1))
        if step(s) == s:
            break
        s = step(s)
    cuts = 0
    for s, expected in samples:
        finish(s, expected)
        for _ in range(24):
            # A second power cut can still lose an as-yet-unsynced marker.
            for retained in (False, True):
                again = restart(s, retained)
                outcome = expected if s != visible else int(retained)
                finish(again, outcome)
                cuts += 1
            t = step(s)
            if t == s:
                break
            s = t
    print(f"forward cases={len(samples)} distinct states={len(set(samples))} "
          f"repeated-interruption checks={cuts}")


if __name__ == "__main__":
    main()
