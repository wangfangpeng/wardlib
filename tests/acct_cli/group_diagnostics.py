"""Replay shadow 4.14.3 group cases only against the private workspace binaries."""
import argparse
import csv
from hashlib import sha256
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().parents[1] / "acct"
EXACT = {"d02", "f06", "f07", "f17", "f20", "f29", "m08", "m13", "m19", "m34", "m35", "m36"}
USAGE = b"Invalid arguments or unsupported operation.\n"
PRIMARY = b"Group is still a primary group.\n"
MEMBER = b"Group member not found.\n"
MISSING = b"User or group unavailable for this identity range.\n"
UNAVAILABLE = b"ID unavailable or outside the workspace range.\n"


def check(ok, why):
    if not ok:
        raise ValueError(why)


def table(name):
    with (SOURCE / name).open(encoding="ascii", newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t", strict=True))
    by_name = {r["sample"]: r for r in rows}
    check(len(rows) == len(by_name), name)
    return by_name


def ordinary():
    """Read the frozen GROUP macros as data. No generated or external commands."""
    text = (SOURCE / "group_vectors.inc").read_text(encoding="ascii")
    result = {}
    for body in re.findall(r"^GROUP\(([^)]+)\)", text, re.MULTILINE):
        cells, = csv.reader([body.replace("\n", " ")], skipinitialspace=True, strict=True)
        if cells[2] == "0":
            continue
        check(cells[0] not in result and cells[1] in ("STD", "FULL"), "case setup")
        result[cells[0]] = (cells[1], cells[2], cells[12:])
    return result


def exercise(bindir, root, core, gshadow):
    commands = 0
    tables = ("passwd", "shadow", "group") + (("gshadow",) if gshadow else ())
    files = [f for t in tables for f in (t, t + "-")] + [".acct.state"]

    def state(folder):
        return {name: ((folder / name).stat().st_ino, (folder / name).read_bytes())
                for name in files}

    def run(folder, label, tool, *args, code=0, diagnostic=None):
        nonlocal commands
        commands += 1
        check(tool in ("acct-init", "useradd", "groupadd", "groupmod", "groupdel", "gpasswd"),
              "unexpected fixture command")
        before = state(folder) if code else None
        p = subprocess.run([bindir / tool, "--workspace", folder, *args], cwd=root,
                           input=b"", capture_output=True, timeout=10)
        check(p.returncode == code, f"{label}: expected {code}, got {p.returncode}")
        check(not p.stdout and bool(p.stderr) == bool(code), f"{label}: streams")
        if diagnostic is not None:
            check(p.stderr == diagnostic, f"{label}: diagnostic")
        if code:
            check(before == state(folder), f"{label}: refusal changed data or receipts")
        return p.stderr

    def fixture(label):
        folder = root / label
        folder.mkdir(mode=0o700)
        run(folder, label, "acct-init")
        run(folder, label, "groupadd", "-g", "1000", "base")
        for i, user in enumerate(("alice", "bob", "cara", "dan"), 1001):
            run(folder, label, "useradd", "-M", "-u", str(i), "-g", "base", user)
        run(folder, label, "groupadd", "-g", "1002", "-U", "alice", "aux")
        if gshadow and not core:
            run(folder, label, "gpasswd", "-A", "dan", "aux")
        return folder

    # AG-02/03 reject appending nothing, even if paired with a rename or GID edit.
    combined = table("group_combined.tsv")
    check(set(combined) == {f"q{i:02d}" for i in range(1, 13)}, "combined cases")
    common = fixture("common")
    for sample, row in combined.items():
        check(row["exit"] == row["stdout_bytes"] == row["stderr_bytes"] == "0", sample)
        tool, *args = shlex.split(row["command"])
        check(tool == "./tools/groupmod", sample)
        args = ["" if s == "<empty>" else s for s in args]
        if sample not in ("q04", "q08", "q12"):
            run(common, sample, "groupmod", *args, code=2, diagnostic=USAGE)
            continue
        folder = fixture(sample)
        old = state(folder)
        run(folder, sample, "groupmod", *args)
        current = state(folder)
        for t in tables:
            check(current[t][1] == current[t + "-"][1], f"{sample}: companion {t}")
        check(old["shadow"][1] == current["shadow"][1], f"{sample}: unrelated table")
        expected = old["passwd"][1].decode("ascii").splitlines()
        for i, gid in enumerate(row["primary_gids"].split(","), 1):
            fields = expected[i].split(":")
            fields[3] = gid
            expected[i] = ":".join(fields)
        check(current["passwd"][1].decode("ascii").splitlines() == expected, f"{sample}: primary")
        # q12 moves the renamed base to the end. q08 synchronizes both lists (AG-01).
        for t in ("group", "gshadow") if gshadow else ("group",):
            first = old[t][1].decode("ascii").splitlines()[0]
            aux = row["aux_" + t]
            if t == "gshadow":
                if sample == "q08":
                    aux = aux.rsplit(":", 1)[0] + ":"
                if core:
                    aux = aux.replace(":dan:", "::")
            actual = current[t][1].decode("ascii").splitlines()
            base = row["base_" + t]
            expected = [first, aux, base] if sample == "q12" else [first, base, aux]
            check(actual == expected, f"{sample}: {t}")

    errors = table("group_errors.tsv")
    regular = ordinary()
    paths = {k: r for k, r in table("group_paths.tsv").items() if r["exit"] != "0"}
    check(len(regular) == 21 and len(paths) == 8 and EXACT <= set(regular) and
          set(errors) == set(regular) | set(paths), "error coverage")
    for sample, (setup, observed, argv) in regular.items():
        row = errors[sample]
        check(observed == row["exit"] and row["stdout_bytes"] == "0", sample)
        folder = common
        if setup == "FULL":
            folder = fixture(sample)
            login = folder / "login.defs"
            login.write_text("GID_MIN 1002\nGID_MAX 1002\n", encoding="ascii")
            login.chmod(0o600)
        # d08 remains an AG-07 option refusal. d03 must not expose an account
        # discovered in passwd. Usage is always the workspace's own text.
        code = 2 if sample == "d08" else int(observed)
        actual = run(folder, sample, *argv, code=code)
        if sample in EXACT:
            check(len(actual) == int(row["stderr_bytes"]) and
                  sha256(actual).hexdigest() == row["stderr_sha256"], f"{sample}: stream digest")
        else:
            check(actual == (PRIMARY if sample == "d03" else USAGE), sample)

    # The executable supports only -P /image. Frozen paths and root selection
    # stay unsupported, independently of the results from the model's adapter.
    for sample, row in paths.items():
        check(row["exit"] == errors[sample]["exit"], sample)
        run(common, sample, *shlex.split(row["command"]), code=2, diagnostic=USAGE)
    run(common, "absent prefix", "groupdel", "-P", "/image", "aux", code=6,
        diagnostic=b"Workspace prefix unavailable.\n")
    image = common / "image"
    inner = image / "etc"
    image.mkdir(mode=0o700)
    inner.mkdir(mode=0o700)
    run(inner, "inner", "acct-init")
    run(inner, "inner", "groupadd", "-g", "2000", "base")
    run(inner, "inner", "groupadd", "-g", "2002", "aux")
    run(inner, "inner", "useradd", "-M", "-g", "base", "inner")
    same = state(inner)
    run(common, "prefix member", "groupmod", "-P", "/image", "-a", "-U", "alice", "aux",
        code=10, diagnostic=MEMBER)
    run(common, "prefix primary", "groupdel", "--prefix", "/image", "base", code=8,
        diagnostic=PRIMARY)
    check(same == state(inner), "prefix changed inner state")

    # Do not misattribute a rejected range, syntax, or configuration to a lookup.
    run(common, "out-of-range", "groupadd", "-g", "0", "extra", code=4, diagnostic=UNAVAILABLE)
    run(common, "bad force", "groupadd", "-r", "-f", "aux", code=2, diagnostic=USAGE)
    run(common, "duplicate", "groupmod", "-U", "unknown", "-U", "bob", "aux",
        code=2, diagnostic=USAGE)
    run(common, "first", "groupmod", "--users=bob,nomatch,another", "aux", code=10,
        diagnostic=b"Invalid member username nomatch\n")
    run(common, "longest", "groupmod", "-aU", "a" * 64, "aux", code=10,
        diagnostic=b"Invalid member username " + b"a" * 64 + b"\n")
    for operand in ("'quoted'", "%s", "not ordinary", "a" * 65, "é"):
        run(common, "opaque target", "groupdel", operand, code=6, diagnostic=MISSING)
        run(common, "opaque member", "groupadd", "-U", operand, "extra", code=10, diagnostic=MEMBER)
    for operand in ("bad\nlabel", "bad:label", "some/leaf", "-h"):
        run(common, "invalid member", "groupadd", "-U", operand, "extra", code=2, diagnostic=USAGE)
    login = common / "login.defs"
    login.write_text("GID_MIN 1000\nGID_MIN 1001\n", encoding="ascii")
    login.chmod(0o600)
    diagnostic = run(common, "invalid settings", "groupdel", "hidden", code=1)
    check(b"duplicate" in diagnostic and b"hidden" not in diagnostic, "settings leak")
    print(f"12 combinations, 21 ordinary errors (12 exact streams), 8 unsupported paths, "
          f"{commands} process checks, core={core}, gshadow={gshadow}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--core", action="store_true")
    parser.add_argument("--gshadow", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="acct-group-errors-") as work:
        exercise(args.bin.resolve(), Path(work).resolve(), args.core, args.gshadow)
