"""Replay only EOF and fixed synthetic lines without a field separator."""
import argparse
import csv
from hashlib import sha256
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

from shadow_pairs import HERE, ledger, plans, require

TABLE = HERE / "empty_pairs.tsv"
COLUMNS = ("case_id probe argv stdin_kind stdin_bytes stdin_sha256 ref_exit ref_stderr_bytes "
           "ref_stderr_sha256 preview_exit preview_stderr_bytes preview_stderr_sha256").split()
ORIGINAL_SHA = "a41edb7d93cba48581c412f4370f1c09dba6a4295b613b7603b2095025c7e2f9"
INPUT = {"eof": b"", "missing": b"not-a-row\n", "missing-final": b"not-a-row",
         "blank": b"\n", "spaces": b"   \n", "tab": b"\t\n", "two-missing": b"not-a-row\nanother-row\n"}
# Explicit preview restrictions, even where the original returns 0 at EOF.
STRICT = set(("rounds-1 rounds-999 rounds-zero rounds-negative rounds-large rounds-plus rounds-padded "
              "rounds-hex mismatch doubled rounds-repeat dash extra encoded miss-explicit-e miss-blank-e "
              "miss-white-e").split())


def fingerprint(raw):
    return [str(len(raw)), sha256(raw).hexdigest()]


def cases():
    with TABLE.open(encoding="ascii", newline="") as f:
        reader = csv.reader(f, delimiter="\t", strict=True)
        require(next(reader) == COLUMNS, "empty input schema")
        rows = [row[:9] for row in reader]
    # Bind all arguments and upstream observations before starting any command.
    raw = "".join("\t".join(row) + "\n" for row in rows).encode("ascii")
    require(sha256(raw).hexdigest() == ORIGINAL_SHA, "review original empty input records")
    keys = {tuple(r[:2]) for r in rows}
    require(len(rows) == len(keys) == 49, "missing or duplicate case")
    oracle = ledger(HERE.parent / "acct" / "pre05_shadow.tsv")
    effects = ledger(HERE / "oracle_shadow_effects.tsv")
    calls = plans()
    known = {k for k in oracle if k[0] in {"chpasswd.00", "chpasswd.01", "chpasswd.07"}}
    require(len(known) == 6 and keys & oracle.keys() == known, "PRE-05 overlap")
    for r in rows:
        key = tuple(r[:2])
        payload = INPUT[r[3]]
        require(b":" not in payload and fingerprint(payload) == r[4:6], "wrong input shape")
        if key in known:
            ref = oracle[key]
            require(calls[key] == ("chpasswd", r[2].split()) and effects[key]["changed"] == "0" and
                    ref["stdout_bytes"] == "0" and
                    [ref["exit"], ref["stderr_bytes"], ref["stderr_sha256"]] == r[6:9],
                    "upstream mismatch " + str(key))
        else:
            require(r[0] == "chpasswd.control", "unregistered input")
    return rows


def snapshot(folder):
    files = {}
    for path in folder.rglob("*"):
        st = path.lstat()
        require(stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode), "unexpected workspace object")
        content = sha256(path.read_bytes()).digest() if stat.S_ISREG(st.st_mode) else None
        files[path.relative_to(folder)] = st.st_ino, st.st_mode, st.st_nlink, st.st_mtime_ns, content
    return files


def run(bindir):
    rows = cases()
    for tool in ("acct-init", "chpasswd"):
        path = bindir / tool
        require(path.is_file() and not path.is_symlink(), "require preview " + tool)
    env = {**os.environ, "LC_ALL": "C", "TZ": "UTC"}
    out = []
    for row in rows:
        key, probe, argv, kind = row[:4]
        with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="empty-") as tmp:
            root = Path(tmp).resolve()
            init = subprocess.run([bindir / "acct-init", "--workspace", root], input=b"",
                                  capture_output=True, cwd=root, env=env, timeout=15)
            require(init.returncode == 0 and (root / "gshadow").is_file(), "require gshadow workspace")
            before = snapshot(root)
            p = subprocess.run([bindir / "chpasswd", "--workspace", root, *argv.split()],
                               input=INPUT[kind], capture_output=True, cwd=root, env=env, timeout=15)
            require(before == snapshot(root), f"workspace changed {key} {probe}")
        expected = 2 if probe in STRICT else int(row[6])
        require(p.returncode == expected and not p.stdout, f"unexpected result {key} {probe}")
        require(expected or (kind == "eof" and not p.stderr), "nonempty batch or noisy success")
        if expected == 1:
            require(fingerprint(p.stderr) == row[7:9], "missing line diagnostic " + probe)
        if expected == 2:
            require(p.stderr and b"not-a-row" not in p.stderr and b"another-row" not in p.stderr,
                    "missing or unfiltered error " + probe)
        out.append([*row, str(p.returncode), *fingerprint(p.stderr)])
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--tsv", action="store_true")
    options = parser.parse_args()
    results = run(options.bin.resolve())
    buf = io.StringIO(newline="")
    csv.writer(buf, delimiter="\t", lineterminator="\n").writerows([COLUMNS, *results])
    if options.tsv:
        sys.stdout.write(buf.getvalue())
    else:
        require(buf.getvalue().encode("ascii") == TABLE.read_bytes(), "empty input comparison drift")
        print("49 empty or malformed inputs, no workspace changes",
              "exit=" + str(sum(r[6] == r[9] for r in results)),
              "stderr=" + str(sum(r[7:9] == r[10:] for r in results)),
              "all=" + str(sum(r[6:9] == r[9:] for r in results)))
