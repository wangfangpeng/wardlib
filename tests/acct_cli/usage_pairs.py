"""Match short diagnostics with shadow 4.14.3 while keeping preview-only usage."""
import argparse
import csv
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from shadow_pairs import HERE, TOOLS, exercise, ledger, plans, require

PARTS = HERE / "usage_parts.tsv"
SOURCE = HERE.parent / "acct" / "pre05_shadow.tsv"
# Local observations of usermod -h and --help, not a new PRE-05 identifier.
CONTROL = ("2022", "cb0e90c52e661a4efa8e193ad9a74ed1e2ce936c51a5c872c4bc736cedcf522c")
LIMITS = {
    "chage": ("--lastday", "--list", "six prompts"),
    "chpasswd": ("--encrypted", "--sha-rounds", "No plaintext updates"),
    "gpasswd": ("--administrators", "Interactive group passwords are unavailable"),
    "grpck": ("--silence-warnings", "--read-only", "No repair"),
    "pwck": ("--quiet", "--read-only", "No repair"),
    "useradd": ("--defaults", "--create-home", "-l requires separate authorization"),
    "userdel": ("--remove", "Quarantine", "managed home"),
    "usermod": ("--append", "--remove", "--move-home", "managed home"),
}


def fingerprint(raw):
    return str(len(raw)), sha256(raw).hexdigest()


def reference():
    for path, digest in (
        (PARTS, "89b65c7f65cfdc81fc047c92abd39431d72d04c8a1dac99d348830fe661817e2"),
        (SOURCE, "1f1980e1c63c0b40d0185589155f6b5485aac5150fc5980c64dc97ef22b251fc"),
        (HERE / "oracle_shadow.sh", "973fc6bb372e7f49408aece9d39def15794411b140de492f45314c10dc99ea62"),
    ):
        require(sha256(path.read_bytes()).hexdigest() == digest, "changed reference " + path.name)
    oracle, calls = ledger(SOURCE), plans()
    require(oracle.keys() == calls.keys() and LIMITS.keys() == TOOLS, "incomplete commands")
    help_ids = {"usermod": ("usermod.control", CONTROL)}
    for key, (tool, args) in calls.items():
        if args != ["-h"]:
            continue
        long_key = key[0], "long"
        require(tool not in help_ids and calls[long_key] == (tool, ["--help"]), "help plans")
        short = oracle[key]
        for row in (short, oracle[long_key]):
            require(row["exit"] == "0" and row["stderr_bytes"] == "0" and
                    row["stdout_bytes"] == short["stdout_bytes"] and
                    row["stdout_sha256"] == short["stdout_sha256"], "unexpected help " + tool)
        help_ids[tool] = key[0], (short["stdout_bytes"], short["stdout_sha256"])
    require(help_ids.keys() == TOOLS, "incomplete original help")
    with PARTS.open(encoding="ascii") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    require(len({(r["case_id"], r["probe"]) for r in rows}) == len(rows) == 14, "usage cases")
    return oracle, calls, help_ids, rows


def help_text(bindir, root, tool):
    empty = root / "empty"
    empty.mkdir(mode=0o700)
    body = None
    for path in (None, empty, root / "missing"):
        for flag in ("-h", "--help"):
            workspace = [] if path is None else ["--workspace", path]
            p = subprocess.run([bindir / tool, *workspace, flag], input=b"", cwd=root,
                               env={**os.environ, "LC_ALL": "C", "TZ": "UTC"},
                               capture_output=True, timeout=15)
            require(not p.returncode and not p.stderr and p.stdout, "bad help " + tool)
            require(list(root.iterdir()) == [empty] and not any(empty.iterdir()),
                    "help initialized the workspace " + tool)
            if body is None:
                body = p.stdout
            require(body == p.stdout, "inconsistent help " + tool)
    text = body.decode("ascii")
    common = ("-h, --help", "Private synthetic workspace only", "0700", "Profile standard, gshadow on")
    require(text.startswith("Usage: " + tool + " --workspace DIR ") and
            all(s in text for s in common + LIMITS[tool]), "missing help restriction " + tool)
    require(("--prefix /image" in text) == (tool in {"useradd", "usermod", "userdel", "chage"}),
            "incorrect prefix scope " + tool)
    return body


def run(bindir):
    oracle, calls, help_ids, rows = reference()
    for name in TOOLS | {"acct-init", "groupadd"}:
        path = bindir / name
        require(path.is_file() and not path.is_symlink(), "require preview " + name)
    usage = {}
    for tool in sorted(TOOLS):
        with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="help-") as tmp:
            usage[tool] = help_text(bindir, Path(tmp).resolve(), tool)
        require(fingerprint(usage[tool]) != help_ids[tool][1], "review new help match " + tool)
    report = []
    for row in rows:
        key = row["case_id"], row["probe"]
        source = oracle[key]
        tool, args = calls[key]
        original = row["stderr_bytes"], row["stderr_sha256"]
        require(row["exit"] == source["exit"] == "2" and source["stdout_bytes"] == "0" and
                original == (source["stderr_bytes"], source["stderr_sha256"]), "wrong error " + str(key))
        require(row["help_probe"] == "short" and
                (row["help_case_id"], (row["help_bytes"], row["help_sha256"])) == help_ids[tool],
                "wrong help " + str(key))
        # Only the fixed, reviewed arguments are used to reconstruct the reference prefix.
        value = args[1] if tool == "chage" else args[-1]
        prefix = row["prefix_template"].replace("{value}", value).replace("\\n", "\n").encode("ascii")
        require(fingerprint(prefix) == (row["ref_prefix_bytes"], row["ref_prefix_sha256"]) and
                len(prefix) + int(row["help_bytes"]) == int(original[0]), "bad prefix " + str(key))
        with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="usage-") as tmp:
            p, changed = exercise(bindir, Path(tmp).resolve(), tool, args, key)
        require(p.returncode == 2 and not p.stdout and not changed, "error effects " + str(key))
        require(p.stderr == prefix + usage[tool], "expected prefix and current help " + str(key))
        require(fingerprint(p.stderr) != original, "review new full match " + str(key))
        report.append((*key, *fingerprint(prefix), *fingerprint(usage[tool]), *fingerprint(p.stderr)))
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--tsv", action="store_true")
    options = parser.parse_args()
    results = run(options.bin.resolve())
    if options.tsv:
        writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
        writer.writerow(("case_id probe prefix_bytes prefix_sha256 help_bytes help_sha256 "
                         "stderr_bytes stderr_sha256").split())
        writer.writerows(results)
    else:
        print("8 private help pages, 48 invocations, 14 exact prefixes, 14 preview suffixes, 0 full matches")
