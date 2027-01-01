"""Audit existing shadow 4.14.3 group stream metadata. Never execute an archived command."""
import argparse
import base64
import csv
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parents[1] / "acct"
HEADER = "sample exit stdout_bytes stdout_sha256 stderr_bytes stderr_sha256".split()
TABLE_SHA = "033b010ebb75db5d8d0d50d3225f3f367b8ba6659bed96dd6c0f03ac81e1126d"
EMPTY = sha256(b"").hexdigest()
ARCHIVES = {
    "case3": ("5c528b612d7f7699d7ad5f34998f9abaa4822a5814b03db2c8740cc9c75f680e",
              "262cfea525300a89b437b4e36b22e8ae8d782370f89b842a1df8a3d94b1c50d4"),
    "paths1": ("3ca27d51fa303037933e520fbbeec46504d4211ab0feaf32aa84a03ee1fe1d25",
               "bcced1aecbd3b124e8f94eac74fc846992aef7c7df2b12a4736dee6d6ef35b7a"),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def rows(name, count):
    with (HERE / name).open(encoding="ascii", newline="") as fh:
        data = list(csv.DictReader(fh, delimiter="\t", strict=True))
    result = {row["sample"]: row for row in data}
    require(len(result) == len(data) == count, "duplicate or missing samples in " + name)
    return result


def originals():
    # The guest transcript uses shell-quoted commas and an explicit empty operand.
    vectors = {}
    text = (HERE / "group_vectors.inc").read_text(encoding="ascii")
    for invocation in re.findall(r"^GROUP\(([^)]+)\)", text, re.M):
        parts = next(csv.reader([invocation.replace("\n", "")], skipinitialspace=True, strict=True))
        key, variant, code = parts[:3]
        command = " ".join(token.replace(",", r"\,") or "''" for token in parts[12:])
        require(key not in vectors, "duplicate group vector")
        vectors[key] = (variant.lower(), command, code)
    paths = rows("group_paths.tsv", 20)
    require(len(vectors) == 94 and not vectors.keys() & paths.keys(), "wrong vector inventory")
    paired = {k: ("pair", row["command"], row["exit"]) for k, row in paths.items()}
    return vectors, paired, paths


def archived(root, name, cases):
    """Read the two original local artifacts and cross-check each stream in memory."""
    raw = (root / "logs" / (name + ".log")).read_bytes()
    structured = (root / "results" / (name + ".json")).read_bytes()
    require((sha256(raw).hexdigest(), sha256(structured).hexdigest()) == ARCHIVES[name],
            "wrong historical input for " + name)
    records = json.loads(structured)
    lines = raw.decode("ascii").splitlines()
    require(lines[0] == "WARD-BEGIN" and lines[-2:] == ["WARD-RC=0", "WARD-END"]
            and "CONTEXT 0:0 C UTC /dev/hvc0" in lines, "guest not confirmed")
    result = {}
    for index, line in enumerate(lines):
        if not line.startswith("CASE "):
            continue
        _, key, variant, command = line.split(" ", 3)
        require(key in cases and key not in result, "wrong archive case")
        record = records[key]
        end = lines.index("DONE", index + 1)
        start = lines.index("EXIT " + str(record["rc"]), index + 1, end)
        require(start + 2 < end and (variant, command, str(record["rc"])) == cases[key]
                and (variant, command) == (record["variant"], record["command"]),
                "command, fixture or exit mismatch " + key)
        output = [key, str(record["rc"])]
        for offset, stream in enumerate(("out", "err"), 1):
            tag, encoded = lines[start + offset].split(" ", 1)
            value = base64.b64decode(encoded, validate=True)
            require(tag == stream and value == record[stream].encode("ascii"),
                    "stream mismatch " + key)
            output.extend((str(len(value)), sha256(value).hexdigest()))
        result[key] = output
    require(result.keys() == cases.keys() == records.keys(), "incomplete archive " + name)
    return [result[key] for key in cases]


def verify(raw, cases, paths):
    rows_in = list(csv.reader(raw.decode("ascii").splitlines(), delimiter="\t", strict=True))
    require(rows_in[0] == HEADER and [r[0] for r in rows_in[1:]] == list(cases), "wrong stream keys")
    errors = rows("group_errors.tsv", 29)
    helps = rows("group_help.tsv", 15)
    for key, code, out_size, out_sha, err_size, err_sha in rows_in[1:]:
        require(cases[key][2] == code, "wrong exit " + key)
        for size, digest in ((out_size, out_sha), (err_size, err_sha)):
            require(re.fullmatch(r"0|[1-9][0-9]*", size) and re.fullmatch(r"[0-9a-f]{64}", digest)
                    and (size == "0") == (digest == EMPTY), "invalid stream " + key)
        require((code != "0") == (key in errors) == (err_size != "0")
                and (out_size != "0") == (key in {"d06", "g04", "g06", "m26"}),
                "unexpected stream presence " + key)
        if key in paths:
            require(paths[key]["stderr_bytes"] == err_size, "path mismatch " + key)
        if key in errors:
            old = errors.pop(key)
            require([old[f] for f in ("exit", "stdout_bytes", "stderr_bytes", "stderr_sha256")]
                    == [code, out_size, err_size, err_sha], "diagnostic mismatch " + key)
        if key in {"g04", "m26"}:
            help_row = helps["t02" if key == "g04" else "t03"]
            require((out_size, out_sha) == (help_row["stdout_bytes"], help_row["stdout_sha256"]),
                    "groupmod help mismatch " + key)
    require(not errors and sha256(raw).hexdigest() == TABLE_SHA, "review changed stream evidence")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, help="local shadow-linux directory with logs/ and results/")
    parser.add_argument("--emit", action="store_true", help="emit only the verified TSV to stdout")
    args = parser.parse_args()
    if args.emit and not args.archive:
        parser.error("--emit requires --archive")
    vectors, paired, paths = originals()
    if args.archive:
        data = [HEADER, *archived(args.archive, "case3", vectors),
                *archived(args.archive, "paths1", paired)]
        expected = "".join("\t".join(row) + "\n" for row in data).encode("ascii")
        if args.emit:
            verify(expected, {**vectors, **paired}, paths)
            sys.stdout.buffer.write(expected)
            return
    raw = (HERE / "group_streams.tsv").read_bytes()
    verify(raw, {**vectors, **paired}, paths)
    if args.archive:
        require(raw == expected, "published streams differ from historical inputs")
    print("114 group streams: 94 vectors + 20 paths; 4 nonempty stdout and 29 nonempty stderr")


if __name__ == "__main__":
    main()
