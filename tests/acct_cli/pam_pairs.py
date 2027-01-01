"""Replay 13 Linux-PAM 1.5.3 argument lists against the isolated preview only."""
import argparse
import csv
from hashlib import sha256
import io
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
ORACLE = HERE / "oracle_faillock.sh"
OBSERVED = HERE.parent / "acct" / "pre05_pam.tsv"
EXPECTED = HERE / "pam_pairs.tsv"
SCRIPT_SHA = "bc1d2f193f30be68f11007015d9cf31eafbc418d862fcafa497b3d84631289f6"
TABLE_SHA = "6bb9d401c2dfdabf9676eafc7b135f826d87f0d9f2f720da91403ad3d3f1438d"
HEADER = ("case_id", "probe", "mapping", "ref_exit", "ref_stdout_bytes", "ref_stderr_bytes",
          "preview_exit", "preview_stdout_bytes", "preview_stdout_sha256",
          "preview_stderr_bytes", "preview_stderr_sha256", "state_changed",
          "stdout_equal", "stderr_equal")
ZERO = b"count=0 locked=0 remaining=0 permanent=0 restricted=0\n"
ALL = b"account=2 " + ZERO
USAGE = b"Invalid arguments or unsupported operation.\n"
UNKNOWN = b"User or group unavailable for this identity range.\n"
DIRECTORY = "/etc/ward/faillock"
CONFIG = "/etc/security/faillock.conf"


def check(value, message):
    if not value:
        raise ValueError(message)


def plans():
    # Read fixed records as data. Never execute the guest script or resolve
    # its virtual path arguments as host paths.
    script = ORACLE.read_bytes()
    data = OBSERVED.read_bytes()
    check(sha256(script).hexdigest() == SCRIPT_SHA, "guest recipe changed")
    check(sha256(data).hexdigest() == TABLE_SHA, "guest observations changed")
    rows = list(csv.DictReader(io.StringIO(data.decode("ascii")), delimiter="\t"))
    tokens = [shlex.split(line) for line in script.decode("ascii").splitlines()
              if line.startswith("observe ")]
    check(len(tokens) == len(rows) == 13, "expected 13 paired observations")
    for words, row in zip(tokens, rows):
        _, case, probe, tally, code, *args = words
        check((case, probe, code) == (row["case_id"], row["probe"], row["exit"]),
              "guest row ordering")
        # The guest is in /tmp/failtest. These are *argument strings* only.
        # The private selector parser must reject all five external spellings.
        args = [arg.replace("$PWD/", "/tmp/failtest/") for arg in args]
        mapping = ("selector" if case == "FL05" else
                   "no-record" if tally == "absent" else "zero-record")
        yield row, mapping, tally != "absent", args


def state(root):
    files = {}
    for p in root.rglob("*"):
        info = p.lstat()
        check(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode), "unexpected fixture type")
        files[p.relative_to(root)] = (info.st_ino, info.st_mode,
                                      p.read_bytes() if stat.S_ISREG(info.st_mode) else None)
    return files


def exercise(bindir, root, seed, args, expected, config=False, other=False):
    def run(tool, *argv):
        return subprocess.run([bindir / tool, "--workspace", root, *argv], input=b"",
                              capture_output=True, cwd=root, timeout=15,
                              env={**os.environ, "LC_ALL": "C", "TZ": "UTC"})

    def setup(tool, *argv):
        p = run(tool, *argv)
        check(p.returncode == 0 and not p.stderr, "failed synthetic setup " + tool)

    setup("acct-init")
    setup("groupadd", "-g", "1001", "probe")
    setup("useradd", "-N", "-M", "-g", "probe", "-u", "1001", "probe")
    if config:
        (root / "etc").mkdir(mode=0o700)
        (root / "etc/security").mkdir(mode=0o700)
        file = root / "etc/security/faillock.conf"
        file.write_text("dir=" + DIRECTORY + "\n", encoding="ascii")
        file.chmod(0o600)
    if seed:
        # An existing zero record in the private ledger corresponds to the
        # guest's empty tally file. Do not generate authentication events.
        setup("faillock", "--user", "probe", "--reset")
    if other:
        setup("useradd", "-N", "-M", "-g", "probe", "-u", "1002", "peer")
        setup("faillock", "--user", "peer", "--reset")
        peer = run("faillock", "--user", "peer")
        check((peer.returncode, peer.stdout, peer.stderr) == (0, ZERO, b""), "peer setup")
    before = state(root)
    p = run("faillock", *args)
    after = state(root)
    old = before.pop(Path(".acct.state"))
    new = after.pop(Path(".acct.state"))
    check(before == after, "changed tables, backups or configuration")
    changed = p.returncode == 0 and "--reset" in args
    check((new != old) == changed, "unexpected receipt or ledger mutation")
    check((p.returncode, p.stdout, p.stderr) == expected, "unexpected result or stream content")
    # Reopen after each operation. The synthetic target must remain unlocked,
    # and a query must not make an additional write.
    snapshot = state(root)
    view = run("faillock", "--user", "probe")
    if other:
        peer = run("faillock", "--user", "peer")
        check((peer.returncode, peer.stdout, peer.stderr) == (0, ZERO, b""), "peer status changed")
    check((view.returncode, view.stdout, view.stderr) == (0, ZERO, b"") and
          snapshot == state(root), "post-operation status or read changed state")
    return p, int(changed)


def outcome(row, seed, core):
    case = row["case_id"]
    if case == "FL05" or (core and case in ("FL03", "FL04")):
        return 2, b"", USAGE
    if row["probe"].endswith("-unknown"):
        return 6, b"", UNKNOWN
    if case == "FL01":
        return 0, ZERO, b""
    if case == "FL03" and seed:
        return 0, ALL, b""
    return 0, b"", b""


def paired(bindir, core):
    for row, mapping, seed, argv in plans():
        with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="pam-pair-") as tmp:
            try:
                p, changed = exercise(bindir, Path(tmp), seed, argv, outcome(row, seed, core))
            except ValueError as error:
                raise ValueError(row["probe"] + ": " + str(error)) from error
        streams = []
        same = []
        for key, raw in (("stdout", p.stdout), ("stderr", p.stderr)):
            length, digest = len(raw), sha256(raw).hexdigest()
            streams.extend((length, digest))
            same.append(int(str(length) == row[key + "_bytes"] and digest == row[key + "_sha256"]))
        yield (row["case_id"], row["probe"], mapping, row["exit"],
               row["stdout_bytes"], row["stderr_bytes"], p.returncode, *streams, changed, *same)


def placement(bindir, core):
    # Independent controls, never counted as additional upstream observations.
    directory = ["--dir", DIRECTORY]
    config = ["--conf", CONFIG]
    for args, seed, file in ((directory, True, False), (config, True, True),
                             (directory + config, True, True), (directory, False, False),
                             (config, False, False)):
        if core:
            expected = 2, b"", USAGE
        elif "--conf" in args and not file:
            expected = (1, b"", b"faillock.conf: unavailable or changed.\n"
                        b"Workspace or transaction check failed.\n")
        else:
            expected = 0, ALL if seed else b"", b""
        with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="pam-control-") as tmp:
            exercise(bindir, Path(tmp), seed, args, expected, file)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, required=True)
    flags = parser.add_mutually_exclusive_group()
    flags.add_argument("--core", action="store_true", help="check FL01/02 and reject FL03-05")
    flags.add_argument("--tsv", action="store_true", help="print standard comparison instead of checking it")
    args = parser.parse_args()
    bindir = args.bin.resolve()
    for name in ("acct-init", "groupadd", "useradd", "faillock"):
        exe = bindir / name
        check(exe.is_file() and not exe.is_symlink(), "expected private binary " + name)
    usage = subprocess.run([bindir / "faillock", "--help"], input=b"", capture_output=True, timeout=15)
    profile = b"Profile core," if args.core else b"Profile standard,"
    check(usage.returncode == 0 and b"Private synthetic workspace only." in usage.stdout and
          profile in usage.stdout, "expected the selected synthetic CLI profile")
    rows = list(paired(bindir, args.core))
    placement(bindir, args.core)
    with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="pam-peer-") as tmp:
        exercise(bindir, Path(tmp), True, ["--user", "probe", "--reset"], (0, b"", b""), other=True)
    if args.core:
        print("PASS core: 4 targeted cases, 9 unavailable extensions, 5 selector controls, 1 peer check")
        return
    output = io.StringIO()
    csv.writer(output, delimiter="\t", lineterminator="\n").writerows([HEADER, *rows])
    rendered = output.getvalue().encode("ascii")
    if args.tsv:
        sys.stdout.buffer.write(rendered)
        return
    check(rendered == EXPECTED.read_bytes(), "review PAM comparison changes")
    same_exit = sum(row[3] == str(row[6]) for row in rows)
    complete = sum(row[3] == str(row[6]) and row[-1] and row[-2] for row in rows)
    print(f"13 PAM comparisons: exit={same_exit} stdout={sum(row[-2] for row in rows)} "
          f"stderr={sum(row[-1] for row in rows)} complete={complete}; 5 selector controls, 1 peer check")


if __name__ == "__main__":
    main()
