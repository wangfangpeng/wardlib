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
DISPLAY = HERE / "oracle_pam_display.sh"
OBSERVED = HERE.parent / "acct" / "pre05_pam.tsv"
EXPECTED = HERE / "pam_pairs.tsv"
SCRIPT_SHA = "bc1d2f193f30be68f11007015d9cf31eafbc418d862fcafa497b3d84631289f6"
TABLE_SHA = "6bb9d401c2dfdabf9676eafc7b135f826d87f0d9f2f720da91403ad3d3f1438d"
RECIPE_SHA = "ffecbd87964faf8e38b8e05aa3105e53adf21e7167473f7a33ae21464cd8af08"
DISPLAY_SHA = "2431edffffa8901e3f4e93ee9d088854d10a18cddffa50932f16457dced6bb02"
HEADER = ("case_id", "probe", "mapping", "ref_exit", "ref_stdout_bytes", "ref_stderr_bytes",
          "preview_exit", "preview_stdout_bytes", "preview_stdout_sha256",
          "preview_stderr_bytes", "preview_stderr_sha256", "state_changed",
          "stdout_equal", "stderr_equal")
ZERO = b"count=0 locked=0 remaining=0 permanent=0 restricted=0\n"
ALL = b"account=2 " + ZERO
TABLE = b"probe:\nWhen                Type  Source                                           Valid\n"
USAGE = b"Invalid arguments or unsupported operation.\n"
UNKNOWN = b"faillock: Error no such user: absent\n"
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
    check(sha256(script + DISPLAY.read_bytes()).hexdigest() == RECIPE_SHA, "display recipe changed")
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


def verify_logs(first, second):
    # Optional read-only review of two independent console files. Keep the
    # additional basename probes out of the original PRE-05 denominator.
    check(not first.samefile(second), "expected distinct cold boot logs")
    data = first.read_bytes()
    check(data == second.read_bytes() and sha256(data).hexdigest() == DISPLAY_SHA,
          "unrecognized or incomplete cold boot logs")
    lines = data.decode("ascii").splitlines()
    check(lines[-3:] == ["PASS-PAM-DISPLAY", "WARD-RC=0", "WARD-END"], "incomplete display run")
    original = [line.split("\t", 1)[1] for line in lines if line.startswith("PAMROW\t")]
    check(original == OBSERVED.read_text(encoding="ascii").splitlines()[1:], "upstream drift")
    details = [line.split("\t")[1:] for line in lines if line.startswith("PAMDISPLAY\t")]
    labels = ("zero", "unknown", "reset-unknown", "selector", "attached-user", "attached-dir",
              "attached-conf", "missing-row", "no-rows", "reset-no-rows")
    check(tuple(row[0] for row in details) == labels, "display probe order")
    for label, code, size, out, length, err in details:
        if label.startswith("attached-"):
            check(code == "1" and size == "0" and int(length) > 0, "attached form " + label)
            continue
        stdout = TABLE if label in ("zero", "selector", "missing-row") else b""
        stderr = UNKNOWN if label in ("unknown", "reset-unknown") else b""
        check((int(code), int(size), out, int(length), err) ==
              (int(bool(stderr)), len(stdout), sha256(stdout).hexdigest(),
               len(stderr), sha256(stderr).hexdigest()), "display stream " + label)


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
        peer = run("faillock", "--user=peer")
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
    view = run("faillock", "--user=probe")
    # Query the separate-operand spelling independently. Only a real,
    # confirmed empty record may acquire a header. An empty domain-wide
    # clear does not create a row for an unrecorded account.
    detailed = run("faillock", "--user", "probe")
    header = seed or (changed and "--user" in args)
    check((detailed.returncode, detailed.stdout, detailed.stderr) ==
          (0, TABLE if header else ZERO, b""), "unexpected empty-record display")
    if other:
        peer = run("faillock", "--user=peer")
        check((peer.returncode, peer.stdout, peer.stderr) == (0, ZERO, b""), "peer status changed")
    check((view.returncode, view.stdout, view.stderr) == (0, ZERO, b"") and
          snapshot == state(root), "post-operation status or read changed state")
    return p, int(changed)


def outcome(row, seed, core):
    case = row["case_id"]
    if case == "FL05" or (core and case in ("FL03", "FL04")):
        return 2, b"", USAGE
    if row["probe"].endswith("-unknown"):
        return 1, b"", UNKNOWN
    if case == "FL01":
        return 0, TABLE, b""
    if case == "FL03" and seed:
        return 0, ALL, b""
    return 0, b"", b""


def paired(bindir, core):
    check(sha256(UNKNOWN).hexdigest() ==
          "6b1f87c4a4d7098a0412ab5a27bd27148e3ff7634f54916739c125d1ec1242cf",
          "independent basename invocation")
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
    parser.add_argument("--display-logs", type=Path, nargs=2, metavar=("FIRST", "SECOND"))
    flags = parser.add_mutually_exclusive_group()
    flags.add_argument("--core", action="store_true", help="check FL01/02 and reject FL03-05")
    flags.add_argument("--tsv", action="store_true", help="print standard comparison instead of checking it")
    args = parser.parse_args()
    if args.display_logs:
        verify_logs(*args.display_logs)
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
    # A valid empty ledger matches an existing directory with no tally
    # files. Keep these controls separate from both upstream ENOENT cases.
    if not args.core:
        for argv in ([], ["--reset"]):
            with tempfile.TemporaryDirectory(dir=Path.cwd(), prefix="pam-empty-") as tmp:
                exercise(bindir, Path(tmp), False, argv, (0, b"", b""))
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
          f"stderr={sum(row[-1] for row in rows)} complete={complete}; "
          "5 selector controls, 1 peer check, 2 empty-ledger controls")


if __name__ == "__main__":
    main()
