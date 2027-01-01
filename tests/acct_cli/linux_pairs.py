"""Emit an offline Linux guest replay or check it against both preview ledgers."""
import argparse
import csv
from hashlib import sha256
import json
from pathlib import Path
import shlex
import sys

import pam_pairs
import shadow_pairs
from shadow_pairs import HERE, require

# Only the isolated guest runs this fragment, after the build and standard
# tests in linux.sh. The two runs share binaries but no synthetic accounts.
GUEST = r"""#!/bin/bash
# No upstream binaries, NSS lookups or live account files in this guest.
set -euo pipefail
[[ -f /WARDLIB-VIRTUAL-MACHINE && $EUID = 1001 && $PWD = /tmp &&
   ! -e /etc/passwd && ! -e /etc/shadow && -f /work/id ]]
dirs=(/tmp/wardlib-linux.*/)
[[ ${#dirs[@]} = 1 ]]
bin=${dirs[0]}bin-1
[[ -x $bin/acct-init && -x $bin/pwck && -x $bin/faillock ]]
export LC_ALL=C TZ=UTC
umask 077
tool() { "$bin/$1" --workspace "$fixture" "${@:2}"; }
pair() (
    local id=$1 probe=$2 seed=$3 cmd=$4
    shift 4
    fixture=$(mktemp -d /tmp/pair.XXXXXXXX)
    cd "$fixture"
    tool acct-init
    local files=(passwd shadow group gshadow)
    if [[ $cmd == faillock ]]; then
        tool groupadd -g 1001 probe
        tool useradd -N -M -g probe -u 1001 probe
        if [[ $seed == 1 ]]; then tool faillock --user probe --reset; fi
        files+=(passwd- shadow- group- gshadow-)
        cp .acct.state "$token.state"
    else
        tool groupadd -g 1002 aux
        tool groupadd -g 1000 base
        tool groupadd -g 1001 team
        tool useradd -N -g base -u 2101 -s /bin/sh pine
        tool useradd -N -g base -G aux -u 2100 -s /bin/sh leaf
        if [[ $cmd == chage ]]; then
            tool chage -d 2022-01-08 -m 3 -M 45 -W 9 leaf
        fi
        mkdir default
        printf '%s\n' 'UID_MIN 1000' 'UID_MAX 4999' 'GID_MIN 1000' 'GID_MAX 4999' \
          'SYS_UID_MIN 995' 'SYS_UID_MAX 999' 'SYS_GID_MIN 995' 'SYS_GID_MAX 999' \
          'CREATE_HOME no' 'USERGROUPS_ENAB no' 'PASS_MIN_DAYS 3' 'PASS_MAX_DAYS 45' \
          'PASS_WARN_AGE 9' >login.defs
        printf '%s\n' 'GROUP=1000' 'GROUPS=' 'HOME=/home' 'INACTIVE=-1' 'EXPIRE=' \
          'SHELL=/bin/sh' 'SKEL=/etc/skel' 'CREATE_MAIL_SPOOL=no' 'LOG_INIT=no' >default/useradd
        files+=(default/useradd)
        if [[ $probe == invalid ]]; then
            case $cmd in
                pwck) printf 'malformed\n' >>passwd ;;
                grpck) printf 'malformed\n' >>group ;;
            esac
        fi
    fi
    local i=0 mask=0 code=0
    for f in "${files[@]}"; do
        cp "$f" "$token.t$i"
        i=$((i+1))
    done
    case $id/$probe in
        chage.00/interactive) printf '\n\n\n\n\n\n' ;;
        chpasswd.00/malformed) printf 'not-a-row\n' ;;
        *) : ;;
    esac >"$token.in"
    tool "$cmd" "$@" <"$token.in" >"$token.out" 2>"$token.err" || code=$?
    [[ $code -lt 124 ]]
    i=0
    for f in "${files[@]}"; do
        delta=0
        cmp "$f" "$token.t$i" >/dev/null || delta=$?
        [[ $delta -le 1 ]]
        mask=$(( mask | (delta << i) ))
        i=$((i+1))
    done
    if [[ $cmd == faillock ]]; then
        [[ $mask == 0 ]]
        cmp .acct.state "$token.state" >/dev/null || mask=$?
        [[ $mask -le 1 ]]
    fi
    printf 'PAIR\t%s\t%s\t%d\t%d' "$id" "$probe" "$code" "$mask"
    for f in "$token.out" "$token.err"; do
        digest=$(sha256sum "$f")
        printf '\t%d\t%s' "$(wc -c <"$f")" "${digest%% *}"
    done
    printf '\n'
)
token=$(mktemp -d /tmp/copy.XXXXXXXX)/copy
round() {
printf 'PAIR-BEGIN\t%s\t%s\n' "$(< /work/id)" "$(sha256sum /work/compare.guest | awk '{print $1}')"
"""


def cases(branches=False):
    raw = (HERE / "oracle_shadow.sh").read_bytes()
    require(sha256(raw).hexdigest() == "973fc6bb372e7f49408aece9d39def15794411b140de492f45314c10dc99ea62",
            "review changed shadow arguments")
    for key, (tool, args) in shadow_pairs.plans().items():
        yield key, ["0", tool, *args]
    for row, _, seed, args in pam_pairs.plans():
        yield (row["case_id"], row["probe"]), [str(int(seed)), "faillock", *args]

    if branches:
        from branch_pairs import inputs
        for key, tool, args, _ in inputs():
            yield key, ["0", tool, *args]


def emit(branches=False):
    calls = ["pair " + shlex.join([*key, *args]) for key, args in cases(branches)]
    require(len(calls) == len(set(calls)) == (146 if branches else 132), "wrong scope")
    return (GUEST + "\n".join(calls) + "\necho PAIR-END\n}\nround\nround\n").encode("ascii")


def expected(branches=False):
    table = {}
    for family, change, size in (("shadow", "preview_changed", 119), ("pam", "state_changed", 13)):
        with (HERE / (family + "_pairs.tsv")).open(encoding="ascii") as f:
            rows = list(csv.DictReader(f, delimiter="\t"))
        require(len(rows) == size, "wrong ledger length")
        for row in rows:
            key = row["case_id"], row["probe"]
            require(key not in table, "duplicate sample")
            table[key] = [row[k] for k in ("preview_exit", change, "preview_stdout_bytes",
                                          "preview_stdout_sha256", "preview_stderr_bytes",
                                          "preview_stderr_sha256")]
    if branches:
        from branch_pairs import inputs
        with (HERE / "branch_pairs.tsv").open(encoding="ascii") as f:
            rows = list(csv.DictReader(f, delimiter="\t"))
        require(len(rows) == 14, "wrong supplement length")
        for row, (key, _, _, ref) in zip(rows, inputs()):
            require(key == (row["case_id"], row["probe"]) and key not in table and
                    row["exit"] == ref["exit"] and row["changed"] == "0" and
                    row["stdout_equal"] == "1" and ref["stdout_bytes"] == "0", "bad supplement")
            table[key] = [row["exit"], "0", ref["stdout_bytes"], ref["stdout_sha256"],
                          row["preview_stderr_bytes"], row["preview_stderr_sha256"]]
    names = [key for key, _ in cases(branches)]
    require(set(names) == table.keys() and len(names) == (146 if branches else 132), "ledger/recipe mismatch")
    return ["\t".join(["PAIR", *key, *table[key]]) for key in names]


def verify(log, manifest, branches=False):
    files = json.loads(manifest.read_bytes())
    root = HERE.parents[1]
    require(len(files) == 186, "review changed Linux input scope")
    for name, digest in files.items():
        path = (root / name).resolve()
        require(path.is_relative_to(root) and sha256(path.read_bytes()).hexdigest() == digest,
                "guest input mismatch " + name)
    projection = sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
    start = "PAIR-BEGIN\t" + projection + "\t" + sha256(emit(branches)).hexdigest()
    lines = log.read_bytes().decode("utf-8", errors="replace").splitlines()
    markers = ["WARD-BEGIN", projection, "nonroot uid=1001", "WARD-ACCT-LINUX-PASS",
               "WARD-RC=0", "WARD-END"]
    require(all(lines.count(m) == 1 for m in markers), "incomplete guest run")
    require([x for x in lines if x.startswith(("WARD-", "nonroot uid="))] ==
            [markers[0], *markers[2:]], "guest boundary, identity or status")
    order = [lines.index(m) for m in markers]
    require(order == sorted(order), "bad guest marker order")
    signals = [i for i, s in enumerate(lines) if s.startswith("PAIR")]
    rows = [start, *expected(branches), "PAIR-END"]
    require(len(signals) == 2 * len(rows) and order[3] < signals[0] < signals[-1] < order[4],
            "missing, misplaced or duplicate pairs")
    for i, (pos, want) in enumerate(zip(signals, rows * 2)):
        require(lines[pos] == want, f"guest pair mismatch at row {i + 1} " + " ".join(want.split()[:3]))
    size = len(rows) - 2
    print(f"2 runs, {size} distinct Linux/HOST pairs, {size - 13} table masks and 13 state changes checked per run")
    print("projection", projection, "recipe", sha256(emit(branches)).hexdigest(), "log", sha256(log.read_bytes()).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--emit", action="store_true", help="print guest script without executing it")
    action.add_argument("--verify", type=Path, nargs=2, metavar=("LOG", "MANIFEST"))
    parser.add_argument("--branches", action="store_true", help="also check 14 additional rejections")
    args = parser.parse_args()
    if args.emit:
        expected(args.branches)
        sys.stdout.buffer.write(emit(args.branches))
    else:
        verify(*args.verify, branches=args.branches)
