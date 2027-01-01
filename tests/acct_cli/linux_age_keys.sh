#!/bin/bash
# Compare only the three expiry fields and stream sizes. The guest holds
# synthetic accounts. No account table or diagnostic leaves the guest.
set -euo pipefail
export LC_ALL=C TZ=UTC
umask 077
[[ $(uname -s) == Linux && $UID == "$EUID" && $EUID != 0 && $# == 2 ]]
bin=$(cd "$1" && pwd -P)
scratch=$(cd "$2" && pwd -P)
[[ $bin == "$scratch/bin-1" && $scratch == */wardlib-linux.???????? ]]
cases=$(cd "$(dirname "$0")" && pwd -P)/age_keys_4143.tsv
[[ $(sha256sum "$cases" | cut -d' ' -f1) == 45ff268015323b4ceb2e33f3304c59b44cbba19f4a6974e7d6cf80f4729c3a88 ]]
# Pin the seven upstream columns separately from the mutable preview results.
[[ $(cut -f1-7 "$cases" | sha256sum | cut -d' ' -f1) == dc59a405046e4907a76dedb735157050418ce5e1146141a3008ff1d380957b2b ]]
cd "$scratch"
invoke() {
    "$bin/$1" --workspace "$work" "${@:2}"
}
prepare() {
    work=$(mktemp -d "$scratch/age-keys.XXXXXXXX")
    invoke acct-init
    invoke groupadd -g 1100 base
    invoke groupadd -r -g 998 syspanel
    mkdir "$work/default"
    printf 'GROUP=1100\nHOME=/home\nSHELL=/bin/sh\nLOG_INIT=no\nCREATE_MAIL_SPOOL=no\n' > "$work/default/useradd"
    printf 'UID_MIN 1000\nUID_MAX 60000\nGID_MIN 1000\nGID_MAX 60000\n' > "$work/login.defs"
    printf 'SYS_UID_MIN 995\nSYS_UID_MAX 999\nSYS_GID_MIN 995\nSYS_GID_MAX 999\n' >> "$work/login.defs"
    printf 'PASS_MIN_DAYS 3\nPASS_MAX_DAYS 45\nPASS_WARN_AGE 9\nUSERGROUPS_ENAB no\n' >> "$work/login.defs"
    cp "$work/login.defs" before-login
    cp "$work/default/useradd" before-defaults
}
snapshot() {
    (cd "$work" && find . -type f -print | sort | while IFS= read -r path; do
        stat -c '%n %i %a' "$path"
        sha256sum "$path"
    done)
}
count=0
matches=0
while IFS=$'\t' read -r id preset args ref dates stdout stderr expect fields out err extra; do
    if [[ $id == sample ]]; then continue; fi
    count=$((count + 1))
    [[ $id == "$(printf 'a%02d' "$count")" && -z $extra ]]
    prepare
    options=()
    if [[ $args != - ]]; then read -r -a options <<< "$args"; fi
    case "$preset" in
        standard) command=(-M -N -g base -u 2000 "${options[@]}" sample) ;;
        system) command=(-M -N -g syspanel -u 997 -r "${options[@]}" sample) ;;
        defaults) command=(-D "${options[@]}") ;;
        *) exit 1 ;;
    esac
    snapshot > age-before
    rc=0
    invoke useradd "${command[@]}" > age-out 2> age-err || rc=$?
    actual=$(awk -F: '$1=="sample" {print $4"/"$5"/"$6}' "$work/shadow")
    actual=${actual:--}
    nout=$(wc -c < age-out)
    nerr=$(wc -c < age-err)
    [[ $rc == "$expect" && $actual == "$fields" && $nout == "$out" && $nerr == "$err" ]]
    cmp "$work/login.defs" before-login
    cmp "$work/default/useradd" before-defaults
    if [[ $rc == 0 ]]; then
        cmp "$work/shadow" "$work/shadow-"
        cmp "$work/passwd" "$work/passwd-"
    else
        snapshot > age-after
        cmp age-before age-after
        # Omit just the disputed key. The rest of each command is valid.
        case "$preset" in
            system) invoke useradd -M -N -g syspanel -u 997 -r control ;;
            defaults) invoke useradd -D > /dev/null ;;
        esac
    fi
    if [[ $ref == "$rc" && $dates == "$actual" && $stdout == "$nout" && $stderr == "$nerr" ]]; then
        matches=$((matches + 1))
    fi
    printf 'ACASE %s exit=%s/%s dates=%s:%s stdout=%s/%s stderr=%s/%s\n' \
        "$id" "$ref" "$rc" "$dates" "$actual" "$stdout" "$nout" "$stderr" "$nerr"
done < "$cases"
[[ $count == 30 && $matches == 22 ]]
echo "PASS age key replay $count cases, $matches four-part matches"
