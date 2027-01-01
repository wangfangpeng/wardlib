#!/bin/bash
# Candidate replay using frozen, non-root 4.14.3 observations.
# Called by linux.sh against its standard + gshadow private binaries.
set -euo pipefail
export LC_ALL=C TZ=UTC
umask 077
[[ $(uname -s) == Linux && $UID == "$EUID" && $EUID != 0 && $# == 2 ]]
bin=$(cd "$1" && pwd -P)
scratch=$(cd "$2" && pwd -P)
[[ $bin == "$scratch/bin-1" && $scratch == */wardlib-linux.???????? ]]
inputs=$(cd "$(dirname "$0")" && pwd -P)/defaults_4143.tsv
cd "$scratch"

invoke() {
    "$bin/$1" --workspace "$work" "${@:2}"
}
digest() {
    if [[ -e $1 ]]; then sha256sum "$1" | cut -d' ' -f1; else printf '%s\n' -; fi
}
[[ $(digest "$inputs") == 1085afec0000290ff035be978840d2d5071478ba84b3cdf7c4590c0f618eeab5 ]]

prepare_defaults() {
    work=$(mktemp -d "$scratch/defaults.XXXXXXXX")
    invoke acct-init
    invoke groupadd -g 1000 base
    invoke groupadd -g 1002 aux
    mkdir "$work/default"
    printf 'UID_MIN 1000\nUID_MAX 60000\nGID_MIN 1000\nGID_MAX 60000\n' > "$work/login.defs"
    settings="$work/default/useradd"
    case $1 in
        none) ;;
        standard)
            printf '# synthetic settings\nGROUP=1000\nGROUPS=\nHOME=/home\nINACTIVE=-1\nEXPIRE=\n' > "$settings"
            printf 'SHELL=/bin/sh\nSKEL=/etc/skel\nCREATE_MAIL_SPOOL=no\nLOG_INIT=no\n' >> "$settings"
            ;;
        unknown)
            printf '# synthetic settings\nHOME=/home\nKEEP_TOKEN=1\nSHELL=/bin/sh\n' > "$settings"
            printf 'CREATE_MAIL_SPOOL=no\nLOG_INIT=no\n' >> "$settings"
            ;;
        dupe)
            printf 'HOME=/home\nHOME=/legacy\nCREATE_MAIL_SPOOL=no\nLOG_INIT=no\n' > "$settings"
            ;;
        *) return 1 ;;
    esac
    for file in passwd shadow group gshadow login.defs .acct.state; do
        cp "$work/$file" "before-$file"
    done
}

case_number=0
while IFS=$'\t' read -r id preset extra ref_rc out_n err_n ref_out ref_err start ref_file ref_backup; do
    if [[ $id == sample ]]; then continue; fi
    case_number=$((case_number + 1))
    [[ $id == "$(printf 'u%02d' "$case_number")" ]]
    prepare_defaults "$preset"
    [[ $(digest "$settings") == "$start" ]]
    # The pinned file uses simple tokens and just one empty-value notation.
    # Do not evaluate it as shell input.
    args=()
    if [[ $extra != - ]]; then
        IFS=' ' read -r -a args <<< "$extra"
        if [[ ${args[1]-} == "''" ]]; then args[1]=''; fi
    fi
    rc=0
    invoke useradd -D "${args[@]}" > out 2> err || rc=$?
    expected=$ref_rc
    case $id in
        u13) expected=3 ;; # Invalid calendar date.
        u20) expected=1 ;; # Duplicate source key.
    esac
    if [[ $rc != "$expected" ]]; then
        printf '%s unexpected exit %d, expected %d\n' "$id" "$rc" "$expected" >&2
        exit 1
    fi
    for file in passwd shadow group gshadow; do
        cmp "before-$file" "$work/$file"
        cmp "$work/$file" "$work/$file-"
    done
    cmp before-login.defs "$work/login.defs"
    [[ ! -e $work/.acct.defaults && ! -e $work/.acct.defaults-old ]]
    [[ ! -e $work/.acct.decision && ! -e $work/.acct.prepared ]]
    if ((rc)) || [[ $extra == - ]]; then
        cmp before-.acct.state "$work/.acct.state"
        [[ $(digest "$settings") == "$start" ]]
    fi
    if [[ $extra == - ]]; then
        [[ -s out && ! -s err ]]
        grep -qx 'GROUP=1000' out
        grep -qx 'HOME=/home' out
        grep -qx 'USRSKEL=/usr/etc/skel' out
        case $id in
            u01) [[ $(wc -c < out) == 128 ]] ;;
            u02) [[ $(digest out) == "$ref_out" ]] ;;
        esac
    elif ((rc)); then
        [[ ! -s out && -s err ]]
    else
        [[ ! -s out && -f $settings && $(stat -c '%a:%u' "$settings") == "600:$EUID" ]]
        if [[ $id == u19 ]]; then grep -q 'unknown' err; else [[ ! -s err ]]; fi
        case $id in
            u03) grep -qx 'HOME=/srv/accounts' "$settings" ;;
            u04) grep -qx 'EXPIRE=2032-02-29' "$settings" ;;
            u05) grep -qx 'INACTIVE=7' "$settings" ;;
            u06) grep -qx 'GROUP=1002' "$settings" ;;
            u07) grep -qx 'SHELL=/bin/false' "$settings" ;;
            u08|u24)
                base=/srv/accounts
                if [[ $id == u24 ]]; then base=/opt/accounts; fi
                for pair in "HOME=$base" EXPIRE=2032-02-29 INACTIVE=7 GROUP=1002 SHELL=/bin/false; do
                    grep -qx "$pair" "$settings"
                done
                ;;
            u14) grep -qx 'HOME=/next' "$settings" ;;
            u15|u16|u18) grep -qx 'USRSKEL=/usr/etc/skel' "$settings" ;;
            u17) grep -qx 'SHELL=' "$settings" ;;
            u19)
                grep -qx 'KEEP_TOKEN=1' "$settings"
                grep -qx 'HOME=/other' "$settings"
                ;;
            u21) grep -qx 'SHELL=/bin/sh' "$settings" ;;
            *) exit 1 ;;
        esac
    fi
    if [[ $start != - && $(digest "$settings") != "$start" ]]; then
        [[ ! -L $settings- && $(stat -c '%a:%u:%h' "$settings-") == "600:$EUID:1" ]]
        [[ $(digest "$settings-") == "$start" ]]
    else
        [[ ! -e $settings- && ! -L $settings- ]]
    fi
    same_rc=0 same_out=0 same_err=0 same_file=0 same_backup=0
    if [[ $rc == "$ref_rc" ]]; then same_rc=1; fi
    if [[ $(digest out) == "$ref_out" && $(wc -c < out) == "$out_n" ]]; then same_out=1; fi
    if [[ $(digest err) == "$ref_err" && $(wc -c < err) == "$err_n" ]]; then same_err=1; fi
    case $id in
        u09|u10|u11|u12) [[ $same_err == 1 ]] ;;
    esac
    if [[ $(digest "$settings") == "$ref_file" ]]; then same_file=1; fi
    if [[ $(digest "$settings-") == "$ref_backup" ]]; then same_backup=1; fi
    case $id in
        u03|u04|u05|u06|u07|u08|u14|u15|u16|u17|u18|u24)
            [[ $same_file == 1 && $same_backup == 1 && $same_out == 1 && $same_err == 1 ]]
            ;;
    esac
    printf 'DCASE %s exit=%s stdout=%s stderr=%s match=%s%s%s%s%s\n' \
        "$id" "$rc" "$(wc -c < out)" "$(wc -c < err)" "$same_rc" "$same_out" "$same_err" "$same_file" "$same_backup"
done < "$inputs"
[[ $case_number == 24 ]]
echo "PASS defaults 24 reference cases replayed"

# Supplemental upstream observations use the same nine-key fixture as u02.
# Compare the complete display and the selected destination line only. Our
# five-key editor must preserve all unselected lines, including an empty one.
for preset in absent custom empty duplicate; do
    prepare_defaults standard
    ref=a43adcab531be336bad83e1a0456ff1510210c5cc88853bdf95ad0e4e4c25683
    case "$preset" in
        custom)
            printf 'USRSKEL=/usr/etc/alt\n' >> "$settings"
            ref=c9ffe4661ab818c30f0dbfaf49a4d4cc5a5c00cb900a004ef8ea5e7bd9d97535
            ;;
        empty) printf 'USRSKEL=\n' >> "$settings" ;;
        duplicate) printf 'USRSKEL=/usr/etc/first\nUSRSKEL=/usr/etc/second\n' >> "$settings" ;;
    esac
    cp "$settings" original
    rc=0
    invoke useradd -D > out 2> err || rc=$?
    cmp before-.acct.state "$work/.acct.state"
    cmp original "$settings"
    if [[ $preset == duplicate ]]; then
        [[ $rc == 1 && ! -s out && -s err ]]
        rc=0
        invoke useradd -D -s /bin/false > out 2> err || rc=$?
        [[ $rc == 1 && ! -s out && -s err && ! -e $settings- ]]
        cmp original "$settings"
        cmp before-.acct.state "$work/.acct.state"
        continue
    fi
    [[ $rc == 0 && ! -s err && $(digest out) == "$ref" ]]
    invoke useradd -D -s /bin/false > out 2> err
    [[ ! -s out && ! -s err ]]
    cmp original "$settings-"
    sed 's|^SHELL=/bin/sh$|SHELL=/bin/false|' original > amended
    if [[ $preset == absent ]]; then printf 'USRSKEL=/usr/etc/skel\n' >> amended; fi
    cmp amended "$settings"
    mkdir "$work/home" "$work/etc" "$work/etc/skel"
    if [[ $preset == absent ]]; then
        invoke useradd -m -k /etc/skel orchard
        [[ -d $work/home/orchard && ! -e $work/usr ]]
        continue
    fi
    # A displayed default for an empty assignment is not an explicit path.
    cp "$work/.acct.state" before-tree
    rc=0
    invoke useradd -m -k /etc/skel orchard > out 2> err || rc=$?
    [[ $rc == 2 && ! -s out && -s err && ! -e $work/home/orchard ]]
    cmp before-tree "$work/.acct.state"
    cmp before-passwd "$work/passwd"
    invoke useradd -M -g base orchard
    cmp amended "$settings"
    cmp original "$settings-"
done
echo "PASS USRSKEL display, restricted defaults edit and tree boundary"

# Separate candidate-only round trip. Retain a previous backup during an
# equal-value assignment, then replace it only when the main file changes.
prepare_defaults standard
printf 'USERGROUPS_ENAB no\nPASS_MIN_DAYS 3\nPASS_MAX_DAYS 45\nPASS_WARN_AGE 9\n' >> "$work/login.defs"
cp "$settings" original
invoke useradd -D -g aux -e 2032-02-29 -f 7 -b /srv/accounts -s /bin/false
cmp original "$settings-"
cp "$settings" edited
invoke useradd -D -g aux
cmp original "$settings-"
cmp edited "$settings"
invoke useradd subject
grep -q '^subject:x:[0-9]*:1002::/srv/accounts/subject:/bin/false$' "$work/passwd"
awk -F: '$1=="subject" && $4==3 && $5==45 && $6==9 && $7==7 {ok++} END{exit ok!=1}' "$work/shadow"
invoke chage -li subject | grep -q '2032-02-29'
invoke faillock --user subject --reset
invoke useradd -D -s /bin/sh
cmp edited "$settings-"
invoke acct-fsck
invoke useradd -N second
grep -q '^second:x:[0-9]*:1002::/srv/accounts/second:/bin/sh$' "$work/passwd"
grep -q '^subject:.*:/bin/false$' "$work/passwd"
echo "PASS defaults projection, backup rotation and failure-state coexistence"
