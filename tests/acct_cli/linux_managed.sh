#!/bin/bash
# Compare logical home changes and physical delivery separately. Only test
# newly created private trees. Do not emulate another OS owner or mount.
set -euo pipefail
export LC_ALL=C TZ=UTC
umask 077
[[ $(uname -s) == Linux && $UID == "$EUID" && $EUID != 0 && $# == 2 ]]
bin=$(cd "$1" && pwd -P)
scratch=$(cd "$2" && pwd -P)
[[ $bin == "$scratch/bin-1" && $scratch == */wardlib-linux.???????? ]]
inputs=$(cd "$(dirname "$0")/../acct" && pwd -P)/home_lifecycle.tsv
cd "$scratch"
[[ $(sha256sum "$inputs" | cut -d' ' -f1) == 052b0d1ca90e31ea8a6b27f7777e3227fcd24f6ecd759da2499ae89714680b43 ]]

invoke() {
    "$bin/$1" --workspace "$work" "${@:2}" </dev/null
}

prepare_managed() {
    work=$(mktemp -d "$scratch/managed.XXXXXXXX")
    invoke acct-init
    invoke groupadd -g 1000 base
    invoke groupadd -g 1002 aux
    mkdir "$work"/{home,default,etc} "$work/etc/skel"
    old="$work/home/outer"
    moved="$work/home/moved"
    src="$work/etc/skel"
    printf 'UID_MIN 1000\nUID_MAX 1010\nGID_MIN 1000\nGID_MAX 1010\n' > "$work/login.defs"
    printf 'CREATE_HOME no\nUSERGROUPS_ENAB no\nHOME_MODE 0750\n' >> "$work/login.defs"
    printf 'LOG_INIT=no\nCREATE_MAIL_SPOOL=no\nGROUP=1000\nSHELL=/bin/sh\n' > "$work/default/useradd"
    case $preset in
        tree|occupied|leaf)
            mkdir -m 0755 "$src/deep"
            printf 'sample\n' > "$src/file"
            printf 'child\n' > "$src/deep/.note"
            chmod 0644 "$src/file" "$src/deep/.note"
            ;;
        empty|missing) ;;
        *) return 1 ;;
    esac
    invoke useradd -m -N -g 1000 -u 1000 outer
    local initial
    initial=$(invoke acct-fsck --homes)
    [[ $initial =~ ^epoch=([1-9][0-9]*)" active=1 retired=0 unmatched=0"$ ]]
    start=${BASH_REMATCH[1]}
    case $preset in
        missing) mv "$old" "$work/held" ;;
        occupied)
            mkdir -m 0755 "$moved"
            printf 'kept\n' > "$moved/kept"
            chmod 0644 "$moved/kept"
            ;;
        leaf) printf 'kept\n' > "$moved"; chmod 0644 "$moved" ;;
    esac
    for file in passwd shadow group gshadow; do cp "$work/$file" "before-$file"; done
}

snapshot_tree() {
    (
        cd "$1"
        find . -printf '%P:%D:%i:%m:%y:%U:%G\n' | sort
        find . -type f -exec sha256sum {} + | sort
    )
}

verify_managed() {
    local active=1 retired=0 unmatched=0 epoch=$start tree="$old" home=/home/outer
    local view_rc=0 output=inventory-out retired_roots
    shopt -s nullglob
    retired_roots=("$work"/.acct.retired.*)
    shopt -u nullglob
    case $id in
        mv01|mv02) home=/home/moved; tree="$moved"; epoch=$((start + 1)) ;;
        mv03|rm03) tree="$work/held"; unmatched=1 ;;
        mv12) home=/home/moved; active=0; epoch=$((start + 1)) ;;
        rm01|rm02)
            active=0; retired=1; home=-; epoch=$((start + 1))
            tree=${retired_roots[0]}
            [[ $tree =~ /\.acct\.retired\.[0-9a-f]{16}$ ]]
            ;;
        rm06) home=-; active=0; epoch=$((start + 1)) ;;
    esac
    [[ ${#retired_roots[@]} == "$retired" && ! -e $work/home/missing ]]
    [[ ! -e $work/.acct.decision && ! -e $work/.acct.prepared && ! -e $work/.acct.home ]]
    cp "$work/.acct.state" snapshot-state
    invoke acct-fsck --homes > inventory-out 2> inventory-err || view_rc=$?
    if ((unmatched)); then
        [[ $view_rc == 2 && ! -s inventory-out ]]
        output=inventory-err
    else
        [[ $view_rc == 0 && ! -s inventory-err ]]
    fi
    printf 'epoch=%s active=%s retired=%s unmatched=%s\n' "$epoch" "$active" "$retired" "$unmatched" > expected-report
    cmp expected-report "$output"
    cmp snapshot-state "$work/.acct.state"
    for turn in 1 2; do [[ $(invoke acct-fsck) == "stable epoch=$epoch" ]]; done
    account=$(awk -F: '$1=="outer" && $3==1000 && $4==1000 {print $6}' "$work/passwd")
    account=${account:--}
    [[ $account == "$home" ]]
    for file in passwd shadow group gshadow; do
        cmp "$work/$file" "$work/$file-"
        if [[ $home == - && ( $file == passwd || $file == shadow ) ]]; then
            grep -v '^outer:' "before-$file" > expected-table
        elif [[ $home == /home/moved && $file == passwd ]]; then
            sed 's|:/home/outer:|:/home/moved:|' before-passwd > expected-table
        else
            cp "before-$file" expected-table
        fi
        cmp expected-table "$work/$file"
    done
    [[ $tree == "$old" || ( ! -e $old && ! -L $old ) ]]
    [[ -d $tree && ! -L $tree && $(stat -c '%a:%u' "$tree") == "750:$EUID" ]]
    snapshot_tree "$tree" > after-source
    cmp before-source after-source
    if [[ $preset == occupied || $preset == leaf ]]; then
        snapshot_tree "$work/home" > after-occupied
        cmp before-occupied after-occupied
    elif [[ $tree != "$moved" ]]; then
        [[ ! -e $moved && ! -L $moved ]]
    fi
}

replayed=0
skipped=0
while IFS=$'\t' read -r id preset command ref_rc ref_changes ref_home ref_old ref_new ref_out ref_err; do
    if [[ $id == sample ]]; then continue; fi
    if [[ $preset == other ]]; then
        [[ $id == mv04 || $id == rm04 ]]
        skipped=$((skipped+1))
        continue
    fi
    prepare_managed
    if [[ $preset == missing ]]; then
        snapshot_tree "$work/held" > before-source
    else
        snapshot_tree "$old" > before-source
    fi
    if [[ $preset == occupied || $preset == leaf ]]; then
        snapshot_tree "$work/home" > before-occupied
    fi
    case $id in
        mv01|mv02|mv10|mv12|rm01|rm02|rm06) expected=0 ;;
        mv03|mv05|mv06|rm03) expected=12 ;;
        mv07|mv08|mv11) expected=2 ;;
        mv09|rm05) expected=6 ;;
        *) exit 1 ;;
    esac
    # For mv11 the frozen outer operand is rejected by the parser. No
    # external path is prepared, opened or inspected.
    IFS=' ' read -r -a args <<< "$command"
    [[ ${args[0]} == usermod || ${args[0]} == userdel ]]
    if [[ $id == mv09 || $id == rm05 ]]; then
        cp "$work/.acct.state" before-missing
    fi
    rc=0
    invoke "${args[@]}" > out 2> err || rc=$?
    if [[ $rc != "$expected" ]]; then
        printf '%s unexpected exit %d, expected %d\n' "$id" "$rc" "$expected" >&2
        exit 1
    fi
    case $id in
        mv10)
            [[ $ref_out == 20 && $ref_err == 0 && ! -s err ]]
            printf 'usermod: no changes\n' | cmp - out
            ;;
        mv09|rm05)
            [[ $ref_out == 0 && $ref_err == 38 && ! -s out ]]
            printf "%s: user 'absent' does not exist\n" "${args[0]}" | cmp - err
            cmp before-missing "$work/.acct.state"
            ;;
        *)
            [[ ! -s out ]]
            if ((rc)); then [[ -s err ]]; else [[ ! -s err ]]; fi
            ;;
    esac
    verify_managed
    printf 'MCASE %s exit=%s/%s ref-home=%s home=%s stdout=%s/%s stderr=%s/%s\n' \
        "$id" "$ref_rc" "$rc" "$ref_home" "$account" "$ref_out" "$(wc -c < out)" "$ref_err" "$(wc -c < err)"
    replayed=$((replayed+1))
done < "$inputs"
[[ $replayed == 16 && $skipped == 2 ]]
echo "PASS managed 16 adapted reference cases, 2 different-owner cases excluded"
