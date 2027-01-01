#!/bin/bash
# Replay frozen 4.14.3 home cases under a single ordinary OS identity. The
# workspace has no authorization for -l. Use LOG_INIT=no in the fixture.
set -euo pipefail
export LC_ALL=C TZ=UTC
umask 077
[[ $(uname -s) == Linux && $UID == "$EUID" && $EUID != 0 && $# == 2 ]]
bin=$(cd "$1" && pwd -P)
scratch=$(cd "$2" && pwd -P)
[[ $bin == "$scratch/bin-1" && $scratch == */wardlib-linux.???????? ]]
inputs=$(cd "$(dirname "$0")/../acct" && pwd -P)/home_observations.tsv
cd "$scratch"
[[ $(sha256sum "$inputs" | cut -d' ' -f1) == f2512c57bdc2a487342cf785b0fe1a56dd5f6ef5dc83e1a74ab406b6f119c243 ]]

invoke() {
    "$bin/$1" --workspace "$work" "${@:2}" </dev/null
}

prepare_home() {
    work=$(mktemp -d "$scratch/home.XXXXXXXX")
    invoke acct-init
    invoke groupadd -g 1000 base
    mkdir "$work"/{home,default,etc} "$work"/etc/{skel,alt} "$work/etc/skel/sub"
    conf="$work/default/useradd"
    root="$work/home"
    src="$work/etc/skel"
    printf 'UID_MIN 1000\nUID_MAX 1010\nGID_MIN 1000\nGID_MAX 1010\n' > "$work/login.defs"
    printf 'CREATE_HOME %s\nUMASK %s\n' "$create" "$mask" >> "$work/login.defs"
    if [[ $mode != - ]]; then printf 'HOME_MODE %s\n' "$mode" >> "$work/login.defs"; fi
    printf 'HOME=/home\nSHELL=/bin/sh\nGROUP=1000\n' > "$conf"
    case $preset in
        configured) echo 'SKEL=/etc/absent' >> "$conf" ;;
        implicit) ;;
        *) echo 'SKEL=/etc/skel' >> "$conf" ;;
    esac
    printf 'CREATE_MAIL_SPOOL=no\nLOG_INIT=no\n' >> "$conf"
    printf '\000A\377B' > "$src/.note"
    printf 'nested\n' > "$src/sub/file"
    printf 'alternate\n' > "$work/etc/alt/item"
    chmod 0640 "$src/.note"
    chmod 0750 "$src/sub"
    chmod 0755 "$src/sub/file"
    chmod 0644 "$work/etc/alt/item"
    case $preset in
        empty|configured) ;;
        missing) echo 'SKEL=/etc/absent' >> "$conf" ;;
        implicit) mv "$src" "$work/etc/unused" ;;
        blank) mkdir "$work/etc/empty" ;;
        occupied|same|link)
            local name=sample
            if [[ $preset == link ]]; then name=prior; ln -s prior "$root/sample"; fi
            mkdir -m0711 "$root/$name"
            printf 'kept\n' > "$root/$name/kept"
            chmod 0644 "$root/$name/kept"
            ;;
        leaf) printf 'kept\n' > "$root/sample"; chmod 0644 "$root/sample" ;;
        absent_link) ln -s prior "$root/sample" ;;
        *) return 1 ;;
    esac
    for file in passwd shadow group gshadow; do cp "$work/$file" "before-$file"; done
    cp "$work/.acct.state" before-state
    cp "$conf" before-conf
    cp "$work/login.defs" before-defs
}

# Compare every name, file type, mode, file digest and symlink target.
# Never follow an existing link. Numeric OS ownership is checked separately.
check_home() {
    local nodes=$ref_nodes files=$ref_files
    case $id in h12|h13|h21|h22) nodes=- ;; esac
    : > expected-nodes
    : > expected-files
    if [[ $nodes != - ]]; then
        printf '%s\n' "$nodes" | tr ';' '\n' | awk -F: '{print $1 ":" $2 ":" $5}' | sort > expected-nodes
    fi
    if [[ $files != - ]]; then printf '%s\n' "$files" | tr ';' '\n' | sort > expected-files; fi
    (
        cd "$root"
        find . -mindepth 1 -printf '%P:%y:0%m\n' | sort
    ) > observed-nodes
    cmp expected-nodes observed-nodes
    (
        cd "$root"
        find . -type f -exec sha256sum {} + | awk '{print substr($2,3) "=" $1}' | sort
    ) > observed-files
    cmp expected-files observed-files
    [[ -z $(find "$root" ! -uid "$EUID" -print -quit) ]]
    if [[ $ref_target != - ]]; then [[ $(readlink "$root/sample") == "$ref_target" ]]; fi
    if [[ $shape == default || $shape == alternate ]]; then
        local tree="$work$ref_home"
        if [[ $shape == default ]]; then
            [[ ! "$tree/.note" -ef "$src/.note" && ! "$tree/sub/file" -ef "$src/sub/file" ]]
        else
            [[ ! "$tree/item" -ef "$work/etc/alt/item" ]]
        fi
    fi
}

number=0
same_exit=0
same_home=0
same_size=0
same_err=0
while IFS=$'\t' read -r id create mask mode preset line ref_rc ref_home shape ref_nodes ref_files \
                         ref_out ref_err err_digest note ref_target; do
    if [[ $id == sample ]]; then continue; fi
    number=$((number + 1))
    [[ $id == "$(printf 'h%02d' "$number")" ]]
    prepare_home
    [[ $line == './tools/useradd -l -N -g 1000 -u 1001 '* ]]
    IFS=' ' read -r -a args <<< "${line#./tools/useradd -l }"
    rc=0
    invoke useradd "${args[@]}" > out 2> err || rc=$?
    expected=$ref_rc
    case $id in
        h13) expected=1 ;; # AH-04 before home checks.
        h12|h14|h15|h21|h22|h24|h25|h26) expected=12 ;; # AH-01/02.
    esac
    if [[ $rc != "$expected" ]]; then
        printf '%s unexpected exit %d, expected %d\n' "$id" "$rc" "$expected" >&2
        exit 1
    fi
    [[ ! -s out && $ref_out == 0 && ! -e $work/.acct.home && ! -e $work/.acct.decision &&
       ! -e $work/.acct.prepared ]]
    cmp before-conf "$conf"
    cmp before-defs "$work/login.defs"
    account=absent
    if ((rc)); then
        [[ -s err ]]
        for file in passwd shadow group gshadow; do cmp "before-$file" "$work/$file"; done
        case $id in
            h12|h21|h22)
                printf 'useradd: template missing, account not committed.\n' | cmp - err ;;
            h14|h15|h24|h25|h26)
                printf 'useradd: target occupied, account not committed.\n' | cmp - err ;;
            h13)
                # AH-04 must win over any missing-template diagnosis.
                cmp before-state "$work/.acct.state"
                printf '%s\n' 'default/useradd: duplicate SKEL at line 7 (related line 4)' \
                    'Workspace or transaction check failed.' | cmp - err ;;
            h06|h07|h08|h09|h17)
                cmp before-state "$work/.acct.state"
                printf 'Invalid arguments or unsupported operation.\n' | cmp - err ;;
            *) exit 1 ;;
        esac
    else
        [[ ! -s err ]]
        account=$(awk -F: '$1=="sample" && $3==1001 && $4==1000 {print $6}' "$work/passwd")
        [[ $account == "$ref_home" ]]
    fi
    for file in passwd shadow group gshadow; do cmp "$work/$file" "$work/$file-"; done
    check_home
    nerr=$(wc -c < err)
    if [[ $rc == "$ref_rc" ]]; then same_exit=$((same_exit + 1)); fi
    if [[ $account == "$ref_home" ]]; then same_home=$((same_home + 1)); fi
    if [[ $nerr == "$ref_err" ]]; then
        same_size=$((same_size + 1))
        if [[ ( $nerr == 0 && $err_digest == - ) ||
              $(sha256sum err | cut -d' ' -f1) == "$err_digest" ]]; then
            same_err=$((same_err + 1))
        fi
    fi
    printf 'HCASE %s exit=%s/%s home=%s/%s stderr=%s/%s\n' \
        "$id" "$ref_rc" "$rc" "$ref_home" "$account" "$ref_err" "$nerr"
done < "$inputs"
[[ $number == 30 && $same_exit == 22 && $same_home == 21 && $same_size == 16 && $same_err == 16 ]]
echo "PASS home 30 adapted reference cases replayed"
echo "PASS home matches exit=$same_exit home=$same_home stderr_size=$same_size stderr=$same_err"

# Separate AH-05 check. The reference set has no case with a missing parent.
create=no mask=022 mode=- preset=empty
prepare_home
mv "$root" "$work/held"
rc=0
invoke useradd -N -g 1000 -u 1001 -m sample > out 2> err || rc=$?
[[ $rc == 12 && ! -s out && ! -e $root && ! -L $root && ! -e $work/.acct.home &&
   ! -e $work/.acct.decision && ! -e $work/.acct.prepared ]]
printf 'useradd: home parent missing, account not committed.\n' | cmp - err
cmp before-conf "$conf"
cmp before-defs "$work/login.defs"
for file in passwd shadow group gshadow; do
    cmp "before-$file" "$work/$file"
    cmp "$work/$file" "$work/$file-"
done
echo "PASS home separate AH-05 missing parent"
