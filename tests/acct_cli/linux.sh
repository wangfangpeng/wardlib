#!/bin/bash
# Offline Linux guest only. No installation and no system account directory.
# Prepare the two files on the build host from this same source revision:
#   python3 -B tests/acct_cli/abi.py --render consumer > "$inputs/consumer.c"
#   python3 -B tests/acct_cli/abi.py --render symbols > "$inputs/symbols.txt"
# Inside the guest, as a non-root user, with a writable scratch directory:
#   bash /work/tests/acct_cli/linux.sh "$inputs" "$scratch"
# Keep the newly created directory for inspection until guest shutdown.
set -euo pipefail
export LC_ALL=C TZ=UTC
if [[ $(uname -s) != Linux || $EUID == 0 || $UID != "$EUID" || $# != 2 ]]; then
    echo "Requires a non-root Linux guest, a prepared input directory and a scratch directory" >&2
    exit 2
fi
source_root=$(cd "$(dirname "$0")/../.." && pwd -P)
inputs=$(cd "$1" && pwd -P)
parent=$(cd "$2" && pwd -P)
[[ -f "$inputs/consumer.c" && -f "$inputs/symbols.txt" ]]
umask 077
run_dir=$(mktemp -d "$parent/wardlib-linux.XXXXXXXX")
cd "$run_dir"
export TMPDIR="$run_dir"
printf 'Linux HOST preview %s\n' "$run_dir"
gcc --version | sed -n '1p'
if command -v getconf >/dev/null; then getconf GNU_LIBC_VERSION; fi
pkg-config --version
engine="$source_root/src/libacct"
checks="$source_root/tests/acct_cli"
tests="$source_root/tests/acct"
common="$source_root/src/common"
flags=(-std=c11 -fPIC -Wall -Wextra -Werror -Wconversion -Wstrict-prototypes
       -Wmissing-prototypes -Wvla -fstack-protector-strong -fvisibility=hidden
       -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -U_FORTIFY_SOURCE -O2 -D_FORTIFY_SOURCE=2
       -pthread -I"$source_root/include" -I"$engine" -I"$common" -I"$source_root/tests/harness")
stage="$run_dir/acct"
mkdir -p "$stage/include/ward" "$stage/lib/pkgconfig"
cp "$source_root/include/ward/acct.h" "$stage/include/ward/"
cp "$engine/preview.pc.in" "$stage/lib/pkgconfig/libacct.pc"
unset PKG_CONFIG_PATH PKG_CONFIG_SYSROOT_DIR
export PKG_CONFIG_LIBDIR="$stage/lib/pkgconfig"
[[ $(pkg-config --modversion libacct) == 0.1.0 ]]
read -r link_name <<< "$(pkg-config --libs-only-l libacct)"
read -r private <<< "$(pkg-config --static --libs-only-other libacct)"
[[ $link_name == -lacct && $private == -pthread ]]

# The engine also selects the delegation policy at compile time. Rebuild it
# per profile and keep the normal disk object out of the interruption tests.
sources=("$source_root/src/wardlib/utf8.c"
         "$engine"/{api,api_tree,api_managed,api_home,api_admin,sort,api_import,api_secret,api_failure,failure,api_store,api_codec}.c
         "$engine"/{api_config_io,api_settings,api_fail_settings,defaults,user_defaults}.c
         "$engine"/{api_policy,policy,records,verify,identity,inventory,image,api_groups,api_force,api_self}.c
         "$engine"/{api_delivery,api_delegate}.c
         "$common"/{memory,entropy,random}.c)
for gs in 0 1; do
    profile=(-DACCT_GSHADOW="$gs" -DACCT_CORE="$((1-gs))")
    mkdir "objects-$gs"
    (cd "objects-$gs" && gcc "${flags[@]}" "${profile[@]}" -I"$source_root/src/wardlib" -c "${sources[@]}")
    gcc "${flags[@]}" "${profile[@]}" -c "$engine/api_disk.c" -o "disk-$gs.o"
    objects=("objects-$gs"/*.o)
    archive="$run_dir/core.a"
    if [[ $gs == 1 ]]; then archive="$stage/lib/libacct.a"; fi
    ar rcs "$archive" "${objects[@]}" "disk-$gs.o"
done
gcc -shared -pthread -Wl,-z,defs -o "$stage/lib/libacct.so" "${objects[@]}" disk-1.o
nm -D -g --defined-only -P "$stage/lib/libacct.so" | awk '{print $1}' | sort > shared.txt
readelf -W --syms "$archive" |
    awk '($5=="GLOBAL"||$5=="WEAK") && ($6=="DEFAULT"||$6=="PROTECTED") && $7!="UND" {print $8}' |
    sort > static.txt
diff "$inputs/symbols.txt" shared.txt
diff "$inputs/symbols.txt" static.txt
printf 'Public exports %s for both library variants\n' "$(wc -l < shared.txt)"
for std in c99 c11; do
    consumer=(gcc "-std=$std" -Wall -Wextra -Werror -I"$stage/include" "$inputs/consumer.c")
    "${consumer[@]}" -o "client-$std-static" "$archive" -pthread
    "${consumer[@]}" -o "client-$std-shared" -L"$stage/lib" -lacct "-Wl,-rpath,$stage/lib"
    "./client-$std-static"
    "./client-$std-shared"
    echo "PASS $std static and shared"
done

gcc "${flags[@]}" "$tests"/{api,api_consumer,api_failure,api_policy}.c "$archive" -o api-check
gcc "${flags[@]}" -DACCT_DISK_TEST "$checks/restart.c" "$engine/api_disk.c" \
    "${objects[@]}" -o restart-check
gcc "${flags[@]}" -DACCT_DISK_TEST "$tests/api_fail_restart.c" "$engine/api_disk.c" \
    "${objects[@]}" -o fail-restart-check
gcc "${flags[@]}" -DACCT_DISK_TEST "$checks/home_tree.c" "$engine/api_disk.c" \
    "${objects[@]}" -o tree-check
gcc "${flags[@]}" -DACCT_DISK_TEST "$checks/configuration.c" "$engine/api_disk.c" \
    "${objects[@]}" -o config-check
gcc "${flags[@]}" -DACCT_DISK_TEST "$checks/managed.c" "$engine/api_disk.c" \
    "${objects[@]}" -o managed-check
gcc "${flags[@]}" -DACCT_DISK_TEST "$checks/all_failures.c" "$engine/api_disk.c" \
    "${objects[@]}" -o all-failures-check
gcc "${flags[@]}" -DACCT_DISK_TEST "$checks/split_restart.c" "$engine/api_disk.c" \
    "${objects[@]}" -o split-restart-check
gcc "${flags[@]}" "$checks/provider.c" "$engine/cli/password.c" "$archive" -o provider-check
gcc "${flags[@]}" "$checks/parallel.c" "$archive" -o parallel-check
gcc "${flags[@]}" "$checks/group_pages.c" "$archive" -o pages-check
gcc "${flags[@]}" "$checks/channel.c" "$engine"/{api_channel,executor}.c -o channel-check
./api-check
./restart-check
./fail-restart-check
./tree-check
./config-check
./managed-check
./all-failures-check
./split-restart-check
./pages-check
mkdir provider parallel
(cd provider && ../provider-check)
(cd parallel && ../parallel-check)
echo "PASS API, process restart, synthetic provider and parallel clients"
./channel-check
echo "PASS synthetic pipe"

# Always dispatch by explicit binary path, with a freshly initialized private
# fixture. Never export the test command names into PATH.
run_tool() {
    "$bin/$1" --workspace "$fixture" "${@:2}"
}

# Candidate files describe the same accounts. Reorder two original rows,
# then vary the primary group in both tables without changing identity.
# The report may contain aggregate counts only. No caller-selected paths.
joint_inventory() {
    local fixture path table report code expected
    local -a tables=(passwd group shadow)
    if [[ $gs == 1 ]]; then tables+=(gshadow); fi
    fixture=$(mktemp -d "$run_dir/inventory.XXXXXXXX")
    path="$fixture/candidate"
    run_tool acct-init
    run_tool groupadd -g 2177 cohort
    run_tool useradd -M -u 1250 -g cohort east
    run_tool useradd -M -u 1251 -g cohort west
    cp "$fixture/.acct.state" "$bin/inventory-state"
    report=$(run_tool acct-preflight)
    [[ $report == *'marked=3 recognized=0 unsupported=0 damaged=0 blocked=0'* ]]
    [[ $report == *'history_rows=3 history_entries=0 history_unsupported=0 history_unknown=0' ]]
    mkdir "$path"
    for table in "${tables[@]}"; do
        cp -p "$fixture/$table" "$path/$table"
        cp "$fixture/$table" "$bin/active-$table"
    done
    awk -F: 'NR==1{print} NR==2{one=$0} NR==3{print;print one}' "$fixture/passwd" > "$path/passwd"
    printf 'source=candidate %s\n' "$report" > expected-report
    run_tool acct-preflight --candidate > out 2> err
    [[ ! -s err ]]
    cmp out expected-report
    sed 's/:2177:/:2199:/' "$fixture/passwd" > "$path/passwd"
    printf 'candidate inventory unavailable\n' > expected-error
    code=0
    run_tool acct-preflight --candidate > out 2> err || code=$?
    [[ $code == 1 && ! -s out ]]
    cmp err expected-error
    sed 's/:2177:/:2199:/' "$fixture/group" > "$path/group"
    run_tool acct-preflight --candidate > out 2> err
    [[ ! -s err ]]
    cmp out expected-report
    sed 's/^east:!:/east::/' "$fixture/shadow" > "$path/shadow"
    cp "$path/shadow" "$bin/inventory-shadow"
    code=0
    run_tool acct-preflight --candidate > out 2> err || code=$?
    [[ $code == 1 && ! -s err ]]
    expected=${report/empty=0/empty=1}
    expected=${expected/marked=3/marked=2}
    expected=${expected/blocked=0/blocked=1}
    printf 'source=candidate %s\n' "$expected" > expected-report
    cmp out expected-report
    cmp "$path/shadow" "$bin/inventory-shadow"
    if [[ $gs == 1 ]]; then mkdir "$path/.extra"; else : > "$path/gshadow"; fi
    code=0
    run_tool acct-preflight --candidate > out 2> err || code=$?
    [[ $code == 1 && ! -s out ]]
    cmp err expected-error
    [[ $(run_tool acct-preflight) == "$report" ]]
    cmp "$fixture/.acct.state" "$bin/inventory-state"
    for table in "${tables[@]}"; do
        cmp "$fixture/$table" "$bin/active-$table"
        cmp "$fixture/$table-" "$bin/active-$table"
    done
    echo "PASS candidate inventory gshadow=$gs"
}

# Ordinary membership editing must resolve every input on the same
# snapshot before allocating an operation ID. Use a closed synthetic group.
unknown_member() {
    local fixture flag value code table
    fixture=$(mktemp -d "$run_dir/members.XXXXXXXX")
    run_tool acct-init
    run_tool groupadd -g 2020 base
    run_tool useradd -M -g base -u 2070 player
    run_tool useradd -M -g base -u 2071 host
    run_tool groupadd -g 2021 -U player club
    run_tool gpasswd -A host club > out 2> err
    [[ ! -s out && ! -s err ]]
    for table in passwd group shadow gshadow .acct.state; do
        cp "$fixture/$table" "$bin/member-$table"
    done
    for flag in -a -d -A -M; do
        case $flag in
            -a|-d) value=unknown ;;
            -A|-M) value=player,unknown ;;
        esac
        code=0
        run_tool gpasswd "$flag" "$value" club > out 2> err || code=$?
        [[ $code == 3 && ! -s out && -s err ]]
        if [[ $flag == -d ]]; then
            printf "gpasswd: user 'unknown' is not a member of 'club'\n" > expected-error
        else
            printf "gpasswd: user 'unknown' does not exist\n" > expected-error
        fi
        cmp err expected-error
        cmp "$bin/member-.acct.state" "$fixture/.acct.state"
        for table in passwd group shadow gshadow; do
            cmp "$bin/member-$table" "$fixture/$table"
            cmp "$bin/member-$table" "$fixture/$table-"
        done
    done
    # An explicit single-member operation reports only the committed edit.
    run_tool gpasswd -d player club > out 2> err
    printf 'Removing user player from group club\n' > expected-output
    cmp out expected-output
    [[ ! -s err ]]
    grep -qx 'club:x:2021:' "$fixture/group"
    grep -qx 'club:!:host:' "$fixture/gshadow"
    run_tool gpasswd -a player club > out 2> err
    printf 'Adding user player to group club\n' > expected-output
    cmp out expected-output
    [[ ! -s err ]]
    for table in group gshadow; do
        cmp "$bin/member-$table" "$fixture/$table"
        cmp "$bin/member-$table" "$fixture/$table-"
    done
    run_tool gpasswd -M '' club > out 2> err
    [[ ! -s out && ! -s err ]]
    run_tool gpasswd -A '' club > out 2> err
    [[ ! -s out && ! -s err ]]
    grep -qx 'club:x:2021:' "$fixture/group"
    grep -qx 'club:!::' "$fixture/gshadow"
    echo "PASS membership prechecks, no reservation on unknown names"
}

# Only the synthetic preview's two initialized status rows are listed.
# Selector strings are logical names interpreted inside this workspace.
failure_admin() {
    local fixture f e receipt baseline event id table user form n code
    local conf=/etc/security/faillock.conf dir=/etc/ward/faillock
    local -a args tables=(passwd shadow group)
    fixture=$(mktemp -d "$run_dir/ledger.XXXXXXXX")
    if [[ $gs == 1 ]]; then tables+=(gshadow); fi
    run_tool acct-init
    mkdir "$fixture"/{home,etc} "$fixture"/etc/{security,skel}
    f="$fixture/etc/security/faillock.conf"
    printf 'dir = %s\nlock_persist = yes\ndeny = 5\nfail_interval=900\nunlock_time=300\n' "$dir" > "$f"
    if [[ $gs == 1 ]]; then
        run_tool faillock --conf "$conf" > out
        [[ ! -s out ]]
        run_tool faillock --reset
        [[ -z $(run_tool acct-events) && $(run_tool acct-fsck) == 'stable epoch=1' ]]
    fi
    for user in first second; do
        run_tool useradd -m "$user"
        event=$(run_tool acct-events)
        run_tool acct-events --ack "${event%% *}"
    done
    for table in "${tables[@]}"; do cp "$fixture/$table" "before-$table"; done
    run_tool faillock --user second --reset
    run_tool faillock --user first --reset
    baseline=$(run_tool acct-fsck)
    e=${baseline#stable epoch=}
    [[ $e =~ ^[1-9][0-9]*$ && -z $(run_tool acct-events) ]]
    cp "$fixture/.acct.state" ledger-state
    if [[ $gs == 0 ]]; then
        for form in '' '--reset' "--dir $dir --user first" "--conf $conf --user second"; do
            IFS=' ' read -r -a args <<< "$form"
            code=0
            run_tool faillock "${args[@]}" > out 2> err || code=$?
            [[ $code == 2 && ! -s out && -s err ]]
        done
        cmp ledger-state "$fixture/.acct.state"
    else
        run_tool faillock --dir "$dir" --conf="$conf" > listed
        for n in 2 3; do
            echo "account=$n count=0 locked=0 remaining=0 permanent=0 restricted=0"
        done > expected-list
        cmp expected-list listed
        cmp ledger-state "$fixture/.acct.state"
        run_tool faillock --conf "$conf" --dir="$dir/" --reset
        event=$(run_tool acct-events)
        id=${event%% *}
        [[ $id =~ ^[0-9a-f]{32}$ && $event == "$id epoch=$((e + 1)) tables=64 changes=2" ]]
        receipt=$(run_tool acct-op --failure-all "$id")
        [[ $receipt == "NEW epoch=$((e + 1))" ]]
        code=0
        run_tool acct-op --failure "$id" > out 2> err || code=$?
        [[ $code == 1 && ! -s out && -s err ]]
        run_tool acct-events --ack "$id"
        [[ -z $(run_tool acct-events) && $(run_tool acct-op --failure-all "$id") == "$receipt" ]]
        [[ $(run_tool acct-fsck --homes) == "epoch=$((e + 1)) active=2 retired=0 unmatched=0" ]]
        run_tool faillock > listed
        cmp expected-list listed
    fi
    cp "$fixture/.acct.state" ledger-state
    run_tool acct-status first | grep -q ' failures=0 failure_lock=0$'
    for template in /etc/security /etc/SeCuRiTy; do
        code=0
        run_tool useradd -m -k "$template" reserved > out 2> err || code=$?
        [[ $code == 2 && ! -s out && -s err && ! -e $fixture/home/reserved ]]
    done
    cmp ledger-state "$fixture/.acct.state"
    printf 'deny=6\n' > "$f"
    code=0
    run_tool faillock --user second --reset > out 2> err || code=$?
    [[ $code == 1 && ! -s out && -s err ]]
    code=0
    run_tool acct-status second > out 2> err || code=$?
    [[ $code == 1 && ! -s out && -s err ]]
    cmp ledger-state "$fixture/.acct.state"
    for table in "${tables[@]}"; do
        cmp "before-$table" "$fixture/$table"
        cmp "before-$table" "$fixture/$table-"
    done
    echo "PASS synthetic ledger CLI core=$((1-gs)) gshadow=$gs"
}

# Reconstruct the expected physical table without using the implementation's
# serializer. The private table always contains just one logical group row.
page_check() {
    local chunks=$1 members=$2 piece
    {
        printf 'root:x:0:\nbase:x:1100:\n'
        while IFS= read -r piece; do printf 'panel:x:2200:%s\n' "$piece"; done <<< "$chunks"
    } > expected-group
    cmp expected-group "$fixture/group"
    cmp expected-group "$fixture/group-"
    if [[ $gs == 1 ]]; then
        printf 'root:!::\nbase:!::\npanel:!::%s\n' "$members" > expected-gshadow
        cmp expected-gshadow "$fixture/gshadow"
        cmp expected-gshadow "$fixture/gshadow-"
    else
        [[ ! -e $fixture/gshadow && ! -e $fixture/gshadow- ]]
    fi
}

group_pages() {
    local fixture login i user code before
    local all=alfa,bravo,charlie,delta,echo,foxtrot,golf,hotel
    fixture=$(mktemp -d "$run_dir/pages.XXXXXXXX")
    login="$fixture/login.defs"
    run_tool acct-init
    printf 'MAX_MEMBERS_PER_GROUP 2\n' > "$login"
    run_tool groupadd -g 1100 base
    for user in alfa bravo charlie delta echo foxtrot golf hotel; do
        run_tool useradd -M -N -g base "$user"
    done
    run_tool groupadd -g 2200 -U alfa,bravo,charlie,delta,echo panel
    page_check $'alfa,bravo\ncharlie,delta\necho' alfa,bravo,charlie,delta,echo
    # A change to the next writer's policy must not reinterpret committed
    # bytes or turn a metadata-only edit into a group write.
    printf 'MAX_MEMBERS_PER_GROUP 1\n' > "$login"
    run_tool chage -m 3 bravo
    run_tool acct-fsck > /dev/null
    page_check $'alfa,bravo\ncharlie,delta\necho' alfa,bravo,charlie,delta,echo
    run_tool groupmod -a -U bravo,foxtrot,foxtrot panel
    page_check $'alfa\nbravo\ncharlie\ndelta\necho\nfoxtrot' alfa,bravo,charlie,delta,echo,foxtrot
    if [[ $gs == 1 ]]; then run_tool grpck -r; fi
    code=0
    run_tool groupadd -g 2200 duplicate > out 2> err || code=$?
    [[ $code == 4 && ! -s out && -s err ]]
    # Two singleton groups, six panel rows and seven groups of eight.
    for i in 1 2 3 4 5 6 7; do
        run_tool groupadd -g "$((3000+i))" -U "$all" "bundle$i"
    done
    [[ $(wc -l < "$fixture/group") == 64 ]]
    if [[ $gs == 1 ]]; then [[ $(wc -l < "$fixture/gshadow") == 10 ]]; fi
    before=$(run_tool acct-fsck)
    cp "$fixture/group" pages-full
    if [[ $gs == 1 ]]; then cp "$fixture/gshadow" protected-full; fi
    code=0
    run_tool groupmod -a -U hotel panel > out 2> err || code=$?
    [[ $code == 1 && ! -s out && -s err && $(run_tool acct-fsck) == "$before" ]]
    cmp pages-full "$fixture/group"
    cmp pages-full "$fixture/group-"
    if [[ $gs == 1 ]]; then
        cmp protected-full "$fixture/gshadow"
        cmp protected-full "$fixture/gshadow-"
    fi
    # Reflow all groups, not only the edited one, on the next actual write.
    printf 'MAX_MEMBERS_PER_GROUP 0\n' > "$login"
    run_tool groupmod -a -U hotel panel
    [[ $(wc -l < "$fixture/group") == 10 ]]
    grep -qx 'panel:x:2200:alfa,bravo,charlie,delta,echo,foxtrot,hotel' "$fixture/group"
    for i in 1 2 3 4 5 6 7; do
        grep -qx "bundle$i:x:$((3000+i)):$all" "$fixture/group"
    done
    cmp "$fixture/group" "$fixture/group-"
    if [[ $gs == 1 ]]; then
        cmp "$fixture/gshadow" "$fixture/gshadow-"
        run_tool grpck -r
    fi
    run_tool acct-fsck > /dev/null
    echo "PASS group pages gshadow=$gs (64 rows, rejected 65th, reflowed to 10)"
}

for gs in 0 1; do
    profile=(-DACCT_GSHADOW="$gs" -DACCT_CORE="$((1-gs))")
    objects=("objects-$gs"/*.o)
    archive="$run_dir/core.a"
    if [[ $gs == 1 ]]; then archive="$stage/lib/libacct.a"; fi
    gcc "${flags[@]}" "${profile[@]}" "$checks/capacity.c" "$archive" -o capacity-check
    mkdir "capacity-$gs"
    (cd "capacity-$gs" && ../capacity-check)
    echo "PASS receipt capacity gshadow=$gs"
    gcc "${flags[@]}" "${profile[@]}" -DACCT_DISK_TEST "$checks/delivery.c" \
        "$engine/api_disk.c" "${objects[@]}" -o delivery-check
    mkdir "delivery-$gs"
    (cd "delivery-$gs" && ../delivery-check)
    echo "PASS synthetic notification receiver gshadow=$gs"
    # Only the private disk object in this target may emit test callbacks.
    nm "disk-$gs.o" "$archive" > "disk-symbols-$gs"
    if grep -Eq '[[:space:]](ac_io_(write|fsync|rename)|ac_disk_interrupt)$' "disk-symbols-$gs"; then
        exit 1
    fi
    gcc "${flags[@]}" "${profile[@]}" -DACCT_DISK_TEST -DACCT_DISK_IO_TEST \
        "$checks/io_faults.c" "$engine/api_disk.c" "${objects[@]}" -o io-faults-check
    mkdir "disk-faults-$gs"
    (cd "disk-faults-$gs" && ../io-faults-check)
    echo "PASS isolated disk failure checks core=$((1-gs))"
    bin="$run_dir/bin-$gs"
    mkdir "$bin"
    cli=("$engine"/cli/{main,admin,password,parse,age_adapter,settings,interactive,fail_admin,system_force,self_age,delegate}.c
         "$engine"/{age_display,command,api_path}.c)
    gcc "${flags[@]}" "${profile[@]}" -DACCT_PASSWORD=1 "$engine/cli/entry.c" \
        "${cli[@]}" "$archive" -o "$bin/cli"
    for probe in system_force self_age no_log; do
        gcc "${flags[@]}" "${profile[@]}" -DACCT_PASSWORD=1 "$checks/$probe.c" \
            "${cli[@]}" "$archive" -o "$probe-check"
        mkdir "$probe-$gs"
        (cd "$probe-$gs" && "../$probe-check")
        echo "PASS scoped $probe replay gshadow=$gs"
    done
    gcc "${flags[@]}" "${profile[@]}" -DACCT_PASSWORD=1 -DACCT_DISK_TEST \
        "$checks/delegate.c" "${cli[@]}" "$engine/api_disk.c" "${objects[@]}" -o delegate-check
    mkdir "delegate-$gs"
    (cd "delegate-$gs" && ../delegate-check)
    echo "PASS scoped membership checks gshadow=$gs"
    gcc "${flags[@]}" "${profile[@]}" "$engine/cli/maintain.c" \
        "$engine/api_path.c" "$archive" -o "$bin/maintain"
    gcc "${flags[@]}" "${profile[@]}" "$engine/cli/preflight.c" \
        "$engine/api_path.c" "$archive" -o "$bin/acct-preflight"
    gcc "${flags[@]}" "${profile[@]}" "$engine/cli/status.c" \
        "$engine/api_path.c" "$archive" -o "$bin/acct-status"
    tools=(groupadd groupmod groupdel useradd usermod userdel chage chpasswd faillock)
    if [[ $gs == 1 ]]; then tools+=(gpasswd pwck grpck); fi
    for name in "${tools[@]}"; do ln "$bin/cli" "$bin/$name"; done
    for name in acct-init acct-events acct-fsck acct-op; do ln "$bin/maintain" "$bin/$name"; done
    for probe in preflight_files candidate_recheck; do
        gcc "${flags[@]}" "${profile[@]}" "$checks/$probe.c" "$archive" -o "$probe-check"
        mkdir "$probe-$gs"
        (cd "$probe-$gs" && "../$probe-check")
        echo "PASS $probe gshadow=$gs"
    done
    if [[ $gs == 1 ]]; then unknown_member; fi
    joint_inventory
    failure_admin
    group_pages
    fixture=$(mktemp -d "$run_dir/fixture.XXXXXXXX")
    run_tool acct-init
    run_tool useradd -D | grep -q '^HOME=/home$'
    if [[ $gs == 1 ]]; then [[ -f $fixture/gshadow ]]; else [[ ! -e $fixture/gshadow ]]; fi
    run_tool groupadd -g 2000 team
    cp "$fixture/.acct.state" "$bin/before"
    run_tool chpasswd --crypt-method=SHA512 --sha-rounds=1000 </dev/null >out 2>err
    [[ ! -s out && ! -s err ]]
    code=0
    printf 'missing\n' | run_tool chpasswd >out 2>err || code=$?
    [[ $code == 1 && ! -s out ]]
    printf 'chpasswd: line 1: missing new password\nchpasswd: error detected, changes ignored\n' > expected-error
    cmp err expected-error
    code=0
    run_tool chage --mindays no leaf >out 2>err || code=$?
    [[ $code == 2 && ! -s out ]]
    printf "chage: invalid numeric argument 'no'\n" > expected-error
    run_tool chage -h >> expected-error
    cmp err expected-error
    if [[ $gs == 1 ]]; then
        code=0
        run_tool gpasswd team </dev/null >out 2>err || code=$?
        [[ $code == 1 && ! -s out ]]
        printf 'gpasswd: Not a tty\n' > expected-error
        cmp err expected-error
    fi
    run_tool groupadd -f team
    cmp "$bin/before" "$fixture/.acct.state"
    event=$(run_tool acct-events)
    id=${event%% *}
    [[ $id =~ ^[[:xdigit:]]{32}$ ]]
    [[ $(run_tool acct-op "$id") == "NEW epoch="* ]]
    run_tool acct-events --ack "$id"
    run_tool useradd -g team -u 1200 alpha
    run_tool useradd beta
    inventory=$(run_tool acct-preflight)
    [[ $inventory == *"history_rows=3 history_entries=0"* ]]
    summary=$(run_tool acct-status alpha)
    [[ $summary == *" class=regular state="* && $summary == *" failures=0 failure_lock=0" ]]
    run_tool groupadd -U alpha,beta work
    run_tool usermod -l gamma alpha
    run_tool groupmod -g 2500 -n staff team
    # A real rename moves only the affected row and name to the end.
    # The primary GID change must follow the same account across the move.
    awk -F: 'END {exit !(NR==3 && $1=="gamma" && $3==1200 && $4==2500)}' "$fixture/passwd"
    awk -F: 'END {exit !(NR==3 && $1=="gamma")}' "$fixture/shadow"
    awk -F: 'END {exit !($1=="staff" && $3==2500)}' "$fixture/group"
    grep -q '^work:x:[0-9]*:beta,gamma$' "$fixture/group"
    run_tool chage -d 2024-02-29 -E 2030-01-01 gamma
    run_tool chage -li gamma | grep -q '2024-02-29'
    # All six answers come from a pipe. Blank answers are a no-op, while
    # a partial record cannot commit even its first complete answer.
    cp "$fixture/.acct.state" "$bin/before"
    cp "$fixture/shadow" "$bin/dates"
    printf '\n\n\n\n\n\n' | run_tool chage gamma > "$bin/prompts"
    grep -Fq 'Last Password Change (YYYY-MM-DD) [2024-02-29]' "$bin/prompts"
    grep -Fq 'Account Expiration Date (YYYY-MM-DD) [2030-01-01]' "$bin/prompts"
    code=0
    printf '3\n40' | run_tool chage gamma > /dev/null 2> "$bin/rejected" || code=$?
    [[ $code == 1 && -s $bin/rejected ]]
    cmp "$bin/dates" "$fixture/shadow"
    cmp "$bin/before" "$fixture/.acct.state"
    printf '3\n42\n2024-02-29\n7\n4\n2032-02-29\n' | run_tool chage gamma > /dev/null
    awk -F: '$1=="gamma" && $3==19782 && $4==3 && $5==42 && $6==7 && $7==4 {ok++} END{exit ok!=1}' "$fixture/shadow"
    run_tool chage -li gamma | grep -q '2032-02-29'
    run_tool faillock --user gamma | grep -q '^count=0 locked=0'
    run_tool faillock --user gamma --reset
    if [[ $gs == 1 ]]; then
        awk -F: 'END {exit !($1=="staff")}' "$fixture/gshadow"
        grep -q '^work:.*:beta,gamma$' "$fixture/gshadow"
        run_tool pwck -r
        run_tool grpck -r
        # Explicit read-only operands are fixed fixture names. Check that
        # neither a valid pair nor a cross-table error changes the source.
        mkdir "$fixture/candidate"
        cp "$fixture/.acct.state" "$bin/before"
        printf 'yes\n' | run_tool pwck
        printf 'yes\n' | run_tool grpck -S
        code=0
        run_tool pwck -r candidate/passwd candidate/shadow > out 2> err || code=$?
        [[ $code == 1 && ! -s out ]]
        printf 'Candidate check unavailable.\n' > expected-error
        cmp expected-error err
        for file in passwd shadow group gshadow; do
            cp -p "$fixture/$file" "$fixture/candidate/$file"
        done
        run_tool pwck -r -q candidate/passwd candidate/shadow
        run_tool grpck -S -r candidate/group candidate/gshadow
        sed 's/:2500:/:4444:/' "$fixture/passwd" > "$fixture/candidate/passwd"
        cp "$fixture/candidate/passwd" "$bin/projection"
        code=0
        run_tool pwck -r candidate/passwd candidate/shadow > out 2> err || code=$?
        [[ $code == 2 && ! -s out ]]
        printf 'Candidate table passwd, line 3, field 4. Unresolved reference.\n' > expected-error
        cmp expected-error err
        cmp "$bin/projection" "$fixture/candidate/passwd"
        sed 's/:2500:/:4444:/' "$fixture/group" > "$fixture/candidate/group"
        code=0
        run_tool grpck -S -r candidate/group candidate/gshadow > out 2> err || code=$?
        [[ $code == 2 && ! -s out ]]
        printf 'Candidate reference to workspace table passwd, line 3, field 4. Unresolved reference.\n' > expected-error
        cmp expected-error err
        : > "$fixture/candidate/gshadow"
        code=0
        run_tool grpck -S -r candidate/group candidate/gshadow > out 2> err || code=$?
        [[ $code == 2 && ! -s out && ! -s $fixture/candidate/gshadow ]]
        printf 'Candidate table gshadow, line unknown, field unknown. Empty input.\n' > expected-error
        cmp expected-error err
        cmp "$bin/before" "$fixture/.acct.state"
        for file in passwd shadow group gshadow; do cmp "$fixture/$file" "$fixture/$file-"; done
        run_tool pwck -s
        run_tool grpck -s
        run_tool gpasswd -d beta work > out 2> err
        printf 'Removing user beta from group work\n' > expected-output
        cmp out expected-output
        [[ ! -s err ]]
        run_tool gpasswd -r work
        run_tool gpasswd -R work
    fi
    run_tool userdel gamma
    run_tool groupdel staff
    run_tool groupdel work
    run_tool useradd -r worker
    system_status=$(run_tool acct-status worker)
    [[ $system_status == *" class=system state="* ]]
    mkdir "$fixture/home" "$fixture/etc" "$fixture/etc/skel"
    # A hard-linked file is not an admissible template, even when empty.
    : > "$bin/retained"
    ln "$bin/retained" "$fixture/etc/skel/link"
    code=0
    run_tool useradd -m guesthome 2>"$bin/rejected" || code=$?
    [[ $code == 12 && ! -e $fixture/home/guesthome && ! -e $fixture/.acct.home ]]
    if grep -q '^guesthome:' "$fixture/passwd"; then exit 1; fi
    mv "$fixture/etc/skel/link" "$bin/link"
    run_tool useradd -m -k /etc/skel guesthome
    [[ -d $fixture/home/guesthome && ! -L $fixture/home/guesthome && ! -e $fixture/.acct.home ]]
    [[ $(stat -c '%a:%u' "$fixture/home/guesthome") == "700:$EUID" ]]
    [[ -z $(ls -A "$fixture/home/guesthome") ]]
    grep -q '^guesthome:.*:/home/guesthome:' "$fixture/passwd"
    # Repeat the original h02 child modes and contents. The root/owner
    # deliberately remain private, with no handoff to an operating-system ID.
    source_dir="$fixture/etc/skel"
    copied="$fixture/home/treehome"
    mkdir "$source_dir/sub"
    printf '\000A\377B' > "$source_dir/.note"
    printf 'nested\n' > "$source_dir/sub/file"
    chmod 0640 "$source_dir/.note"
    chmod 0750 "$source_dir/sub"
    chmod 0755 "$source_dir/sub/file"
    run_tool useradd -m treehome
    [[ $(stat -c '%a:%u' "$copied") == "700:$EUID" ]]
    for child in .note sub sub/file; do
        [[ ! -L $copied/$child && ! "$source_dir/$child" -ef "$copied/$child" ]]
        [[ $(stat -c '%a:%u' "$source_dir/$child") == "$(stat -c '%a:%u' "$copied/$child")" ]]
        if [[ -f $source_dir/$child ]]; then cmp "$source_dir/$child" "$copied/$child"; fi
    done
    run_tool acct-fsck
    # Two independent domains. Keep the same name in both to distinguish
    # the selected age record from a coincidental successful edit.
    outer="$fixture"
    outer_files=(passwd shadow group .acct.state)
    if [[ $gs == 1 ]]; then outer_files+=(gshadow); fi
    for file in "${outer_files[@]}"; do cp "$outer/$file" "outer-$file"; done
    code=0
    run_tool chage -P /image -m 3 beta 2> "$bin/rejected" || code=$?
    [[ $code == 15 && ! -e $outer/image ]]
    mkdir "$outer/image" "$outer/image/etc"
    fixture="$outer/image/etc"
    run_tool acct-init
    run_tool useradd beta
    fixture="$outer"
    run_tool groupadd -P /image -g 3000 innergroup
    run_tool groupmod --prefix /image -n renamed innergroup
    run_tool groupdel -P /image renamed
    run_tool useradd -P /image -M inside
    run_tool usermod --prefix /image -c updated inside
    grep -q '^inside:.*:updated:' "$outer/image/etc/passwd"
    run_tool userdel -P /image inside
    if grep -q '^inside:' "$outer/image/etc/passwd"; then exit 1; fi
    run_tool chage -P /image -m 3 beta
    awk -F: '$1=="beta" && $4==3 {ok++} END{exit ok!=1}' "$outer/image/etc/shadow"
    code=0
    run_tool useradd -P /image -m blocked 2> "$bin/rejected" || code=$?
    [[ $code == 2 && ! -e $outer/image/etc/home ]]
    if grep -q '^blocked:' "$outer/image/etc/passwd"; then exit 1; fi
    for file in "${outer_files[@]}"; do cmp "$outer/$file" "outer-$file"; done
    echo "PASS synthetic CLI core=$((1-gs)) gshadow=$gs"
done

# Replay group commands in the standard profile. The first 15 cases also
# have a separate comparison of primary GIDs and table contents.
# Use a new standard-profile workspace per command. Do not consult system
# groups, print account rows, or assume the reference tools are installed.
bin="$run_dir/bin-1"
check_projection() {
    local gid=1000 name=aux number=1002 members=alice extra=
    case $1 in
        unchanged) ;;
        new1003|new1007) extra=${1#new} ;;
        append) members=alice,bob ;;
        rename) members=alice,bob; name=extra; number=1004 ;;
        primary) gid=1004 ;;
        empty-team) name=team; members= ;;
        mainteam) gid=1004 ;;
        *) return 1 ;;
    esac
    if [[ $1 == mainteam ]]; then
        # q12 renames the first ordinary group. Both rows follow aux.
        printf 'root:x:0:\naux:x:1002:alice\nmainteam:x:1004:\n' > expected-group
        printf 'root:!::\naux:!:dan:alice\nmainteam:!::\n' > expected-gshadow
    else
        {
            printf 'root:x:0:\nbase:x:%s:\n%s:x:%s:%s\n' "$gid" "$name" "$number" "$members"
            if [[ -n $extra ]]; then printf 'extra:x:%s:\n' "$extra"; fi
        } > expected-group
        {
            printf 'root:!::\nbase:!::\n%s:!:dan:%s\n' "$name" "$members"
            if [[ -n $extra ]]; then printf 'extra:!::\n'; fi
        } > expected-gshadow
    fi
    cmp expected-group "$fixture/group"
    cmp expected-gshadow "$fixture/gshadow"
    awk -F: 'NR>1{print $1,$4}' "$fixture/passwd" > actual-gids
    printf 'alice %s\nbob %s\ncara %s\ndan %s\n' "$gid" "$gid" "$gid" "$gid" > expected-gids
    cmp expected-gids actual-gids
    for table in passwd shadow group gshadow; do
        cmp "$fixture/$table" "$fixture/$table-"
    done
}

# Compare case IDs and stderr hashes against the checked-in 4.14.3
# observations. Usage, the protected primary user and forced deletion are
# deliberate differences. The eight prefix/chroot rows use other fixtures.
group_diagnostic() {
    local id=$1 rc=$2 original bytes digest actual match=0
    awk -F '\t' -v id="$id" '$1==id {print $2,$4,$5}' "$tests/group_errors.tsv" > group-reference
    read -r original bytes digest < group-reference
    [[ $digest =~ ^[[:xdigit:]]{64}$ ]]
    actual=$(sha256sum err | cut -d' ' -f1)
    if [[ $digest == "$actual" ]]; then
        [[ $(wc -c < err) == "$bytes" ]]
        match=1
    fi
    if [[ $id == d08 ]]; then [[ $original == 6 && $rc == 2 ]]; else [[ $rc == "$original" ]]; fi
    case "$id" in
        d03|d08|f13|m04|m05|m21|m22|m29|m39)
            [[ $match == 0 ]]
            if grep -q 'alice' err; then return 1; fi ;;
        *) [[ $match == 1 ]] ;;
    esac
    printf 'GERR %s exit=%s/%s bytes=%s/%s match=%s\n' \
        "$id" "$original" "$rc" "$bytes" "$(wc -c < err)" "$match"
    printf '%s\n' "$id" >> observed-errors
}

group_case() {
    local id=$1 expected=$2 shape=$3 rc=0 uid=1000
    shift 3
    fixture=$(mktemp -d "$run_dir/group.XXXXXXXX")
    run_tool acct-init
    run_tool groupadd -g 1000 base
    run_tool groupadd -g 1002 aux
    for who in alice bob cara dan; do
        uid=$((uid+1))
        run_tool useradd -u "$uid" -g base "$who"
    done
    run_tool groupmod -U alice aux
    run_tool gpasswd -A dan aux
    check_projection unchanged
    if [[ $id == f20 ]]; then
        printf 'GID_MIN 1002\nGID_MAX 1002\n' > "$fixture/login.defs"
    fi
    cp "$fixture/.acct.state" before
    run_tool "$@" > out 2> err || rc=$?
    [[ $rc == "$expected" && ! -s out && ! -e $fixture/.pwd.lock ]]
    if ((rc)); then [[ -s err ]]; else [[ ! -s err ]]; fi
    case "$id" in
        d02|d03|d08|f06|f07|f13|f17|f20|f29|m04|m05|m08|m13|m19|m21|m22|m29|m34|m35|m36|m39)
            group_diagnostic "$id" "$rc" ;;
    esac
    check_projection "$shape"
    if [[ $shape == unchanged ]]; then
        cmp before "$fixture/.acct.state"
    else
        local different=0
        cmp -s before "$fixture/.acct.state" || different=$?
        [[ $different == 1 ]]
    fi
    printf 'PASS %s exit=%s stderr-bytes=%s projection=%s\n' "$id" "$rc" "$(wc -c < err)" "$shape"
}

# Candidate expectations. Compare the original observations and deliberate
# divergences in docs/development/reviews/acct-workspace-linux.md.
group_case f01 0 unchanged groupadd -f aux
group_case f03 0 new1003   groupadd -f -g 1002 extra
group_case f04 0 new1007   groupadd --force -g 1007 extra
group_case f05 0 unchanged groupadd -f -g 1004 aux
group_case f06 4 unchanged groupadd -g 1002 extra
group_case f07 9 unchanged groupadd aux
group_case f17 10 unchanged groupadd -f -U unknown extra
group_case m01 0 append    groupmod -a -U bob aux
group_case m14 0 rename    groupmod -g 1004 -a -U bob -n extra aux
group_case g02 0 primary   groupmod -g 1004 base
group_case d03 8 unchanged groupdel base
group_case d04 2 unchanged groupdel -f base
group_case k01 2 unchanged groupmod -g 1000 -g 1004 base
group_case k17 2 unchanged groupadd -g 1004 -g 1007 extra
group_case k18 2 unchanged groupadd -g 1004 --gid=1004 extra
# Four of these 21 negative cases (d03, f06, f07, f17) already ran above.
group_case d02 6 unchanged groupdel missing
group_case d08 2 unchanged groupdel -f missing
group_case f13 2 unchanged groupadd -N -U bob extra
group_case f20 4 unchanged groupadd -f -g 1002 extra
group_case f29 10 unchanged groupadd -f -g 1000 -U unknown extra
group_case m04 2 unchanged groupmod -a 42 -U bob aux
group_case m05 2 unchanged groupmod --append=42 -U bob aux
group_case m08 10 unchanged groupmod -a -U bob,unknown aux
group_case m13 6 unchanged groupmod -a -U bob missing
group_case m19 6 unchanged groupmod -a -U bob 42
group_case m21 2 unchanged groupmod -a42 -U bob aux
group_case m22 2 unchanged groupmod --append 42 --users=bob aux
group_case m29 2 unchanged groupmod -N -U bob aux
group_case m34 9 unchanged groupmod -a -U bob -n base aux
group_case m35 4 unchanged groupmod -a --users=bob -g 1000 aux
group_case m36 10 unchanged groupmod -Ua -a aux
group_case m39 2 unchanged groupmod -a -U bob -N aux
[[ $(wc -l < observed-errors) == 21 && $(sort -u observed-errors | wc -l) == 21 ]]

# No-list append, empty append, comma-only append and explicit replacement.
# Reuse one fresh fixture per row. Preserve a true zero-length argument.
count=0
while IFS=$'\t' read -r id command original remainder; do
    if [[ $id == sample ]]; then continue; fi
    [[ $original == 0 && $command == './tools/groupmod '* ]]
    read -r -a options <<< "${command#./tools/groupmod }"
    for i in "${!options[@]}"; do
        if [[ ${options[i]} == '<empty>' ]]; then options[i]=''; fi
    done
    case "$id" in
        q04) code=0; shape=primary ;;
        q08) code=0; shape=empty-team ;;
        q12) code=0; shape=mainteam ;;
        q01|q02|q03|q05|q06|q07|q09|q10|q11) code=2; shape=unchanged ;;
        *) exit 1 ;;
    esac
    group_case "$id" "$code" "$shape" groupmod "${options[@]}"
    printf '%s\n' "$id" >> observed-combinations
    count=$((count + 1))
done < "$tests/group_combined.tsv"
[[ $count == 12 && $(sort -u observed-combinations | wc -l) == 12 ]]
echo "PASS 21 negative group cases and 12 combined edits"
gcc "${flags[@]}" "${profile[@]}" -DACCT_PASSWORD=1 "$checks/linux_age_probe.c" \
    "${cli[@]}" "$archive" -o age-display-check
count=0
while IFS=$'\t' read -r id fields zone command rc last expires inactive account min max warn bytes digest errors; do
    if [[ $id == sample ]]; then continue; fi
    [[ $command == './tools/chage '* && ( $zone == UTC || $zone == EST5 ) && $rc == 0 && $errors == 0 ]]
    read -r -a options <<< "${command#./tools/chage }"
    TZ="$zone" ./age-display-check "$id" "$fields" "${options[@]}" > date-text 2> date-errors
    [[ ! -s date-errors && $(wc -c < date-text) == "$bytes" ]]
    [[ $(sha256sum date-text | cut -d' ' -f1) == "$digest" ]]
    printf '%s\n' "$id" >> display-tested
    count=$((count + 1))
done < "$tests/age_observations.tsv"
[[ $count == 66 && $(sort -u display-tested | wc -l) == 66 ]]
echo "PASS $count parsed age display vectors"
bash "$checks/linux_defaults.sh" "$bin" "$run_dir"
bash "$checks/linux_age_keys.sh" "$bin" "$run_dir"
bash "$checks/linux_home.sh" "$bin" "$run_dir"
bash "$checks/linux_managed.sh" "$bin" "$run_dir"
echo WARD-ACCT-LINUX-PASS
