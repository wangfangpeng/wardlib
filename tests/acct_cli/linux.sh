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

# Keep the real disk object separate from the interruptible one.
gcc "${flags[@]}" -I"$source_root/src/wardlib" -c "$source_root/src/wardlib/utf8.c" \
    "$engine"/{api,api_home,api_admin,sort,api_import,api_secret,api_failure,failure,api_store,api_codec}.c \
    "$engine"/{api_policy,policy,records,verify,identity,inventory,image}.c \
    "$common"/{memory,entropy,random}.c
objects=(*.o)
gcc "${flags[@]}" -c "$engine/api_disk.c"
archive="$stage/lib/libacct.a"
ar rcs "$archive" "${objects[@]}" api_disk.o
gcc -shared -pthread -Wl,-z,defs -o "$stage/lib/libacct.so" "${objects[@]}" api_disk.o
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
gcc "${flags[@]}" "$checks/provider.c" "$engine/cli/password.c" "$archive" -o provider-check
gcc "${flags[@]}" "$checks/parallel.c" "$archive" -o parallel-check
gcc "${flags[@]}" "$checks/channel.c" "$engine"/{api_channel,executor}.c -o channel-check
./api-check
./restart-check
./fail-restart-check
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

for gs in 0 1; do
    profile=(-DACCT_GSHADOW="$gs" -DACCT_CORE="$((1-gs))")
    gcc "${flags[@]}" "${profile[@]}" "$checks/capacity.c" "$archive" -o capacity-check
    mkdir "capacity-$gs"
    (cd "capacity-$gs" && ../capacity-check)
    echo "PASS receipt capacity gshadow=$gs"
    bin="$run_dir/bin-$gs"
    mkdir "$bin"
    gcc "${flags[@]}" "${profile[@]}" -DACCT_PASSWORD=1 \
        "$engine"/cli/{main,admin,password,parse,age_adapter,settings}.c \
        "$engine"/{age_display,command,defaults,user_defaults,api_path}.c "$archive" -o "$bin/cli"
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
    fixture=$(mktemp -d "$run_dir/fixture.XXXXXXXX")
    run_tool acct-init
    run_tool useradd -D | grep -q '^HOME=/home$'
    if [[ $gs == 1 ]]; then [[ -f $fixture/gshadow ]]; else [[ ! -e $fixture/gshadow ]]; fi
    run_tool groupadd -g 2000 team
    cp "$fixture/.acct.state" "$bin/before"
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
    grep -q '^gamma:x:1200:2500:' "$fixture/passwd"
    grep -q '^work:x:[0-9]*:gamma,beta$' "$fixture/group"
    run_tool chage -d 2024-02-29 -E 2030-01-01 gamma
    run_tool chage -li gamma | grep -q '2024-02-29'
    run_tool faillock --user gamma | grep -q '^count=0 locked=0'
    run_tool faillock --user gamma --reset
    if [[ $gs == 1 ]]; then
        grep -q '^work:.*:gamma,beta$' "$fixture/gshadow"
        run_tool pwck -r
        run_tool grpck -r
        run_tool pwck -s
        run_tool grpck -s
        run_tool gpasswd -d beta work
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
    printf 'non-empty\n' > "$fixture/etc/skel/item"
    code=0
    run_tool useradd -m guesthome 2>"$bin/rejected" || code=$?
    [[ $code == 12 && ! -e $fixture/home/guesthome && ! -e $fixture/.acct.home ]]
    if grep -q '^guesthome:' "$fixture/passwd"; then exit 1; fi
    mv "$fixture/etc/skel/item" "$bin/retained"
    run_tool useradd -m -k /etc/skel guesthome
    [[ -d $fixture/home/guesthome && ! -L $fixture/home/guesthome && ! -e $fixture/.acct.home ]]
    [[ $(stat -c '%a:%u' "$fixture/home/guesthome") == "700:$EUID" ]]
    [[ -z $(ls -A "$fixture/home/guesthome") ]]
    grep -q '^guesthome:.*:/home/guesthome:' "$fixture/passwd"
    run_tool acct-fsck
    echo "PASS synthetic CLI core=$((1-gs)) gshadow=$gs"
done

# Reproduce only the candidate side of 15 frozen shadow observations.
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
        *) return 1 ;;
    esac
    {
        printf 'root:x:0:\nbase:x:%s:\n%s:x:%s:%s\n' "$gid" "$name" "$number" "$members"
        if [[ -n $extra ]]; then printf 'extra:x:%s:\n' "$extra"; fi
    } > expected-group
    {
        printf 'root:!::\nbase:!::\n%s:!:dan:%s\n' "$name" "$members"
        if [[ -n $extra ]]; then printf 'extra:!::\n'; fi
    } > expected-gshadow
    cmp expected-group "$fixture/group"
    cmp expected-gshadow "$fixture/gshadow"
    awk -F: 'NR>1{print $1,$4}' "$fixture/passwd" > actual-gids
    printf 'alice %s\nbob %s\ncara %s\ndan %s\n' "$gid" "$gid" "$gid" "$gid" > expected-gids
    cmp expected-gids actual-gids
    for table in passwd shadow group gshadow; do
        cmp "$fixture/$table" "$fixture/$table-"
    done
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
    cp "$fixture/.acct.state" before
    run_tool "$@" > out 2> err || rc=$?
    [[ $rc == "$expected" && ! -s out && ! -e $fixture/.pwd.lock ]]
    if ((rc)); then [[ -s err ]]; else [[ ! -s err ]]; fi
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
echo WARD-ACCT-LINUX-PASS
