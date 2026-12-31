#!/bin/bash
# Guest /work/run.guest only. Reuse the locked shadow Linux image builder,
# omitting the application payload. Add the verified PAM release archive under
# /work and put the single-line marker "isolated-PAM-1.5.3" in /etc/wardlib-fixture.
set -euo pipefail
export PATH=/usr/bin:/bin
[[ -f /WARDLIB-VIRTUAL-MACHINE && $PPID = 1 && $0 = /work/run.guest &&
   $(cat /etc/wardlib-fixture) = isolated-PAM-1.5.3 &&
   $(/bin/busybox ls /sys/class/net) = lo && $LC_ALL = C && $TZ = UTC &&
   ! -e /etc/shadow && ! -e /etc/gshadow && ! -e /run/faillock ]] || exit 2
cd /work
umask 077
if [[ $EUID = 0 && $# = 0 ]]; then
    [[ $(readlink /proc/1/exe) = /bin/busybox && ! -e /etc/passwd &&
       ! -e /etc/group && ! -e /etc/nsswitch.conf && ! -e /etc/security ]] || exit 2
    mkdir -m 755 /etc/security
    printf 'probe:x:1001:1001::/tmp:/bin/false\n' >/etc/passwd
    printf 'probe:x:1001:\n' >/etc/group
    printf 'passwd: files\ngroup: files\n' >/etc/nsswitch.conf
    printf 'dir = /tmp/failtest/default\n' >/etc/security/faillock.conf
    chmod 444 /etc/passwd /etc/group /etc/nsswitch.conf /etc/security/faillock.conf
    cat >drop.c <<'C'
#define _DEFAULT_SOURCE
#include <grp.h>
#include <unistd.h>
int main(void) {
    if (setgroups(0, NULL) || setgid(1001) || setuid(1001) ||
        getuid() != 1001 || geteuid() != 1001 || chdir("/tmp")) return 89;
    execl("/bin/bash", "bash", "/work/run.guest", "guest", (char *)0);
    return 90;
}
C
    gcc -std=c11 -Wall -Werror drop.c -o drop
    exec ./drop
fi
[[ $EUID = 1001 && $UID = 1001 && $# = 1 && $1 = guest &&
   $(id -G) = 1001 && $(cat /etc/passwd) = 'probe:x:1001:1001::/tmp:/bin/false' &&
   $(cat /etc/security/faillock.conf) = 'dir = /tmp/failtest/default' ]] || exit 2
trap 'echo "PAM-ERROR line $LINENO"' ERR
digest() {
    sha256sum "$1" | cut -d ' ' -f 1
}
archive=/work/Linux-PAM-1.5.3.tar.xz
[[ $(digest "$archive") = 7ac4b50feee004a9fa88f1dfd2d2fa738a82896763050cd773b3c54b0a818283 ]]
export HOME=/tmp TMPDIR=/tmp CFLAGS='-O2 -g0' SOURCE_DATE_EPOCH=1700000000
gcc -dumpmachine
gcc -dumpfullversion
/lib/ld-linux-aarch64.so.1 --version | sed -n '1p'
cd /tmp
mkdir failtest
cd failtest
tar -xJf "$archive"
cd Linux-PAM-1.5.3
./configure --prefix=/usr --sysconfdir=/etc --enable-sconfigdir=/etc/security \
    --disable-nls --disable-doc --disable-regenerate-docu --disable-audit \
    --disable-prelude --disable-selinux --disable-db --disable-nis --disable-logind \
    --disable-econf --disable-unix >configure.log 2>&1 || { tail -30 configure.log; exit 3; }
make -j4 -C libpam libpam.la >build.log 2>&1 &&
    make -j4 -C modules/pam_faillock faillock >>build.log 2>&1 ||
    { tail -30 build.log; exit 4; }
bin=$PWD/modules/pam_faillock/.libs/faillock
lib=$PWD/libpam/.libs
binary=$(digest "$bin")
sha256sum "$archive" "$bin" "$lib/libpam.so.0" /etc/security/faillock.conf
readelf -d "$bin" | grep NEEDED
cd ..
printf 'dir = /tmp/failtest/alternate\n' >custom.conf
sha256sum custom.conf
# The selected directory alone gets one empty synthetic tally. For missing
# locations, no default or alternate tally exists. Discard each fixture by
# renaming it in the private tmpfs, avoiding any cross-probe reuse.
observe() {
    local id=$1 label=$2 target=$3 expected=$4 code=0
    shift 4
    mkdir "done-$label"
    if [[ $target != absent ]]; then
        mkdir "$target"
        : >"$target/probe"
    fi
    LD_LIBRARY_PATH="$lib" "$bin" "$@" </dev/null >out 2>err || code=$?
    [[ $code = "$expected" ]]
    if [[ $target != absent ]]; then
        [[ -f "$target/probe" && ! -s "$target/probe" && $(ls -A "$target") = probe ]]
        mv "$target" "done-$label/"
    fi
    [[ ! -e default && ! -e alternate && ! -e selected && ! -e missing ]]
    if [[ $code != 0 ]]; then
        [[ ! -s out && -s err ]]
    elif [[ $id = FL02 || $id = FL04 ]]; then
        [[ ! -s out && ! -s err ]]
    else
        [[ -s out && ! -s err ]]
        grep -q '^probe:' out
    fi
    printf 'PAMROW\t%s\t%s\tfaillock\tLinux-PAM-1.5.3\tpam153-aarch64-gcc12-noaudit-nonls\tguest-uid1001\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$id" "$label" "$binary" "$code" "$(wc -c <out)" "$(digest out)" \
        "$(wc -c <err)" "$(digest err)"
}
observe FL01 query-empty default 0 --user probe
observe FL01 query-unknown default 1 --user absent
observe FL02 reset-empty default 0 --user probe --reset
observe FL02 reset-unknown default 1 --user absent --reset
observe FL03 list-empty default 0
observe FL03 list-absent absent 2
observe FL04 reset-all-empty default 0 --reset
observe FL04 reset-all-absent absent 2 --reset
observe FL05 dir-empty selected 0 --dir "$PWD/selected"
observe FL05 conf-empty alternate 0 --conf "$PWD/custom.conf"
observe FL05 dir-conf-empty selected 0 --dir "$PWD/selected" --conf "$PWD/custom.conf"
observe FL05 dir-absent absent 2 --dir "$PWD/missing"
observe FL05 conf-absent absent 1 --conf "$PWD/missing"
echo PAM-COMPLETE
