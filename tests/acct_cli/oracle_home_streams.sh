#!/bin/bash
# Only /work/run.guest in the isolated shadow 4.14.3 RAM image. Never
# invoke on a host. These three cases use the homelife "tree" fixture.
set -euo pipefail
export PATH=/usr/bin:/bin
[[ $# == 0 && $0 == /work/run.guest && $PPID == 1 && $UID == 0 && $EUID == 0 &&
   -f /WARDLIB-VIRTUAL-MACHINE && $(readlink /proc/1/exe) == /bin/busybox &&
   $(cat /work/ward-home-streams) == home-streams-shadow-4.14.3 &&
   $(/bin/busybox ls /sys/class/net) == lo && $LC_ALL == C && $TZ == UTC &&
   ! -e /etc/passwd && ! -e /etc/group && ! -e /etc/shadow && ! -e /etc/gshadow ]] || exit 2
cd /work
umask 022

digest() {
    sha256sum "$1" | cut -d ' ' -f 1
}
[[ $(digest tools/usermod) == 72d5daa46b9db069bdf940e4de4a9a2c00a16c8614eea4dd5b1f9ed06347c7ed &&
   $(digest tools/userdel) == 2a1366de44400df13ad257ec5a0051dd4e7fd923c880df8ad3eb8bb422df31d0 ]]
mkdir view before

fixture() {
    for path in /etc /home /work/view; do
        /bin/busybox mount -t tmpfs -o mode=755 tmpfs "$path"
    done
    mkdir /etc/default /etc/skel /home/outer /home/outer/deep /home/template
    echo sample >/home/template/test
    echo sample >/home/outer/file
    echo child >/home/outer/deep/.note
    chown 1000:1000 /home/outer /home/outer/file /home/outer/deep /home/outer/deep/.note
    chmod 750 /home/outer
    printf 'passwd: files\ngroup: files\nshadow: files\ngshadow: files\nsubid: files\n' >/etc/nsswitch.conf
    printf 'GID_MIN 1000\nGID_MAX 1010\nUID_MIN 1000\nUID_MAX 1010\nMAX_MEMBERS_PER_GROUP 0\nCREATE_HOME no\nUSERGROUPS_ENAB no\n' >/etc/login.defs
    printf 'root:x:0:0::/root:/bin/sh\nouter:x:1000:1000::/home/outer:/bin/sh\n' >/etc/passwd
    printf 'root:!:::::::\nouter:!FIXTURE:::::::\n' >/etc/shadow
    printf 'root:x:0:\nbase:x:1000:\naux:x:1002:\n' >/etc/group
    printf 'root:!::\nbase:!::\naux:!::\n' >/etc/gshadow
    printf 'outer:200000:10\n' >/etc/subuid
    printf 'outer:200000:10\n' >/etc/subgid
    chmod 600 /etc/shadow /etc/gshadow
}

probe() {
    local id=$1 expected=$2 tool=$3 rc=0 file inode
    shift 3
    fixture
    for file in passwd shadow group gshadow subuid subgid; do
        cp "/etc/$file" "before/$file"
    done
    inode=$(stat -c '%d:%i' /home/outer)
    /bin/busybox timeout 30 "./tools/$tool" "$@" </dev/null >out 2>err || rc=$?
    [[ $rc == "$expected" && ! -e /etc/.pwd.lock && ! -e /home/moved &&
       $(stat -c '%d:%i' /home/outer) == "$inode" &&
       $(stat -c '%u:%g:%a' /home/outer) == 1000:1000:750 &&
       $(cat /home/outer/file) == sample && $(cat /home/outer/deep/.note) == child ]]
    for file in passwd shadow group gshadow subuid subgid; do
        /bin/busybox cmp -s "/etc/$file" "before/$file"
        [[ ! -e /etc/$file- ]]
    done
    printf 'STREAM\t%s\t%s\t%s\t%s\t%s\t%s\n' "$id" "$rc" \
        "$(stat -c %s out)" "$(digest out)" "$(stat -c %s err)" "$(digest err)"
    for path in /work/view /home /etc; do /bin/busybox umount "$path"; done
}

probe mv09 6 usermod --move-home -d /home/moved absent
probe mv10 0 usermod --move-home -d /home/outer outer
probe rm05 6 userdel --remove absent
echo PASS-HOME-STREAMS
