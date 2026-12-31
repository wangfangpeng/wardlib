#!/bin/bash
# Memory-only Linux test VM. Never run an upstream maintenance command on a host.
set -euo pipefail
[[ -f /WARDLIB-VIRTUAL-MACHINE && $PPID = 1 && $(readlink /proc/1/exe) = /bin/busybox &&
   $(id -u) = 0 && $(cat /work/ward-pre05) = ward-shadow-4.14.3 &&
   $(/bin/busybox ls /sys/class/net) = lo && $LC_ALL = C && $TZ = UTC ]] || exit 2
cd /work
umask 022
export PATH=/usr/bin:/bin
tool=
digest() {
    sha256sum "$1" | cut -d ' ' -f 1
}
fixture() {
    /bin/busybox mount -t tmpfs -o mode=755 tmpfs /etc
    /bin/busybox mount -t tmpfs -o mode=755 tmpfs /home
    mkdir /etc/default /etc/skel /home/leaf /home/pine
    printf 'passwd: files\ngroup: files\nshadow: files\ngshadow: files\nsubid: files\n' >/etc/nsswitch.conf
    printf 'UID_MIN 1000\nUID_MAX 4999\nGID_MIN 1000\nGID_MAX 4999\nSYS_UID_MIN 100\nSYS_UID_MAX 999\nSYS_GID_MIN 100\nSYS_GID_MAX 999\nCREATE_HOME no\nUSERGROUPS_ENAB no\nPASS_MIN_DAYS 3\nPASS_MAX_DAYS 45\nPASS_WARN_AGE 9\n' >/etc/login.defs
    printf 'GROUP=1000\nGROUPS=\nHOME=/home\nINACTIVE=-1\nEXPIRE=\nSHELL=/bin/sh\nSKEL=/etc/skel\nCREATE_MAIL_SPOOL=no\nLOG_INIT=no\n' >/etc/default/useradd
    printf 'root:x:0:0::/root:/bin/sh\npine:x:2101:1000::/home/pine:/bin/sh\nleaf:x:2100:1000::/home/leaf:/bin/sh\n' >/etc/passwd
    printf 'root:!:::::::\npine:!:19000:3:45:9:::\nleaf:!:19000:3:45:9:::\n' >/etc/shadow
    printf 'root:x:0:\naux:x:1002:leaf\nbase:x:1000:\nteam:x:1001:\n' >/etc/group
    printf 'root:!::\naux:!::leaf\nbase:!::\nteam:!::\n' >/etc/gshadow
    chmod 600 /etc/shadow /etc/gshadow
    chown 2101:1000 /home/pine
    chown 2100:1000 /home/leaf
}

start() {
    tool=$1
    binary=$(digest "./tools/$tool")
}
one() {
    local id=$tool.$1 label=$2 code=0
    shift 2
    fixture
    : >stdin
    case "$id/$label" in
        chage.00/interactive) printf '\n\n\n\n\n\n' >stdin ;;
        chpasswd.00/malformed) printf 'not-a-row\n' >stdin ;;
        pwck.*/invalid) printf 'malformed\n' >>/etc/passwd ;;
        grpck.*/invalid) printf 'malformed\n' >>/etc/group ;;
    esac
    local file mask=0 bit=1
    local files=(passwd shadow group gshadow default/useradd)
    for file in "${files[@]}"; do cp "/etc/$file" "before-${file##*/}"; done
    /bin/busybox timeout 8 "./tools/$tool" "$@" <stdin >stdout 2>stderr || code=$?
    [[ $code -lt 124 ]] || { echo "abnormal $id $label $code"; exit 4; }
    printf 'OBS\t%s\t%s\t%s\tshadow-4.14.3\tA3-arm64-noPAM-shadowgrp-noSELinux-noNLS-subid-on\tguest-uid0\t%s\t%d\t%s\t%s\t%s\t%s\n' \
        "$id" "$label" "$tool" "$binary" "$code" "$(stat -c %s stdout)" "$(digest stdout)" \
        "$(stat -c %s stderr)" "$(digest stderr)"
    for file in "${files[@]}"; do
        if ! /bin/busybox cmp -s "/etc/$file" "before-${file##*/}"; then mask=$((mask | bit)); fi
        bit=$((bit * 2))
    done
    printf 'EFFECT\t%s\t%s\t%s\n' "$id" "$label" "$mask"
    /bin/busybox umount /home
    /bin/busybox umount /etc
}
help_pair() {
    one "$1" short -h
    one "$1" long --help
}
start chage
one 00 interactive leaf
one 00 missing absent
one 01 short -d 2024-02-29 leaf
one 01 rollover --lastday 2023-02-29 leaf
one 01 invalid --lastday not-a-date leaf
one 02 short -E 2029-12-01 leaf
one 02 invalid --expiredate not-a-date leaf
help_pair 03
one 05 short -I 7 leaf
one 05 invalid --inactive no leaf
one 07 short -m 4 leaf
one 07 invalid --mindays no leaf
one 08 short -M 60 leaf
one 08 invalid --maxdays no leaf
one 11 short -W 10 leaf
one 11 invalid --warndays no leaf

# Parse-only / empty or malformed input. No password pairs or hashes.
start chpasswd
one 00 empty
one 00 malformed
one 01 short -c SHA512
one 01 invalid --crypt-method unknown
help_pair 03
one 07 short -c SHA512 -s 5000
one 07 invalid -c SHA512 --sha-rounds invalid

start gpasswd
one 00 eof team
one 00 missing absent
one 01 short -a pine team
one 01 invalid --add absent team
one 02 short -d leaf aux
one 02 invalid --delete absent aux
help_pair 03
one 07 short -A leaf,pine team
one 07 invalid --administrators leaf,absent team
one 08 short -M leaf,pine team
one 08 invalid --members leaf,absent team

start grpck
one 00 clean
one 00 invalid
help_pair 01
one 02 short -r
one 02 invalid --read-only
one 04 short -s
one 04 conflict --sort -r
one 05 short -S -r
one 05 invalid --silence-warnings -r

start pwck
one 00 clean
one 00 invalid
help_pair 02
one 03 short -q -r
one 03 invalid --quiet -r
one 04 short -r
one 04 invalid --read-only
one 06 short -s
one 06 conflict --sort -r

start useradd
one 03 short -c Note oak
one 03 invalid --comment bad:field oak
one 05 short -D
one 05 conflict --defaults -u 2211
one 06 short -e 2029-12-01 oak
one 06 invalid --expiredate not-a-date oak
one 07 short -f 7 oak
one 07 invalid --inactive no oak
one 09 short -g team oak
one 09 invalid --gid absent oak
one 10 short -G team,aux oak
one 10 invalid --groups team,absent oak
help_pair 11
one 13 short -K PASS_MIN_DAYS=8 oak
one 13 invalid --key PASS_MIN_DAYS oak
one 14 short -l oak
one 14 existing --no-log-init leaf
one 17 short -N oak
one 17 conflict --no-user-group -U oak
one 20 short -r oak
one 20 existing --system leaf
one 23 short -s /bin/sh oak
one 23 invalid --shell bad:field oak
one 24 short -u 2201 oak
one 24 conflict --uid 2100 oak
one 25 short -U oak
one 25 conflict --user-group -N oak
one 28 short -D -b /opt/accounts
one 28 invalid -D --base-dir relative
one 29 short -D -e 2029-12-01
one 29 invalid -D --expiredate not-a-date
one 30 short -D -f 7
one 30 invalid -D --inactive no
one 31 short -D -g team
one 31 invalid -D --gid absent
one 32 short -D -s /bin/sh
one 32 invalid -D --shell bad:field

start userdel
help_pair 02

start usermod
one 00 existing leaf
one 00 missing absent
one 01 short -a -G team leaf
one 01 conflict --append leaf
one 03 short -c Note leaf
one 03 invalid --comment bad:field leaf
one 05 short -e 2029-12-01 leaf
one 05 invalid --expiredate not-a-date leaf
one 06 short -f 7 leaf
one 06 invalid --inactive no leaf
one 07 short -g team leaf
one 07 invalid --gid absent leaf
one 08 short -G team leaf
one 08 invalid --groups team,absent leaf
one 09 short -l elm leaf
one 09 conflict --login pine leaf
one 14 short -r -G aux leaf
one 14 conflict --remove leaf
one 17 short -s /bin/sh leaf
one 17 invalid --shell bad:field leaf
one 18 short -u 2201 leaf
one 18 conflict --uid 2101 leaf
echo 'PASS SHADOW-PRE05'
