#!/bin/bash
# Isolated upstream guest only. Its initramfs contains neither a host mount
# nor an account database. Every invocation gets new in-memory tables.
set -euo pipefail
[[ $# == 0 && $EUID == 0 && $PPID == 1 && $0 == /work/run.guest &&
   -f /WARDLIB-VIRTUAL-MACHINE && $(readlink /proc/1/exe) == /bin/busybox &&
   $(cat /work/ward-order) == order-shadow-4.14.3 &&
   $(/bin/busybox ls /sys/class/net) == lo && $LC_ALL == C && $TZ == UTC &&
   ! -e /etc/passwd && ! -e /etc/group && ! -e /etc/shadow && ! -e /etc/gshadow ]] || exit 2
cd /work
export PATH=/usr/bin:/bin
umask 077

digest() {
    sha256sum "$1" | cut -d ' ' -f 1
}
for name in groupmod gpasswd usermod; do
    printf 'ELF\t%s\t%s\n' "$name" "$(digest "./tools/$name")"
done

setup() {
    local width=$1 i
    /bin/busybox mount -t tmpfs -o mode=755 tmpfs /etc
    printf 'passwd: files\ngroup: files\nshadow: files\ngshadow: files\n' >/etc/nsswitch.conf
    printf 'MAX_MEMBERS_PER_GROUP %d\n' "$width" >/etc/login.defs
    printf 'root:x:0:0::/:/bin/sh\n' >/etc/passwd
    printf 'root:!:::::::\n' >/etc/shadow
    printf 'root:x:0:\nbase:x:2000:\n' >/etc/group
    printf 'root:!::\nbase:!::\n' >/etc/gshadow
    case $width in
        0) printf 'panel:x:2200:u1,u2,u3,u4,u5\n' ;;
        1) printf 'panel:x:2200:%s\n' u1 u2 u3 u4 u5 ;;
        2) printf 'panel:x:2200:%s\n' u1,u2 u3,u4 u5 ;;
        *) exit 3 ;;
    esac >>/etc/group
    printf 'panel:!:u6,u4,u2:u1,u2,u3,u4,u5\n' >>/etc/gshadow
    printf 'trail:x:1800:\n' >>/etc/group
    printf 'trail:!::\n' >>/etc/gshadow
    for i in 1 2 3 4 5 6 7; do
        printf 'u%d:x:%d:%d::/:/bin/sh\n' "$i" "$((2100+i))" "$((i==7 ? 2200 : 2000))" >>/etc/passwd
        printf 'u%d:!:::::::\n' "$i" >>/etc/shadow
    done
}

# Only synthetic row identifiers, group IDs, member and administrator order.
project() {
    /bin/busybox awk -F: -v table="$1" '
        function users(s) {
            if (s == "") return "-"
            if (s !~ /^u[1-8](,u[1-8])*$/) exit 4
            gsub(/[u,]/,"",s)
            return s
        }
        BEGIN { id["root"]="r"; id["base"]="b"; id["panel"]="p"; id["board"]="q"; id["trail"]="t" }
        table == "passwd" || table == "shadow" {
            if ($1 == "root") printf "r"
            else { if ($1 !~ /^u[1-8]$/) exit 5; printf "%s",substr($1,2,1) }
            next
        }
        {
            if (NF != 4 || !($1 in id)) exit 6
            if (table == "group" && $3 !~ /^[0-9]+$/) exit 7
            printf "%s%s%s:%s", (NR>1?",":""), id[$1], (table=="group"?$3:":" users($3)), users($4)
        }
        END { if (!NR) exit 8 }
    ' "/etc/$1"
}

probe() {
    local op=$1 tool=$2 code=0 group paired users shadow primary
    shift 2
    setup "$width"
    /bin/busybox timeout 8 "./tools/$tool" "$@" </dev/null >out 2>err || code=$?
    [[ $code -lt 124 ]]
    group=$(project group)
    paired=$(project gshadow)
    users=$(project passwd)
    shadow=$(project shadow)
    primary=$(/bin/busybox awk -F: '$1=="u7" {print $4}' /etc/passwd)
    [[ $primary =~ ^[0-9]+$ ]]
    printf 'ORDER\t%d\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$width" "$op" "$code" "$group" "$paired" "$users" "$shadow" "$primary" \
        "$(stat -c %s out)" "$(digest out)" "$(stat -c %s err)" "$(digest err)"
    /bin/busybox umount /etc
}

for width in 0 1 2; do
    probe group-same groupmod -n panel panel
    probe group-gid groupmod -g 2300 -n panel panel
    probe group-new groupmod -n board panel
    probe group-append groupmod -n board -a -U u6 panel
    probe group-all groupmod -n board -g 2300 -a -U u6 panel
    probe member-same usermod -l u4 u4
    probe member-only usermod -l u8 u1
    probe admin-only usermod -l u8 u6
    probe member-admin usermod -l u8 u4
    probe admin-list gpasswd -A u5,u3,u1 panel
    probe member-list gpasswd -M u1,u5,u4 panel
    probe both-lists gpasswd -A u5,u3,u1 -M u1,u5,u4 panel
    probe lists-reverse gpasswd -M u1,u5,u4 -A u5,u3,u1 panel
done
echo PASS-ORDER-ORACLE
