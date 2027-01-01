#!/bin/bash
# Isolated upstream guest only. Its initramfs contains neither a host mount
# nor an account database. Every invocation gets new in-memory tables.
set -euo pipefail
[[ $# == 0 && $EUID == 0 && $PPID == 1 && $0 == /work/run.guest &&
   -f /WARDLIB-VIRTUAL-MACHINE && $(readlink /proc/1/exe) == /bin/busybox &&
   $(cat /work/ward-split) == split-shadow-4.14.3 &&
   $(/bin/busybox ls /sys/class/net) == lo && $LC_ALL == C && $TZ == UTC &&
   ! -e /etc/passwd && ! -e /etc/group && ! -e /etc/shadow && ! -e /etc/gshadow ]] || exit 2
cd /work
export PATH=/usr/bin:/bin
umask 077

digest() {
    sha256sum "$1" | cut -d ' ' -f 1
}
for name in groupadd groupmod gpasswd usermod grpck; do
    printf 'ELF\t%s\t%s\n' "$name" "$(digest "./tools/$name")"
done

setup() {
    local width=$1 op=$2 gid=2000
    /bin/busybox mount -t tmpfs -o mode=755 tmpfs /etc
    printf 'passwd: files\ngroup: files\nshadow: files\ngshadow: files\n' >/etc/nsswitch.conf
    printf 'root:x:0:0::/:/bin/sh\n' >/etc/passwd
    printf 'root:!:::::::\n' >/etc/shadow
    printf 'root:x:0:\nbase:x:2000:\n' >/etc/group
    printf 'root:!::\nbase:!::\n' >/etc/gshadow
    if [[ $op != create ]]; then
        gid=2200
        case $width in
            0) printf 'panel:x:2200:u1,u2,u3,u4,u5\n' ;;
            1) printf 'panel:x:2200:%s\n' u1 u2 u3 u4 u5 ;;
            2) printf 'panel:x:2200:%s\n' u1,u2 u3,u4 u5 ;;
            *) exit 3 ;;
        esac >>/etc/group
        printf 'panel:!::u1,u2,u3,u4,u5\n' >>/etc/gshadow
    fi
    printf 'trail:x:1800:\n' >>/etc/group
    printf 'trail:!::\n' >>/etc/gshadow
    local i primary
    for i in 1 2 3 4 5 6 7; do
        primary=2000
        if [[ $i == 7 ]]; then primary=$gid; fi
        printf 'u%d:x:%d:%d::/:/bin/sh\n' "$i" "$((2100+i))" "$primary" >>/etc/passwd
        printf 'u%d:!:::::::\n' "$i" >>/etc/shadow
    done
}

# Emit only codes for the known synthetic labels. Never read out the protected
# column. Preserve physical order, duplicates, empty rows and fragment boundaries.
project() {
    /bin/busybox awk -F: -v table="$1" '
        BEGIN { id["root"]="r"; id["base"]="b"; id["panel"]="p"; id["board"]="q"; id["trail"]="t" }
        {
            if (NF != 4 || !($1 in id) || ($4 != "" && $4 !~ /^u[1-8](,u[1-8])*$/)) exit 4
            if (table == "group" && $3 !~ /^[0-9]+$/) exit 5
            if (table == "gshadow" && $3 != "") exit 6
            gsub(/[u,]/,"",$4)
            printf "%s%s%s:%s", (NR>1?",":""), id[$1], $3, ($4==""?"-":$4)
        }
        END { if (!NR) exit 7 }
    ' "/etc/$1"
}

probe() {
    local op=$1 command=$2 current=$initial code=0 group paired primary
    shift 2
    case $op in
        resize) current=$((initial==1 ? 2 : 1)) ;;
        collapse|metadata)
            if [[ $initial == 0 ]]; then return; fi
            current=0 ;;
    esac
    setup "$initial" "$op"
    printf 'MAX_MEMBERS_PER_GROUP %d\n' "$current" >/etc/login.defs
    /bin/busybox timeout 8 "./tools/$command" "$@" </dev/null >out 2>err || code=$?
    [[ $code -lt 124 ]]
    group=$(project group)
    paired=$(project gshadow)
    primary=$(/bin/busybox awk -F: '$1=="u7" {print $4}' /etc/passwd)
    [[ $primary =~ ^[0-9]+$ ]]
    printf 'SPLIT\t%d\t%d\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$initial" "$current" "$op" "$code" "$group" "$paired" "$primary" \
        "$(stat -c %s out)" "$(digest out)" "$(stat -c %s err)" "$(digest err)"
    /bin/busybox umount /etc
}

# Literal cases are also read by split_pairs.py. No command substitutions.
for initial in 0 1 2; do
    probe create groupadd -g 2200 -U u1,u2,u3,u4,u5 panel
    probe append groupmod -a -U u6 panel
    probe add gpasswd -a u6 panel
    probe remove gpasswd -d u4 panel
    probe rename groupmod -n board panel
    probe regid groupmod -g 2300 panel
    probe both groupmod -g 2300 -n board panel
    probe member usermod -l u8 u4
    probe sort grpck -s
    probe check grpck -r
    probe resize gpasswd -a u6 panel
    probe collapse groupmod -a -U u6 panel
    probe metadata usermod -c Note u1
done
echo PASS-SPLIT-ORACLE
