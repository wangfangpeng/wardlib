#!/bin/bash
# Append to the unchanged oracle_faillock.sh at image creation. Do not
# execute on a host or as a separate process. The guest script already
# compiled the upstream tool and dropped privileges before running probes.
set -euo pipefail
[[ $# == 1 && $1 == guest && $0 == /work/run.guest && $PPID == 1 &&
   $UID == 1001 && $EUID == 1001 && $PWD == /tmp/failtest &&
   -f /WARDLIB-VIRTUAL-MACHINE && $(cat /etc/passwd) == 'probe:x:1001:1001::/tmp:/bin/false' &&
   $(cat /etc/security/faillock.conf) == 'dir = /tmp/failtest/default' &&
   $(cat /etc/wardlib-fixture) == isolated-PAM-1.5.3 &&
   $(/bin/busybox ls /sys/class/net) == lo && $(id -G) == 1001 &&
   $LC_ALL == C && $TZ == UTC && ! -e default && ! -L default &&
   $bin == "$PWD/Linux-PAM-1.5.3/modules/pam_faillock/.libs/faillock" &&
   $lib == "$PWD/Linux-PAM-1.5.3/libpam/.libs" &&
   $(digest "$bin") == 87edc2afd6589ff29bda3d6dc8433601b2105075963250db7ed753e913cd67d1 ]] || exit 2

# Set only argv[0]. Record both output lengths and digests, never stream
# text. Every control starts with its own directory, even the empty ones.
display_check() {
    local label=$1 expected=$2 tally=$3 code=0
    shift 3
    mkdir default
    if [[ $tally == empty ]]; then : >default/probe; fi
    (export LD_LIBRARY_PATH="$lib"; exec -a faillock "$bin" "$@") </dev/null >out 2>err || code=$?
    [[ $code == "$expected" && ! -e default/absent ]]
    case $label in
        zero|selector|missing-row)
            [[ ! -s err && $(digest out) == c4ec073818f1cc33babdb86d55191944628ef3a6316d5590d36576084a24ee6e ]]
            ;;
        unknown|reset-unknown)
            [[ ! -s out && $(digest err) == 6b1f87c4a4d7098a0412ab5a27bd27148e3ff7634f54916739c125d1ec1242cf ]]
            ;;
        attached-*) [[ ! -s out && -s err ]] ;;
        no-rows|reset-no-rows) [[ ! -s out && ! -s err && -z $(ls -A default) ]] ;;
        *) exit 3 ;;
    esac
    if [[ $tally == empty || $label == missing-row ]]; then
        [[ -f default/probe && ! -s default/probe && $(ls -A default) == probe ]]
    fi
    printf 'PAMDISPLAY\t%s\t%s\t%s\t%s\t%s\t%s\n' "$label" "$code" \
        "$(wc -c <out)" "$(digest out)" "$(wc -c <err)" "$(digest err)"
    mv default "display-$label"
}

display_check zero 0 empty --user probe
display_check unknown 1 empty --user absent
display_check reset-unknown 1 empty --user absent --reset
display_check selector 0 empty --dir "$PWD/default" --user probe
display_check attached-user 1 empty --user=probe
display_check attached-dir 1 empty --dir="$PWD/default" --user probe
display_check attached-conf 1 empty --conf="$PWD/custom.conf" --user probe
display_check missing-row 0 absent --user probe
display_check no-rows 0 absent
display_check reset-no-rows 0 absent --reset
echo PASS-PAM-DISPLAY
