#!/usr/bin/env bash
#
# The LSM programs carry no accumulated-retval read. That is only safe if the
# chain stops at the first non-zero return: a later program then never runs after
# a denial, and the slot is always 0 when one does. This checks exactly that,
# with two programs on bpf_lsm_bpf attached in both orders.
#
# Run with the daemon stopped -- its bpf hook refuses LSM loads aimed at bpf_lsm_bpf.
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT=/tmp/ac_lsm_chain
PIN=/sys/fs/bpf/ac_chain
DENY=0x7ffff001
ALLOW=0x7ffff002

pgrep -f target/debug/anticheat >/dev/null && { echo "stop the daemon first"; exit 1; }

detach() { sudo rm -rf "${PIN}_deny" "${PIN}_observe"; }
trap 'detach; rm -rf "$OUT"' EXIT
detach
mkdir -p "$OUT"

BTF="$(sudo bpftool btf dump file /sys/kernel/btf/vmlinux)"
PROTO="$(grep -E "^\[[0-9]+\] FUNC 'bpf_lsm_bpf' " <<<"$BTF" | sed -E 's/.*type_id=([0-9]+).*/\1/')"
RET_IDX="$(grep -E "^\[$PROTO\] FUNC_PROTO" <<<"$BTF" | sed -E 's/.*vlen=([0-9]+).*/\1/')"
[ -n "$RET_IDX" ] || { echo "could not read bpf_lsm_bpf's arg count from BTF"; exit 1; }
echo "bpf_lsm_bpf has $RET_IDX args; retval slot is ctx[$RET_IDX]"

CFLAGS="-O2 -g -target bpf -I/usr/include/$(uname -m)-linux-gnu -I$HERE"
clang $CFLAGS -c "$HERE/deny.bpf.c" -o "$OUT/deny.bpf.o" || exit 1
clang $CFLAGS -DRET_IDX="$RET_IDX" -c "$HERE/observe.bpf.c" -o "$OUT/observe.bpf.o" || exit 1
gcc -O0 -Wall -o "$OUT/trigger" "$HERE/trigger.c" || exit 1

attach() { sudo bpftool prog loadall "$OUT/$1.bpf.o" "${PIN}_$1" autoattach || exit 1; }
# autoattach pins the link, not the program, under the program's name.
counter() {
    local prog map
    prog="$(sudo bpftool link show pinned "${PIN}_observe/chain_observe" | grep -oE 'prog [0-9]+' | grep -oE '[0-9]+')"
    map="$(sudo bpftool prog show id "$prog" | grep -oE 'map_ids [0-9]+' | grep -oE '[0-9]+')"
    sudo bpftool map dump id "$map" | grep -oE "\"$1\": [0-9]+" | grep -oE '[0-9]+$'
}

fail=0
check() { if eval "$2"; then echo "  PASS $1"; else echo "  FAIL $1"; fail=1; fi; }

declare -A RES RAN SAW
for cfg in "none" "deny" "observe" "observe deny" "deny observe"; do
    detach
    for p in $cfg; do [ "$p" = none ] || attach "$p"; done
    d="$(sudo "$OUT/trigger" $DENY)"
    a="$(sudo "$OUT/trigger" $ALLOW)"
    echo "attached in order [$cfg]: deny trigger -> $d, allow trigger -> $a"
    RES[$cfg]="$d"
    check "allow trigger passes every program" '[ "$a" = ENOENT ]'
    case " $cfg " in *" observe "*)
        RAN[$cfg]="$(counter ran_on_deny)"
        SAW[$cfg]="$(counter saw_nonzero)"
        echo "  observe: ran_on_deny=${RAN[$cfg]} saw_nonzero=${SAW[$cfg]}"
        check "observe never sees a non-zero retval" '[ "${SAW[$cfg]}" = 0 ]'
    esac
done

check "no program: deny trigger passes" '[ "${RES[none]}" = ENOENT ]'
check "deny alone refuses" '[ "${RES[deny]}" = EXDEV ]'
check "observe alone runs on the deny trigger" '[ "${RES[observe]}" = ENOTUNIQ ] && [ "${RAN[observe]}" = 1 ]'
for cfg in "observe deny" "deny observe"; do
    check "[$cfg] whichever runs first decides, the other never runs" \
        '{ [ "${RES[$cfg]}" = EXDEV ] && [ "${RAN[$cfg]}" = 0 ]; } || { [ "${RES[$cfg]}" = ENOTUNIQ ] && [ "${RAN[$cfg]}" = 1 ]; }'
done
check "both orders exercised (each program went first once)" '[ "${RES[observe deny]}" != "${RES[deny observe]}" ]'

[ "$fail" = 0 ] && echo "RESULT: PASS" || echo "RESULT: FAIL"
exit "$fail"
