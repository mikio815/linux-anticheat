#!/usr/bin/env bash
#
# Maps created under the anti-cheat's own names before it starts get lower ids
# than the real ones. When the fd guard was filled by matching names in a
# system-wide walk, enough of them displaced the real maps from PROTECTED_MAPS
# and left those openable by id. This checks that the daemon guards exactly its
# own maps, every one of them, and none of the squatters.
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
DAEMON="$ROOT/target/debug/anticheat"
OUT=/tmp/ac_map_squat
PIDFILE="$OUT/victim.pid"

cleanup() {
    [ -n "${DAEMON_PID:-}" ] && sudo kill "$DAEMON_PID" 2>/dev/null
    [ -n "${SQUAT_PID:-}" ] && sudo kill "$SQUAT_PID" 2>/dev/null
    sudo rm -rf "$OUT"
}
trap cleanup EXIT

[ -x "$DAEMON" ] || { echo "daemon not built: $DAEMON"; exit 1; }
sudo pkill -f target/debug/anticheat 2>/dev/null
sudo rm -rf "$OUT"
mkdir -p "$OUT"
gcc -O0 -Wall -o "$OUT/squatter" "$HERE/squatter.c" || exit 1
gcc -O0 -Wall -o "$OUT/getfd" "$HERE/getfd.c" || exit 1
gcc -O0 -Wall -o "$OUT/victim" "$ROOT/tests/ptrace_coverage/victim.c" || exit 1

# The object's own map names, straight from the source.
NAMES="$(grep -A1 '^#\[map\]' "$ROOT/ebpf/src/main.rs" | sed -nE 's/^pub static ([A-Z_]+):.*/\1/p')"
EXPECTED="$(wc -w <<<"$NAMES")"

sudo "$OUT/squatter" $NAMES >"$OUT/squat.log" 2>&1 &
SQUAT_PID=$!
for _ in $(seq 1 50); do grep -q '^ready' "$OUT/squat.log" && break; sleep 0.1; done
grep -q '^ready' "$OUT/squat.log" || { echo "squatter did not start"; cat "$OUT/squat.log"; exit 1; }
SQUATS="$(sed -nE 's/^squat id=([0-9]+).*/\1/p' "$OUT/squat.log")"
echo "squatted $(wc -w <<<"$SQUATS") maps under $EXPECTED names"

sudo "$DAEMON" "$OUT/victim" "$PIDFILE" >"$OUT/daemon.log" 2>&1 &
DAEMON_PID=$!
for _ in $(seq 1 50); do [ -s "$PIDFILE" ] && break; sleep 0.1; done
OURS="$(sed -nE 's/.*map id=([0-9]+) protected.*/\1/p' "$OUT/daemon.log")"

fail=0
check() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; fail=1; fi; }
in_list() { grep -qx "$1" <<<"$2"; }

check "daemon started the game" '[ -s "$PIDFILE" ]'
check "guarded $EXPECTED maps, one per #[map]" '[ "$(wc -w <<<"$OURS")" = "$EXPECTED" ]'
for n in $NAMES; do
    check "guarded $n" 'grep -q "protected ($n)\$" "$OUT/daemon.log"'
done
for id in $OURS; do
    check "own map id=$id: not a squatter, refused by id" \
        '! in_list "$id" "$SQUATS" && [ "$(sudo "$OUT/getfd" "$id")" = EPERM ]'
done
for id in $SQUATS; do
    check "squatter id=$id: left alone, still openable" '[ "$(sudo "$OUT/getfd" "$id")" = OK ]'
done

if [ "$fail" != 0 ]; then
    echo "--- daemon log ---"
    grep -vE '^\s*$' "$OUT/daemon.log" | head -40
fi
[ "$fail" = 0 ] && echo "RESULT: PASS" || echo "RESULT: FAIL"
exit "$fail"
