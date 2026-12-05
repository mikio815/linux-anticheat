#!/usr/bin/env bash
#
# Regenerate hypervisor/patches from the BitVisor fork branch.
# The branch is expected to be rebased on origin/master first.
#
set -euo pipefail

SRC=${SRC:-$HOME/bitvisor}
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${OUT:-$HERE/patches}
BASE=${BASE:-origin/master}

mkdir -p "$OUT"
rm -f "$OUT"/*.patch
git -C "$SRC" format-patch "$BASE" -o "$OUT"
ls -1 "$OUT"
