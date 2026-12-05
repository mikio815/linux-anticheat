#!/usr/bin/env bash
set -euo pipefail

SRC=${SRC:-$HOME/bitvisor}
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$HERE"

gcc -O2 -Wall -I"$SRC/core/x86" test.c "$SRC/core/x86/tweetnacl.c" -o test
./test
rm -f test
