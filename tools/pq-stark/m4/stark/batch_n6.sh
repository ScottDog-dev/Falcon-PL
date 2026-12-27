#!/bin/bash
# Canonical STARK bridge batch: N=6 headers per proof (Scott, 15 Dec 2026; docs/PQ-STARK-VERIFIER.md section 62).
# Inner m3: AggAir, lb10 Q8 pow26 (106 claimed / 66 provable bits). Outer wire2: lb6 Q12 pow32 (104 / 68), one chunk.
# usage: batch_n6.sh <dir with h<height>/ header dirs> <first height> <out.json> [N, default 6]
set -euo pipefail
H=$1; F=$2; OUT=$3; N=${4:-6}
[ "$N" -ge 1 ] && [ "$N" -le 16 ] || { echo "N must be 1..16"; exit 2; }
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT
L=""; for k in $(seq 0 $((N-1))); do L="$L,$H/h$((F+k))"; done
FPL_HASH=poseidon FPL_AGG=1 FPL_HEADERS=${L:1} fpl-stark-m3 wire 10 8 26 --dump2 "$D/inner.txt"
FPL_GPU=1 fpl-stark-wire2 "$D/inner.txt" 12 32 6 "$OUT" --chunks 1
