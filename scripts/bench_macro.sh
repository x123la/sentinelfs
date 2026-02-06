#!/usr/bin/env bash
set -euo pipefail
ROOT=${1:-/tmp/sfsbench_macro}
mkdir -p "$ROOT"
for i in $(seq 1 1000); do
  echo "line $i" >> "$ROOT/log.txt"
  if (( i % 200 == 0 )); then cp "$ROOT/log.txt" "$ROOT/log.$i.snap"; fi
done
wc -l "$ROOT/log.txt"
