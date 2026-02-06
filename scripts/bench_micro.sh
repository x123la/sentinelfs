#!/usr/bin/env bash
set -euo pipefail
ROOT=${1:-/tmp/sfsbench}
mkdir -p "$ROOT"
time dd if=/dev/zero of="$ROOT/blob.bin" bs=1M count=64 status=none
time sha256sum "$ROOT/blob.bin" >/dev/null
rm -f "$ROOT/blob.bin"
