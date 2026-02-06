#!/usr/bin/env bash
set -euo pipefail
ROOT=${1:-/tmp/sfsroot}
MNT=${2:-/tmp/sfsmnt}
mkdir -p "$MNT"
cargo run -p sfs-cli -- init "$ROOT"
cargo run -p sfs-cli -- mount "$ROOT" "$MNT" --config config/strict.toml
