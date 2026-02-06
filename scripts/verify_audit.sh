#!/usr/bin/env bash
set -euo pipefail
ROOT=${1:-/tmp/sfsroot}
cargo run -p sfs-cli -- audit-verify --root "$ROOT" --strict
