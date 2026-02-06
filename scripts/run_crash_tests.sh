#!/usr/bin/env bash
set -euo pipefail
cargo test --workspace --exclude sfs-meta --test kill_during_commit --test kill_during_root_swap --test orphan_temp_recovery --test failpoint_recovery --test kill9_boundaries
