#!/usr/bin/env bash
set -euo pipefail
cargo test --workspace --exclude sfs-meta --test basic_fs --test rename_atomic --test snapshot_rollback --test policy_enforcement --test audit_chain --test failpoint_recovery --test randomized_crash_restart
cargo test -p sfs-meta --no-default-features --features sled_backend --test backend_parity
