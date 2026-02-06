# SentinelFS Architecture

## Request flow

FUSE op -> policy evaluation -> deny/allow audit event -> (for mutations) CAS + metadata txn -> commit audit -> super audit tail sync.

## Metadata backends

`sfs-meta` has compile-time backends behind one API:
- `sled_backend` (default feature in crate; reproducible local default path)
- `rocksdb_backend` (optional hardened backend)

Workspace binaries pin `sled_backend` in `Cargo.toml`.

RocksDB setup helpers:
- `scripts/setup_rocksdb_deps_debian.sh`
- `scripts/setup_rocksdb_deps_fedora.sh`
- `scripts/setup_rocksdb_deps_arch.sh`

## Crash boundaries with deterministic failpoints

Configured by `SFS_FAILPOINT`:
- `cas.before_rename`
- `cas.after_rename_before_dir_fsync`
- `meta.before_batch_commit`
- `meta.after_batch_commit_before_audit`
- `rootptr.before_rename`
- `rootptr.after_rename_before_dir_fsync`
- `audit.before_append`

## Checkpoints

- Audit events are hash-chained.
- Every `checkpoint_every` events, a signed checkpoint is emitted into `audit/checkpoints/`.
- Signing key rotates every 10 checkpoint intervals; prior keys are retained in `keys/audit-<keyid>.sk`.
