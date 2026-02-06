# SPEC_DRIFT

Status against requested hardening/spec pass:

- P0-1 true rollback semantics: PASS
  - Snapshot now persists metadata keyspace state (`snapshots/state/<id>.bin`).
  - Rollback restores metadata state and reconciles head pointer.
- P0-2 release(flush=true) identity/error propagation: PASS
  - Write-handle stores opener uid/gid.
  - `release` now propagates commit errors.
- P0-3 write semantics lazy-load + append: PASS
  - First write lazily loads existing bytes.
  - `O_APPEND` honored; `O_TRUNC` initialization handled.
- P0-4 POSIX kind/existence invariants: PASS
  - `unlink` rejects dirs.
  - `rmdir` rejects non-dirs and non-empty dirs.
  - `create/mkdir` return `EEXIST`.
  - `rename` replace/type checks and link accounting in one txn.
- P0-5 audit canonical trailing-byte hardening: PASS
  - Canonical decode no longer allows trailing bytes.

- P1-6 policy on `read` and `setattr`: PASS
- P1-7 real canonical path in policy context: PASS
- P1-8 startup recovery wired in daemon path: PASS
- P1-9 root pointer fallback/reconcile: PASS
- P1-10 periodic signed checkpoints + strict verify: PASS
  - Runtime checkpoint emission/rotation implemented.
  - Strict verify fails on checkpoint anomalies.
- P1-11 fsck unreachable CAS detection: PASS
  - `E_CAS_OBJECT_UNREACHABLE` deterministic output.
- P1-12 subprocess `kill -9` crash tests: PASS
  - Deterministic failpoint pause + kill harness added.

Backend compliance:
- Dual backend API: PASS
- Reproducible default path: PASS (`sled_backend` default)
- RocksDB setup scripts/docs: PASS (scripts under `scripts/setup_rocksdb_deps_*.sh`)
- Parity tests both backends:
  - sled backend parity tests run in local scripts: PASS
  - rocksdb backend parity test in CI job with dependency setup: PASS (CI config)
