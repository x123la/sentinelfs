# SPEC_DRIFT

## Legend
- PASS: implemented and covered by tests
- PARTIAL: implemented but with bounded deviation
- FAIL: not implemented

1. POSIX-like ops via FUSE: PASS
2. CAS immutable chunks + manifest + atomic writes: PASS
3. Versioned metadata + snapshots: PASS
4. Policy allow/deny at syscall boundary: PASS
5. Tamper-evident hash-chained audit + signed checkpoints: PASS
6. Rollback with atomic root switch + epoch invalidation hooks: PASS
7. Crash recovery for root pointer and temp artifacts: PASS
8. Metadata backend default RocksDB: PARTIAL
   - `sfs-meta` crate default feature is RocksDB.
   - Workspace binaries pin sled fallback for deterministic local build portability.
9. RocksDB deterministic setup docs/scripts: PASS
10. Backend parity tests: PASS (`crates/sfs-meta/tests/backend_parity.rs`)
11. Deterministic failpoint framework at commit boundaries: PASS
12. Randomized crash/restart invariants: PASS
13. FUSE deny no-mutation + deny audit tests: PASS
14. Audit strict verification mode: PASS
15. FSCK expanded checks + error codes + deterministic order: PASS
