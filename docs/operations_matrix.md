# Operations Matrix

- `lookup/getattr/readdir/statfs`: metadata reads only.
- `open/read`: policy decision + audit.
- `write/flush/fsync/release`: policy decision, CAS writes, metadata txn, commit audit.
- `create/mkdir/unlink/rmdir/rename/setattr`: policy decision + one metadata transaction + audit.
- `snapshot create/rollback`: quiesce/epoch semantics in snapshot subsystem + audit event.
- `audit verify --strict`: fails on truncation, hash mismatch, or checkpoint anomaly.

POSIX safety checks:
- `create/mkdir`: return `EEXIST` on existing destination.
- `unlink`: rejects directories (`EISDIR`).
- `rmdir`: rejects non-directories (`ENOTDIR`) and non-empty dirs (`ENOTEMPTY`).
- `rename`: atomic single-batch metadata move with replace/type checks.
