# Crash Recovery

## Startup sequence

1. Open metadata backend and recover WAL/journal.
2. Reconcile root pointer against metadata super:
   - if `current` valid and matches `current_root_seq`, keep it;
   - if `current` corrupt, try `current.new`;
   - if mismatch/missing, rewrite pointer from metadata super.
3. Remove orphan CAS temp files (`*.tmp.*`).
4. Validate/repair `next_inode_id` monotonicity (`next = max_inode + 1` if stale).
5. Verify audit chain (and checkpoints in strict mode).

## Verified failure points

- CAS before rename and after rename before dir fsync.
- metadata before batch commit and after batch commit before audit append.
- root pointer before rename and after rename before dir fsync.

Recovery tests assert I1/I2 after each restart cycle.

Subprocess kill tests (`kill -9`) cover:
- CAS commit boundary pause + kill
- metadata batch boundary pause + kill
- root pointer swap boundary pause + kill
