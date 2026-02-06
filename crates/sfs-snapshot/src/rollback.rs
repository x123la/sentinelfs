use sfs_audit::{ActorContext, AuditChain, TargetContext};
use sfs_common::{Decision, Operation, Result, SentinelError};
use sfs_meta::{heads_dir, schema::*, super_key, write_current_atomic, MetaDb};

use crate::list::list_snapshots;
use crate::state::read_state;

pub fn rollback_to_snapshot(
    root: &std::path::Path,
    meta: &MetaDb,
    audit: &mut AuditChain,
    snapshot_id: &str,
    strict_sync: bool,
) -> Result<()> {
    let snaps = list_snapshots(root)?;
    let target = snaps
        .iter()
        .find(|s| s.id == snapshot_id)
        .ok_or_else(|| SentinelError::NotFound("snapshot".into()))?;

    let epoch_v = meta
        .get_super(S_CURRENT_EPOCH)?
        .ok_or_else(|| SentinelError::InvalidData("epoch missing".into()))?;
    let arr: [u8; 8] = epoch_v
        .as_slice()
        .try_into()
        .map_err(|_| SentinelError::InvalidData("epoch size".into()))?;
    let epoch = u64::from_le_bytes(arr);

    // Restore the exact metadata snapshot state, then atomically reconcile head pointer.
    let state = read_state(root, &target.id)?;
    let mut rows = state.rows;
    upsert_super(
        &mut rows,
        S_CURRENT_ROOT_SEQ,
        &target.root_seq.to_le_bytes(),
    );
    upsert_super(&mut rows, S_CURRENT_EPOCH, &(epoch + 1).to_le_bytes());
    meta.restore_all(&rows, strict_sync)?;
    write_current_atomic(&heads_dir(root), target.root_seq)?;

    let ev = audit.append(
        Operation::SnapshotRollback,
        ActorContext {
            uid: 0,
            gid: 0,
            pid: std::process::id(),
            exe: "sfs-daemon".into(),
        },
        TargetContext {
            path: format!("snapshot:{}", target.id),
            inode: 1,
        },
        Decision::Allow,
        None,
    )?;
    meta.put_super(S_AUDIT_TAIL_HASH, &ev.self_hash.0)?;
    audit.maybe_checkpoint(target.root_seq, Some(target.id.clone()))?;

    Ok(())
}

fn upsert_super(rows: &mut Vec<(Vec<u8>, Vec<u8>)>, key: &str, value: &[u8]) {
    let k = super_key(key);
    if let Some((_, v)) = rows.iter_mut().find(|(rk, _)| *rk == k) {
        *v = value.to_vec();
        return;
    }
    rows.push((k, value.to_vec()));
    rows.sort_by(|a, b| a.0.cmp(&b.0));
}
