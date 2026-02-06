use serde::{Deserialize, Serialize};

use sfs_audit::{ActorContext, AuditChain, TargetContext};
use sfs_common::{Decision, Operation, Result, SentinelError};
use sfs_meta::{schema::*, MetaDb};

use crate::state::{write_state_atomic, MetadataSnapshot};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotDescriptor {
    pub id: String,
    pub name: String,
    pub root_seq: u64,
    pub audit_tail_hash: String,
    pub policy_digest: String,
    pub created_at: String,
    #[serde(default)]
    pub state_file: String,
}

pub fn create_snapshot(
    root: &std::path::Path,
    meta: &MetaDb,
    audit: &mut AuditChain,
    name: &str,
    dirty_writers: usize,
    fail_if_dirty: bool,
) -> Result<SnapshotDescriptor> {
    if fail_if_dirty && dirty_writers > 0 {
        return Err(SentinelError::InvalidData("dirty writers present".into()));
    }
    let root_seq = read_u64(meta, S_CURRENT_ROOT_SEQ)?;
    let policy = meta.get_super(S_POLICY_DIGEST)?.unwrap_or(vec![0; 32]);
    let id = uuid::Uuid::new_v4().to_string();
    let state = MetadataSnapshot {
        rows: meta.dump_all()?,
    };
    write_state_atomic(root, &id, &state)?;

    let d = SnapshotDescriptor {
        id: id.clone(),
        name: name.to_string(),
        root_seq,
        audit_tail_hash: audit.tail_hash().to_hex(),
        policy_digest: hex::encode(policy),
        created_at: sfs_common::now_rfc3339(),
        state_file: format!("snapshots/state/{id}.bin"),
    };
    let dir = root.join("snapshots").join("descriptors");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join(format!("{}.json", d.id)),
        serde_json::to_vec_pretty(&d).map_err(|e| SentinelError::Serialize(e.to_string()))?,
    )?;
    let ev = audit.append(
        Operation::SnapshotCreate,
        ActorContext {
            uid: 0,
            gid: 0,
            pid: std::process::id(),
            exe: "sfs-daemon".into(),
        },
        TargetContext {
            path: format!("snapshot:{}", d.id),
            inode: 1,
        },
        Decision::Allow,
        None,
    )?;
    meta.put_super(S_AUDIT_TAIL_HASH, &ev.self_hash.0)?;
    audit.maybe_checkpoint(root_seq, Some(d.id.clone()))?;
    Ok(d)
}

fn read_u64(meta: &MetaDb, key: &str) -> Result<u64> {
    let v = meta
        .get_super(key)?
        .ok_or_else(|| SentinelError::InvalidData(format!("missing {key}")))?;
    let arr: [u8; 8] = v
        .as_slice()
        .try_into()
        .map_err(|_| SentinelError::InvalidData("u64 len".into()))?;
    Ok(u64::from_le_bytes(arr))
}
