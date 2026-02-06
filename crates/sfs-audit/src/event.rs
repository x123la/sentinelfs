use bincode::Options;
use serde::{Deserialize, Serialize};
use sfs_common::{Decision, Hash32, Operation};

pub const AUDIT_SCHEMA_VERSION: u16 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActorContext {
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
    pub exe: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetContext {
    pub path: String,
    pub inode: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub schema_version: u16,
    pub seq: u64,
    pub ts_wall: String,
    pub ts_mono_ns: u128,
    pub op: Operation,
    pub actor: ActorContext,
    pub target: TargetContext,
    pub decision: Decision,
    pub txn_id: Option<String>,
    pub prev_hash: Hash32,
    pub self_hash: Hash32,
}

impl AuditEvent {
    pub fn compute_hash_without_self(&self) -> sfs_common::Result<Hash32> {
        let mut c = self.clone();
        c.self_hash = Hash32::zero();
        let b = canonical_options()
            .serialize(&c)
            .map_err(|e| sfs_common::SentinelError::Serialize(e.to_string()))?;
        Ok(Hash32(*blake3::hash(&b).as_bytes()))
    }

    pub fn canonical_bytes(&self) -> sfs_common::Result<Vec<u8>> {
        canonical_options()
            .serialize(self)
            .map_err(|e| sfs_common::SentinelError::Serialize(e.to_string()))
    }
}

pub fn canonical_options() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_little_endian()
}
