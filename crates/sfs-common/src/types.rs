use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Hash32(pub [u8; 32]);

impl Hash32 {
    pub fn zero() -> Self {
        Self([0; 32])
    }
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
    pub fn from_hex(v: &str) -> crate::Result<Self> {
        let bytes = hex::decode(v).map_err(|e| crate::SentinelError::InvalidData(e.to_string()))?;
        if bytes.len() != 32 {
            return Err(crate::SentinelError::InvalidData("hash len".into()));
        }
        let mut arr = [0_u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Epoch(pub u64);

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct InodeId(pub u64);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Operation {
    Lookup,
    Getattr,
    Readdir,
    Open,
    Read,
    Write,
    Flush,
    Fsync,
    Release,
    Create,
    Mkdir,
    Unlink,
    Rmdir,
    Rename,
    Setattr,
    Statfs,
    SnapshotCreate,
    SnapshotRollback,
    Gc,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
    ImplicitAllow,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum MountMode {
    Strict,
    Perf,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum InodeKind {
    File,
    Dir,
    Symlink,
}
