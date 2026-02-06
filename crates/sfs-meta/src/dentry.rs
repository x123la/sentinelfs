use serde::{Deserialize, Serialize};
use sfs_common::InodeKind;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DentryRecord {
    pub parent: u64,
    pub name: Vec<u8>,
    pub child: u64,
    pub kind: InodeKind,
}
