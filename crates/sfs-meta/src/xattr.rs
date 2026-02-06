use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XattrRecord {
    pub inode: u64,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}
