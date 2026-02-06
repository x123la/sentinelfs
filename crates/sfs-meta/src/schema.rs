pub const K_INODE: u8 = b'I';
pub const K_DENTRY: u8 = b'D';
pub const K_XATTR: u8 = b'X';
pub const K_SUPER: u8 = b'S';
pub const K_VERSION: u8 = b'V';

pub fn inode_key(inode_id: u64) -> Vec<u8> {
    let mut k = vec![K_INODE];
    k.extend_from_slice(&inode_id.to_be_bytes());
    k
}

pub fn dentry_key(parent: u64, name: &[u8]) -> Vec<u8> {
    let mut k = vec![K_DENTRY];
    k.extend_from_slice(&parent.to_be_bytes());
    k.push(0);
    k.extend_from_slice(name);
    k
}

pub fn xattr_key(inode_id: u64, key: &[u8]) -> Vec<u8> {
    let mut k = vec![K_XATTR];
    k.extend_from_slice(&inode_id.to_be_bytes());
    k.push(0);
    k.extend_from_slice(key);
    k
}

pub fn super_key(name: &str) -> Vec<u8> {
    let mut k = vec![K_SUPER];
    k.extend_from_slice(name.as_bytes());
    k
}

pub fn version_key(seq: u64, subtype: u8) -> Vec<u8> {
    let mut k = vec![K_VERSION];
    k.extend_from_slice(&seq.to_be_bytes());
    k.push(subtype);
    k
}

pub const S_CURRENT_ROOT_SEQ: &str = "current_root_seq";
pub const S_NEXT_INODE_ID: &str = "next_inode_id";
pub const S_CURRENT_EPOCH: &str = "current_epoch";
pub const S_AUDIT_TAIL_HASH: &str = "audit_tail_hash";
pub const S_POLICY_DIGEST: &str = "policy_digest";
