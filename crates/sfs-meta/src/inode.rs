use serde::{Deserialize, Serialize};
use sfs_common::{Hash32, InodeKind};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ContentRef {
    None,
    Manifest(Hash32),
    DirTree,
    Symlink(Vec<u8>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InodeRecord {
    pub inode_id: u64,
    pub kind: InodeKind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub size: u64,
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
    pub content_ref: ContentRef,
    pub version_seq: u64,
    pub flags: u64,
    pub label_bits: u64,
}

impl InodeRecord {
    pub fn new_dir(inode_id: u64, mode: u32, uid: u32, gid: u32, ts: i64) -> Self {
        Self {
            inode_id,
            kind: InodeKind::Dir,
            mode,
            uid,
            gid,
            nlink: 1,
            size: 0,
            atime: ts,
            mtime: ts,
            ctime: ts,
            content_ref: ContentRef::DirTree,
            version_seq: 0,
            flags: 0,
            label_bits: 0,
        }
    }

    pub fn new_file(inode_id: u64, mode: u32, uid: u32, gid: u32, ts: i64) -> Self {
        Self {
            inode_id,
            kind: InodeKind::File,
            mode,
            uid,
            gid,
            nlink: 1,
            size: 0,
            atime: ts,
            mtime: ts,
            ctime: ts,
            content_ref: ContentRef::None,
            version_seq: 0,
            flags: 0,
            label_bits: 0,
        }
    }
}
