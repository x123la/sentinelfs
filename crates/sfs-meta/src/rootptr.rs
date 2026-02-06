use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use sfs_common::{hit, FailPoint, Result, SentinelError};

const MAGIC: &[u8; 8] = b"SFSROOT1";
const VERSION: u8 = 1;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RootPointer {
    pub root_seq: u64,
    pub written_at_unix_ns: u128,
}

fn encode(ptr: &RootPointer) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&ptr.root_seq.to_le_bytes());
    out.extend_from_slice(&ptr.written_at_unix_ns.to_le_bytes());
    let digest = blake3::hash(&out);
    out.extend_from_slice(&digest.as_bytes()[0..16]);
    out
}

fn decode(bytes: &[u8]) -> Result<RootPointer> {
    if bytes.len() != 8 + 1 + 8 + 16 + 16 {
        return Err(SentinelError::InvalidData("root ptr size".into()));
    }
    if &bytes[0..8] != MAGIC {
        return Err(SentinelError::InvalidData("root ptr magic".into()));
    }
    if bytes[8] != VERSION {
        return Err(SentinelError::InvalidData("root ptr version".into()));
    }
    let digest = blake3::hash(&bytes[..33]);
    if digest.as_bytes()[0..16] != bytes[33..49] {
        return Err(SentinelError::InvalidData("root ptr checksum".into()));
    }
    let mut rs = [0_u8; 8];
    rs.copy_from_slice(&bytes[9..17]);
    let mut ts = [0_u8; 16];
    ts.copy_from_slice(&bytes[17..33]);
    Ok(RootPointer {
        root_seq: u64::from_le_bytes(rs),
        written_at_unix_ns: u128::from_le_bytes(ts),
    })
}

pub fn write_current_atomic(heads_dir: &Path, root_seq: u64) -> Result<()> {
    std::fs::create_dir_all(heads_dir)?;
    let current = heads_dir.join("current");
    let temp = heads_dir.join("current.new");
    let data = encode(&RootPointer {
        root_seq,
        written_at_unix_ns: sfs_common::now_unix_ns(),
    });
    {
        let mut f = File::create(&temp)?;
        f.write_all(&data)?;
        f.sync_all()?;
    }
    hit(FailPoint::RootPtrBeforeRename)?;
    std::fs::rename(&temp, &current)?;
    hit(FailPoint::RootPtrAfterRenameBeforeDirFsync)?;
    let dir = File::open(heads_dir)?;
    dir.sync_all()?;
    Ok(())
}

pub fn read_current_recover(heads_dir: &Path) -> Result<RootPointer> {
    let current = heads_dir.join("current");
    let new = heads_dir.join("current.new");

    if current.exists() {
        let mut b = Vec::new();
        File::open(&current)?.read_to_end(&mut b)?;
        match decode(&b) {
            Ok(ptr) => {
                if new.exists() {
                    let _ = std::fs::remove_file(&new);
                }
                return Ok(ptr);
            }
            Err(cur_err) => {
                if new.exists() {
                    let mut nb = Vec::new();
                    File::open(&new)?.read_to_end(&mut nb)?;
                    if let Ok(ptr) = decode(&nb) {
                        std::fs::rename(&new, &current)?;
                        return Ok(ptr);
                    }
                }
                return Err(cur_err);
            }
        }
    }

    if new.exists() {
        let mut b = Vec::new();
        File::open(&new)?.read_to_end(&mut b)?;
        let ptr = decode(&b)?;
        std::fs::rename(&new, &current)?;
        return Ok(ptr);
    }

    Err(SentinelError::NotFound("root pointer missing".into()))
}

pub fn heads_dir(root: &Path) -> PathBuf {
    root.join("snapshots").join("heads")
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn rootptr_roundtrip_and_recover() {
        let t = TempDir::new().expect("tempdir");
        let h = t.path().join("heads");
        write_current_atomic(&h, 7).expect("write");
        let p = read_current_recover(&h).expect("read");
        assert_eq!(p.root_seq, 7);
    }

    #[test]
    fn rootptr_prefers_current() {
        let t = TempDir::new().expect("tempdir");
        let h = t.path().join("heads");
        write_current_atomic(&h, 8).expect("write");
        std::fs::write(h.join("current.new"), b"bad").expect("write bad");
        let p = read_current_recover(&h).expect("recover");
        assert_eq!(p.root_seq, 8);
    }

    #[test]
    fn rootptr_recovers_from_corrupt_current_using_new() {
        let t = TempDir::new().expect("tempdir");
        let h = t.path().join("heads");
        write_current_atomic(&h, 11).expect("write");
        let valid_new = encode(&RootPointer {
            root_seq: 12,
            written_at_unix_ns: sfs_common::now_unix_ns(),
        });
        std::fs::write(h.join("current.new"), valid_new).expect("write new");
        std::fs::write(h.join("current"), b"corrupt").expect("corrupt current");
        let p = read_current_recover(&h).expect("recover");
        assert_eq!(p.root_seq, 12);
    }
}
