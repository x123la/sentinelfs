use std::path::Path;

use sfs_common::{Result, SentinelError};

use crate::layout::object_path;
use crate::object::{decode_object, hash_payload};

pub fn verify_object(root: &Path, hex: &str) -> Result<()> {
    let p = object_path(root, hex);
    let bytes = std::fs::read(p)?;
    let obj = decode_object(&bytes)?;
    let calc = hash_payload(&obj.payload).to_hex();
    if calc != hex {
        return Err(SentinelError::InvalidData("object hash mismatch".into()));
    }
    Ok(())
}

pub fn cleanup_orphan_temps(root: &Path) -> Result<u64> {
    let mut removed = 0;
    let cas_root = root.join("cas");
    if !cas_root.exists() {
        return Ok(0);
    }
    for e in walkdir::WalkDir::new(cas_root)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if !e.file_type().is_file() {
            continue;
        }
        let name = e.file_name().to_string_lossy();
        if name.contains(".tmp.") {
            std::fs::remove_file(e.path())?;
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::object::{decode_object, encode_object, ObjectType};

    #[test]
    fn object_crc_roundtrip() {
        let p = b"hello world";
        let enc = encode_object(ObjectType::Chunk, p);
        let dec = decode_object(&enc).expect("decode");
        assert_eq!(dec.payload, p);
    }

    #[test]
    fn object_crc_detects_corruption() {
        let p = b"abc";
        let mut enc = encode_object(ObjectType::Chunk, p);
        enc[17] ^= 1;
        assert!(decode_object(&enc).is_err());
    }

    #[test]
    fn orphan_cleanup() {
        let t = TempDir::new().expect("tempdir");
        let p = t.path().join("cas/a.tmp.1");
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        std::fs::write(&p, b"x").expect("write");
        let n = cleanup_orphan_temps(t.path()).expect("cleanup");
        assert_eq!(n, 1);
    }
}
