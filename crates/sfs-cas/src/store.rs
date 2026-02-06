use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use sfs_common::{hit, FailPoint, Hash32, Result, SentinelError};

use crate::layout::{object_path, temp_object_path};
use crate::object::{
    decode_object, encode_object, hash_payload, Manifest, ObjectRecord, ObjectType,
};

#[derive(Debug, Clone)]
pub struct FsCasStore {
    pub root: PathBuf,
}

impl FsCasStore {
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
        }
    }

    pub fn put_chunk(&self, bytes: &[u8]) -> Result<Hash32> {
        let hash = hash_payload(bytes);
        self.put_with_hash(&hash, ObjectType::Chunk, bytes)?;
        Ok(hash)
    }

    pub fn put_manifest(&self, manifest: &Manifest) -> Result<Hash32> {
        let payload =
            bincode::serialize(manifest).map_err(|e| SentinelError::Serialize(e.to_string()))?;
        let hash = hash_payload(&payload);
        self.put_with_hash(&hash, ObjectType::Manifest, &payload)?;
        Ok(hash)
    }

    pub fn get_object(&self, hash: &Hash32, verify: bool) -> Result<ObjectRecord> {
        let hex = hash.to_hex();
        let p = object_path(&self.root, &hex);
        let bytes = fs::read(&p)?;
        let rec = decode_object(&bytes)?;
        if verify {
            let calc = hash_payload(&rec.payload);
            if calc != *hash {
                return Err(SentinelError::InvalidData("hash mismatch".into()));
            }
        }
        Ok(rec)
    }

    pub fn load_manifest(&self, hash: &Hash32, verify: bool) -> Result<Manifest> {
        let rec = self.get_object(hash, verify)?;
        if rec.kind != ObjectType::Manifest {
            return Err(SentinelError::InvalidData("not manifest".into()));
        }
        bincode::deserialize(&rec.payload).map_err(|e| SentinelError::Serialize(e.to_string()))
    }

    fn put_with_hash(&self, hash: &Hash32, kind: ObjectType, payload: &[u8]) -> Result<()> {
        let hex = hash.to_hex();
        let final_path = object_path(&self.root, &hex);
        if final_path.exists() {
            return Ok(());
        }
        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = temp_object_path(&final_path);
        let bytes = encode_object(kind, payload);
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        let decoded = decode_object(&bytes)?;
        if hash_payload(&decoded.payload) != *hash {
            let _ = fs::remove_file(&tmp);
            return Err(SentinelError::InvalidData(
                "failed post-write verify".into(),
            ));
        }

        hit(FailPoint::CasBeforeRename)?;
        fs::rename(&tmp, &final_path)?;
        hit(FailPoint::CasAfterRenameBeforeDirFsync)?;

        if let Some(parent) = final_path.parent() {
            let dir = File::open(parent)?;
            dir.sync_all()?;
        }
        Ok(())
    }
}
