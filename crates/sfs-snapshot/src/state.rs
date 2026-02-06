use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use sfs_common::{Result, SentinelError};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MetadataSnapshot {
    pub rows: Vec<(Vec<u8>, Vec<u8>)>,
}

pub fn state_dir(root: &Path) -> PathBuf {
    root.join("snapshots").join("state")
}

pub fn state_path(root: &Path, snapshot_id: &str) -> PathBuf {
    state_dir(root).join(format!("{snapshot_id}.bin"))
}

pub fn write_state_atomic(root: &Path, snapshot_id: &str, state: &MetadataSnapshot) -> Result<()> {
    let dir = state_dir(root);
    std::fs::create_dir_all(&dir)?;
    let final_path = state_path(root, snapshot_id);
    let tmp = final_path.with_extension(format!(
        "bin.tmp.{}.{}",
        std::process::id(),
        sfs_common::now_unix_ns()
    ));
    let bytes = bincode::serialize(state).map_err(|e| SentinelError::Serialize(e.to_string()))?;
    {
        let mut f = File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &final_path)?;
    File::open(&dir)?.sync_all()?;
    Ok(())
}

pub fn read_state(root: &Path, snapshot_id: &str) -> Result<MetadataSnapshot> {
    let bytes = std::fs::read(state_path(root, snapshot_id))?;
    bincode::deserialize(&bytes).map_err(|e| SentinelError::Serialize(e.to_string()))
}
