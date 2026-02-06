use sfs_common::{Result, SentinelError};

use crate::create::SnapshotDescriptor;

pub fn list_snapshots(root: &std::path::Path) -> Result<Vec<SnapshotDescriptor>> {
    let dir = root.join("snapshots").join("descriptors");
    if !dir.exists() {
        return Ok(vec![]);
    }
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        if e.path().extension().map(|x| x == "json").unwrap_or(false) {
            let b = std::fs::read(e.path())?;
            let d: SnapshotDescriptor = serde_json::from_slice(&b)
                .map_err(|er| SentinelError::Serialize(er.to_string()))?;
            out.push(d);
        }
    }
    out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
    Ok(out)
}
