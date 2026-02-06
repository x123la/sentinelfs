use sfs_common::Result;

pub fn retained_snapshot_ids(root: &std::path::Path) -> Result<Vec<String>> {
    let snaps = crate::list::list_snapshots(root)?;
    Ok(snaps.into_iter().map(|s| s.id).collect())
}
