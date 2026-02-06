use std::path::Path;

use sfs_audit::AuditChain;
use sfs_meta::MetaDb;

pub fn run(root: &Path, snapshot_id: &str) -> anyhow::Result<()> {
    let meta = MetaDb::open(&root.join("meta"))?;
    let mut audit = AuditChain::open(root, 1000)?;
    sfs_snapshot::rollback_to_snapshot(root, &meta, &mut audit, snapshot_id, true)?;
    println!("rolled back to {snapshot_id}");
    Ok(())
}
