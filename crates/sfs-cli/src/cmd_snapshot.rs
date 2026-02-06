use std::path::Path;

use sfs_audit::AuditChain;
use sfs_meta::MetaDb;

pub fn create(root: &Path, name: &str) -> anyhow::Result<()> {
    let meta = MetaDb::open(&root.join("meta"))?;
    let mut audit = AuditChain::open(root, 1000)?;
    let d = sfs_snapshot::create_snapshot(root, &meta, &mut audit, name, 0, true)?;
    println!("{}", serde_json::to_string_pretty(&d)?);
    Ok(())
}

pub fn list(root: &Path) -> anyhow::Result<()> {
    let list = sfs_snapshot::list_snapshots(root)?;
    println!("{}", serde_json::to_string_pretty(&list)?);
    Ok(())
}
