use std::path::Path;

use sfs_audit::AuditChain;
use sfs_cas::FsCasStore;
use sfs_meta::MetaDb;

pub fn run(root: &Path, dry_run: bool) -> anyhow::Result<()> {
    let meta = MetaDb::open(&root.join("meta"))?;
    let cas = FsCasStore::new(root);
    let mut audit = AuditChain::open(root, 1000)?;
    let reach = sfs_gc::mark_from_metadata(&meta, &cas)?;
    let out = sfs_gc::sweep_unreachable(root, &reach, 0, dry_run, &mut audit)?;
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}
