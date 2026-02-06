use std::path::Path;

use sfs_common::SentinelConfig;
use sfs_meta::{heads_dir, write_current_atomic, MetaDb};

pub fn run(root: &Path) -> anyhow::Result<()> {
    let _cfg = SentinelConfig::default();
    std::fs::create_dir_all(root.join("meta"))?;
    std::fs::create_dir_all(root.join("cas"))?;
    std::fs::create_dir_all(root.join("audit"))?;
    std::fs::create_dir_all(root.join("snapshots/descriptors"))?;
    std::fs::create_dir_all(heads_dir(root))?;
    let meta = MetaDb::open(&root.join("meta"))?;
    meta.init_if_empty()?;
    if !heads_dir(root).join("current").exists() {
        write_current_atomic(&heads_dir(root), 1)?;
    }
    println!("initialized {}", root.display());
    Ok(())
}
