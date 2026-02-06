use std::path::Path;

use sfs_common::{Result, SentinelConfig};
use sfs_meta::{heads_dir, write_current_atomic, MetaDb};

pub fn init_layout(root: &Path, _cfg: &SentinelConfig) -> Result<()> {
    std::fs::create_dir_all(root.join("meta"))?;
    std::fs::create_dir_all(root.join("cas"))?;
    std::fs::create_dir_all(root.join("audit"))?;
    std::fs::create_dir_all(root.join("keys"))?;
    std::fs::set_permissions(
        root.join("keys"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )?;
    std::fs::create_dir_all(root.join("snapshots").join("descriptors"))?;
    std::fs::create_dir_all(heads_dir(root))?;
    let meta = MetaDb::open(&root.join("meta"))?;
    meta.init_if_empty()?;
    if !heads_dir(root).join("current").exists() {
        write_current_atomic(&heads_dir(root), 1)?;
    }
    Ok(())
}
