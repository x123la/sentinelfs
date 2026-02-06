use sfs_common::{Result, SentinelError};

use crate::schema::{S_CURRENT_ROOT_SEQ, S_NEXT_INODE_ID};
use crate::{heads_dir, read_current_recover, write_current_atomic, MetaDb};

pub fn startup_recovery(root: &std::path::Path, meta: &MetaDb) -> Result<()> {
    let root_seq = read_u64_super(meta, S_CURRENT_ROOT_SEQ)?;
    let pointer = read_current_recover(&heads_dir(root));
    match pointer {
        Ok(ptr) if ptr.root_seq == root_seq => {}
        _ => write_current_atomic(&heads_dir(root), root_seq)?,
    }

    let next = meta
        .get_super(S_NEXT_INODE_ID)?
        .ok_or_else(|| SentinelError::InvalidData("next inode missing".into()))?;
    if next.len() != 8 {
        return Err(SentinelError::InvalidData("next inode size".into()));
    }
    let next_id = u64::from_le_bytes(
        next.as_slice()
            .try_into()
            .map_err(|_| SentinelError::InvalidData("next inode size".into()))?,
    );
    let max_inode = meta
        .list_inodes()?
        .into_iter()
        .map(|i| i.inode_id)
        .max()
        .unwrap_or(1);
    if next_id <= max_inode {
        meta.put_super(S_NEXT_INODE_ID, &(max_inode + 1).to_le_bytes())?;
    }
    cleanup_orphan_cas_temps(&root.join("cas"))?;
    Ok(())
}

fn read_u64_super(meta: &MetaDb, key: &str) -> Result<u64> {
    let v = meta
        .get_super(key)?
        .ok_or_else(|| SentinelError::InvalidData(format!("missing {key}")))?;
    let arr: [u8; 8] = v
        .as_slice()
        .try_into()
        .map_err(|_| SentinelError::InvalidData(format!("{key} size")))?;
    Ok(u64::from_le_bytes(arr))
}

fn cleanup_orphan_cas_temps(cas_root: &std::path::Path) -> Result<()> {
    if !cas_root.exists() {
        return Ok(());
    }
    let mut stack = vec![cas_root.to_path_buf()];
    while let Some(p) = stack.pop() {
        for e in std::fs::read_dir(&p)? {
            let e = e?;
            let path = e.path();
            let ft = e.file_type()?;
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.contains(".tmp.") {
                    std::fs::remove_file(e.path())?;
                }
            }
        }
    }
    Ok(())
}
