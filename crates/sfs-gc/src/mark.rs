use sfs_cas::FsCasStore;
use sfs_common::{Result, SentinelError};
use sfs_meta::{inode::ContentRef, schema::K_INODE, MetaDb};

use crate::ReachabilitySet;

pub fn mark_from_metadata(meta: &MetaDb, cas: &FsCasStore) -> Result<ReachabilitySet> {
    let mut set = ReachabilitySet::default();
    let rows = meta.scan_prefix(vec![K_INODE])?;
    for (_, v) in rows {
        let inode: sfs_meta::inode::InodeRecord =
            bincode::deserialize(&v).map_err(|e| SentinelError::Serialize(e.to_string()))?;
        if let ContentRef::Manifest(h) = inode.content_ref {
            set.mark_hash(&h);
            let m = cas.load_manifest(&h, false)?;
            for c in m.chunks {
                set.mark_hash(&c);
            }
        }
    }
    Ok(set)
}
