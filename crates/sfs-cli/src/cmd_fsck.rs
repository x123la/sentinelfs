use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use sfs_audit::{verify_chain_mode, AuditChain};
use sfs_cas::FsCasStore;
use sfs_meta::{
    inode::ContentRef,
    schema::{K_INODE, S_AUDIT_TAIL_HASH, S_CURRENT_ROOT_SEQ},
    MetaDb,
};
use sfs_snapshot::MetadataSnapshot;

#[derive(Debug, Clone, serde::Serialize)]
struct FsckError {
    code: &'static str,
    detail: String,
}

pub fn run(root: &Path, as_json: bool) -> anyhow::Result<()> {
    let meta = MetaDb::open(&root.join("meta"))?;
    let cas = FsCasStore::new(root);

    let mut errors: Vec<FsckError> = Vec::new();

    let inodes = meta.list_inodes()?;
    let inode_map: BTreeMap<u64, sfs_meta::inode::InodeRecord> =
        inodes.iter().map(|i| (i.inode_id, i.clone())).collect();

    let mut parent_count: BTreeMap<u64, u64> = BTreeMap::new();
    for i in inode_map.keys() {
        parent_count.insert(*i, 0);
    }

    let mut referenced_objects: BTreeSet<String> = BTreeSet::new();

    for inode in inodes {
        if let ContentRef::Manifest(h) = inode.content_ref {
            referenced_objects.insert(h.to_hex());
            match cas.load_manifest(&h, true) {
                Ok(m) => {
                    let mut total = 0_u64;
                    for c in m.chunks {
                        referenced_objects.insert(c.to_hex());
                        match cas.get_object(&c, true) {
                            Ok(obj) => total += obj.payload.len() as u64,
                            Err(e) => errors.push(FsckError {
                                code: "E_CAS_CHUNK_MISSING",
                                detail: format!(
                                    "inode {} chunk {}: {}",
                                    inode.inode_id,
                                    c.to_hex(),
                                    e
                                ),
                            }),
                        }
                    }
                    if m.file_len != inode.size {
                        errors.push(FsckError {
                            code: "E_INODE_SIZE_MISMATCH",
                            detail: format!(
                                "inode {} size {} manifest {}",
                                inode.inode_id, inode.size, m.file_len
                            ),
                        });
                    }
                    if total < m.file_len {
                        errors.push(FsckError {
                            code: "E_MANIFEST_TOTAL_SHORT",
                            detail: format!(
                                "inode {} chunks total {} file_len {}",
                                inode.inode_id, total, m.file_len
                            ),
                        });
                    }
                }
                Err(e) => errors.push(FsckError {
                    code: "E_MANIFEST_MISSING",
                    detail: format!("inode {} manifest {}: {}", inode.inode_id, h.to_hex(), e),
                }),
            }
        }
    }

    // Include objects reachable from retained snapshot metadata states.
    let snapshot_state_dir = root.join("snapshots").join("state");
    if snapshot_state_dir.exists() {
        let mut state_files = std::fs::read_dir(&snapshot_state_dir)?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().map(|x| x == "bin").unwrap_or(false))
            .collect::<Vec<_>>();
        state_files.sort();
        for p in state_files {
            let b = std::fs::read(&p)?;
            let state: MetadataSnapshot = bincode::deserialize(&b)?;
            for (k, v) in state.rows {
                if k.first().copied() != Some(K_INODE) {
                    continue;
                }
                let inode: sfs_meta::inode::InodeRecord = bincode::deserialize(&v)?;
                if let ContentRef::Manifest(h) = inode.content_ref {
                    referenced_objects.insert(h.to_hex());
                    if let Ok(m) = cas.load_manifest(&h, false) {
                        for c in m.chunks {
                            referenced_objects.insert(c.to_hex());
                        }
                    }
                }
            }
        }
    }

    for (k, v) in meta.scan_prefix(vec![b'D'])? {
        let d: sfs_meta::dentry::DentryRecord = bincode::deserialize(&v)?;

        if !inode_map.contains_key(&d.parent) {
            errors.push(FsckError {
                code: "E_DENTRY_BAD_PARENT",
                detail: format!(
                    "dentry {:?} parent {} missing",
                    String::from_utf8_lossy(&d.name),
                    d.parent
                ),
            });
        } else if inode_map
            .get(&d.parent)
            .map(|i| i.kind != sfs_common::InodeKind::Dir)
            .unwrap_or(true)
        {
            errors.push(FsckError {
                code: "E_DENTRY_PARENT_NOT_DIR",
                detail: format!(
                    "dentry {:?} parent {} not dir",
                    String::from_utf8_lossy(&d.name),
                    d.parent
                ),
            });
        }

        if !inode_map.contains_key(&d.child) {
            errors.push(FsckError {
                code: "E_DENTRY_CHILD_MISSING",
                detail: format!(
                    "dentry {:?} child {} missing",
                    String::from_utf8_lossy(&d.name),
                    d.child
                ),
            });
        } else if let Some(c) = parent_count.get_mut(&d.child) {
            *c += 1;
        }

        if k.is_empty() {
            errors.push(FsckError {
                code: "E_INTERNAL_KEY_EMPTY",
                detail: "empty key observed".into(),
            });
        }
    }

    for (ino, nparents) in parent_count {
        if ino == 1 {
            continue;
        }
        if nparents == 0 {
            errors.push(FsckError {
                code: "E_ORPHAN_INODE",
                detail: format!("inode {} has no parent", ino),
            });
        }
    }

    let chain = AuditChain::open(root, 1000)?;
    let audit = verify_chain_mode(&chain, true)?;
    if !audit.ok {
        errors.push(FsckError {
            code: "E_AUDIT_CHAIN",
            detail: format!("{:?}", audit.first_error),
        });
    }

    if let Some(tail) = meta.get_super(S_AUDIT_TAIL_HASH)? {
        if tail.len() == 32 {
            let chain_tail = chain.tail_hash();
            if tail != chain_tail.0 {
                errors.push(FsckError {
                    code: "E_AUDIT_TAIL_MISMATCH",
                    detail: "super audit tail hash differs from chain tail".into(),
                });
            }
        }
    }

    if meta.get_super(S_CURRENT_ROOT_SEQ)?.is_none() {
        errors.push(FsckError {
            code: "E_ROOT_SEQ_MISSING",
            detail: "missing super current_root_seq".into(),
        });
    }

    let cas_root = root.join("cas").join("blake3");
    if cas_root.exists() {
        let mut objects = BTreeSet::<String>::new();
        for e in walkdir::WalkDir::new(cas_root)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if !e.file_type().is_file() {
                continue;
            }
            if e.path().extension().map(|x| x == "obj").unwrap_or(false) {
                if let Some(stem) = e.path().file_stem() {
                    objects.insert(stem.to_string_lossy().to_string());
                }
            }
        }
        for obj in objects {
            if !referenced_objects.contains(&obj) {
                errors.push(FsckError {
                    code: "E_CAS_OBJECT_UNREACHABLE",
                    detail: format!("unreachable cas object {}", obj),
                });
            }
        }
    }

    errors.sort_by(|a, b| a.code.cmp(b.code).then(a.detail.cmp(&b.detail)));

    let report = serde_json::json!({
        "ok": errors.is_empty(),
        "errors": errors,
        "audit": audit,
        "referenced_objects": referenced_objects,
    });

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("FSCK ok={}", report["ok"]);
        if let Some(arr) = report["errors"].as_array() {
            for e in arr {
                println!("{}: {}", e["code"], e["detail"]);
            }
        }
    }

    if !report["ok"].as_bool().unwrap_or(false) {
        anyhow::bail!("fsck failed");
    }
    Ok(())
}
