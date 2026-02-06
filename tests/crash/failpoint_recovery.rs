use std::sync::{Mutex, OnceLock};

use tempfile::TempDir;

use sfs_audit::{verify_chain_mode, AuditChain};
use sfs_cas::FsCasStore;
use sfs_meta::{heads_dir, read_current_recover, startup_recovery, write_current_atomic, MetaDb, MetaTxn};

fn env_lock() -> &'static Mutex<()> {
    static L: OnceLock<Mutex<()>> = OnceLock::new();
    L.get_or_init(|| Mutex::new(()))
}

fn set_failpoint(name: &str) {
    if name.is_empty() {
        std::env::remove_var("SFS_FAILPOINT");
    } else {
        std::env::set_var("SFS_FAILPOINT", name);
    }
}

fn assert_invariants(root: &std::path::Path, meta: &MetaDb) {
    let inodes = meta.list_inodes().expect("list inodes");
    let ids: std::collections::HashSet<u64> = inodes.iter().map(|i| i.inode_id).collect();
    let mut parent_count = std::collections::HashMap::<u64, u64>::new();
    for id in &ids {
        parent_count.insert(*id, 0);
    }

    for (_, v) in meta.scan_prefix(vec![b'D']).expect("scan dentry") {
        let d: sfs_meta::dentry::DentryRecord = bincode::deserialize(&v).expect("decode dentry");
        assert!(ids.contains(&d.child), "I1 child inode missing");
        if let Some(c) = parent_count.get_mut(&d.child) {
            *c += 1;
        }
    }

    let cas = FsCasStore::new(root);
    for i in inodes {
        if i.inode_id != 1 {
            assert!(parent_count.get(&i.inode_id).copied().unwrap_or(0) > 0, "I2 orphan inode");
        }
        if let sfs_meta::inode::ContentRef::Manifest(h) = i.content_ref {
            assert!(cas.load_manifest(&h, true).is_ok(), "I3 invalid manifest ref");
        }
    }

    assert!(read_current_recover(&heads_dir(root)).is_ok(), "I4 root pointer invalid");

    let chain = AuditChain::open(root, 100).expect("audit open");
    let rep = verify_chain_mode(&chain, true).expect("verify");
    assert!(rep.ok, "I5 audit chain broken");
}

#[test]
fn failpoints_recover_invariants() {
    let _g = env_lock().lock().expect("lock");
    let t = TempDir::new().expect("tempdir");
    let root = t.path();
    std::fs::create_dir_all(root.join("meta")).expect("meta dir");

    let meta = MetaDb::open(&root.join("meta")).expect("open meta");
    meta.init_if_empty().expect("init");
    write_current_atomic(&heads_dir(root), 1).expect("root ptr");

    let failpoints = [
        "cas.before_rename",
        "cas.after_rename_before_dir_fsync",
        "meta.before_batch_commit",
        "meta.after_batch_commit_before_audit",
        "rootptr.before_rename",
        "rootptr.after_rename_before_dir_fsync",
    ];

    for fp in failpoints {
        set_failpoint(fp);

        if fp.starts_with("cas.") {
            let cas = FsCasStore::new(root);
            let _ = cas.put_chunk(b"abc");
        } else if fp.starts_with("meta.") {
            let mut tx = MetaTxn::new(&meta);
            let id = 100 + fp.len() as u64;
            let inode = sfs_meta::inode::InodeRecord::new_file(id, 0o644, 0, 0, chrono::Utc::now().timestamp());
            tx.put_inode(&inode).expect("put inode");
            tx.put_dentry(&sfs_meta::dentry::DentryRecord {
                parent: 1,
                name: format!("fp-{}", fp).into_bytes(),
                child: id,
                kind: sfs_common::InodeKind::File,
            }).expect("put dentry");
            let _ = tx.commit(true);
        } else {
            let _ = write_current_atomic(&heads_dir(root), 2);
        }

        set_failpoint("");
        let _ = read_current_recover(&heads_dir(root));
        startup_recovery(root, &meta).expect("startup recovery");
        assert_invariants(root, &meta);
    }
}
