use tempfile::TempDir;

use sfs_audit::AuditChain;
use sfs_meta::{
    dentry::DentryRecord, heads_dir, inode::InodeRecord, write_current_atomic, MetaDb, MetaTxn,
};

#[test]
fn snapshot_and_rollback() {
    let t = TempDir::new().expect("tempdir");
    let root = t.path();
    std::fs::create_dir_all(root.join("meta")).expect("mkdir");
    let meta = MetaDb::open(&root.join("meta")).expect("open");
    meta.init_if_empty().expect("init");
    write_current_atomic(&heads_dir(root), 1).expect("write root");
    let mut audit = AuditChain::open(root, 100).expect("audit");

    let id_before = meta.alloc_inode_id().expect("alloc before");
    let mut tx = MetaTxn::new(&meta);
    tx.put_inode(&InodeRecord::new_file(
        id_before,
        0o644,
        0,
        0,
        chrono::Utc::now().timestamp(),
    ))
    .expect("inode before");
    tx.put_dentry(&DentryRecord {
        parent: 1,
        name: b"before.txt".to_vec(),
        child: id_before,
        kind: sfs_common::InodeKind::File,
    })
    .expect("dentry before");
    tx.commit(true).expect("commit before");

    let snap = sfs_snapshot::create_snapshot(root, &meta, &mut audit, "s1", 0, true).expect("snapshot");

    let id_after = meta.alloc_inode_id().expect("alloc after");
    let mut tx2 = MetaTxn::new(&meta);
    tx2.put_inode(&InodeRecord::new_file(
        id_after,
        0o644,
        0,
        0,
        chrono::Utc::now().timestamp(),
    ))
    .expect("inode after");
    tx2.put_dentry(&DentryRecord {
        parent: 1,
        name: b"after.txt".to_vec(),
        child: id_after,
        kind: sfs_common::InodeKind::File,
    })
    .expect("dentry after");
    tx2.commit(true).expect("commit after");

    assert!(meta.get_dentry(1, b"after.txt").expect("has after").is_some());

    sfs_snapshot::rollback_to_snapshot(root, &meta, &mut audit, &snap.id, true).expect("rollback");

    assert!(meta
        .get_dentry(1, b"before.txt")
        .expect("before after rollback")
        .is_some());
    assert!(meta
        .get_dentry(1, b"after.txt")
        .expect("after after rollback")
        .is_none());
}
