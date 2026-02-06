use tempfile::TempDir;

use sfs_meta::{dentry::DentryRecord, inode::InodeRecord, MetaDb, MetaTxn};

#[test]
fn rename_single_batch_visibility() {
    let t = TempDir::new().expect("tempdir");
    let meta = MetaDb::open(&t.path().join("meta")).expect("open");
    meta.init_if_empty().expect("init");
    let inode = InodeRecord::new_file(2, 0o644, 0, 0, chrono::Utc::now().timestamp());
    meta.put_inode(&inode).expect("put");
    meta.put_dentry(&DentryRecord { parent: 1, name: b"old".to_vec(), child: 2, kind: sfs_common::InodeKind::File }).expect("put dentry");

    let old = meta.get_dentry(1, b"old").expect("get");
    assert!(old.is_some());

    let mut tx = MetaTxn::new(&meta);
    tx.del_dentry(1, b"old");
    tx.put_dentry(&DentryRecord { parent: 1, name: b"new".to_vec(), child: 2, kind: sfs_common::InodeKind::File }).expect("put new");
    tx.commit(true).expect("commit");

    assert!(meta.get_dentry(1, b"old").expect("get old").is_none());
    assert!(meta.get_dentry(1, b"new").expect("get new").is_some());
}
