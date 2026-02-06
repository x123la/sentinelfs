use tempfile::TempDir;

use sfs_meta::{dentry::DentryRecord, inode::InodeRecord, MetaDb, MetaTxn};

#[test]
fn parity_basic_txn_behavior() {
    let t = TempDir::new().expect("tempdir");
    let db = MetaDb::open(t.path()).expect("open");
    db.init_if_empty().expect("init");

    let id = db.alloc_inode_id().expect("alloc");
    let inode = InodeRecord::new_file(id, 0o644, 1000, 1000, chrono::Utc::now().timestamp());
    let d = DentryRecord {
        parent: 1,
        name: b"x".to_vec(),
        child: id,
        kind: sfs_common::InodeKind::File,
    };

    let mut tx = MetaTxn::new(&db);
    tx.put_inode(&inode).expect("inode");
    tx.put_dentry(&d).expect("dentry");
    tx.commit(true).expect("commit");

    assert!(db.get_inode(id).expect("get").is_some());
    assert!(db.get_dentry(1, b"x").expect("get d").is_some());
}

#[test]
fn parity_prefix_scan_sorted() {
    let t = TempDir::new().expect("tempdir");
    let db = MetaDb::open(t.path()).expect("open");
    db.init_if_empty().expect("init");

    for n in ["b", "a", "c"] {
        let id = db.alloc_inode_id().expect("alloc");
        db.put_inode(&InodeRecord::new_file(
            id,
            0o644,
            0,
            0,
            chrono::Utc::now().timestamp(),
        ))
        .expect("inode");
        db.put_dentry(&DentryRecord {
            parent: 1,
            name: n.as_bytes().to_vec(),
            child: id,
            kind: sfs_common::InodeKind::File,
        })
        .expect("dentry");
    }

    let names: Vec<String> = db
        .list_dentries(1)
        .expect("list")
        .into_iter()
        .map(|d| String::from_utf8(d.name).expect("utf8"))
        .collect();
    assert_eq!(names, vec!["a", "b", "c"]);
}
