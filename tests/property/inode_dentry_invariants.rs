use tempfile::TempDir;

#[test]
fn inode_dentry_i1_invariant() {
    let t = TempDir::new().expect("tempdir");
    let meta = sfs_meta::MetaDb::open(&t.path().join("meta")).expect("open");
    meta.init_if_empty().expect("init");
    let d = sfs_meta::dentry::DentryRecord {
        parent: 1,
        name: b"x".to_vec(),
        child: 999,
        kind: sfs_common::InodeKind::File,
    };
    meta.put_dentry(&d).expect("put dentry");
    assert!(meta.get_inode(999).expect("get inode").is_none());
}
