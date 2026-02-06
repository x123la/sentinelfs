use tempfile::TempDir;

#[test]
fn startup_recovery_sanity() {
    let t = TempDir::new().expect("tempdir");
    std::fs::create_dir_all(t.path().join("meta")).expect("mkdir");
    let meta = sfs_meta::MetaDb::open(&t.path().join("meta")).expect("open");
    meta.init_if_empty().expect("init");
    sfs_meta::write_current_atomic(&sfs_meta::heads_dir(t.path()), 1).expect("rootptr");
    sfs_meta::startup_recovery(t.path(), &meta).expect("recovery");
}
