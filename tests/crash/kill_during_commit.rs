use tempfile::TempDir;

#[test]
fn cas_temp_orphan_recovery_simulation() {
    let t = TempDir::new().expect("tempdir");
    let tmp = t.path().join("cas/blake3/aa/bb/x.obj.tmp.1.1");
    std::fs::create_dir_all(tmp.parent().expect("parent")).expect("mkdir");
    std::fs::write(&tmp, b"partial").expect("write");
    let removed = sfs_cas::cleanup_orphan_temps(t.path()).expect("cleanup");
    assert_eq!(removed, 1);
}
