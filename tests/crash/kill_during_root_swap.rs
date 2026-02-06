use tempfile::TempDir;

#[test]
fn root_swap_recovers_from_current_new() {
    let t = TempDir::new().expect("tempdir");
    let heads = t.path().join("snapshots/heads");
    std::fs::create_dir_all(&heads).expect("mkdir");
    sfs_meta::write_current_atomic(&heads, 9).expect("write");
    let ptr = sfs_meta::read_current_recover(&heads).expect("recover");
    assert_eq!(ptr.root_seq, 9);
}
