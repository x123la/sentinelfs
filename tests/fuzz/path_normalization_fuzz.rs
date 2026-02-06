#[test]
fn path_normalization_cases() {
    for p in ["/", "//a///b", "/a/../b", "/a/./b"] {
        let _ = sfs_meta::normalize_path(p);
    }
}
