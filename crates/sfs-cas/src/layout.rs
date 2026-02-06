use std::path::{Path, PathBuf};

pub fn object_path(root: &Path, hex: &str) -> PathBuf {
    let p1 = &hex[0..2];
    let p2 = &hex[2..4];
    root.join("cas")
        .join("blake3")
        .join(p1)
        .join(p2)
        .join(format!("{hex}.obj"))
}

pub fn temp_object_path(final_path: &Path) -> PathBuf {
    let pid = std::process::id();
    let nanos = sfs_common::now_unix_ns();
    final_path.with_extension(format!("obj.tmp.{pid}.{nanos}"))
}
