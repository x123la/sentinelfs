use std::path::PathBuf;
use std::process::Command;

use tempfile::TempDir;

#[test]
fn fsck_detects_injected_inconsistency() {
    let t = TempDir::new().expect("tempdir");
    let root = t.path();

    let bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("debug")
        .join("sfs-cli");
    assert!(
        bin.exists(),
        "sfs-cli binary must exist at {}",
        bin.display()
    );

    let status = Command::new(&bin)
        .arg("init")
        .arg(root)
        .status()
        .expect("init");
    assert!(status.success());

    let meta = sfs_meta::MetaDb::open(&root.join("meta")).expect("open");
    meta.put_dentry(&sfs_meta::dentry::DentryRecord {
        parent: 1,
        name: b"dangling".to_vec(),
        child: 9999,
        kind: sfs_common::InodeKind::File,
    })
    .expect("inject bad dentry");
    drop(meta);

    let status = Command::new(&bin)
        .arg("fsck")
        .arg("--root")
        .arg(root)
        .status()
        .expect("fsck");

    assert!(!status.success());
}
