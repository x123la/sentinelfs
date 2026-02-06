use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use tempfile::TempDir;

use sfs_meta::{heads_dir, startup_recovery, write_current_atomic, MetaDb};

fn env_lock() -> &'static Mutex<()> {
    static L: OnceLock<Mutex<()>> = OnceLock::new();
    L.get_or_init(|| Mutex::new(()))
}

fn lock_env<'a>() -> std::sync::MutexGuard<'a, ()> {
    env_lock().lock().unwrap_or_else(|e| e.into_inner())
}

fn child_mode() -> Option<String> {
    std::env::var("SFS_KILL9_CHILD").ok()
}

fn run_child_worker() {
    let mode = match child_mode() {
        Some(v) => v,
        None => return,
    };
    let root = std::path::PathBuf::from(std::env::var("SFS_KILL9_ROOT").expect("root"));
    std::env::set_var("SFS_FAILPOINT_MODE", "pause");
    std::env::set_var("SFS_FAILPOINT_PAUSE_MS", "30000");

    match mode.as_str() {
        "cas_before_rename" => {
            std::env::set_var("SFS_FAILPOINT", "cas.before_rename");
            let cas = sfs_cas::FsCasStore::new(&root);
            let _ = cas.put_chunk(b"abc");
        }
        "meta_before_batch_commit" => {
            std::env::set_var("SFS_FAILPOINT", "meta.before_batch_commit");
            let meta = MetaDb::open(&root.join("meta")).expect("open meta");
            let id = meta.alloc_inode_id().expect("alloc");
            let mut tx = sfs_meta::MetaTxn::new(&meta);
            tx.put_inode(&sfs_meta::InodeRecord::new_file(
                id,
                0o644,
                0,
                0,
                chrono::Utc::now().timestamp(),
            ))
            .expect("inode");
            tx.put_dentry(&sfs_meta::DentryRecord {
                parent: 1,
                name: format!("k9-{id}").into_bytes(),
                child: id,
                kind: sfs_common::InodeKind::File,
            })
            .expect("dentry");
            let _ = tx.commit(true);
        }
        "rootptr_before_rename" => {
            std::env::set_var("SFS_FAILPOINT", "rootptr.before_rename");
            let _ = write_current_atomic(&heads_dir(&root), 2);
        }
        _ => panic!("unknown child mode"),
    }
}

fn assert_recovered(root: &std::path::Path) {
    let meta = MetaDb::open(&root.join("meta")).expect("open");
    startup_recovery(root, &meta).expect("recovery");
    let inodes = meta.list_inodes().expect("inodes");
    let ids: std::collections::HashSet<u64> = inodes.iter().map(|i| i.inode_id).collect();
    assert!(ids.contains(&1));
    for (_, v) in meta.scan_prefix(vec![b'D']).expect("scan") {
        let d: sfs_meta::DentryRecord = bincode::deserialize(&v).expect("decode");
        assert!(ids.contains(&d.child), "dangling child inode");
    }
    let _ = sfs_meta::read_current_recover(&heads_dir(root)).expect("rootptr");
}

fn run_kill9_boundary(mode: &str) {
    let t = TempDir::new().expect("tempdir");
    let root = t.path().to_path_buf();
    std::fs::create_dir_all(root.join("meta")).expect("mkdir meta");
    let meta = MetaDb::open(&root.join("meta")).expect("open");
    meta.init_if_empty().expect("init");
    write_current_atomic(&heads_dir(&root), 1).expect("root");
    drop(meta);

    let exe = std::env::current_exe().expect("current_exe");
    let mut child = Command::new(exe)
        .arg("--exact")
        .arg("kill9_child_worker")
        .arg("--nocapture")
        .env("SFS_KILL9_CHILD", mode)
        .env("SFS_KILL9_ROOT", &root)
        .spawn()
        .expect("spawn child");

    std::thread::sleep(Duration::from_millis(300));
    let pid = child.id() as i32;
    // Real process kill at deterministic failpoint pause window.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    let _ = child.wait().expect("wait");

    std::env::remove_var("SFS_FAILPOINT");
    std::env::remove_var("SFS_FAILPOINT_MODE");
    std::env::remove_var("SFS_FAILPOINT_PAUSE_MS");

    assert_recovered(&root);
}

#[test]
fn kill9_child_worker() {
    run_child_worker();
}

#[test]
fn kill9_during_cas_commit_boundary() {
    let _g = lock_env();
    run_kill9_boundary("cas_before_rename");
}

#[test]
fn kill9_during_meta_batch_boundary() {
    let _g = lock_env();
    run_kill9_boundary("meta_before_batch_commit");
}

#[test]
fn kill9_during_root_swap_boundary() {
    let _g = lock_env();
    run_kill9_boundary("rootptr_before_rename");
}
