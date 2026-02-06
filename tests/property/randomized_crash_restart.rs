use rand::{rngs::StdRng, Rng, SeedableRng};
use tempfile::TempDir;

use sfs_cas::FsCasStore;
use sfs_meta::{startup_recovery, MetaDb, MetaTxn};

#[test]
fn randomized_operations_with_restart_cycles_seeded() {
    let seed = 0x5EED_u64;
    let mut rng = StdRng::seed_from_u64(seed);

    let t = TempDir::new().expect("tempdir");
    let root = t.path();
    std::fs::create_dir_all(root.join("meta")).expect("mkdir");
    let meta = MetaDb::open(&root.join("meta")).expect("open");
    meta.init_if_empty().expect("init");
    let cas = FsCasStore::new(root);

    for step in 0..200_u64 {
        let op = rng.gen_range(0..6);
        match op {
            0 => {
                let id = meta.alloc_inode_id().expect("alloc");
                let mut tx = MetaTxn::new(&meta);
                tx.put_inode(&sfs_meta::inode::InodeRecord::new_file(id, 0o644, 0, 0, chrono::Utc::now().timestamp()))
                    .expect("inode");
                tx.put_dentry(&sfs_meta::dentry::DentryRecord {
                    parent: 1,
                    name: format!("f{id}").into_bytes(),
                    child: id,
                    kind: sfs_common::InodeKind::File,
                })
                .expect("dentry");
                let _ = tx.commit(true);
            }
            1 => {
                let payload = vec![step as u8; rng.gen_range(1..1024)];
                let h = cas.put_chunk(&payload).expect("chunk");
                let m = sfs_cas::Manifest {
                    file_len: payload.len() as u64,
                    chunk_size: 1_048_576,
                    chunks: vec![h],
                    created_at: sfs_common::now_rfc3339(),
                    mime_hint: None,
                };
                let _ = cas.put_manifest(&m).expect("manifest");
            }
            2 => {
                let dentries = meta.list_dentries(1).expect("ls");
                if let Some(d) = dentries.first() {
                    let mut tx = MetaTxn::new(&meta);
                    tx.del_dentry(1, &d.name);
                    tx.put_dentry(&sfs_meta::dentry::DentryRecord {
                        parent: 1,
                        name: { let mut n = vec![b"r"[0]]; n.extend_from_slice(&d.name); n },
                        child: d.child,
                        kind: d.kind,
                    })
                    .expect("put");
                    let _ = tx.commit(true);
                }
            }
            3 => {
                let dentries = meta.list_dentries(1).expect("ls");
                if let Some(d) = dentries.first() {
                    let mut tx = MetaTxn::new(&meta);
                    tx.del_dentry(1, &d.name);
                    let _ = tx.commit(true);
                }
            }
            4 => {
                std::env::set_var("SFS_FAILPOINT", "meta.before_batch_commit");
                let mut tx = MetaTxn::new(&meta);
                tx.put_super("random_step", &step.to_le_bytes());
                let _ = tx.commit(true);
                std::env::remove_var("SFS_FAILPOINT");
            }
            _ => {
                startup_recovery(root, &meta).expect("recovery");
            }
        }

        startup_recovery(root, &meta).expect("recovery after step");
        let inodes = meta.list_inodes().expect("inodes");
        let ids: std::collections::HashSet<u64> = inodes.iter().map(|i| i.inode_id).collect();
        for (_, v) in meta.scan_prefix(vec![b'D']).expect("scan") {
            let d: sfs_meta::dentry::DentryRecord = bincode::deserialize(&v).expect("decode");
            assert!(ids.contains(&d.child), "I1 violated at step {step}");
        }
    }
}
