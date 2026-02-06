use tempfile::TempDir;

use sfs_cas::FsCasStore;
use sfs_meta::{inode::{ContentRef, InodeRecord}, MetaDb, MetaTxn};

#[test]
fn create_write_read_manifest() {
    let t = TempDir::new().expect("tempdir");
    let meta = MetaDb::open(&t.path().join("meta")).expect("open meta");
    meta.init_if_empty().expect("init");
    let cas = FsCasStore::new(t.path());

    let chunk = cas.put_chunk(b"hello").expect("chunk");
    let mf = sfs_cas::Manifest { file_len: 5, chunk_size: 1_048_576, chunks: vec![chunk], created_at: sfs_common::now_rfc3339(), mime_hint: None };
    let mh = cas.put_manifest(&mf).expect("manifest");

    let mut inode = InodeRecord::new_file(2, 0o644, 0, 0, chrono::Utc::now().timestamp());
    inode.content_ref = ContentRef::Manifest(mh);
    inode.size = 5;
    let mut tx = MetaTxn::new(&meta);
    tx.put_inode(&inode).expect("put inode");
    tx.commit(true).expect("commit");

    let loaded = cas.load_manifest(&mh, true).expect("load manifest");
    assert_eq!(loaded.file_len, 5);
}
