use parking_lot::RwLock;
use sfs_common::{Result, SentinelError};

use crate::dentry::DentryRecord;
use crate::inode::InodeRecord;
use crate::schema::*;

#[cfg(all(feature = "rocksdb_backend", feature = "sled_backend"))]
compile_error!("Enable only one of rocksdb_backend or sled_backend");

#[cfg(not(any(feature = "rocksdb_backend", feature = "sled_backend")))]
compile_error!("Enable one backend feature: rocksdb_backend or sled_backend");

#[cfg(feature = "rocksdb_backend")]
type InnerDb = rocksdb::DB;
#[cfg(feature = "sled_backend")]
type InnerDb = sled::Db;

pub struct MetaDb {
    pub db: InnerDb,
    pub write_lock: RwLock<()>,
}

impl MetaDb {
    pub fn open(path: &std::path::Path) -> Result<Self> {
        #[cfg(feature = "rocksdb_backend")]
        {
            let mut opts = rocksdb::Options::default();
            opts.create_if_missing(true);
            let db =
                rocksdb::DB::open(&opts, path).map_err(|e| SentinelError::Db(e.to_string()))?;
            return Ok(Self {
                db,
                write_lock: RwLock::new(()),
            });
        }
        #[cfg(feature = "sled_backend")]
        {
            let db = sled::open(path).map_err(|e| SentinelError::Db(e.to_string()))?;
            Ok(Self {
                db,
                write_lock: RwLock::new(()),
            })
        }
    }

    pub fn init_if_empty(&self) -> Result<()> {
        if self.get_raw(&super_key(S_NEXT_INODE_ID))?.is_none() {
            self.put_super(S_NEXT_INODE_ID, &2_u64.to_le_bytes())?;
            self.put_super(S_CURRENT_ROOT_SEQ, &1_u64.to_le_bytes())?;
            self.put_super(S_CURRENT_EPOCH, &1_u64.to_le_bytes())?;
            self.put_super(S_AUDIT_TAIL_HASH, &[0_u8; 32])?;
            self.put_super(S_POLICY_DIGEST, &[0_u8; 32])?;
            let ts = chrono::Utc::now().timestamp();
            let root = InodeRecord::new_dir(1, 0o755, 0, 0, ts);
            self.put_inode(&root)?;
        }
        Ok(())
    }

    pub fn put_inode(&self, inode: &InodeRecord) -> Result<()> {
        let v = bincode::serialize(inode).map_err(|e| SentinelError::Serialize(e.to_string()))?;
        self.put_raw(&inode_key(inode.inode_id), &v)
    }

    pub fn get_inode(&self, inode_id: u64) -> Result<Option<InodeRecord>> {
        let v = self.get_raw(&inode_key(inode_id))?;
        match v {
            Some(bytes) => {
                let i = bincode::deserialize(&bytes)
                    .map_err(|e| SentinelError::Serialize(e.to_string()))?;
                Ok(Some(i))
            }
            None => Ok(None),
        }
    }

    pub fn put_dentry(&self, d: &DentryRecord) -> Result<()> {
        let v = bincode::serialize(d).map_err(|e| SentinelError::Serialize(e.to_string()))?;
        self.put_raw(&dentry_key(d.parent, &d.name), &v)
    }

    pub fn get_dentry(&self, parent: u64, name: &[u8]) -> Result<Option<DentryRecord>> {
        let v = self.get_raw(&dentry_key(parent, name))?;
        match v {
            Some(bytes) => {
                let d = bincode::deserialize(&bytes)
                    .map_err(|e| SentinelError::Serialize(e.to_string()))?;
                Ok(Some(d))
            }
            None => Ok(None),
        }
    }

    pub fn list_dentries(&self, parent: u64) -> Result<Vec<DentryRecord>> {
        let mut prefix = vec![K_DENTRY];
        prefix.extend_from_slice(&parent.to_be_bytes());
        prefix.push(0);

        let mut out = Vec::new();
        for (_, v) in self.scan_prefix(prefix)? {
            let d: DentryRecord =
                bincode::deserialize(&v).map_err(|e| SentinelError::Serialize(e.to_string()))?;
            out.push(d);
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub fn next_inode_id(&self) -> Result<u64> {
        let v = self
            .get_super(S_NEXT_INODE_ID)?
            .ok_or_else(|| SentinelError::InvalidData("missing next inode".into()))?;
        let arr: [u8; 8] = v
            .as_slice()
            .try_into()
            .map_err(|_| SentinelError::InvalidData("next inode size".into()))?;
        Ok(u64::from_le_bytes(arr))
    }

    pub fn alloc_inode_id(&self) -> Result<u64> {
        let id = self.next_inode_id()?;
        self.put_super(S_NEXT_INODE_ID, &(id + 1).to_le_bytes())?;
        Ok(id)
    }

    pub fn get_super(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.get_raw(&super_key(key))
    }

    pub fn put_super(&self, key: &str, value: &[u8]) -> Result<()> {
        self.put_raw(&super_key(key), value)
    }

    pub fn scan_prefix(&self, prefix: Vec<u8>) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        #[cfg(feature = "rocksdb_backend")]
        {
            let mut out = Vec::new();
            for kv in self.db.iterator(rocksdb::IteratorMode::Start) {
                let (k, v) = kv.map_err(|e| SentinelError::Db(e.to_string()))?;
                if k.starts_with(&prefix) {
                    out.push((k.to_vec(), v.to_vec()));
                }
            }
            return Ok(out);
        }
        #[cfg(feature = "sled_backend")]
        {
            let mut out = Vec::new();
            for kv in self.db.scan_prefix(prefix) {
                let (k, v) = kv.map_err(|e| SentinelError::Db(e.to_string()))?;
                out.push((k.to_vec(), v.to_vec()));
            }
            Ok(out)
        }
    }

    pub fn list_inodes(&self) -> Result<Vec<InodeRecord>> {
        let mut out = Vec::new();
        for (_, v) in self.scan_prefix(vec![K_INODE])? {
            let i: InodeRecord =
                bincode::deserialize(&v).map_err(|e| SentinelError::Serialize(e.to_string()))?;
            out.push(i);
        }
        out.sort_by_key(|i| i.inode_id);
        Ok(out)
    }

    pub fn dump_all(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        #[cfg(feature = "rocksdb_backend")]
        {
            let mut out = Vec::new();
            for kv in self.db.iterator(rocksdb::IteratorMode::Start) {
                let (k, v) = kv.map_err(|e| SentinelError::Db(e.to_string()))?;
                out.push((k.to_vec(), v.to_vec()));
            }
            out.sort_by(|a, b| a.0.cmp(&b.0));
            return Ok(out);
        }
        #[cfg(feature = "sled_backend")]
        {
            let mut out = Vec::new();
            for kv in self.db.iter() {
                let (k, v) = kv.map_err(|e| SentinelError::Db(e.to_string()))?;
                out.push((k.to_vec(), v.to_vec()));
            }
            out.sort_by(|a, b| a.0.cmp(&b.0));
            Ok(out)
        }
    }

    pub fn restore_all(&self, rows: &[(Vec<u8>, Vec<u8>)], sync: bool) -> Result<()> {
        let _guard = self.write_lock.write();

        #[cfg(feature = "rocksdb_backend")]
        {
            let mut batch = rocksdb::WriteBatch::default();
            for kv in self.db.iterator(rocksdb::IteratorMode::Start) {
                let (k, _) = kv.map_err(|e| SentinelError::Db(e.to_string()))?;
                batch.delete(k);
            }
            for (k, v) in rows {
                batch.put(k, v);
            }
            let mut opts = rocksdb::WriteOptions::default();
            opts.set_sync(sync);
            self.db
                .write_opt(batch, &opts)
                .map_err(|e| SentinelError::Db(e.to_string()))?;
            self.db
                .flush()
                .map_err(|e| SentinelError::Db(e.to_string()))?;
            return Ok(());
        }

        #[cfg(feature = "sled_backend")]
        {
            let mut batch = sled::Batch::default();
            for kv in self.db.iter() {
                let (k, _) = kv.map_err(|e| SentinelError::Db(e.to_string()))?;
                batch.remove(k);
            }
            for (k, v) in rows {
                batch.insert(k.clone(), v.clone());
            }
            self.db
                .apply_batch(batch)
                .map_err(|e| SentinelError::Db(e.to_string()))?;
            if sync {
                self.db
                    .flush()
                    .map_err(|e| SentinelError::Db(e.to_string()))?;
            }
            Ok(())
        }
    }

    fn get_raw(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        #[cfg(feature = "rocksdb_backend")]
        {
            let v = self
                .db
                .get(key)
                .map_err(|e| SentinelError::Db(e.to_string()))?;
            return Ok(v.map(|x| x.to_vec()));
        }
        #[cfg(feature = "sled_backend")]
        {
            let v = self
                .db
                .get(key)
                .map_err(|e| SentinelError::Db(e.to_string()))?;
            Ok(v.map(|x| x.to_vec()))
        }
    }

    fn put_raw(&self, key: &[u8], value: &[u8]) -> Result<()> {
        #[cfg(feature = "rocksdb_backend")]
        {
            self.db
                .put(key, value)
                .map_err(|e| SentinelError::Db(e.to_string()))?;
            self.db
                .flush()
                .map_err(|e| SentinelError::Db(e.to_string()))?;
            return Ok(());
        }
        #[cfg(feature = "sled_backend")]
        {
            self.db
                .insert(key, value)
                .map_err(|e| SentinelError::Db(e.to_string()))?;
            self.db
                .flush()
                .map_err(|e| SentinelError::Db(e.to_string()))?;
            Ok(())
        }
    }
}
