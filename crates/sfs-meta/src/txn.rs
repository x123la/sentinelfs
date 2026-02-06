use sfs_common::{hit, FailPoint, Result, SentinelError};

use crate::dentry::DentryRecord;
use crate::inode::InodeRecord;
use crate::schema::*;
use crate::MetaDb;

#[cfg(feature = "rocksdb_backend")]
type InnerBatch = rocksdb::WriteBatch;
#[cfg(feature = "sled_backend")]
type InnerBatch = sled::Batch;

pub struct MetaTxn<'a> {
    db: &'a MetaDb,
    batch: InnerBatch,
}

impl<'a> MetaTxn<'a> {
    pub fn new(db: &'a MetaDb) -> Self {
        Self {
            db,
            #[cfg(feature = "rocksdb_backend")]
            batch: rocksdb::WriteBatch::default(),
            #[cfg(feature = "sled_backend")]
            batch: sled::Batch::default(),
        }
    }

    pub fn put_inode(&mut self, inode: &InodeRecord) -> Result<()> {
        let v = bincode::serialize(inode).map_err(|e| SentinelError::Serialize(e.to_string()))?;
        self.batch.put(inode_key(inode.inode_id), v);
        Ok(())
    }

    pub fn put_dentry(&mut self, d: &DentryRecord) -> Result<()> {
        let v = bincode::serialize(d).map_err(|e| SentinelError::Serialize(e.to_string()))?;
        self.batch.put(dentry_key(d.parent, &d.name), v);
        Ok(())
    }

    pub fn del_dentry(&mut self, parent: u64, name: &[u8]) {
        self.batch.delete(dentry_key(parent, name));
    }

    pub fn del_inode(&mut self, inode_id: u64) {
        self.batch.delete(inode_key(inode_id));
    }

    pub fn put_super(&mut self, key: &str, value: &[u8]) {
        self.batch.put(super_key(key), value);
    }

    pub fn commit(self, sync: bool) -> Result<()> {
        let _guard = self.db.write_lock.write();
        hit(FailPoint::MetaBeforeBatchCommit)?;

        #[cfg(feature = "rocksdb_backend")]
        {
            let mut opts = rocksdb::WriteOptions::default();
            opts.set_sync(sync);
            self.db
                .db
                .write_opt(self.batch, &opts)
                .map_err(|e| SentinelError::Db(e.to_string()))?;
            self.db
                .flush()
                .map_err(|e| SentinelError::Db(e.to_string()))?;
        }

        #[cfg(feature = "sled_backend")]
        {
            self.db
                .db
                .apply_batch(self.batch)
                .map_err(|e| SentinelError::Db(e.to_string()))?;
            if sync {
                self.db
                    .db
                    .flush()
                    .map_err(|e| SentinelError::Db(e.to_string()))?;
            }
        }

        hit(FailPoint::MetaAfterBatchCommitBeforeAudit)?;
        Ok(())
    }
}

trait BatchExt {
    fn put<K: AsRef<[u8]>, V: AsRef<[u8]>>(&mut self, key: K, value: V);
    fn delete<K: AsRef<[u8]>>(&mut self, key: K);
}

#[cfg(feature = "rocksdb_backend")]
impl BatchExt for rocksdb::WriteBatch {
    fn put<K: AsRef<[u8]>, V: AsRef<[u8]>>(&mut self, key: K, value: V) {
        rocksdb::WriteBatch::put(self, key, value)
    }
    fn delete<K: AsRef<[u8]>>(&mut self, key: K) {
        rocksdb::WriteBatch::delete(self, key)
    }
}

#[cfg(feature = "sled_backend")]
impl BatchExt for sled::Batch {
    fn put<K: AsRef<[u8]>, V: AsRef<[u8]>>(&mut self, key: K, value: V) {
        sled::Batch::insert(self, key.as_ref().to_vec(), value.as_ref().to_vec())
    }
    fn delete<K: AsRef<[u8]>>(&mut self, key: K) {
        sled::Batch::remove(self, key.as_ref().to_vec())
    }
}
