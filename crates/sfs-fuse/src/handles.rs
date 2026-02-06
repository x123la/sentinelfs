use std::collections::HashMap;

use parking_lot::Mutex;

#[derive(Debug, Clone)]
pub struct ReadHandle {
    pub inode: u64,
    pub epoch: u64,
}

#[derive(Debug, Clone)]
pub struct WriteHandle {
    pub inode: u64,
    pub epoch: u64,
    pub uid: u32,
    pub gid: u32,
    pub flags: i32,
    pub loaded: bool,
    pub append: bool,
    pub data: Vec<u8>,
    pub dirty: bool,
}

#[derive(Debug, Default)]
pub struct HandleTable {
    next: Mutex<u64>,
    reads: Mutex<HashMap<u64, ReadHandle>>,
    writes: Mutex<HashMap<u64, WriteHandle>>,
}

impl HandleTable {
    pub fn alloc_read(&self, h: ReadHandle) -> u64 {
        let mut n = self.next.lock();
        *n += 1;
        self.reads.lock().insert(*n, h);
        *n
    }
    pub fn alloc_write(&self, h: WriteHandle) -> u64 {
        let mut n = self.next.lock();
        *n += 1;
        self.writes.lock().insert(*n, h);
        *n
    }
    pub fn get_write(&self, fh: u64) -> Option<WriteHandle> {
        self.writes.lock().get(&fh).cloned()
    }
    pub fn put_write(&self, fh: u64, h: WriteHandle) {
        self.writes.lock().insert(fh, h);
    }
    pub fn remove_any(&self, fh: u64) {
        self.writes.lock().remove(&fh);
        self.reads.lock().remove(&fh);
    }
    pub fn dirty_writers(&self) -> usize {
        self.writes.lock().values().filter(|w| w.dirty).count()
    }
}
