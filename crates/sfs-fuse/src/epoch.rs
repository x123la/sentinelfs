use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Default)]
pub struct EpochState {
    current: AtomicU64,
}

impl EpochState {
    pub fn new(v: u64) -> Self {
        Self {
            current: AtomicU64::new(v),
        }
    }
    pub fn get(&self) -> u64 {
        self.current.load(Ordering::SeqCst)
    }
    pub fn bump(&self) -> u64 {
        self.current.fetch_add(1, Ordering::SeqCst) + 1
    }
}
