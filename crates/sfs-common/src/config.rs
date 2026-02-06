use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SentinelConfig {
    pub strict_mode: bool,
    pub policy_default_permissive: bool,
    pub verify_on_read: bool,
    pub audit_checkpoint_every: u64,
    pub cas_chunk_size: usize,
    pub spill_threshold_bytes: usize,
    pub gc_grace_secs: u64,
    pub fail_if_dirty_writers: bool,
}

impl Default for SentinelConfig {
    fn default() -> Self {
        Self {
            strict_mode: false,
            policy_default_permissive: true,
            verify_on_read: false,
            audit_checkpoint_every: 1000,
            cas_chunk_size: 1_048_576,
            spill_threshold_bytes: 8 * 1024 * 1024,
            gc_grace_secs: 86400,
            fail_if_dirty_writers: true,
        }
    }
}

impl SentinelConfig {
    pub fn from_toml(path: &std::path::Path) -> crate::Result<Self> {
        let data = std::fs::read_to_string(path)?;
        toml::from_str(&data).map_err(|e| crate::SentinelError::Config(e.to_string()))
    }
}
