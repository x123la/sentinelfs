use thiserror::Error;

#[derive(Debug, Error)]
pub enum SentinelError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialize error: {0}")]
    Serialize(String),
    #[error("invalid data: {0}")]
    InvalidData(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("policy denied: {0}")]
    PolicyDenied(String),
    #[error("stale epoch")]
    StaleEpoch,
    #[error("db error: {0}")]
    Db(String),
    #[error("audit error: {0}")]
    Audit(String),
    #[error("config error: {0}")]
    Config(String),
}

pub type Result<T> = std::result::Result<T, SentinelError>;

pub fn errno_for(err: &SentinelError) -> i32 {
    match err {
        SentinelError::NotFound(_) => libc::ENOENT,
        SentinelError::PolicyDenied(_) => libc::EACCES,
        SentinelError::StaleEpoch => libc::ESTALE,
        SentinelError::InvalidData(_) => libc::EINVAL,
        _ => libc::EIO,
    }
}
