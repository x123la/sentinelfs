use crate::{Result, SentinelError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailPoint {
    CasBeforeRename,
    CasAfterRenameBeforeDirFsync,
    MetaBeforeBatchCommit,
    MetaAfterBatchCommitBeforeAudit,
    RootPtrBeforeRename,
    RootPtrAfterRenameBeforeDirFsync,
    AuditBeforeAppend,
}

impl FailPoint {
    pub fn as_str(self) -> &'static str {
        match self {
            FailPoint::CasBeforeRename => "cas.before_rename",
            FailPoint::CasAfterRenameBeforeDirFsync => "cas.after_rename_before_dir_fsync",
            FailPoint::MetaBeforeBatchCommit => "meta.before_batch_commit",
            FailPoint::MetaAfterBatchCommitBeforeAudit => "meta.after_batch_commit_before_audit",
            FailPoint::RootPtrBeforeRename => "rootptr.before_rename",
            FailPoint::RootPtrAfterRenameBeforeDirFsync => "rootptr.after_rename_before_dir_fsync",
            FailPoint::AuditBeforeAppend => "audit.before_append",
        }
    }
}

pub fn hit(fp: FailPoint) -> Result<()> {
    let active = std::env::var("SFS_FAILPOINT").unwrap_or_default();
    if active == fp.as_str() {
        match std::env::var("SFS_FAILPOINT_MODE")
            .unwrap_or_else(|_| "error".to_string())
            .as_str()
        {
            "pause" => {
                let ms = std::env::var("SFS_FAILPOINT_PAUSE_MS")
                    .ok()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(10_000);
                std::thread::sleep(std::time::Duration::from_millis(ms));
                return Ok(());
            }
            "abort" => std::process::abort(),
            _ => {
                return Err(SentinelError::InvalidData(format!(
                    "failpoint:{}",
                    fp.as_str()
                )));
            }
        }
    }
    Ok(())
}
