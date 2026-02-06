use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use sfs_common::Operation;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubjectCtx {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<String>,
    pub pid: u32,
    pub exe: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationCtx {
    pub op: Operation,
    pub flags: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceCtx {
    pub path: String,
    pub inode: u64,
    pub labels: HashMap<String, bool>,
    pub size: u64,
    pub ext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvCtx {
    pub time_rfc3339: String,
    pub mount_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalContext {
    pub subject: SubjectCtx,
    pub operation: OperationCtx,
    pub resource: ResourceCtx,
    pub environment: EnvCtx,
}
