use std::collections::HashMap;
use std::path::Path;

use sfs_common::Operation;
use sfs_policy::{
    evaluate, parse_policy, EnvCtx, EvalContext, OperationCtx, ResourceCtx, SubjectCtx,
};

pub fn run(op: &str, path: &str, uid: u32, gid: u32, policy_file: &Path) -> anyhow::Result<()> {
    let p = std::fs::read_to_string(policy_file)?;
    let set = parse_policy(&p, true)?;
    let op = match op {
        "read" => Operation::Read,
        "write" => Operation::Write,
        "open" => Operation::Open,
        "rename" => Operation::Rename,
        "create" => Operation::Create,
        "unlink" => Operation::Unlink,
        "setattr" => Operation::Setattr,
        _ => anyhow::bail!("unsupported op"),
    };
    let out = evaluate(
        &set,
        &EvalContext {
            subject: SubjectCtx {
                uid,
                gid,
                groups: vec![],
                pid: std::process::id(),
                exe: "sentinelfs".into(),
            },
            operation: OperationCtx { op, flags: 0 },
            resource: ResourceCtx {
                path: path.into(),
                inode: 1,
                labels: HashMap::new(),
                size: 0,
                ext: String::new(),
            },
            environment: EnvCtx {
                time_rfc3339: sfs_common::now_rfc3339(),
                mount_mode: "strict".into(),
            },
        },
    );
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "decision": format!("{:?}", out.decision),
            "reason": out.reason,
            "matched_rules": out.matched_rules,
        }))?
    );
    Ok(())
}
