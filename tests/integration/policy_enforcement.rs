use std::collections::HashMap;

use sfs_common::Operation;
use sfs_policy::{evaluate, parse_policy, EnvCtx, EvalContext, OperationCtx, ResourceCtx, SubjectCtx};

#[test]
fn deny_rule_blocks_write() {
    let pol = r#"
rule deny_restricted {
  effect: deny
  ops: [write]
  when: resource.label.restricted == true && resource.path matches "/exports/**"
}
"#;
    let set = parse_policy(pol, true).expect("parse");
    let mut labels = HashMap::new();
    labels.insert("restricted".into(), true);
    let out = evaluate(&set, &EvalContext {
        subject: SubjectCtx { uid: 1, gid: 1, groups: vec![], pid: 1, exe: "x".into() },
        operation: OperationCtx { op: Operation::Write, flags: 0 },
        resource: ResourceCtx { path: "/exports/a".into(), inode: 1, labels, size: 0, ext: "".into() },
        environment: EnvCtx { time_rfc3339: "".into(), mount_mode: "strict".into() },
    });
    assert_eq!(format!("{:?}", out.decision), "Deny");
}
