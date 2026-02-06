use sfs_common::{Decision, Operation};

use crate::ast::{Effect, Expr, PolicySet, Value};
use crate::context::EvalContext;
use crate::glob::matches_glob;

#[derive(Debug, Clone)]
pub struct DecisionOutcome {
    pub decision: Decision,
    pub matched_rules: Vec<String>,
    pub reason: String,
}

pub fn evaluate(set: &PolicySet, ctx: &EvalContext) -> DecisionOutcome {
    let mut allow = Vec::new();
    let mut deny = Vec::new();

    for r in &set.rules {
        if !op_matches(&ctx.operation.op, &r.ops) {
            continue;
        }
        if expr_eval(&r.when, ctx) {
            match r.effect {
                Effect::Allow => allow.push(r.name.clone()),
                Effect::Deny => deny.push(r.name.clone()),
            }
        }
    }

    if !deny.is_empty() {
        return DecisionOutcome {
            decision: Decision::Deny,
            matched_rules: deny,
            reason: "deny_override".into(),
        };
    }
    if !allow.is_empty() {
        return DecisionOutcome {
            decision: Decision::Allow,
            matched_rules: allow,
            reason: "explicit_allow".into(),
        };
    }
    if set.permissive_default {
        DecisionOutcome {
            decision: Decision::ImplicitAllow,
            matched_rules: vec![],
            reason: "implicit_allow".into(),
        }
    } else {
        DecisionOutcome {
            decision: Decision::Deny,
            matched_rules: vec![],
            reason: "default_deny".into(),
        }
    }
}

fn op_matches(op: &Operation, ops: &[Operation]) -> bool {
    ops.iter().any(|o| o == op)
}

fn field_value(field: &str, ctx: &EvalContext) -> Option<Value> {
    match field {
        "resource.path" => Some(Value::Str(ctx.resource.path.clone())),
        "subject.uid" => Some(Value::Int(ctx.subject.uid as i64)),
        "subject.gid" => Some(Value::Int(ctx.subject.gid as i64)),
        "resource.size" => Some(Value::Int(ctx.resource.size as i64)),
        _ => {
            if let Some(rest) = field.strip_prefix("resource.label.") {
                let v = ctx.resource.labels.get(rest).copied().unwrap_or(false);
                return Some(Value::Bool(v));
            }
            None
        }
    }
}

fn expr_eval(expr: &Expr, ctx: &EvalContext) -> bool {
    match expr {
        Expr::And(a, b) => expr_eval(a, ctx) && expr_eval(b, ctx),
        Expr::Or(a, b) => expr_eval(a, ctx) || expr_eval(b, ctx),
        Expr::Eq(field, val) => field_value(field, ctx).map(|v| v == *val).unwrap_or(false),
        Expr::In(field, vals) => field_value(field, ctx)
            .map(|v| vals.iter().any(|x| x == &v))
            .unwrap_or(false),
        Expr::Matches(field, pattern) => field_value(field, ctx)
            .and_then(|v| match v {
                Value::Str(s) => Some(matches_glob(&s, pattern).unwrap_or(false)),
                _ => None,
            })
            .unwrap_or(false),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::ast::{Effect, Expr, PolicySet, Rule, Value};
    use crate::context::{EnvCtx, OperationCtx, ResourceCtx, SubjectCtx};

    #[test]
    fn deny_override() {
        let ps = PolicySet {
            permissive_default: true,
            rules: vec![
                Rule {
                    name: "allow".into(),
                    effect: Effect::Allow,
                    ops: vec![Operation::Write],
                    when: Expr::Matches("resource.path".into(), "/exports/**".into()),
                },
                Rule {
                    name: "deny".into(),
                    effect: Effect::Deny,
                    ops: vec![Operation::Write],
                    when: Expr::Eq("resource.label.restricted".into(), Value::Bool(true)),
                },
            ],
        };
        let mut labels = HashMap::new();
        labels.insert("restricted".into(), true);
        let ctx = EvalContext {
            subject: SubjectCtx {
                uid: 1,
                gid: 1,
                groups: vec![],
                pid: 1,
                exe: "x".into(),
            },
            operation: OperationCtx {
                op: Operation::Write,
                flags: 0,
            },
            resource: ResourceCtx {
                path: "/exports/a".into(),
                inode: 1,
                labels,
                size: 0,
                ext: "".into(),
            },
            environment: EnvCtx {
                time_rfc3339: "".into(),
                mount_mode: "strict".into(),
            },
        };
        assert_eq!(evaluate(&ps, &ctx).decision, Decision::Deny);
    }
}
