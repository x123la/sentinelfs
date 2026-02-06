use sfs_common::{Operation, Result, SentinelError};

use crate::ast::{Effect, Expr, PolicySet, Rule, Value};

pub fn parse_policy(input: &str, permissive_default: bool) -> Result<PolicySet> {
    let mut rules = Vec::new();
    let mut lines = input.lines().enumerate().peekable();

    while let Some((_, line)) = lines.next() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(name) = t.strip_prefix("rule ") {
            let name = name.trim().trim_end_matches('{').trim().to_string();
            let mut effect = None;
            let mut ops = None;
            let mut when = None;
            loop {
                let Some((ln, l)) = lines.next() else {
                    return Err(SentinelError::InvalidData("unterminated rule".into()));
                };
                let l = l.trim();
                if l == "}" {
                    break;
                }
                if let Some(v) = l.strip_prefix("effect:") {
                    effect = Some(parse_effect(v.trim(), ln + 1)?);
                } else if let Some(v) = l.strip_prefix("ops:") {
                    ops = Some(parse_ops(v.trim(), ln + 1)?);
                } else if let Some(v) = l.strip_prefix("when:") {
                    when = Some(parse_expr(v.trim(), ln + 1)?);
                } else if !l.is_empty() {
                    return Err(SentinelError::InvalidData(format!(
                        "invalid line {}",
                        ln + 1
                    )));
                }
            }
            rules.push(Rule {
                name,
                effect: effect
                    .ok_or_else(|| SentinelError::InvalidData("missing effect".into()))?,
                ops: ops.ok_or_else(|| SentinelError::InvalidData("missing ops".into()))?,
                when: when.ok_or_else(|| SentinelError::InvalidData("missing when".into()))?,
            });
        }
    }

    Ok(PolicySet {
        rules,
        permissive_default,
    })
}

fn parse_effect(s: &str, line: usize) -> Result<Effect> {
    match s {
        "allow" => Ok(Effect::Allow),
        "deny" => Ok(Effect::Deny),
        _ => Err(SentinelError::InvalidData(format!(
            "line {line}: bad effect"
        ))),
    }
}

fn parse_ops(s: &str, line: usize) -> Result<Vec<Operation>> {
    let s = s.trim();
    if !(s.starts_with('[') && s.ends_with(']')) {
        return Err(SentinelError::InvalidData(format!("line {line}: bad ops")));
    }
    let inner = &s[1..s.len() - 1];
    let mut out = Vec::new();
    for t in inner.split(',').map(|x| x.trim()).filter(|x| !x.is_empty()) {
        out.push(match t {
            "read" => Operation::Read,
            "write" => Operation::Write,
            "open" => Operation::Open,
            "rename" => Operation::Rename,
            "create" => Operation::Create,
            "unlink" => Operation::Unlink,
            "mkdir" => Operation::Mkdir,
            "rmdir" => Operation::Rmdir,
            "setattr" => Operation::Setattr,
            _ => {
                return Err(SentinelError::InvalidData(format!(
                    "line {line}: unknown op {t}"
                )))
            }
        });
    }
    Ok(out)
}

fn parse_expr(s: &str, line: usize) -> Result<Expr> {
    if let Some((a, b)) = split_once_top(s, "&&") {
        return Ok(Expr::And(
            Box::new(parse_expr(a, line)?),
            Box::new(parse_expr(b, line)?),
        ));
    }
    if let Some((a, b)) = split_once_top(s, "||") {
        return Ok(Expr::Or(
            Box::new(parse_expr(a, line)?),
            Box::new(parse_expr(b, line)?),
        ));
    }
    if let Some((f, v)) = s.split_once(" matches ") {
        return Ok(Expr::Matches(f.trim().to_string(), unquote(v.trim())));
    }
    if let Some((f, v)) = s.split_once(" in ") {
        let vals = parse_list(v.trim())?;
        return Ok(Expr::In(f.trim().to_string(), vals));
    }
    if let Some((f, v)) = s.split_once(" == ") {
        return Ok(Expr::Eq(f.trim().to_string(), parse_value(v.trim())?));
    }
    Err(SentinelError::InvalidData(format!(
        "line {line}: bad expression"
    )))
}

fn split_once_top<'a>(s: &'a str, sep: &str) -> Option<(&'a str, &'a str)> {
    let mut depth = 0_i32;
    let chars = s.char_indices().collect::<Vec<_>>();
    for (i, c) in chars {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if depth == 0 && s[i..].starts_with(sep) {
            return Some((&s[..i], &s[i + sep.len()..]));
        }
    }
    None
}

fn parse_list(s: &str) -> Result<Vec<Value>> {
    if !(s.starts_with('[') && s.ends_with(']')) {
        return Err(SentinelError::InvalidData("bad list".into()));
    }
    let inner = &s[1..s.len() - 1];
    inner
        .split(',')
        .map(|x| x.trim())
        .filter(|x| !x.is_empty())
        .map(parse_value)
        .collect()
}

fn parse_value(s: &str) -> Result<Value> {
    if s == "true" {
        return Ok(Value::Bool(true));
    }
    if s == "false" {
        return Ok(Value::Bool(false));
    }
    if s.starts_with('"') && s.ends_with('"') {
        return Ok(Value::Str(unquote(s)));
    }
    if let Ok(i) = s.parse::<i64>() {
        return Ok(Value::Int(i));
    }
    Ok(Value::Str(s.to_string()))
}

fn unquote(s: &str) -> String {
    s.trim().trim_matches('"').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_basic_policy() {
        let p = r#"
rule deny_export_restricted {
  effect: deny
  ops: [write, rename]
  when: resource.label.restricted == true && resource.path matches "/exports/**"
}
"#;
        let set = parse_policy(p, true).expect("parse");
        assert_eq!(set.rules.len(), 1);
    }
}
