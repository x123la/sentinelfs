use sfs_common::{Result, SentinelError};

pub fn normalize_path(input: &str) -> Result<String> {
    if input.is_empty() {
        return Ok("/".to_string());
    }
    let mut out = Vec::new();
    for part in input.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(SentinelError::InvalidData("path traversal".into()));
        }
        out.push(part);
    }
    let mut s = String::from("/");
    s.push_str(&out.join("/"));
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn norm_ok() {
        assert_eq!(normalize_path("/a//b/").expect("normalize"), "/a/b");
    }

    #[test]
    fn norm_reject_parent() {
        assert!(normalize_path("/a/../b").is_err());
    }
}
