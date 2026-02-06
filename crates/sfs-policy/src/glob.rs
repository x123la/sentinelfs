use sfs_common::{Result, SentinelError};

pub fn matches_glob(path: &str, pattern: &str) -> Result<bool> {
    if !pattern.starts_with('/') {
        return Err(SentinelError::InvalidData("glob must be absolute".into()));
    }
    Ok(match_tokens(
        &split(path).collect::<Vec<_>>(),
        &split(pattern).collect::<Vec<_>>(),
    ))
}

fn split(s: &str) -> impl Iterator<Item = &str> {
    s.split('/').filter(|p| !p.is_empty())
}

fn match_tokens(path: &[&str], pat: &[&str]) -> bool {
    if pat.is_empty() {
        return path.is_empty();
    }
    if pat[0] == "**" {
        for i in 0..=path.len() {
            if match_tokens(&path[i..], &pat[1..]) {
                return true;
            }
        }
        return false;
    }
    if path.is_empty() {
        return false;
    }
    if token_match(path[0], pat[0]) {
        return match_tokens(&path[1..], &pat[1..]);
    }
    false
}

fn token_match(s: &str, p: &str) -> bool {
    if p == "*" {
        return true;
    }
    if !p.contains('*') {
        return s == p;
    }
    let parts = p.split('*').collect::<Vec<_>>();
    if parts.len() == 2 {
        return s.starts_with(parts[0]) && s.ends_with(parts[1]);
    }
    let mut pos = 0;
    for part in parts.iter().filter(|x| !x.is_empty()) {
        if let Some(found) = s[pos..].find(part) {
            pos += found + part.len();
        } else {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_glob() {
        assert!(matches_glob("/a/b/c", "/a/**").expect("glob"));
        assert!(matches_glob("/datasets/public/x", "/datasets/public/**").expect("glob"));
        assert!(!matches_glob("/datasets/private/x", "/datasets/public/**").expect("glob"));
    }
}
