use sfs_common::{Hash32, Result, SentinelError};

use crate::chain::AuditChain;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub events_checked: u64,
    pub strict: bool,
    pub first_error: Option<String>,
    pub checkpoints_checked: u64,
}

pub fn verify_chain(chain: &AuditChain) -> Result<VerifyReport> {
    verify_chain_mode(chain, false)
}

pub fn verify_chain_mode(chain: &AuditChain, strict: bool) -> Result<VerifyReport> {
    let events = if strict {
        chain.read_all_strict()?
    } else {
        chain.read_all()?
    };

    let mut prev = Hash32::zero();
    for (idx, e) in events.iter().enumerate() {
        if e.prev_hash != prev {
            return Ok(VerifyReport {
                ok: false,
                events_checked: idx as u64,
                strict,
                first_error: Some(format!("prev hash mismatch seq {}", e.seq)),
                checkpoints_checked: 0,
            });
        }
        let calc = e.compute_hash_without_self()?;
        if calc != e.self_hash {
            return Ok(VerifyReport {
                ok: false,
                events_checked: idx as u64,
                strict,
                first_error: Some(format!("self hash mismatch seq {}", e.seq)),
                checkpoints_checked: 0,
            });
        }
        prev = e.self_hash;
    }
    let checkpoint_report = verify_checkpoints(&chain.root)?;
    if strict && !checkpoint_report.ok {
        return Ok(VerifyReport {
            ok: false,
            events_checked: events.len() as u64,
            strict,
            first_error: checkpoint_report.first_error,
            checkpoints_checked: checkpoint_report.checked,
        });
    }
    Ok(VerifyReport {
        ok: true,
        events_checked: events.len() as u64,
        strict,
        first_error: None,
        checkpoints_checked: checkpoint_report.checked,
    })
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CheckpointVerifyReport {
    pub ok: bool,
    pub checked: u64,
    pub first_error: Option<String>,
}

pub fn verify_checkpoints(root: &std::path::Path) -> Result<CheckpointVerifyReport> {
    let dir = root.join("audit").join("checkpoints");
    if !dir.exists() {
        return Ok(CheckpointVerifyReport {
            ok: true,
            checked: 0,
            first_error: None,
        });
    }
    let mut files = std::fs::read_dir(&dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().map(|x| x == "json").unwrap_or(false))
        .collect::<Vec<_>>();
    files.sort();
    let mut checked = 0_u64;
    let mut last_seq = 0_u64;
    for p in files {
        let b = std::fs::read(&p)?;
        let s: crate::SignedCheckpoint = match serde_json::from_slice(&b) {
            Ok(v) => v,
            Err(e) => {
                return Ok(CheckpointVerifyReport {
                    ok: false,
                    checked,
                    first_error: Some(format!("checkpoint parse error {}: {}", p.display(), e)),
                })
            }
        };
        checked += 1;
        let sig_ok = s.verify().unwrap_or(false);
        if !sig_ok {
            return Ok(CheckpointVerifyReport {
                ok: false,
                checked,
                first_error: Some(format!("invalid checkpoint signature {}", p.display())),
            });
        }
        if s.checkpoint.seq_end < last_seq {
            return Ok(CheckpointVerifyReport {
                ok: false,
                checked,
                first_error: Some(format!(
                    "checkpoint sequence regression {} < {}",
                    s.checkpoint.seq_end, last_seq
                )),
            });
        }
        last_seq = s.checkpoint.seq_end;
    }
    Ok(CheckpointVerifyReport {
        ok: true,
        checked,
        first_error: None,
    })
}

pub fn verify_checkpoint_file(path: &std::path::Path) -> Result<bool> {
    let b = std::fs::read(path)?;
    let s: crate::SignedCheckpoint =
        serde_json::from_slice(&b).map_err(|e| SentinelError::Serialize(e.to_string()))?;
    s.verify()
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::event::{ActorContext, TargetContext};
    use sfs_common::{Decision, Operation};

    #[test]
    fn chain_continuity() {
        let t = TempDir::new().expect("tempdir");
        let mut c = AuditChain::open_with_segment(t.path(), 100, 1).expect("open");
        c.append(
            Operation::Open,
            ActorContext {
                uid: 1,
                gid: 1,
                pid: 1,
                exe: "x".into(),
            },
            TargetContext {
                path: "/x".into(),
                inode: 1,
            },
            Decision::Allow,
            None,
        )
        .expect("append");
        c.append(
            Operation::Write,
            ActorContext {
                uid: 1,
                gid: 1,
                pid: 1,
                exe: "x".into(),
            },
            TargetContext {
                path: "/x".into(),
                inode: 1,
            },
            Decision::Deny,
            None,
        )
        .expect("append2");
        assert!(verify_chain_mode(&c, true).expect("verify").ok);
    }

    #[test]
    fn checkpoint_key_rotation_verifies() {
        let k1 = crate::generate_keypair();
        let k2 = crate::generate_keypair();
        let cp = crate::Checkpoint {
            seq_end: 10,
            tail_hash: Hash32::zero(),
            root_seq: 1,
            snapshot_id: None,
            created_at: sfs_common::now_rfc3339(),
        };
        let s1 = crate::SignedCheckpoint::sign(cp.clone(), &k1).expect("sign1");
        let s2 = crate::SignedCheckpoint::sign(cp, &k2).expect("sign2");
        let keyring = vec![k1.verifying_key(), k2.verifying_key()];
        assert!(s1.verify_against_keyring(&keyring).expect("verify1"));
        assert!(s2.verify_against_keyring(&keyring).expect("verify2"));
    }

    #[test]
    fn strict_verify_fails_on_bad_checkpoint() {
        let t = TempDir::new().expect("tempdir");
        let mut c = AuditChain::open(t.path(), 1).expect("open");
        c.append(
            Operation::Open,
            ActorContext {
                uid: 1,
                gid: 1,
                pid: 1,
                exe: "x".into(),
            },
            TargetContext {
                path: "/a".into(),
                inode: 1,
            },
            Decision::Allow,
            None,
        )
        .expect("append");
        c.maybe_checkpoint(1, None).expect("checkpoint");

        let cp = t
            .path()
            .join("audit")
            .join("checkpoints")
            .join("00000000000000000001.json");
        let mut v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&cp).expect("read cp")).expect("json");
        v["signature_b64"] = serde_json::Value::String("AAAA".into());
        std::fs::write(&cp, serde_json::to_vec_pretty(&v).expect("enc")).expect("write");

        let rep = verify_chain_mode(&AuditChain::open(t.path(), 1).expect("open2"), true)
            .expect("verify");
        assert!(!rep.ok);
        assert!(rep
            .first_error
            .unwrap_or_default()
            .contains("invalid checkpoint signature"));
    }
}
