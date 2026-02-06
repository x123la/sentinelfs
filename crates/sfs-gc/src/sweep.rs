use sfs_audit::{ActorContext, AuditChain, TargetContext};
use sfs_common::{Decision, Operation, Result};
use sfs_meta::{heads_dir, read_current_recover};

use crate::ReachabilitySet;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct GcSummary {
    pub objects_scanned: u64,
    pub objects_deleted: u64,
    pub bytes_reclaimed: u64,
}

pub fn sweep_unreachable(
    root: &std::path::Path,
    reach: &ReachabilitySet,
    grace_secs: u64,
    dry_run: bool,
    audit: &mut AuditChain,
) -> Result<GcSummary> {
    let cas = root.join("cas").join("blake3");
    let now = std::time::SystemTime::now();
    let mut out = GcSummary {
        objects_scanned: 0,
        objects_deleted: 0,
        bytes_reclaimed: 0,
    };

    if cas.exists() {
        for e in walkdir::WalkDir::new(cas)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if !e.file_type().is_file() {
                continue;
            }
            if e.path().extension().map(|x| x == "obj").unwrap_or(false) {
                out.objects_scanned += 1;
                let name = e
                    .path()
                    .file_stem()
                    .map(|x| x.to_string_lossy().to_string())
                    .unwrap_or_default();
                if !reach.objects.contains(&name) {
                    let md = std::fs::metadata(e.path())?;
                    let age_ok = now
                        .duration_since(md.modified().unwrap_or(now))
                        .map(|d| d.as_secs() >= grace_secs)
                        .unwrap_or(false);
                    if age_ok {
                        out.bytes_reclaimed += md.len();
                        out.objects_deleted += 1;
                        if !dry_run {
                            std::fs::remove_file(e.path())?;
                        }
                    }
                }
            }
        }
    }

    let _ = audit.append(
        Operation::Gc,
        ActorContext {
            uid: 0,
            gid: 0,
            pid: std::process::id(),
            exe: "sfs-daemon".into(),
        },
        TargetContext {
            path: "gc".into(),
            inode: 1,
        },
        Decision::Allow,
        Some(format!(
            "scanned={} deleted={}",
            out.objects_scanned, out.objects_deleted
        )),
    )?;
    let root_seq = read_current_recover(&heads_dir(root))
        .map(|p| p.root_seq)
        .unwrap_or(0);
    audit.maybe_checkpoint(root_seq, None)?;

    Ok(out)
}
