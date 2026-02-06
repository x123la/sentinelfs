use bincode::Options;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use sfs_common::{hit, Decision, FailPoint, Hash32, Operation, Result, SentinelError};

use crate::checkpoint::{Checkpoint, SignedCheckpoint};
use crate::event::{
    canonical_options, ActorContext, AuditEvent, TargetContext, AUDIT_SCHEMA_VERSION,
};
use crate::generate_keypair;

#[derive(Debug)]
pub struct AuditChain {
    pub root: PathBuf,
    pub checkpoint_every: u64,
    pub segment_max_events: u64,
    seq: u64,
    tail: Hash32,
}

impl AuditChain {
    pub fn open(root: impl AsRef<Path>, checkpoint_every: u64) -> Result<Self> {
        Self::open_with_segment(root, checkpoint_every, 1_000_000)
    }

    pub fn open_with_segment(
        root: impl AsRef<Path>,
        checkpoint_every: u64,
        segment_max_events: u64,
    ) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(root.join("audit"))?;
        let mut chain = Self {
            root,
            checkpoint_every,
            segment_max_events,
            seq: 0,
            tail: Hash32::zero(),
        };
        let (seq, tail) = chain.scan_tail()?;
        chain.seq = seq;
        chain.tail = tail;
        Ok(chain)
    }

    pub fn tail_hash(&self) -> Hash32 {
        self.tail
    }

    pub fn append(
        &mut self,
        op: Operation,
        actor: ActorContext,
        target: TargetContext,
        decision: Decision,
        txn_id: Option<String>,
    ) -> Result<AuditEvent> {
        hit(FailPoint::AuditBeforeAppend)?;

        let mut ev = AuditEvent {
            schema_version: AUDIT_SCHEMA_VERSION,
            seq: self.seq + 1,
            ts_wall: sfs_common::now_rfc3339(),
            ts_mono_ns: sfs_common::now_mono_ns(),
            op,
            actor,
            target,
            decision,
            txn_id,
            prev_hash: self.tail,
            self_hash: Hash32::zero(),
        };
        ev.self_hash = ev.compute_hash_without_self()?;

        let seg = self.segment_path(ev.seq);
        let mut f = OpenOptions::new().create(true).append(true).open(seg)?;
        let payload = ev.canonical_bytes()?;
        f.write_all(&(payload.len() as u32).to_le_bytes())?;
        f.write_all(&payload)?;
        f.sync_all()?;

        self.seq = ev.seq;
        self.tail = ev.self_hash;

        Ok(ev)
    }

    pub fn maybe_checkpoint(&mut self, root_seq: u64, snapshot_id: Option<String>) -> Result<()> {
        if self.checkpoint_every == 0
            || self.seq == 0
            || !self.seq.is_multiple_of(self.checkpoint_every)
        {
            return Ok(());
        }
        self.maybe_rotate_key()?;
        let key = self.load_or_create_active_key()?;
        let cp = Checkpoint {
            seq_end: self.seq,
            tail_hash: self.tail,
            root_seq,
            snapshot_id,
            created_at: sfs_common::now_rfc3339(),
        };
        let signed = SignedCheckpoint::sign(cp, &key)?;
        self.write_checkpoint_atomic(&signed)
    }

    pub fn read_all(&self) -> Result<Vec<AuditEvent>> {
        self.read_all_internal(false)
    }

    pub fn read_all_strict(&self) -> Result<Vec<AuditEvent>> {
        self.read_all_internal(true)
    }

    fn read_all_internal(&self, strict: bool) -> Result<Vec<AuditEvent>> {
        let mut out = Vec::new();
        let mut segs = fs::read_dir(self.root.join("audit"))?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().map(|x| x == "log").unwrap_or(false))
            .collect::<Vec<_>>();
        segs.sort();
        for p in segs {
            let mut f = File::open(p)?;
            loop {
                let mut len_b = [0_u8; 4];
                let got = f.read(&mut len_b)?;
                if got == 0 {
                    break;
                }
                if got < 4 {
                    if strict {
                        return Err(SentinelError::InvalidData("truncated length header".into()));
                    }
                    break;
                }
                let len = u32::from_le_bytes(len_b) as usize;
                let mut data = vec![0_u8; len];
                match f.read_exact(&mut data) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        if strict {
                            return Err(SentinelError::InvalidData(
                                "truncated event payload".into(),
                            ));
                        }
                        break;
                    }
                    Err(e) => return Err(SentinelError::Io(e)),
                }
                let ev: AuditEvent = canonical_options()
                    .deserialize(&data)
                    .map_err(|e| SentinelError::Serialize(e.to_string()))?;
                out.push(ev);
            }
        }
        Ok(out)
    }

    fn scan_tail(&self) -> Result<(u64, Hash32)> {
        let events = self.read_all()?;
        if let Some(last) = events.last() {
            Ok((last.seq, last.self_hash))
        } else {
            Ok((0, Hash32::zero()))
        }
    }

    fn segment_path(&self, seq: u64) -> PathBuf {
        let idx = ((seq - 1) / self.segment_max_events) + 1;
        self.root.join("audit").join(format!("{idx:06}.log"))
    }

    fn checkpoints_dir(&self) -> PathBuf {
        self.root.join("audit").join("checkpoints")
    }

    fn keys_dir(&self) -> PathBuf {
        self.root.join("keys")
    }

    fn active_key_path(&self) -> PathBuf {
        self.keys_dir().join("audit-active.sk")
    }

    fn archive_key_path(&self, key_id: &str) -> PathBuf {
        self.keys_dir().join(format!("audit-{key_id}.sk"))
    }

    fn load_or_create_active_key(&self) -> Result<ed25519_dalek::SigningKey> {
        fs::create_dir_all(self.keys_dir())?;
        let active = self.active_key_path();
        if active.exists() {
            let seed = fs::read(&active)?;
            let arr: [u8; 32] = seed
                .as_slice()
                .try_into()
                .map_err(|_| SentinelError::InvalidData("active key seed len".into()))?;
            return Ok(ed25519_dalek::SigningKey::from_bytes(&arr));
        }
        let key = generate_keypair();
        self.write_key_atomic(&active, &key.to_bytes())?;
        Ok(key)
    }

    fn maybe_rotate_key(&self) -> Result<()> {
        if self.checkpoint_every == 0 {
            return Ok(());
        }
        let checkpoint_index = self.seq / self.checkpoint_every;
        if checkpoint_index == 0 || !checkpoint_index.is_multiple_of(10) {
            return Ok(());
        }
        fs::create_dir_all(self.keys_dir())?;
        let active = self.active_key_path();
        if active.exists() {
            let seed = fs::read(&active)?;
            let arr: [u8; 32] = seed
                .as_slice()
                .try_into()
                .map_err(|_| SentinelError::InvalidData("active key seed len".into()))?;
            let old = ed25519_dalek::SigningKey::from_bytes(&arr);
            let old_key_id =
                hex::encode(&blake3::hash(&old.verifying_key().to_bytes()).as_bytes()[..8]);
            let old_path = self.archive_key_path(&old_key_id);
            if !old_path.exists() {
                self.write_key_atomic(&old_path, &old.to_bytes())?;
            }
        }
        let next = generate_keypair();
        self.write_key_atomic(&active, &next.to_bytes())
    }

    fn write_key_atomic(&self, path: &Path, seed: &[u8; 32]) -> Result<()> {
        let dir = path
            .parent()
            .ok_or_else(|| SentinelError::InvalidData("key parent dir".into()))?;
        fs::create_dir_all(dir)?;
        let tmp = path.with_extension(format!(
            "tmp.{}.{}",
            std::process::id(),
            sfs_common::now_unix_ns()
        ));
        {
            let mut f = File::create(&tmp)?;
            f.write_all(seed)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        File::open(dir)?.sync_all()?;
        Ok(())
    }

    fn write_checkpoint_atomic(&self, signed: &SignedCheckpoint) -> Result<()> {
        let dir = self.checkpoints_dir();
        fs::create_dir_all(&dir)?;
        let final_path = dir.join(format!("{:020}.json", signed.checkpoint.seq_end));
        let tmp = final_path.with_extension(format!(
            "json.tmp.{}.{}",
            std::process::id(),
            sfs_common::now_unix_ns()
        ));
        let bytes = serde_json::to_vec_pretty(signed)
            .map_err(|e| SentinelError::Serialize(e.to_string()))?;
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &final_path)?;
        File::open(&dir)?.sync_all()?;
        Ok(())
    }
}
