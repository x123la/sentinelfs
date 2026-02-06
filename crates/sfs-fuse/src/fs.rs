use std::ffi::OsStr;
use std::time::{Duration, SystemTime};

use fuser::{
    FileAttr, FileType, Filesystem, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty,
    ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request,
};
use libc::{EEXIST, EIO, EISDIR, ENOENT, ENOTDIR, ENOTEMPTY};
use parking_lot::Mutex;
use sfs_audit::{ActorContext, AuditChain, TargetContext};
use sfs_cas::{FsCasStore, Manifest};
use sfs_common::{
    errno_for, hit, Decision, FailPoint, InodeKind, Operation, Result, SentinelError,
};
use sfs_meta::{
    dentry::DentryRecord,
    inode::{ContentRef, InodeRecord},
    path::normalize_path,
    schema::{S_AUDIT_TAIL_HASH, S_CURRENT_ROOT_SEQ},
    txn::MetaTxn,
    MetaDb,
};
use sfs_policy::{evaluate, parse_policy, EvalContext, PolicySet};

use crate::epoch::EpochState;
use crate::handles::{HandleTable, WriteHandle};

const TTL: Duration = Duration::from_secs(1);

pub struct SentinelFs {
    pub meta: MetaDb,
    pub cas: FsCasStore,
    pub audit: Mutex<AuditChain>,
    pub policy: PolicySet,
    pub handles: HandleTable,
    pub epoch: EpochState,
    pub strict_sync: bool,
    pub verify_on_read: bool,
    pub chunk_size: usize,
}

impl SentinelFs {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        meta: MetaDb,
        cas: FsCasStore,
        audit: AuditChain,
        policy_text: &str,
        permissive_default: bool,
        strict_sync: bool,
        verify_on_read: bool,
        chunk_size: usize,
    ) -> Result<Self> {
        let policy = parse_policy(policy_text, permissive_default)?;
        Ok(Self {
            meta,
            cas,
            audit: Mutex::new(audit),
            policy,
            handles: HandleTable::default(),
            epoch: EpochState::new(1),
            strict_sync,
            verify_on_read,
            chunk_size,
        })
    }

    pub fn force_epoch_bump(&self) {
        self.epoch.bump();
    }

    fn file_attr(i: &InodeRecord) -> FileAttr {
        let kind = match i.kind {
            InodeKind::File => FileType::RegularFile,
            InodeKind::Dir => FileType::Directory,
            InodeKind::Symlink => FileType::Symlink,
        };
        FileAttr {
            ino: i.inode_id,
            size: i.size,
            blocks: i.size.div_ceil(512),
            atime: unix(i.atime),
            mtime: unix(i.mtime),
            ctime: unix(i.ctime),
            crtime: unix(i.ctime),
            kind,
            perm: (i.mode & 0o7777) as u16,
            nlink: i.nlink,
            uid: i.uid,
            gid: i.gid,
            rdev: 0,
            flags: i.flags as u32,
            blksize: 4096,
        }
    }

    fn audit_tail_sync(&self, tail: [u8; 32]) -> Result<()> {
        self.meta.put_super(S_AUDIT_TAIL_HASH, &tail)
    }

    fn current_root_seq(&self) -> Result<u64> {
        let v = self
            .meta
            .get_super(S_CURRENT_ROOT_SEQ)?
            .ok_or_else(|| SentinelError::InvalidData("missing current_root_seq".into()))?;
        let arr: [u8; 8] = v
            .as_slice()
            .try_into()
            .map_err(|_| SentinelError::InvalidData("current_root_seq size".into()))?;
        Ok(u64::from_le_bytes(arr))
    }

    fn maybe_checkpoint(&self, audit: &mut AuditChain) -> Result<()> {
        let root_seq = self.current_root_seq()?;
        audit.maybe_checkpoint(root_seq, None)
    }

    fn inode_path(&self, inode: u64) -> Result<String> {
        if inode == 1 {
            return Ok("/".to_string());
        }

        let mut components = Vec::<Vec<u8>>::new();
        let mut current = inode;
        let mut depth = 0_u32;

        while current != 1 {
            depth += 1;
            if depth > 4096 {
                return Err(SentinelError::InvalidData("inode path loop".into()));
            }
            let mut found = Vec::<(u64, Vec<u8>)>::new();
            for (_, v) in self.meta.scan_prefix(vec![b'D'])? {
                let d: DentryRecord = bincode::deserialize(&v)
                    .map_err(|e| SentinelError::Serialize(e.to_string()))?;
                if d.child == current {
                    found.push((d.parent, d.name));
                }
            }
            if found.is_empty() {
                return Err(SentinelError::NotFound(format!(
                    "inode path parent missing for {}",
                    current
                )));
            }
            found.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
            let (parent, name) = found.remove(0);
            components.push(name);
            current = parent;
        }

        components.reverse();
        let mut path = String::new();
        for c in components {
            path.push('/');
            path.push_str(&String::from_utf8_lossy(&c));
        }
        normalize_path(&path)
    }

    fn join_child_path(&self, parent: u64, name: &OsStr) -> Result<String> {
        let base = self.inode_path(parent)?;
        let mut s = if base == "/" {
            format!("/{}", name.to_string_lossy())
        } else {
            format!("{}/{}", base, name.to_string_lossy())
        };
        if s.is_empty() {
            s = "/".to_string();
        }
        normalize_path(&s)
    }

    fn allow_or_deny(
        &self,
        op: Operation,
        path: String,
        inode: u64,
        uid: u32,
        gid: u32,
    ) -> Result<Decision> {
        let ctx = EvalContext {
            subject: sfs_policy::SubjectCtx {
                uid,
                gid,
                groups: vec![],
                pid: std::process::id(),
                exe: "fuse".into(),
            },
            operation: sfs_policy::OperationCtx {
                op: op.clone(),
                flags: 0,
            },
            resource: sfs_policy::ResourceCtx {
                path: normalize_path(&path)?,
                inode,
                labels: std::collections::HashMap::new(),
                size: 0,
                ext: "".into(),
            },
            environment: sfs_policy::EnvCtx {
                time_rfc3339: sfs_common::now_rfc3339(),
                mount_mode: if self.strict_sync {
                    "strict".into()
                } else {
                    "perf".into()
                },
            },
        };
        let out = evaluate(&self.policy, &ctx);
        let mut audit = self.audit.lock();
        let ev = audit.append(
            op,
            ActorContext {
                uid,
                gid,
                pid: ctx.subject.pid,
                exe: ctx.subject.exe,
            },
            TargetContext {
                path: ctx.resource.path,
                inode,
            },
            out.decision.clone(),
            None,
        )?;
        self.audit_tail_sync(ev.self_hash.0)?;
        self.maybe_checkpoint(&mut audit)?;
        Ok(out.decision)
    }

    fn resolve_child(&self, parent: u64, name: &OsStr) -> Result<InodeRecord> {
        let d = self
            .meta
            .get_dentry(parent, name.to_string_lossy().as_bytes())?
            .ok_or_else(|| SentinelError::NotFound("dentry".into()))?;
        self.meta
            .get_inode(d.child)?
            .ok_or_else(|| SentinelError::NotFound("inode".into()))
    }

    fn policy_check_or_errno(
        &self,
        op: Operation,
        path: String,
        inode: u64,
        uid: u32,
        gid: u32,
    ) -> std::result::Result<(), i32> {
        match self.allow_or_deny(op, path, inode, uid, gid) {
            Ok(Decision::Deny) => Err(libc::EACCES),
            Ok(_) => Ok(()),
            Err(e) => Err(errno_for(&e)),
        }
    }

    fn load_file_bytes(&self, inode: &InodeRecord) -> Result<Vec<u8>> {
        let mut full = vec![];
        if let ContentRef::Manifest(h) = inode.content_ref {
            let m = self.cas.load_manifest(&h, self.verify_on_read)?;
            for c in m.chunks {
                let o = self.cas.get_object(&c, self.verify_on_read)?;
                full.extend_from_slice(&o.payload);
            }
            full.truncate(m.file_len as usize);
        }
        Ok(full)
    }
}

impl Filesystem for SentinelFs {
    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        match self.resolve_child(parent, name) {
            Ok(i) => reply.entry(&TTL, &Self::file_attr(&i), 0),
            Err(_) => reply.error(ENOENT),
        }
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, _fh: Option<u64>, reply: ReplyAttr) {
        match self.meta.get_inode(ino) {
            Ok(Some(i)) => reply.attr(&TTL, &Self::file_attr(&i)),
            Ok(None) => reply.error(ENOENT),
            Err(_) => reply.error(EIO),
        }
    }

    fn readdir(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        let mut entries = vec![(ino, FileType::Directory, ".".to_string())];
        if ino != 1 {
            entries.push((1, FileType::Directory, "..".to_string()));
        }
        match self.meta.list_dentries(ino) {
            Ok(ds) => {
                for d in ds {
                    let ft = match d.kind {
                        InodeKind::File => FileType::RegularFile,
                        InodeKind::Dir => FileType::Directory,
                        InodeKind::Symlink => FileType::Symlink,
                    };
                    entries.push((d.child, ft, String::from_utf8_lossy(&d.name).to_string()));
                }
                for (i, (eino, kind, name)) in entries.into_iter().enumerate().skip(offset as usize)
                {
                    if reply.add(eino, (i + 1) as i64, kind, name) {
                        break;
                    }
                }
                reply.ok();
            }
            Err(_) => reply.error(EIO),
        }
    }

    fn open(&mut self, req: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        let path = match self.inode_path(ino) {
            Ok(p) => p,
            Err(e) => {
                reply.error(errno_for(&e));
                return;
            }
        };
        if let Err(errno) =
            self.policy_check_or_errno(Operation::Open, path, ino, req.uid(), req.gid())
        {
            reply.error(errno);
            return;
        }
        if flags & libc::O_ACCMODE != libc::O_RDONLY {
            let truncate = flags & libc::O_TRUNC != 0;
            let fh = self.handles.alloc_write(WriteHandle {
                inode: ino,
                epoch: self.epoch.get(),
                uid: req.uid(),
                gid: req.gid(),
                flags,
                loaded: truncate,
                append: flags & libc::O_APPEND != 0,
                data: vec![],
                dirty: truncate,
            });
            reply.opened(fh, 0);
        } else {
            let fh = self.handles.alloc_read(crate::handles::ReadHandle {
                inode: ino,
                epoch: self.epoch.get(),
            });
            reply.opened(fh, 0);
        }
    }

    fn read(
        &mut self,
        req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        let path = match self.inode_path(ino) {
            Ok(p) => p,
            Err(e) => {
                reply.error(errno_for(&e));
                return;
            }
        };
        if let Err(errno) =
            self.policy_check_or_errno(Operation::Read, path, ino, req.uid(), req.gid())
        {
            reply.error(errno);
            return;
        }
        let inode = match self.meta.get_inode(ino) {
            Ok(Some(i)) => i,
            _ => {
                reply.error(ENOENT);
                return;
            }
        };
        let full = match self.load_file_bytes(&inode) {
            Ok(v) => v,
            Err(_) => {
                reply.error(EIO);
                return;
            }
        };
        let off = offset.max(0) as usize;
        let end = (off + size as usize).min(full.len());
        if off >= full.len() {
            reply.data(&[]);
        } else {
            reply.data(&full[off..end]);
        }
    }

    fn write(
        &mut self,
        req: &Request<'_>,
        _ino: u64,
        fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        let mut h = match self.handles.get_write(fh) {
            Some(h) => h,
            None => {
                reply.error(libc::EBADF);
                return;
            }
        };
        if h.epoch != self.epoch.get() {
            reply.error(libc::ESTALE);
            return;
        }
        if let Err(errno) = self.policy_check_or_errno(
            Operation::Write,
            match self.inode_path(h.inode) {
                Ok(p) => p,
                Err(e) => {
                    reply.error(errno_for(&e));
                    return;
                }
            },
            h.inode,
            req.uid(),
            req.gid(),
        ) {
            reply.error(errno);
            return;
        }
        if !h.loaded {
            let inode = match self.meta.get_inode(h.inode) {
                Ok(Some(i)) => i,
                _ => {
                    reply.error(ENOENT);
                    return;
                }
            };
            match self.load_file_bytes(&inode) {
                Ok(v) => h.data = v,
                Err(e) => {
                    reply.error(errno_for(&e));
                    return;
                }
            }
            h.loaded = true;
        }
        let off = if h.append {
            h.data.len()
        } else {
            offset.max(0) as usize
        };
        if h.data.len() < off {
            h.data.resize(off, 0);
        }
        if h.data.len() < off + data.len() {
            h.data.resize(off + data.len(), 0);
        }
        h.data[off..off + data.len()].copy_from_slice(data);
        h.dirty = true;
        self.handles.put_write(fh, h);
        reply.written(data.len() as u32);
    }

    fn flush(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        fh: u64,
        _lock_owner: u64,
        reply: ReplyEmpty,
    ) {
        if let Err(e) = self.commit_handle(ino, fh) {
            reply.error(errno_for(&e));
            return;
        }
        reply.ok();
    }

    fn fsync(&mut self, _req: &Request<'_>, ino: u64, fh: u64, _datasync: bool, reply: ReplyEmpty) {
        if let Err(e) = self.commit_handle(ino, fh) {
            reply.error(errno_for(&e));
            return;
        }
        reply.ok();
    }

    fn release(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        fh: u64,
        _flags: i32,
        _lock_owner: Option<u64>,
        flush: bool,
        reply: ReplyEmpty,
    ) {
        if flush {
            if let Err(e) = self.commit_handle(ino, fh) {
                reply.error(errno_for(&e));
                return;
            }
        }
        self.handles.remove_any(fh);
        reply.ok();
    }

    fn create(
        &mut self,
        req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        flags: i32,
        reply: ReplyCreate,
    ) {
        let full_path = match self.join_child_path(parent, name) {
            Ok(p) => p,
            Err(e) => {
                reply.error(errno_for(&e));
                return;
            }
        };
        if let Err(errno) =
            self.policy_check_or_errno(Operation::Create, full_path, parent, req.uid(), req.gid())
        {
            reply.error(errno);
            return;
        }
        let parent_inode = match self.meta.get_inode(parent) {
            Ok(Some(i)) => i,
            _ => {
                reply.error(ENOENT);
                return;
            }
        };
        if parent_inode.kind != InodeKind::Dir {
            reply.error(ENOTDIR);
            return;
        }
        if self
            .meta
            .get_dentry(parent, name.to_string_lossy().as_bytes())
            .ok()
            .flatten()
            .is_some()
        {
            reply.error(EEXIST);
            return;
        }

        let id = match self.meta.alloc_inode_id() {
            Ok(v) => v,
            Err(_) => {
                reply.error(EIO);
                return;
            }
        };
        let ts = chrono::Utc::now().timestamp();
        let inode = InodeRecord::new_file(id, mode, req.uid(), req.gid(), ts);
        let dent = DentryRecord {
            parent,
            name: name.to_string_lossy().as_bytes().to_vec(),
            child: id,
            kind: InodeKind::File,
        };
        let mut txn = MetaTxn::new(&self.meta);
        if txn.put_inode(&inode).is_err()
            || txn.put_dentry(&dent).is_err()
            || txn.commit(self.strict_sync).is_err()
        {
            reply.error(EIO);
            return;
        }
        let fh = self.handles.alloc_write(WriteHandle {
            inode: id,
            epoch: self.epoch.get(),
            uid: req.uid(),
            gid: req.gid(),
            flags,
            loaded: true,
            append: flags & libc::O_APPEND != 0,
            data: vec![],
            dirty: false,
        });
        reply.created(&TTL, &Self::file_attr(&inode), 0, fh, flags as u32);
    }

    fn mkdir(
        &mut self,
        req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        reply: ReplyEntry,
    ) {
        let full_path = match self.join_child_path(parent, name) {
            Ok(p) => p,
            Err(e) => {
                reply.error(errno_for(&e));
                return;
            }
        };
        if let Err(errno) =
            self.policy_check_or_errno(Operation::Mkdir, full_path, parent, req.uid(), req.gid())
        {
            reply.error(errno);
            return;
        }
        if self
            .meta
            .get_dentry(parent, name.to_string_lossy().as_bytes())
            .ok()
            .flatten()
            .is_some()
        {
            reply.error(EEXIST);
            return;
        }
        let id = match self.meta.alloc_inode_id() {
            Ok(v) => v,
            Err(_) => {
                reply.error(EIO);
                return;
            }
        };
        let ts = chrono::Utc::now().timestamp();
        let inode = InodeRecord::new_dir(id, mode, req.uid(), req.gid(), ts);
        let dent = DentryRecord {
            parent,
            name: name.to_string_lossy().as_bytes().to_vec(),
            child: id,
            kind: InodeKind::Dir,
        };

        let mut parent_inode = match self.meta.get_inode(parent) {
            Ok(Some(i)) => i,
            _ => {
                reply.error(ENOENT);
                return;
            }
        };
        if parent_inode.kind != InodeKind::Dir {
            reply.error(ENOTDIR);
            return;
        }
        parent_inode.nlink = parent_inode.nlink.saturating_add(1);
        parent_inode.mtime = ts;
        parent_inode.ctime = ts;

        let mut txn = MetaTxn::new(&self.meta);
        if txn.put_inode(&inode).is_err()
            || txn.put_inode(&parent_inode).is_err()
            || txn.put_dentry(&dent).is_err()
            || txn.commit(self.strict_sync).is_err()
        {
            reply.error(EIO);
            return;
        }
        reply.entry(&TTL, &Self::file_attr(&inode), 0);
    }

    fn unlink(&mut self, req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let full_path = match self.join_child_path(parent, name) {
            Ok(p) => p,
            Err(e) => {
                reply.error(errno_for(&e));
                return;
            }
        };
        if let Err(errno) =
            self.policy_check_or_errno(Operation::Unlink, full_path, parent, req.uid(), req.gid())
        {
            reply.error(errno);
            return;
        }

        let d = match self
            .meta
            .get_dentry(parent, name.to_string_lossy().as_bytes())
        {
            Ok(Some(d)) => d,
            _ => {
                reply.error(ENOENT);
                return;
            }
        };
        let mut inode = match self.meta.get_inode(d.child) {
            Ok(Some(i)) => i,
            _ => {
                reply.error(ENOENT);
                return;
            }
        };
        if inode.kind == InodeKind::Dir {
            reply.error(EISDIR);
            return;
        }

        let mut txn = MetaTxn::new(&self.meta);
        txn.del_dentry(parent, name.to_string_lossy().as_bytes());
        inode.nlink = inode.nlink.saturating_sub(1);
        if inode.nlink == 0 {
            txn.del_inode(inode.inode_id);
        } else if txn.put_inode(&inode).is_err() {
            reply.error(EIO);
            return;
        }

        if txn.commit(self.strict_sync).is_err() {
            reply.error(EIO);
            return;
        }
        reply.ok();
    }

    fn rmdir(&mut self, req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let full_path = match self.join_child_path(parent, name) {
            Ok(p) => p,
            Err(e) => {
                reply.error(errno_for(&e));
                return;
            }
        };
        if let Err(errno) =
            self.policy_check_or_errno(Operation::Rmdir, full_path, parent, req.uid(), req.gid())
        {
            reply.error(errno);
            return;
        }

        let d = match self
            .meta
            .get_dentry(parent, name.to_string_lossy().as_bytes())
        {
            Ok(Some(d)) => d,
            _ => {
                reply.error(ENOENT);
                return;
            }
        };
        let victim = match self.meta.get_inode(d.child) {
            Ok(Some(i)) => i,
            _ => {
                reply.error(ENOENT);
                return;
            }
        };
        if victim.kind != InodeKind::Dir {
            reply.error(ENOTDIR);
            return;
        }
        let children = self.meta.list_dentries(d.child).unwrap_or_default();
        if !children.is_empty() {
            reply.error(ENOTEMPTY);
            return;
        }

        let mut parent_inode = match self.meta.get_inode(parent) {
            Ok(Some(i)) => i,
            _ => {
                reply.error(ENOENT);
                return;
            }
        };
        parent_inode.nlink = parent_inode.nlink.saturating_sub(1);

        let mut txn = MetaTxn::new(&self.meta);
        txn.del_dentry(parent, name.to_string_lossy().as_bytes());
        txn.del_inode(d.child);
        if txn.put_inode(&parent_inode).is_err() || txn.commit(self.strict_sync).is_err() {
            reply.error(EIO);
            return;
        }
        reply.ok();
    }

    fn rename(
        &mut self,
        req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        _flags: u32,
        reply: ReplyEmpty,
    ) {
        if parent == newparent && name == newname {
            reply.ok();
            return;
        }
        let src_path = match self.join_child_path(parent, name) {
            Ok(p) => p,
            Err(e) => {
                reply.error(errno_for(&e));
                return;
            }
        };
        if let Err(errno) =
            self.policy_check_or_errno(Operation::Rename, src_path, parent, req.uid(), req.gid())
        {
            reply.error(errno);
            return;
        }

        let old = match self
            .meta
            .get_dentry(parent, name.to_string_lossy().as_bytes())
        {
            Ok(Some(d)) => d,
            _ => {
                reply.error(ENOENT);
                return;
            }
        };
        let old_inode = match self.meta.get_inode(old.child) {
            Ok(Some(i)) => i,
            _ => {
                reply.error(ENOENT);
                return;
            }
        };
        let mut old_parent_inode = match self.meta.get_inode(parent) {
            Ok(Some(i)) => i,
            _ => {
                reply.error(ENOENT);
                return;
            }
        };
        if old_parent_inode.kind != InodeKind::Dir {
            reply.error(ENOTDIR);
            return;
        }
        let mut new_parent_inode = match self.meta.get_inode(newparent) {
            Ok(Some(i)) => i,
            _ => {
                reply.error(ENOENT);
                return;
            }
        };
        if new_parent_inode.kind != InodeKind::Dir {
            reply.error(ENOTDIR);
            return;
        }
        let existing_dst = match self
            .meta
            .get_dentry(newparent, newname.to_string_lossy().as_bytes())
        {
            Ok(v) => v,
            Err(_) => {
                reply.error(EIO);
                return;
            }
        };

        let mut replaced_inode: Option<InodeRecord> = None;
        if let Some(ref dst) = existing_dst {
            let di = match self.meta.get_inode(dst.child) {
                Ok(Some(i)) => i,
                _ => {
                    reply.error(ENOENT);
                    return;
                }
            };
            if old_inode.kind == InodeKind::Dir && di.kind != InodeKind::Dir {
                reply.error(ENOTDIR);
                return;
            }
            if old_inode.kind != InodeKind::Dir && di.kind == InodeKind::Dir {
                reply.error(EISDIR);
                return;
            }
            if di.kind == InodeKind::Dir {
                match self.meta.list_dentries(di.inode_id) {
                    Ok(children) if children.is_empty() => {}
                    Ok(_) => {
                        reply.error(ENOTEMPTY);
                        return;
                    }
                    Err(_) => {
                        reply.error(EIO);
                        return;
                    }
                }
            }
            replaced_inode = Some(di);
        }

        let mut txn = MetaTxn::new(&self.meta);
        txn.del_dentry(parent, name.to_string_lossy().as_bytes());
        if existing_dst.is_some() {
            txn.del_dentry(newparent, newname.to_string_lossy().as_bytes());
        }
        let nd = DentryRecord {
            parent: newparent,
            name: newname.to_string_lossy().as_bytes().to_vec(),
            child: old.child,
            kind: old.kind,
        };
        if txn.put_dentry(&nd).is_err() {
            reply.error(EIO);
            return;
        }

        if old_inode.kind == InodeKind::Dir && parent != newparent {
            old_parent_inode.nlink = old_parent_inode.nlink.saturating_sub(1);
            old_parent_inode.ctime = chrono::Utc::now().timestamp();
            old_parent_inode.mtime = old_parent_inode.ctime;
            new_parent_inode.nlink = new_parent_inode.nlink.saturating_add(1);
            new_parent_inode.ctime = old_parent_inode.ctime;
            new_parent_inode.mtime = old_parent_inode.ctime;
            if txn.put_inode(&old_parent_inode).is_err()
                || txn.put_inode(&new_parent_inode).is_err()
            {
                reply.error(EIO);
                return;
            }
        }

        if let Some(mut di) = replaced_inode {
            di.nlink = di.nlink.saturating_sub(1);
            if di.kind == InodeKind::Dir {
                new_parent_inode.nlink = new_parent_inode.nlink.saturating_sub(1);
                if txn.put_inode(&new_parent_inode).is_err() {
                    reply.error(EIO);
                    return;
                }
            }
            if di.nlink == 0 {
                txn.del_inode(di.inode_id);
            } else if txn.put_inode(&di).is_err() {
                reply.error(EIO);
                return;
            }
        }

        if txn.commit(self.strict_sync).is_err() {
            reply.error(EIO);
            return;
        }
        reply.ok();
    }

    fn setattr(
        &mut self,
        req: &Request<'_>,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<fuser::TimeOrNow>,
        _mtime: Option<fuser::TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<u64>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        let path = match self.inode_path(ino) {
            Ok(p) => p,
            Err(e) => {
                reply.error(errno_for(&e));
                return;
            }
        };
        if let Err(errno) =
            self.policy_check_or_errno(Operation::Setattr, path, ino, req.uid(), req.gid())
        {
            reply.error(errno);
            return;
        }
        let mut i = match self.meta.get_inode(ino) {
            Ok(Some(i)) => i,
            _ => {
                reply.error(ENOENT);
                return;
            }
        };
        if let Some(m) = mode {
            i.mode = m;
        }
        if let Some(u) = uid {
            i.uid = u;
        }
        if let Some(g) = gid {
            i.gid = g;
        }
        if let Some(sz) = size {
            if i.kind == InodeKind::File {
                match self.load_file_bytes(&i) {
                    Ok(mut full) => {
                        full.resize(sz as usize, 0);
                        let mut chunks = Vec::new();
                        for c in full.chunks(self.chunk_size) {
                            match self.cas.put_chunk(c) {
                                Ok(h) => chunks.push(h),
                                Err(_) => {
                                    reply.error(EIO);
                                    return;
                                }
                            }
                        }
                        let manifest = Manifest {
                            file_len: sz,
                            chunk_size: self.chunk_size as u32,
                            chunks,
                            created_at: sfs_common::now_rfc3339(),
                            mime_hint: None,
                        };
                        match self.cas.put_manifest(&manifest) {
                            Ok(mh) => i.content_ref = ContentRef::Manifest(mh),
                            Err(_) => {
                                reply.error(EIO);
                                return;
                            }
                        }
                        i.size = sz;
                    }
                    Err(_) => {
                        reply.error(EIO);
                        return;
                    }
                }
            } else {
                i.size = sz;
            }
        }
        i.ctime = chrono::Utc::now().timestamp();
        let mut txn = MetaTxn::new(&self.meta);
        if txn.put_inode(&i).is_err() || txn.commit(self.strict_sync).is_err() {
            reply.error(EIO);
            return;
        }
        reply.attr(&TTL, &Self::file_attr(&i));
    }

    fn statfs(&mut self, _req: &Request<'_>, _ino: u64, reply: ReplyStatfs) {
        reply.statfs(
            1024 * 1024,
            1024 * 512,
            1024 * 512,
            1024 * 128,
            1024 * 128,
            4096,
            255,
            4096,
        );
    }
}

impl SentinelFs {
    pub(crate) fn commit_handle(&mut self, _ino: u64, fh: u64) -> Result<()> {
        let mut h = self
            .handles
            .get_write(fh)
            .ok_or_else(|| SentinelError::NotFound("write handle".into()))?;
        if !h.loaded {
            let inode = self
                .meta
                .get_inode(h.inode)?
                .ok_or_else(|| SentinelError::NotFound("inode".into()))?;
            h.data = self.load_file_bytes(&inode)?;
            h.loaded = true;
        }
        if !h.dirty {
            return Ok(());
        }
        if h.epoch != self.epoch.get() {
            return Err(SentinelError::StaleEpoch);
        }
        let path = self.inode_path(h.inode)?;
        if self.allow_or_deny(Operation::Write, path.clone(), h.inode, h.uid, h.gid)?
            == Decision::Deny
        {
            return Err(SentinelError::PolicyDenied("write denied".into()));
        }

        let mut chunks = Vec::new();
        for c in h.data.chunks(self.chunk_size) {
            chunks.push(self.cas.put_chunk(c)?);
        }
        let manifest = Manifest {
            file_len: h.data.len() as u64,
            chunk_size: self.chunk_size as u32,
            chunks,
            created_at: sfs_common::now_rfc3339(),
            mime_hint: None,
        };
        let mh = self.cas.put_manifest(&manifest)?;

        let mut inode = self
            .meta
            .get_inode(h.inode)?
            .ok_or_else(|| SentinelError::NotFound("inode".into()))?;
        inode.size = manifest.file_len;
        inode.mtime = chrono::Utc::now().timestamp();
        inode.ctime = inode.mtime;
        inode.version_seq += 1;
        inode.content_ref = ContentRef::Manifest(mh);

        let mut txn = MetaTxn::new(&self.meta);
        txn.put_inode(&inode)?;
        txn.commit(self.strict_sync)?;

        hit(FailPoint::MetaAfterBatchCommitBeforeAudit)?;
        let mut audit = self.audit.lock();
        let ev = audit.append(
            Operation::Write,
            ActorContext {
                uid: h.uid,
                gid: h.gid,
                pid: std::process::id(),
                exe: "fuse".into(),
            },
            TargetContext {
                path,
                inode: h.inode,
            },
            Decision::Allow,
            Some(uuid::Uuid::new_v4().to_string()),
        )?;
        self.audit_tail_sync(ev.self_hash.0)?;
        self.maybe_checkpoint(&mut audit)?;

        h.dirty = false;
        self.handles.put_write(fh, h);
        Ok(())
    }
}

fn unix(ts: i64) -> SystemTime {
    if ts <= 0 {
        SystemTime::UNIX_EPOCH
    } else {
        SystemTime::UNIX_EPOCH + Duration::from_secs(ts as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_fs(policy: &str) -> SentinelFs {
        let root = std::path::PathBuf::from(format!("/tmp/sfs-fuse-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("meta")).expect("mkdir");
        let meta = MetaDb::open(&root.join("meta")).expect("meta");
        meta.init_if_empty().expect("init");

        let id = meta.alloc_inode_id().expect("alloc");
        let inode = InodeRecord::new_file(id, 0o644, 0, 0, chrono::Utc::now().timestamp());
        meta.put_inode(&inode).expect("put inode");
        meta.put_dentry(&DentryRecord {
            parent: 1,
            name: b"x".to_vec(),
            child: id,
            kind: InodeKind::File,
        })
        .expect("put dentry");

        let cas = FsCasStore::new(&root);
        let audit = AuditChain::open(&root, 100).expect("audit");
        SentinelFs::new(meta, cas, audit, policy, true, true, true, 1_048_576).expect("fs")
    }

    #[test]
    fn denied_write_returns_eacces_and_no_mutation() {
        let mut fs = build_fs(
            r#"
rule deny_all_write {
  effect: deny
  ops: [write]
  when: resource.path matches "/**"
}
"#,
        );

        let fh = fs.handles.alloc_write(WriteHandle {
            inode: 2,
            epoch: fs.epoch.get(),
            uid: 0,
            gid: 0,
            flags: libc::O_WRONLY,
            loaded: true,
            append: false,
            data: b"abc".to_vec(),
            dirty: true,
        });

        let before = fs.meta.get_inode(2).expect("inode before").expect("some");
        let err = fs.commit_handle(2, fh).expect_err("should deny");
        assert_eq!(errno_for(&err), libc::EACCES);

        let after = fs.meta.get_inode(2).expect("inode after").expect("some");
        assert_eq!(before.version_seq, after.version_seq);
        assert_eq!(before.size, after.size);

        let events = fs.audit.lock().read_all().expect("read audit");
        assert!(!events.is_empty());
        assert!(events.iter().any(|e| matches!(e.decision, Decision::Deny)));
    }

    #[test]
    fn stale_epoch_handle_fails_with_estale() {
        let mut fs = build_fs("");
        let fh = fs.handles.alloc_write(WriteHandle {
            inode: 2,
            epoch: fs.epoch.get(),
            uid: 0,
            gid: 0,
            flags: libc::O_WRONLY,
            loaded: true,
            append: false,
            data: b"abc".to_vec(),
            dirty: true,
        });
        fs.force_epoch_bump();
        let err = fs.commit_handle(2, fh).expect_err("stale");
        assert_eq!(errno_for(&err), libc::ESTALE);
    }
}
