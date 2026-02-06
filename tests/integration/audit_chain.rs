use tempfile::TempDir;

use sfs_audit::{verify_chain_mode, ActorContext, AuditChain, TargetContext};
use sfs_common::{Decision, Operation};

#[test]
fn allow_and_deny_events_are_chained_across_segments() {
    let t = TempDir::new().expect("tempdir");
    let mut c = AuditChain::open_with_segment(t.path(), 100, 1).expect("chain");
    c.append(Operation::Open, ActorContext { uid: 1, gid: 1, pid: 1, exe: "x".into() }, TargetContext { path: "/a".into(), inode: 1 }, Decision::Allow, None).expect("append");
    c.append(Operation::Write, ActorContext { uid: 1, gid: 1, pid: 1, exe: "x".into() }, TargetContext { path: "/a".into(), inode: 1 }, Decision::Deny, None).expect("append");
    let rep = verify_chain_mode(&c, true).expect("verify");
    assert!(rep.ok);
    assert_eq!(rep.events_checked, 2);
}

#[test]
fn strict_verify_detects_truncation() {
    let t = TempDir::new().expect("tempdir");
    let mut c = AuditChain::open(t.path(), 100).expect("chain");
    c.append(Operation::Open, ActorContext { uid: 1, gid: 1, pid: 1, exe: "x".into() }, TargetContext { path: "/a".into(), inode: 1 }, Decision::Allow, None).expect("append");

    let p = t.path().join("audit/000001.log");
    let mut b = std::fs::read(&p).expect("read");
    b.pop();
    std::fs::write(&p, b).expect("truncate");

    let c2 = AuditChain::open(t.path(), 100).expect("open2");
    let rep = verify_chain_mode(&c2, true);
    assert!(rep.is_err());
}
