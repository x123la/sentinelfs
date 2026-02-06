mod cmd_audit;
mod cmd_fsck;
mod cmd_gc;
mod cmd_init;
mod cmd_mount;
mod cmd_policy;
mod cmd_rollback;
mod cmd_snapshot;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "sentinelfs")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Init {
        root: PathBuf,
    },
    Mount {
        root: PathBuf,
        mountpoint: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        policy_file: Option<PathBuf>,
    },
    Snapshot {
        #[command(subcommand)]
        cmd: SnapshotCmd,
        #[arg(long)]
        root: PathBuf,
    },
    Rollback {
        snapshot_id: String,
        #[arg(long)]
        root: PathBuf,
    },
    PolicyTest {
        #[arg(long)]
        op: String,
        #[arg(long)]
        path: String,
        #[arg(long)]
        uid: u32,
        #[arg(long)]
        gid: u32,
        #[arg(long)]
        policy_file: PathBuf,
    },
    AuditVerify {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        strict: bool,
    },
    Fsck {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        json: bool,
    },
    GcRun {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SnapshotCmd {
    Create { name: String },
    List,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Command::Init { root } => cmd_init::run(&root)?,
        Command::Mount {
            root,
            mountpoint,
            config,
            policy_file,
        } => cmd_mount::run(
            &root,
            &mountpoint,
            config.as_deref(),
            policy_file.as_deref(),
        )?,
        Command::Snapshot { cmd, root } => match cmd {
            SnapshotCmd::Create { name } => cmd_snapshot::create(&root, &name)?,
            SnapshotCmd::List => cmd_snapshot::list(&root)?,
        },
        Command::Rollback { snapshot_id, root } => cmd_rollback::run(&root, &snapshot_id)?,
        Command::PolicyTest {
            op,
            path,
            uid,
            gid,
            policy_file,
        } => cmd_policy::run(&op, &path, uid, gid, &policy_file)?,
        Command::AuditVerify { root, strict } => cmd_audit::run(&root, strict)?,
        Command::Fsck { root, json } => cmd_fsck::run(&root, json)?,
        Command::GcRun { root, dry_run } => cmd_gc::run(&root, dry_run)?,
    }
    Ok(())
}
