use std::path::PathBuf;

use clap::{Parser, Subcommand};
use fuser::MountOption;
use sfs_audit::AuditChain;
use sfs_cas::FsCasStore;
use sfs_common::SentinelConfig;
use sfs_fuse::SentinelFs;
use sfs_meta::{startup_recovery, MetaDb};

use crate::admin_socket;
use crate::bootstrap::init_layout;

#[derive(Debug, Parser)]
#[command(name = "sfs-daemon")]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    Mount {
        root: PathBuf,
        mountpoint: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value = "")]
        policy_file: PathBuf,
    },
}

pub fn run() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("info")
        .json()
        .init();
    let args = Args::parse();
    match args.cmd {
        Cmd::Mount {
            root,
            mountpoint,
            config,
            policy_file,
        } => {
            let cfg = if let Some(c) = config {
                SentinelConfig::from_toml(&c)?
            } else {
                SentinelConfig::default()
            };
            init_layout(&root, &cfg)?;
            let meta = MetaDb::open(&root.join("meta"))?;
            meta.init_if_empty()?;
            startup_recovery(&root, &meta)?;
            let cas = FsCasStore::new(&root);
            let audit = AuditChain::open(&root, cfg.audit_checkpoint_every)?;
            let policy_text = if !policy_file.as_os_str().is_empty() {
                std::fs::read_to_string(policy_file)?
            } else {
                String::new()
            };
            let fs = SentinelFs::new(
                meta,
                cas,
                audit,
                &policy_text,
                cfg.policy_default_permissive,
                cfg.strict_mode,
                cfg.verify_on_read,
                cfg.cas_chunk_size,
            )?;

            let admin_path = root.join("run/admin.sock");
            let admin_clone = admin_path.clone();
            std::thread::spawn(move || {
                let _ = admin_socket::serve(&admin_clone);
            });

            let opts = vec![
                MountOption::FSName("sentinelfs".into()),
                MountOption::AutoUnmount,
                MountOption::DefaultPermissions,
            ];
            fuser::mount2(fs, mountpoint, &opts)?;
        }
    }
    Ok(())
}
