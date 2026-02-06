use std::path::Path;

pub fn run(
    root: &Path,
    mountpoint: &Path,
    config: Option<&Path>,
    policy_file: Option<&Path>,
) -> anyhow::Result<()> {
    let mut cmd = std::process::Command::new(std::env::current_exe()?.with_file_name("sfs-daemon"));
    cmd.arg("mount").arg(root).arg(mountpoint);
    if let Some(c) = config {
        cmd.arg("--config").arg(c);
    }
    if let Some(p) = policy_file {
        cmd.arg("--policy-file").arg(p);
    }
    let status = cmd.status()?;
    if !status.success() {
        anyhow::bail!("mount failed");
    }
    Ok(())
}
