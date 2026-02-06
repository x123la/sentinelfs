use std::path::Path;

use sfs_audit::{verify_chain_mode, AuditChain};

pub fn run(root: &Path, strict: bool) -> anyhow::Result<()> {
    let chain = AuditChain::open(root, 1000)?;
    let rep = verify_chain_mode(&chain, strict)?;
    println!("{}", serde_json::to_string_pretty(&rep)?);
    if !rep.ok {
        anyhow::bail!("audit verify failed");
    }
    Ok(())
}
