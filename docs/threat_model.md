# Threat Model

Protected:
- accidental corruption and partial commits,
- post-facto tampering of audit chain,
- policy bypass at syscall boundary when daemon controls mount.

Not fully protected:
- live host root compromise,
- remote/byzantine trust model,
- distributed consensus/replication.
