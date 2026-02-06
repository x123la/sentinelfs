# SentinelFS

SentinelFS is a Linux userspace filesystem with transactional metadata, immutable content-addressed storage, policy enforcement, and tamper-evident audit logging.

## Quick start

```bash
cargo build --workspace
cargo run -p sfs-cli -- init /tmp/sfsroot
cargo run -p sfs-cli -- mount /tmp/sfsroot /tmp/sfsmnt --config config/strict.toml
```

## Backend modes

- Default metadata backend: `sled_backend` (reproducible local default).
- Optional RocksDB backend: `rocksdb_backend` (requires libclang/toolchain deps).

Dependency setup scripts:
- `scripts/setup_rocksdb_deps_debian.sh`
- `scripts/setup_rocksdb_deps_fedora.sh`
- `scripts/setup_rocksdb_deps_arch.sh`

## Safety model

- Single node only.
- Crash consistency prioritized over throughput.
- Atomic CAS writes and atomic root pointer swaps.
