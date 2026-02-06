# OPERATIONS_RUNBOOK

## Initialize

```bash
cargo run -p sfs-cli -- init /tmp/sfsroot
```

## Mount

```bash
cargo run -p sfs-cli -- mount /tmp/sfsroot /tmp/sfsmnt --config config/strict.toml
```

## Snapshot

```bash
cargo run -p sfs-cli -- snapshot --root /tmp/sfsroot create snap1
cargo run -p sfs-cli -- snapshot --root /tmp/sfsroot list
```

## Rollback

```bash
cargo run -p sfs-cli -- rollback <snapshot_id> --root /tmp/sfsroot
```

## Policy test

```bash
cargo run -p sfs-cli -- policy-test --op write --path /exports/a --uid 1000 --gid 1000 --policy-file config/policy.sfs
```

## Audit verify

```bash
cargo run -p sfs-cli -- audit-verify --root /tmp/sfsroot --strict
```

## FSCK

```bash
cargo run -p sfs-cli -- fsck --root /tmp/sfsroot --json
```

## GC

```bash
cargo run -p sfs-cli -- gc-run --root /tmp/sfsroot --dry-run
```

## Recovery on restart

Recovery is executed on daemon mount startup:

1. root pointer + metadata root reconciliation
2. orphan CAS temp cleanup
3. `next_inode_id` monotonic repair

Manual recovery check:

```bash
cargo run -p sfs-cli -- fsck --root /tmp/sfsroot
```

## RocksDB backend setup

Use distro helper scripts:

```bash
./scripts/setup_rocksdb_deps_debian.sh
./scripts/setup_rocksdb_deps_fedora.sh
./scripts/setup_rocksdb_deps_arch.sh
```

Run rocksdb parity tests:

```bash
cargo test -p sfs-meta --no-default-features --features rocksdb_backend --test backend_parity
```
