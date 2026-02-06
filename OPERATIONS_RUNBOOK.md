# OPERATIONS_RUNBOOK

## Init

`cargo run -p sfs-cli -- init <root>`

## Mount

`cargo run -p sfs-cli -- mount <root> <mountpoint> --config config/strict.toml`

## Snapshot

- create: `cargo run -p sfs-cli -- snapshot --root <root> create <name>`
- list: `cargo run -p sfs-cli -- snapshot --root <root> list`

## Rollback

`cargo run -p sfs-cli -- rollback --root <root> <snapshot_id>`

## Recover

Restart daemon/CLI tooling; startup recovery validates root pointer and metadata sanity.

## FSCK

- human: `cargo run -p sfs-cli -- fsck --root <root>`
- machine: `cargo run -p sfs-cli -- fsck --root <root> --json`

## Audit verify

- strict: `cargo run -p sfs-cli -- audit-verify --root <root> --strict`

## GC

- dry-run: `cargo run -p sfs-cli -- gc-run --root <root> --dry-run`
- execute: `cargo run -p sfs-cli -- gc-run --root <root>`
