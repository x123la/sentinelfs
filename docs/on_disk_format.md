# On-disk format

## CAS object (`*.obj`)

- magic: `SFSOBJ1` (7 bytes)
- version: `u8` (`1`)
- type: `u8` (`1=CHUNK`, `2=MANIFEST`, `3=AUX`)
- payload_len: `u64` little-endian
- payload: bytes
- crc32: `u32` little-endian over `[version|type|payload_len|payload]`

## CAS path

`cas/blake3/<h0h1>/<h2h3>/<fullhash>.obj`

## Metadata keys

- inode row: `I + be_u64(inode_id)`
- dentry row: `D + be_u64(parent) + 0x00 + name`
- xattr row: `X + be_u64(inode_id) + 0x00 + key`
- super row: `S + key`
- version row: `V + be_u64(seq) + subtype`

## Root pointer

File: `snapshots/heads/current`

Layout:
- magic: `SFSROOT1` (8)
- version: `u8`
- root_seq: `u64` le
- written_at_unix_ns: `u128` le
- checksum: first 16 bytes of BLAKE3 over previous bytes

Atomic write: `current.new` write+fsync -> rename to `current` -> fsync directory.

## Snapshot metadata state

File: `snapshots/state/<snapshot_id>.bin`

Binary format (`bincode`):
- `MetadataSnapshot { rows: Vec<(key_bytes, value_bytes)> }`
- `rows` is a sorted full metadata keyspace capture at snapshot time.

Rollback restores this keyspace and then reconciles `snapshots/heads/current`.

## Audit checkpoints

Directory: `audit/checkpoints/`

File: `<seq_end:020>.json` containing:
- `checkpoint` object: `{ seq_end, tail_hash, root_seq, snapshot_id, created_at }`
- `key_id`
- `signature_b64`
- `public_key_b64`
