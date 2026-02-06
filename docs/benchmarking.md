# Benchmarking

Micro:
- small file create/read/delete
- 64MiB sequential write/read

Macro:
- mixed create/read/write/rename workload with periodic snapshots.

Commands:
- `./scripts/bench_micro.sh`
- `./scripts/bench_macro.sh`
