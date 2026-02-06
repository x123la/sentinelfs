#!/usr/bin/env bash
set -euo pipefail
sudo apt-get update
sudo apt-get install -y build-essential clang llvm-dev libclang-dev cmake pkg-config libssl-dev zlib1g-dev
