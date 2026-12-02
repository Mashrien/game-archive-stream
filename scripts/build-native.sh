#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Specialize this build and its dependencies for the CPU doing the compilation.
set -euo pipefail
project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]]; then
    export CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS}"$'\x1f''-C'$'\x1f''target-cpu=native'
else
    export RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }-C target-cpu=native"
fi
exec cargo build --manifest-path "$project_dir/Cargo.toml" --release --features avx512 "$@"
