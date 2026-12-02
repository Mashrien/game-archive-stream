# Local changes to flate2 1.1.11

Upstream: https://github.com/rust-lang/flate2-rs, crates.io 1.1.11.
Upstream MIT/Apache-2.0 licenses are retained.

Only Cargo.toml changes: zlib-rs resolves through ../zlib-rs. This keeps the local
runtime-dispatch patch effective when the parent library is used as a dependency;
a root-only Cargo patch would not propagate to consuming applications.
