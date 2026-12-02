# Local changes to zlib-rs 0.6.9

Upstream: https://github.com/trifectatechfoundation/zlib-rs, crates.io 0.6.9.
The upstream zlib license in LICENSE is retained. This is a modified version.

- Added immutable startup CPU/policy detection in src/runtime.rs.
- Cached Adler-32 and inflate function dispatch with OnceLock.
- Replaced compile-time-only AVX-512/VNNI Adler and VPCLMUL CRC gates with
  OS-aware runtime feature checks. All required feature groups are checked;
  AVX-512 Adler also requires the AVX2/BMI group used by its tail handler.
- CPU feature helper calls read the persisted snapshot rather than probing again.
- Allowed upstream unused C-ABI helpers in Rust-only path-dependency builds.

The new runtime policy extension is offered under the project's LICENSE-MIT.
Existing code and modifications to upstream routines retain the upstream license.
