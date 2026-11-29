# Verification

Recorded validation used Linux and Rust 1.99.0. Windows execution and a build with the declared Rust 1.98 minimum remain unverified.

The initial library validation passed formatting, `cargo clippy --offline --all-targets -- -D warnings`, `cargo test --offline`, and `RUSTDOCFLAGS='-D warnings' cargo doc --offline --no-deps`. The transitive `binrw` dependency emitted a future-compatibility notice. Private fixture tests were excluded from the default test run.

Coverage includes:

- Shared-engine ordering, compression corruption/truncation, fixed buffer identity and lifetime, bounded worker/output saturation, cancellation, and processed output.
- RPF9 private-corpus decoding of 418 members with exact lengths/checksums, plus eight independently hashed samples across five archives. The pooled sample test checked ordered offsets, encrypted/mixed/resource chunks, four workers, twelve buffer IDs, and stable slot pointers.
- XVD caller CIKs, ODK unwrapping, an IEEE XTS known-answer vector, encrypted BATs, fixed/dynamic/sparse/partial reads, XVC key selection/presence, and malformed layouts. A private encrypted container's metadata and top hash passed; payload access without a key correctly returned `MissingKey`.
- Generated NTFS fixtures for resident/nonresident DATA, sparse/uninitialized zeros, Unicode lookup, partition discovery, and corrupted GPT rejection. Image generation used `mkntfs`/`ntfscp` without mounting.
- Texture processing and upload checks described in the [benchmark](../benchmarks/texture-stream/README.md), including all-byte GPU readback comparisons for the private corpus.

## Reproduce

```sh
cargo fmt --check
cargo clippy --offline --all-targets -- -D warnings
cargo test --offline
RUSTDOCFLAGS='-D warnings' cargo doc --offline --no-deps
ARCHIVE_STREAM_FIXTURE_MANIFEST=/path/to/private-fixtures.json cargo test local_fixture -- --ignored
```

The external manifest schema is documented in the [README](../README.md). Private source assets, sample manifests, reference outputs, and keys are not distributed. Offline commands require dependencies to be cached. NTFS generation tests skip when their image-creation tools are absent.

Unverified paths include actual encrypted XVC payloads, a decrypted real dynamic XVD filesystem, full Xbox RSA/hash-tree authentication, and unsupported variants listed in the adapter documentation. Synthetic fixture success does not establish compatibility with every real container.
