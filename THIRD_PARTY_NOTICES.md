# Third-party notices and source provenance

Original code authored for this project is offered under **MIT**; see
[LICENSE-MIT](LICENSE-MIT). Third-party code and upstream-derived portions retain
their existing licenses. In particular, the RPF9 adaptation and applicable
upstream-derived texture code remain **GPL-3.0-only**. The combined library as
shipped is distributed under **GPL-3.0-only**; see [LICENSE](LICENSE).
Original archive payloads, executable material, and content keys are not included.
Names and links below identify upstream sources for attribution and reproducible provenance.

## RPF9 adapted source

The files under `src/rpf9_vendor` are adapted from
[Two-Play/openRAGE](https://github.com/Two-Play/openRAGE), commit
[`c7df0d2030f52a9a38754534a79a5d97484b7001`](https://github.com/Two-Play/openRAGE/tree/c7df0d2030f52a9a38754534a79a5d97484b7001),
from `crates/rage-rpf/src/rpf9/{cipher,index,native,names}.rs`, licensed
**GPL-3.0-only**. Retain the license and required notices when distributing
these files or derivative combinations. Upstream tests are retained for the
complete cipher/index modules.

Adaptations include incremental executable hashing, bounded PE-region loading,
separate header and name/type primitives, and conversion of native catalogue
entries into format-independent streaming plans. Startup filename discovery,
global caches, parallel scanning, payload scanners, and whole-member convenience
APIs are omitted. Documentation and diagnostics use generic build descriptions.

Pinned references:

- [Native metadata parser](https://github.com/Two-Play/openRAGE/blob/c7df0d2030f52a9a38754534a79a5d97484b7001/crates/rage-rpf/src/rpf9/index.rs)
- [Header/member transforms](https://github.com/Two-Play/openRAGE/blob/c7df0d2030f52a9a38754534a79a5d97484b7001/crates/rage-rpf/src/rpf9/native.rs)
- [Build observations](https://github.com/Two-Play/openRAGE/blob/c7df0d2030f52a9a38754534a79a5d97484b7001/docs/rpf9-scarlett.md)

The texture benchmark's TTPF geometry and GFX10 tile patterns follow the same
pinned reference implementation. The benchmark uses selected stored/zlib chunks;
it does not include upstream assets or key material.

## XVD/XVC format research

The XVD/XVC adapter is original Rust source offered under this project's MIT
license. Format facts and observed algorithms were researched in
[emoose/xvdtool](https://github.com/emoose/xvdtool/tree/6fc28862cc5fb711843c0e717101ce4034acf805),
commit `6fc28862cc5fb711843c0e717101ce4034acf805`, particularly `XVDStructs.cs`,
`XvdMath.cs`, `XVDFile.cs`, and `XvdFilesystemStream.cs`. That project is GPL-2.0;
its source is not vendored or used at runtime. The separate
`VirtualToLogicalDriveOffset` helper differs from the filesystem stream and
was not used as the mapping contract.

The XTS known-answer ciphertext is the mathematical IEEE 1619-2007 vector 1,
also published in [OpenSSL's test vectors](https://github.com/openssl/openssl/blob/OpenSSL_1_0_2-stable/crypto/evp/evptests.txt).

## Cargo dependencies

Library and standalone-benchmark dependencies remain separate Cargo packages
under their respective licenses. Their package identities and versions are
recorded in `Cargo.toml`, `Cargo.lock`, and the benchmark's corresponding files.
The benchmark uses the pure Rust `texture2ddecoder` dependency for BC7 decoding.
Dependency source packages include their own license notices. Neither the MIT
grant for our original code nor the combined library's GPL-3.0-only declaration
replaces those licenses.
