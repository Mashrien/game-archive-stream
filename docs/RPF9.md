# RPF9 streaming adapter

The adapter reads native RPF9 metadata, resolves caller-supplied paths using filename hashes, and maps members to stored, zlib, or raw-DEFLATE segments for the shared engine. Opening metadata does not decode complete assets, discover filenames, or start threads.

`Rpf9Keys::from_executable` supports one exact executable build. It hashes the input with a 64 KiB buffer, reads only required PE regions, and shares retained tables through `Arc`. It does not execute the file, print keys, write a key cache, or modify input files. Unknown builds fail explicitly.

`Rpf9Archive::open(path, &keys)` reads the declared metadata header, bounded to 64 MiB. `entries()` exposes native slots and hashes; `entry(slot)` builds a streaming plan; `find(path)` hashes an archive-relative candidate and rejects ambiguous matches. Names use ASCII case/slash normalization. Known typed extensions are removed before hashing and checked against entry type. The `#`, `z`, and `i` extension families are aliases; the `y` family is not. Hashes do not recover unknown original names.

Member sources decrypt bounded read slices in place. CTR positions remain relative to the member, including unencrypted gaps. Resource output omits the clear 16-byte prefix. Segment metadata scales with native chunk count; cipher buffers do not scale with asset size. The shared engine validates decoded lengths and zlib checksums. Raw DEFLATE may have terminal 16-byte padding; zlib chunk lengths exclude it.

Supported transformed headers use selector 9; selector 0 permits clear metadata. Payload algorithm 17 and native chunk formats 2, 3, and 4 are supported. Other formats fail. Signature verification and archive writing are outside the reader's scope. Nested archives can use caller-provided positional sources; compressed children are not automatically materialized.

## Private fixture validation

The private corpus validation decoded 418 members with exact lengths/checksums and constructed plans for every slot. Known-path lookup was checked directly without constructing a filename dictionary.

Eight samples across five archives matched SHA-256 output from an independent reference reader. Coverage included encryption, stored chunks, zlib chunks, mixed codecs, and a 14.9 MB resource. The shared-engine test checked ordered offsets, four workers, twelve buffer IDs, bounded chunks, and stable pointers when slots were reused. Synthetic tests cover raw DEFLATE.

Private fixture tests obtain all executable/archive paths, slot numbers, lookup paths, and expected digests from an external manifest. See the [README](../README.md) for its schema and invocation. Source adaptation and attribution are documented in [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
