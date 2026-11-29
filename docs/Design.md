# Streaming architecture

Container adapters translate native metadata into format-independent entries and ordered encoded segments. Positional sources keep concurrent requests independent of shared seek positions. Source data remains read-only.

The process has one lazily initialized pool: 1–4 permanent workers and 1–12 fixed-capacity output buffers, defaulting to four workers and twelve 256 KiB buffers. Workers retain inflater and read/decode scratch storage between requests. Every published `Chunk` leases a buffer with a stable address. Releasing its last owner returns that buffer to the pool. GPU consumers must register or upload ordinary host memory through their graphics API and retain leases until asynchronous operations finish.

Streams publish incrementally with bounded backpressure. Each worker accepts one request and processes its ordered segments sequentially. Independent requests run concurrently; one DEFLATE stream retains its dictionary. Completion validates decoded length, framing, and codec checksums where available. Cancellation is cooperative at I/O/decode/output boundaries.

An optional `ChunkProcessor` transforms decoded bytes on the same worker before output publication. Reusable `ProcessorScratch` supports resource conversion without changing output-buffer ownership. Callers that already own workers can use a reusable synchronous `Decoder` without initializing the global pool.

## Module responsibilities

- `source.rs`: positional sources and cursors.
- `plan.rs`: entries and encoded segment plans.
- `engine.rs`: worker pool, leased buffers, ordered decoding, and cancellation.
- `rpf9.rs` and `rpf9_vendor`: RPF9 metadata and executable-backed transforms.
- `xvd.rs`: Xbox container headers, virtual disk mapping, and keyed page transforms.
- `ntfs.rs`: native read-only filesystem access over positional sources.

Adapters bound metadata allocations and validate container-controlled ranges before access. Opening metadata does not scan whole assets, discover unknown filenames, or create worker threads. Nested readers can share positional sources; compressed children require caller-managed materialization.

Source provenance and adaptation details are recorded in [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md). Support limits and validation evidence are documented per adapter and in [Verification.md](Verification.md).
