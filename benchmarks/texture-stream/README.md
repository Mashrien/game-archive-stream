# Four-worker flat texture streaming baseline

Measured on 2026-11-28 with four persistent workers, twelve fixed 256 KiB output slots, an i5-11600K, NVMe source storage, and a headless RTX 5060 Ti 16 GiB. No helper read threads were added.

A private manifest selected 64 unique full top mips in advance: seven at 4096×4096, three at 4096×2048, and 54 at 2048×2048. Selection used metadata only. The anonymous private corpus consists of external TTPF texture pools. This measures positional reads, zlib decoding, and texture conversion; RPF9 decryption, nested archive lookup, and BCPack are outside this workload.

The existing four workers perform the complete conversion:

1. Read 71 indexed zlib segments: 56,053,112 compressed bytes (53.46 MiB).
2. Inflate 278,921,216 bytes (266 MiB) of tiled BC texture data.
3. Untile and expand BC4 → R8 UNORM, BC5 → RG8 UNORM, and BC7 → RGBA8 UNORM/sRGB.
4. Publish 843,055,104 bytes (**804 MiB**) of tightly packed uncompressed texels through the same twelve output buffers.

The pixel processor retains a tiled input workspace of up to 8 MiB and four pixel rows of at most 64 KiB per worker. It does not allocate a complete flat image. Output buffers contain texel rows, with IDs, offsets, addresses, and declared output size checked during the run. A source chunk must be assembled before untile processing; flat output then appears incrementally in 256 KiB leases.

## Observed results

| Pass | All 64 complete | First flat chunk | Flat throughput | Process physical reads |
| --- | ---: | ---: | ---: | ---: |
| Range-cache eviction advised → output | 1146.34 ms | 9.93 ms | 701.36 MiB/s | 70.26 MiB |
| Cached source → output | 1118.24 ms | 5.65 ms | 718.99 MiB/s | 0 MiB |
| Cached source → output → GPU images, fences complete | 1162.01 ms | 5.49 ms | 691.90 MiB/s | 0.28 MiB |

Detailed manifests, per-texture results, and hashes are private. A local run writes `results/results.json` and related outputs by default; generated results are ignored by version control.

Cached per-request completion was 108.31 ms median, 116.40 ms p95, and 118.49 ms maximum. Four requests run at a time; batch completion includes all 64. The cached pass used 4077 ms summed conversion CPU time and 9.79 ms summed source-read wall time. Conversion dominated this workload.

The GPU pass retained 64 device-local, optimally tiled sampled images totaling 804 MiB. Native image formats were R8, R8G8, RGBA8, and sRGB RGBA8. Each library output lease was copied to one of twelve reusable mapped Vulkan upload buffers before release. This separate 3 MiB staging allocation is additional to the library's 3 MiB output pool.

There were 3216 asynchronous uploads. CPU-observed fence latency was 0.137 ms median and 0.171 ms p95; these are polling observations, not GPU timestamp measurements. Every byte of all 64 GPU images matched the CPU-streamed SHA-256 (**64/64 pass**). Readback validation took 2572 ms outside the reported upload timing. Inline consumer hashing used 438 ms CPU time and is included in the pipeline timing.

Dataset lookup, pool creation, and Vulkan image allocation precede timed requests. Cache preparation uses `posix_fadvise(DONTNEED)` on selected source ranges. This hint does not guarantee cold storage; `/proc/self/io` records observed physical reads. These are single-pass observations on one fixed private workload.

## Reproduce

The benchmark is a separate Cargo workspace and adds its own Vulkan/pixel-decoder dependencies. From this directory:

```sh
cargo build --release --offline
./target/release/texture-stream-bench /path/to/source-root /path/to/private-manifest.json --validate-only
./target/release/texture-stream-bench /path/to/source-root /path/to/private-manifest.json ./results 'GPU device name'
```

The CLI accepts `<source-root> <private-manifest.json> [results-dir] [gpu-name]`, or the first two arguments followed by `--validate-only`. Results default to `./results`. Supply a GPU selector as the fourth positional argument or through `ARCHIVE_STREAM_GPU`; a GPU run requires an explicit selector and rejects ambiguous/missing matches. Image allocation is capped at 1 GiB. To isolate a headless run, clear `DISPLAY`, `WAYLAND_DISPLAY`, and `DBUS_SESSION_BUS_ADDRESS`, and configure the Vulkan driver appropriate to the selected device.

## Private manifest

[fixtures/manifest.example.json](fixtures/manifest.example.json) provides an empty neutral schema. The benchmark requires exactly 64 texture records; fill the manifest using metadata from caller-owned sources before running. Keep populated manifests, source assets, and generated results outside version control.

Each `Textures` record supplies these fields:

| Field | Meaning |
| --- | --- |
| `Pool` | Source-root-relative TTPF pool path; absolute paths and parent traversal are rejected |
| `Index` | Native texture descriptor index |
| `Width`, `Height` | Full top-mip dimensions |
| `DxgiFormat` | Native BC texture format identifier |
| `Mips`, `TilingMode` | Descriptor values checked against the source |
| `TopMipVirtualAddress` | Top-mip start in decoded virtual chunk space |
| `TopMipStoredRegionBytes` | Size of the tiled top-mip region |
| `OutputBytes` | Top-mip BC payload size before expansion to flat texels |
| `Chunks` | Ordered chunk records with `FileOffset`, `PackedBytes`, `Address`, `Size`, and `Codec` |

Chunk codec 0 is stored and 8 is zlib. The benchmark checks recorded metadata against source tables before timed work; it does not discover a replacement dataset. The pixel processor supports BC4, BC5, and BC7 conversion for this baseline.

Validation includes engine tests for processed output and stable buffers, pixel/layout/upload CPU tests, independent full-image decoding comparisons across the selected formats/dimensions, and all 64 GPU readbacks. Source provenance and license details appear in [THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md).

## Optional half-resolution output

Pass `--half-above 512x768` for a width/height threshold,
`--half-above 393216` for an integer total-pixel threshold, or
`--half-above 0.5` for floating-point megapixels (decimal millions of pixels).
Oversized textures are box-filtered once to half width and half height on the
existing decoder worker, before publication to the output buffers. Destination
image dimensions and output byte counts follow the reduced size. Without the
option, the frozen full-resolution workload is unchanged. Original stored/input
byte counts do not shrink; cache and GPU benchmark results describe the selected
output policy. Source hashes for the original workload do not describe resized
pixels. See the root README for rounding, color-channel and SIMD behavior.
