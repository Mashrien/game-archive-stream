# Native archive streaming

Pure Rust readers for **RPF9**, **XVD v3**, and **XVC v1/v2 metadata**. Native code performs positional reads, metadata parsing, decryption, decompression, and NTFS access. Input files remain read-only; no executable is run, disk is mounted, or external archive utility is used at runtime.

## Fixed worker and output pools

- One process-wide, lazily initialized pool provides **up to 4 reusable threads**, default 4. No thread is created for each file.
- Each worker retains its inflater and bounded I/O/decode scratch buffers between jobs.
- **Up to 12 preallocated output buffers**, default 12 × 256 KiB = 3 MiB, retain fixed allocations and addresses. Private worker scratch, metadata, cipher tables, and thread stacks are separate.
- `Pool::buffer_layout()` exposes slot IDs, base pointers, and capacities for host-memory registration. `Chunk` leases expose `as_bytes()`, `as_ptr()`, `buffer_id()`, and decoded byte `offset()`.
- A leased buffer is never overwritten. Drop its `Chunk` only after every CPU/GPU read or asynchronous transfer has finished. An `Arc` can share a chunk's lifetime.
- GPU integration belongs to the caller. Register/pin/import host allocations where supported, or upload/copy them. A host pointer is not automatically a GPU device address.
- At most one active stream per worker is accepted; submission returns `WouldBlock` when all workers are in use. Complete, cancel, or drop a stream to release its worker. Workers wait when all output buffers are leased. `try_next_chunk()` supports polling without blocking.

## RPF9 file streaming

```rust,no_run
use game_archive_stream::{Pool, PoolOptions};
use game_archive_stream::rpf9::{Rpf9Archive, Rpf9Keys};

fn main() -> std::io::Result<()> {
    let pool = Pool::initialize(PoolOptions {
        workers: 4,
        output_buffers: 12,
        buffer_size: 256 * 1024,
        ..PoolOptions::default()
    })?;
    let keys = Rpf9Keys::from_executable("/path/to/supported.exe")?;
    let archive = Rpf9Archive::open("/path/to/archive.rpf", &keys)?;
    let entry = archive.find("assets/example.bin")?;
    let mut stream = pool.stream(&entry)?;
    while let Some(chunk) = stream.next_chunk()? {
        consume(chunk.as_bytes());
        // Retain `chunk` until any asynchronous transfer has completed.
    }
    Ok(())
}
fn consume(_bytes: &[u8]) {}
```

`Stream` also implements `std::io::Read`. `Entry::stream()` uses the global pool. `entries()` enumerates native slots and hashes; `entry(slot)` needs no filename, and `find(path)` hashes a known candidate name. Unknown original names cannot be reconstructed from hashes. Keys are loaded from a supported caller-owned executable and shared through `Arc`; metadata-only opening does not decode the archive or discover names.

RPF9 payloads become ordered stored/zlib/raw-DEFLATE segments. Independent requests run concurrently; a single DEFLATE stream retains its dictionary and decodes sequentially. Consume through `None`/EOF to observe completion and any late length/checksum error. Dropping a reader cancels at bounded I/O/decode/output boundaries.

Each worker owns one request and reads its segments sequentially. `Pool::stream_processed(entry, processor)` optionally converts a resource on that worker before publishing final-format bytes. The worker retains `ProcessorScratch` between requests; output uses the same leased slots and validates declared output length. Ordinary archive reads preserve member bytes, while a texture processor can publish flat uncompressed texels.

Callers with persistent workers can retain one `Decoder::new(buffer_size, max_decoded_bytes_per_entry)` per worker and call `decode_processed(entry, &mut processor, &mut writer)` synchronously. This reuses inflater and processor scratch without creating archive threads or initializing the global pool. Borrowed processors are supported. Input/output lengths and entry ranges are validated; failed calls may leave a written prefix, and the decoder remains reusable.

The [texture benchmark](benchmarks/texture-stream/README.md) demonstrates TTPF zlib chunks → untile → BC4/BC5/BC7 expansion → flat R8/RG8/RGBA8 output → GPU images. Its resource-format handler lives in the standalone benchmark crate; the generic processed-stream API belongs to this library.

Resource output omits the clear 16-byte prefix; its metadata remains available in the native entry. Nested archives can be opened from positional sources; compressed children are not automatically materialized into RAM.

## XVD and XVC

```rust,no_run
use game_archive_stream::Source;
use game_archive_stream::xvd::{Xvd, XvdKeys};
use game_archive_stream::ntfs::NtfsVolume;

fn main() -> std::io::Result<()> {
    let mut keys = XvdKeys::default();
    // Supply caller-owned keys when required:
    // keys.cik = Some(caller_owned_32_byte_cik);
    // keys.odks.insert(0, caller_owned_32_byte_odk);
    // keys.xvc_ciks.insert(on_disk_guid_bytes, caller_owned_cik);
    let container = Xvd::open("/path/to/package.xvc", keys)?;
    let disk: Source = container.virtual_disk()?;
    let partitions = NtfsVolume::discover(disk.clone())?;
    let volume = NtfsVolume::open(disk, partitions[0])?;
    let entry = volume.entry("assets/example.bin")?;
    let mut stream = entry.stream()?;
    while let Some(chunk) = stream.next_chunk()? { consume(chunk.as_bytes()); }
    Ok(())
}
fn consume(_bytes: &[u8]) {}
```

Both extensions use `Xvd`; content type identifies XVC. Header/region inspection works without content keys. The reader supports fixed/dynamic disk translation, sparse blocks, caller-key AES-XTS page decryption, AES-256 ODK unwrapping, XVC region keys, and presence checks. `region_source(id)` exposes a decoded region; `Entry::stored(name, source, offset, length)` represents a validated disk/data range.

NTFS access supports raw volumes, primary MBR partitions, CRC-checked GPT, resident/nonresident DATA, Unicode case lookup, and sparse/uninitialized zero ranges. It requires no administrator privileges, helper process, FUSE, loop device, or mount.

## Build and run

Add a local checkout as a dependency:

```toml
[dependencies]
game-archive-stream = { path = "../game-archive-stream" }
```

```sh
cargo test --offline
cargo run --release --example inspect -- /path/to/archive.rpf /path/to/supported.exe
cargo run --release --example inspect -- /path/to/container.xvd
cargo run --release --example stream_rpf -- /path/to/archive.rpf /path/to/supported.exe assets/example.bin
# An optional final argument writes a new file without overwriting an existing file.
```

Rust 2024, declared minimum 1.98; locally validated with Rust 1.99 on Linux. `flate2` uses the Rust `zlib-rs` backend with runtime CPU feature detection. AES, SHA-256, and NTFS dependencies are Rust implementations. `Cargo.lock` pins dependencies. No native compression library, platform SDK tool, or reference checkout is required at runtime. Windows execution remains unverified.

## Half-size texture output

Initialize one reusable texture policy with any of these threshold types:

```rust
use game_archive_stream::texture::{size, TextureOptions};

let by_dimensions = TextureOptions::new(size(512, 768))?;
let by_pixels = TextureOptions::new(393_216i32)?;
let by_megapixels = TextureOptions::new(0.5f64)?; // 500,000 pixels, not bytes
# Ok::<(), std::io::Error>(())
```

A size threshold triggers when **either** source dimension is larger. Integer and
floating thresholds compare total pixel area; one megapixel is 1,000,000 pixels.
Equality does not trigger resizing. Thresholds must be positive and finite.
`TextureOptions::default()` leaves resolution unchanged.

Call `options.output_dimensions(source_size)` before allocating a destination.
Wrap a flat R8/RG8/RGBA8 format decoder with
`options.wrap_processor(decoder, source_size, channel_count)` and submit that
processor through `Pool::stream_processed` or `stream_processed_to`. The outer
processor advertises the final reduced byte count; the output queue receives only
those reduced texels, with the existing ordered offsets and buffer leases.
Archive bytes alone have no image dimensions: the format decoder must supply them.

The filter halves **both** dimensions exactly once, even if the result is still
above the threshold. Odd dimensions round down, with a minimum of one pixel; the
unpaired trailing row/column is dropped, and single-pixel axes are retained.
Each output channel is the rounded arithmetic average of its 2x2 source samples.
Filtering uses stored channel values, including sRGB-encoded values and alpha;
it does not perform gamma conversion or normal-map renormalization.

AVX-512 or AVX2 row filtering is selected once per processor from the persisted
startup policy, with a scalar fallback. Worker scratch reuses two source rows and
one reduced row; it does not allocate a second full-resolution flat image. Original
archive reads and decompression still occur before reduction.

The typed texture example exposes `pixels::processor_with_options`,
`flat_dimensions`, and `flat_size_with_options`, and accepts
`--half-above 512x768`, `--half-above 393216`, or `--half-above 0.5`.
Its output metrics and GPU image allocation use the reduced geometry. Raw generic
archive streaming is unchanged, and no resizing is enabled without a threshold.

## CPU acceleration

All available acceleration implementations are compiled by default, including
AVX-512. Ordinary builds select the best supported implementation at runtime;
no `target-cpu=native` or Cargo feature opt-in is required. CPU/OS detection is
cached once for the process. The inflate and Adler-32 function pointers are
selected once, then reused; hot-path calls do not repeat CPUID or capability
selection. CRC routines read the cached snapshot.

Creating a pool or synchronous decoder initializes dispatch automatically.
Applications may initialize it explicitly at startup and restrict decompression
SIMD/checksum instructions before the first decoder or compression-backend use:

```rust,no_run
use game_archive_stream::{AccelerationOptions, SimdPolicy, initialize_acceleration};

// Default: every compiled instruction path supported by this CPU and OS.
let cpu = initialize_acceleration(AccelerationOptions::default())?;
println!("selected acceleration: {:?}", cpu.enabled);

// Alternative startup policies (choose one, before the default is initialized):
// initialize_acceleration(AccelerationOptions {
//     simd: SimdPolicy::UpTo256, // disable AVX-512; retain AVX2 where available
//     ..Default::default()
// })?;
// initialize_acceleration(AccelerationOptions::portable())?;
# Ok::<(), std::io::Error>(())
```

The policy is immutable: repeated identical initialization succeeds; conflicting
later options return `AlreadyExists`. `acceleration()` returns the persisted
options, detected hardware, and enabled paths. `portable()` disables decompression
SIMD and hardware CRC; it does not disable the AES/SHA crates' independently cached
hardware dispatch. Masks never enable an unsupported instruction.

On x86, default paths include AVX2/BMI inflate, AVX-512/VNNI Adler-32, and
PCLMUL/VPCLMUL CRC where supported, with narrower or scalar fallbacks. AES uses
cached AES-NI detection and batched XVD/XVC decryption; SHA-256 also has cached
hardware detection. ARM uses supported NEON/CRC paths. Standard memory operations
remain optimized by the compiler/platform. Pool sizes and threading are unchanged.

The pinned, minimally modified `vendor/zlib-rs` backend supplies persistent dispatch;
`vendor/flate2` routes to that backend even when this library is a dependency.
Upstream licenses and local modification records are retained in each directory.
`--no-default-features` omits AVX-512 implementations while retaining runtime
selection among the remaining paths. The existing `./scripts/build-native.sh`
remains optional; native-compiled binaries can contain CPU-specific instructions
outside dispatch and must not be distributed to less capable CPUs. For portable
binaries with runtime fallback, use ordinary `cargo build --release`.

## Support and verification

| Adapter | Implemented | Validation |
| --- | --- | --- |
| RPF9 | Native TOC, executable-backed transforms, hash lookup, stored/chunked/resource streaming | Private corpus: 418 members decoded; eight samples across five archives matched independent reference SHA-256 output |
| XVD v3 | Fixed/dynamic mapping, sparse BAT, caller CIK/ODK, page XTS | Private encrypted-container metadata/top hash; synthetic keyed payload fixtures |
| XVC | v1/v2 metadata, region presence, per-GUID CIK, region XTS, virtual disks | Synthetic keyed fixtures; real XVC payloads unverified |
| NTFS | Directory/path lookup and streamed unnamed DATA | Generated fixtures including sparse/initialized ranges and partition discovery |

RPF9 key loading supports one exact executable build; unknown builds fail. Other RPF revisions are unsupported. See [RPF9](docs/RPF9.md), [XVD/XVC](docs/XVD.md), and [NTFS](docs/NTFS.md) for precise limits. XVD top-hash verification covers only the top page; full hash-tree/RSA authentication is not implemented. Source files must remain stable while opened.

Private sample tests are ignored by default. Supply a private manifest to run them:

```sh
ARCHIVE_STREAM_FIXTURE_MANIFEST=/path/to/private-fixtures.json cargo test local_fixture -- --ignored
```

```json
{
  "executable": "supported.exe",
  "samples": [
    { "archive": "archive.rpf", "slot": 0, "sha256": "<64 hexadecimal characters>" }
  ],
  "lookups": [
    { "archive": "archive.rpf", "path": "assets/example.bin" }
  ]
}
```

Paths may be absolute or relative to the manifest's directory. Keep manifests and source assets outside version control. NTFS fixture-generation tests use installed `mkntfs`/`ntfscp`; runtime reading does not. The NTFS dependency's transitive `binrw` version emits a compiler future-compatibility notice. See [verification](docs/Verification.md) for recorded coverage.

## License

Original code authored for this project is available under the **MIT License**;
see [LICENSE-MIT](LICENSE-MIT). This grant covers our original contributions,
not third-party code or upstream-derived portions.

The RPF9 code adapted from openRAGE in `src/rpf9_vendor/`, and any other
upstream-derived portions, remain **GPL-3.0-only**. This includes the applicable
upstream-derived texture geometry and tile patterns. The combined library as
currently shipped remains GPL-3.0-only; [LICENSE](LICENSE) and the Cargo package
license reflect those combined-work obligations. The MIT grant does not
relicense third-party code or remove those obligations.

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for source provenance and
attribution. Original assets, executable material, and content keys are not included.
