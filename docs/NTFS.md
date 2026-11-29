# Native NTFS bridge

`NtfsVolume::open(source, partition_offset)` reads a filesystem at a byte offset.
`NtfsVolume::discover(source)` returns offsets from a raw NTFS image, primary
MBR entries, or a GPT with validated header and partition-array CRCs. Discovery
only inspects partition-table locations, never scans payloads for signatures.
GPT sectors of 512 and 4096 bytes are recognized. Extended MBR tables return
`Unsupported`; callers can supply a known filesystem offset directly.

```rust,no_run
use game_archive_stream::{FileSource, Source};
use game_archive_stream::ntfs::NtfsVolume;
use std::sync::Arc;

let disk: Source = Arc::new(FileSource::open("disk.img")?);
let offset = NtfsVolume::discover(disk.clone())?[0];
let volume = NtfsVolume::open(disk, offset)?;
for metadata in volume.list("/")? {
    println!("{} {}", metadata.name, metadata.length);
}
let entry = volume.entry("/Content/example.rpf")?;
let mut stream = entry.stream()?;
while let Some(chunk) = stream.next_chunk()? {
    // Consume the leased chunk, then drop it to return its buffer.
    println!("{} bytes", chunk.len());
}
# Ok::<(), std::io::Error>(())
```

For an XVD/XVC reader, pass its `virtual_disk()` source in place of the disk
file. This source can also be nested as input to another native container
reader. No filesystem mount, extracted game file, or helper process is used
by the bridge.

Lookup uses the volume's `$UpCase` table for NTFS case comparison. Both slash
styles are accepted; `..` and named alternate streams are rejected. Directory
listings retain NTFS index names, including possible DOS aliases, and their
sizes are index metadata. `entry().len()` uses the actual unnamed DATA
attribute. Missing filesystems, paths, and DATA attributes have typed
`NtfsBridgeError` values wrapped in `io::ErrorKind::NotFound`.

Resident DATA, nonresident runs, fragmented DATA attributes connected by
ATTRIBUTE_LIST, and sparse zero runs use the pure Rust `ntfs` 0.4 parser.
Uninitialized nonresident tails return zeros. Compression, EFS encryption,
and reparse-point files return `Unsupported` so ciphertext or WOF stubs are
not exposed as decoded file content. NTFS records, index records, and clusters
above 64 KiB are outside this adapter's supported profile. The underlying
parser does not support an MFT that itself uses ATTRIBUTE_LIST.

Each file source holds an immutable volume reference and file record number.
Each positional read constructs its own cursor and reparses the relevant
metadata, so concurrent reads do not share a seek position or a lock. This
trades extra metadata I/O for simple lifetimes and bounded data memory. File
contents pass incrementally through reusable worker scratch into leased output
buffers; there is no whole-file allocation and no additional worker thread. The parser allocates
metadata records and the 128 KiB UpCase table; `list()` allocates a result per
directory entry. Sources must remain unchanged while a volume/entry is used.

`cargo test --offline ntfs::tests -- --nocapture` creates temporary 32 MiB
images using installed `mkntfs` and `ntfscp`, without mounting them. It verifies
resident and nonresident reads, random offsets, Unicode case lookup, raw/MBR/
GPT discovery and corrupted GPT CRC rejection. Small source overlays exercise
sparse runs, uninitialized tails, and explicit compression/EFS rejection.
Those integration checks report a skip if the image creation tools are absent;
the production bridge has no dependency on these executables. Real fragmented
ATTRIBUTE_LIST images, 4Kn images, and encrypted retail game images have not
been validated by these fixtures.
