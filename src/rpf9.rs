//! Native RPF9 metadata and streaming plans, backed by the user's executable.
//! No payload scanning or filename mining is performed when opening an archive.

use std::{io, path::Path, sync::Arc};

use crate::plan::{Codec, Entry, Padding, Segment};
use crate::source::{FileSource, ReadAt, Source, read_exact_at};

#[path = "rpf9_vendor/mod.rs"]
mod vendor;

pub use vendor::index::{NativeEntry as Rpf9Entry, Storage};
use vendor::{
    cipher::Cipher,
    index::{Catalog, ENCRYPTION},
    names,
};

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// Runtime cipher material. Clones share the same bounded, immutable allocation.
#[derive(Clone)]
pub struct Rpf9Keys(Arc<Cipher>);

impl Rpf9Keys {
    /// Reads the executable as data, hashes it incrementally, and retains only
    /// the supported build's tables and schedules. Keys are never written out.
    pub fn from_executable(path: impl AsRef<Path>) -> io::Result<Self> {
        Cipher::from_file(path.as_ref())?
            .map(|cipher| Self(Arc::new(cipher)))
            .ok_or_else(|| invalid("unsupported executable build or PE material layout"))
    }
}

pub struct Rpf9Archive {
    source: Source,
    catalog: Catalog,
    keys: Option<Rpf9Keys>,
}

impl Rpf9Archive {
    pub fn open(path: impl AsRef<Path>, keys: &Rpf9Keys) -> io::Result<Self> {
        Self::from_source(Arc::new(FileSource::open(path)?), Some(keys))
    }

    /// Opens a positional source. Selector-zero synthetic/unsigned archives can
    /// be opened without keys; transformed metadata requires supported keys.
    pub fn from_source(source: Source, keys: Option<&Rpf9Keys>) -> io::Result<Self> {
        let mut fixed = [0u8; 64];
        read_exact_at(source.as_ref(), 0, &mut fixed)?;
        if &fixed[..4] != b"9FPR" {
            return Err(invalid("not an RPF9 archive"));
        }
        let length = u32::from_le_bytes(fixed[4..8].try_into().unwrap()) as usize;
        if !(64..=64 << 20).contains(&length) || length as u64 > source.len() {
            return Err(invalid("RPF9 header extent is invalid or exceeds 64 MiB"));
        }
        let mut header = vec![0u8; length];
        header[..64].copy_from_slice(&fixed);
        read_exact_at(source.as_ref(), 64, &mut header[64..])?;
        if header[0x2e] != 0 {
            let material = keys
                .ok_or_else(|| invalid("encrypted RPF9 metadata requires executable material"))?;
            vendor::header::decode_header(&material.0, &mut header)
                .ok_or_else(|| invalid("unsupported or damaged RPF9 metadata transform"))?;
        }
        let catalog = Catalog::parse(header, source.len()).map_err(invalid)?;
        Ok(Self {
            source,
            catalog,
            keys: keys.cloned(),
        })
    }

    /// Native slots, including unresolved filename hashes; opening reads only
    /// the metadata and never allocates or decodes complete member payloads.
    pub fn entries(&self) -> &[Rpf9Entry] {
        &self.catalog.entries
    }

    pub fn entry(&self, slot: usize) -> io::Result<Entry> {
        let native = self.catalog.entries.get(slot).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "RPF9 entry slot does not exist")
        })?;
        let prefix = if matches!(native.storage, Storage::Resource { .. }) {
            16
        } else {
            0
        };
        let length = if native.stored == 0 {
            0
        } else {
            native
                .stored
                .checked_sub(prefix)
                .ok_or_else(|| invalid("RPF9 resource is shorter than its prefix"))?
        };
        let start = native
            .offset
            .checked_add(prefix)
            .ok_or_else(|| invalid("RPF9 member offset overflow"))?;
        let encryption = self
            .catalog
            .record(slot, ENCRYPTION)
            .map(|record| Encryption::parse(record, length))
            .transpose()?;
        if encryption.is_some() && self.keys.is_none() {
            return Err(invalid(
                "encrypted RPF9 payload requires executable material",
            ));
        }
        let source: Source = Arc::new(MemberSource {
            source: Arc::clone(&self.source),
            start,
            length,
            encryption,
            keys: self.keys.clone(),
        });
        let segments = if let Some(chunks) = self.catalog.chunks(slot).map_err(invalid)? {
            let mut total = 0u64;
            let mut segments = Vec::with_capacity(chunks.len());
            for chunk in chunks {
                if chunk
                    .offset
                    .checked_add(chunk.stored)
                    .is_none_or(|end| end > length)
                {
                    return Err(invalid("RPF9 chunk lies outside its member"));
                }
                if !chunk.zlib && chunk.stored != chunk.size {
                    return Err(invalid("stored RPF9 chunk has conflicting lengths"));
                }
                total = total
                    .checked_add(chunk.size)
                    .ok_or_else(|| invalid("RPF9 decoded size overflow"))?;
                segments.push(Segment {
                    offset: chunk.offset,
                    stored_size: chunk.stored,
                    decoded_size: chunk.size,
                    codec: if chunk.zlib {
                        Codec::Zlib
                    } else {
                        Codec::Stored
                    },
                    padding: Padding::Exact,
                });
            }
            if total != native.size {
                return Err(invalid("RPF9 chunk sizes do not add up to entry length"));
            }
            segments
        } else {
            let (codec, padding) = match (native.layout, native.storage) {
                (0, Storage::Raw | Storage::Chunked) if native.size <= length => {
                    (Codec::Stored, Padding::Exact)
                }
                (1, Storage::Raw | Storage::Chunked) => (Codec::Deflate, Padding::Align16),
                _ => {
                    return Err(invalid(format!(
                        "unsupported RPF9 storage layout {}",
                        native.layout
                    )));
                }
            };
            // Raw members may have terminal alignment bytes that aren't content.
            let stored_size = if matches!(codec, Codec::Stored) {
                native.size
            } else {
                length
            };
            vec![Segment {
                offset: 0,
                stored_size,
                decoded_size: native.size,
                codec,
                padding,
            }]
        };
        Ok(Entry {
            name: format!(
                "entries/{}_{:016x}.{}",
                slot,
                native.name_hash64.unwrap_or(0),
                names::type_extension(native.type_id)
            ),
            source,
            segments,
        })
    }

    /// Looks up a caller-supplied archive-relative filename directly by native
    /// hashes. Typed extensions are mapped to their type before hashing the
    /// stem. Ambiguous hash matches produce an error rather than picking one.
    pub fn find(&self, path: &str) -> io::Result<Entry> {
        let normalized = path.replace('\\', "/").to_ascii_lowercase();
        let normalized = normalized.trim_start_matches("./");
        let typed = normalized.rsplit_once('.').and_then(|(stem, ext)| {
            if ext.contains('/') {
                None
            } else {
                names::extension_type(ext).map(|kind| (stem, kind))
            }
        });
        let mut found = None;
        for entry in &self.catalog.entries {
            let candidate = match typed {
                Some((stem, kind))
                    if entry.type_id == kind
                        || names::extension_type(&names::type_extension(entry.type_id))
                            == Some(kind) =>
                {
                    stem
                }
                Some(_) if entry.type_id != u8::MAX => continue,
                _ => normalized,
            };
            let hash32 = names::hash32(candidate.as_bytes());
            let hash64 = names::hash64(candidate.as_bytes());
            if entry.name_hash32.is_none() && entry.name_hash64.is_none() {
                continue;
            }
            if entry.name_hash32.is_some_and(|expected| expected != hash32)
                || entry.name_hash64.is_some_and(|expected| expected != hash64)
            {
                continue;
            }
            if found.replace(entry.slot).is_some() {
                return Err(invalid("ambiguous RPF9 filename hash match"));
            }
        }
        let mut entry = self.entry(found.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "RPF9 filename hash not found")
        })?)?;
        entry.name = path.to_owned();
        Ok(entry)
    }
}

#[derive(Clone, Copy)]
struct Encryption {
    key: u32,
    iv: [u8; 16],
    head: u64,
    run: u64,
    gap: u64,
    tail_start: u64,
}

impl Encryption {
    fn parse(record: &[u8], length: u64) -> io::Result<Self> {
        if record.len() < 56 || u16::from_le_bytes(record[4..6].try_into().unwrap()) != 17 {
            return Err(invalid("unsupported RPF9 encryption descriptor"));
        }
        let word = |at| u32::from_le_bytes(record[at..at + 4].try_into().unwrap()) as u64;
        let (head, run, gap, tail) = (word(24), word(32), word(40), word(48));
        if [head, run, gap, tail].iter().any(|count| count % 16 != 0) {
            return Err(invalid("unaligned RPF9 encryption pattern"));
        }
        Ok(Self {
            key: word(0) as u32,
            iv: record[6..22].try_into().unwrap(),
            head,
            run,
            gap,
            tail_start: length.saturating_sub(tail),
        })
    }

    fn span(self, at: u64) -> (bool, u64) {
        if at < self.head {
            return (true, self.head);
        }
        if at >= self.tail_start {
            return (true, u64::MAX);
        }
        let period = self.run + self.gap;
        if period == 0 {
            return (false, self.tail_start);
        }
        let within = (at - self.head) % period;
        let (encrypted, left) = if within < self.run {
            (true, self.run - within)
        } else {
            (false, period - within)
        };
        (encrypted, at.saturating_add(left).min(self.tail_start))
    }
}

struct MemberSource {
    source: Source,
    start: u64,
    length: u64,
    encryption: Option<Encryption>,
    keys: Option<Rpf9Keys>,
}

impl ReadAt for MemberSource {
    fn len(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let count = (self.length.saturating_sub(offset)).min(buffer.len() as u64) as usize;
        if count == 0 {
            return Ok(0);
        }
        let absolute = self
            .start
            .checked_add(offset)
            .ok_or_else(|| invalid("RPF9 read offset overflow"))?;
        let read = self.source.read_at(absolute, &mut buffer[..count])?;
        if read > count {
            return Err(invalid("RPF9 source returned an invalid read length"));
        }
        if let Some(pattern) = self.encryption {
            let keys = self
                .keys
                .as_ref()
                .ok_or_else(|| invalid("missing RPF9 cipher material"))?;
            let mut at = 0;
            while at < read {
                let member_at = offset + at as u64;
                let (encrypted, end) = pattern.span(member_at);
                let take = (end - member_at).min((read - at) as u64) as usize;
                if encrypted {
                    keys.0
                        .crypt_ctr(
                            pattern.key,
                            &mut buffer[at..at + take],
                            &pattern.iv,
                            member_at,
                        )
                        .ok_or_else(|| invalid("no RPF9 counter-mode key for this member"))?;
                }
                at += take;
            }
        }
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vendor::index::{HASH32, HASH64, RAW};

    struct Bytes(Vec<u8>);
    impl ReadAt for Bytes {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&self, at: u64, out: &mut [u8]) -> io::Result<usize> {
            let at = usize::try_from(at).unwrap_or(usize::MAX).min(self.0.len());
            let n = out.len().min(self.0.len() - at);
            out[..n].copy_from_slice(&self.0[at..at + n]);
            Ok(n)
        }
    }

    fn fixture(duplicate: bool) -> Source {
        let mut b = vec![0u8; 320];
        let put =
            |b: &mut [u8], at, value: u32| b[at..at + 4].copy_from_slice(&value.to_le_bytes());
        put(&mut b, 0, 0x5250_4639);
        put(&mut b, 4, 224);
        put(&mut b, 8, 192);
        b[0x20..0x22].copy_from_slice(&3u16.to_le_bytes());
        b[0x22..0x24].copy_from_slice(&1u16.to_le_bytes());
        put(&mut b, 0x24, 2);
        b[0x2c] = 1;
        b[0x2d] = 1;
        for (column, kind, offset, stride) in
            [(0, RAW, 0u32, 16u16), (1, HASH32, 32, 4), (2, HASH64, 0, 8)]
        {
            let at = 64 + column * 24;
            b[at..at + 8].copy_from_slice(&kind.to_le_bytes());
            put(&mut b, at + 8, 2);
            put(&mut b, at + 12, offset);
            b[at + 16..at + 18].copy_from_slice(&stride.to_le_bytes());
        }
        b[136..140].copy_from_slice(&[0, 0, 1, 1]);
        b[192..194].copy_from_slice(&[0, 1]);
        for slot in 0..2 {
            let at = 144 + slot * 16;
            put(&mut b, at, 1);
            put(&mut b, at + 4, 16 + slot as u32 * 2);
            put(&mut b, at + 8, 5);
            let (name, kind) = if slot == 0 || duplicate {
                ("folder/hello.txt", 0xff)
            } else {
                ("models/thing", 2)
            };
            b[at + 14] = kind;
            put(&mut b, 176 + slot * 4, names::hash32(name.as_bytes()));
            b[200 + slot * 8..208 + slot * 8]
                .copy_from_slice(&names::hash64(name.as_bytes()).to_le_bytes());
        }
        b[256..261].copy_from_slice(b"hello");
        b[288..293].copy_from_slice(b"world");
        Arc::new(Bytes(b))
    }

    #[test]
    fn native_hash_lookup_and_member_ranges_need_no_name_dictionary() {
        let archive = Rpf9Archive::from_source(fixture(false), None).unwrap();
        assert_eq!(archive.entries().len(), 2);
        let entry = archive.find("FOLDER\\HELLO.TXT").unwrap();
        assert_eq!(entry.segments.len(), 1);
        assert_eq!(entry.segments[0].stored_size, 5);
        let mut data = [0u8; 12];
        assert_eq!(entry.source.read_at(0, &mut data).unwrap(), 12);
        assert_eq!(&data[..5], b"hello");
        assert_eq!(entry.source.read_at(16, &mut data).unwrap(), 0);
        assert_eq!(
            archive.find("models/thing.#dr").unwrap().segments[0].decoded_size,
            5
        );
        assert_eq!(
            archive.find("models/thing.zdr").unwrap().segments[0].decoded_size,
            5
        );
        assert_eq!(
            archive.find("missing").err().unwrap().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn hash_collisions_are_errors() {
        let archive = Rpf9Archive::from_source(fixture(true), None).unwrap();
        assert_eq!(
            archive.find("folder/hello.txt").err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn patterns_use_member_positions_across_clear_gaps() {
        let pattern = Encryption {
            key: 0,
            iv: [0; 16],
            head: 0x400,
            run: 0x400,
            gap: 0x1c00,
            tail_start: 0xf000,
        };
        assert_eq!(pattern.span(0), (true, 0x400));
        assert_eq!(pattern.span(0x400), (true, 0x800));
        assert_eq!(pattern.span(0x800), (false, 0x2400));
        assert_eq!(pattern.span(0x2401), (true, 0x2800));
        assert_eq!(pattern.span(0xf000), (true, u64::MAX));
    }

    struct PrivateFixture {
        base: std::path::PathBuf,
        manifest: serde_json::Value,
        keys: Rpf9Keys,
    }

    impl PrivateFixture {
        fn path(&self, value: &serde_json::Value, field: &str) -> std::path::PathBuf {
            self.base
                .join(value[field].as_str().expect("fixture path string"))
        }

        fn samples(&self) -> &[serde_json::Value] {
            let samples = self.manifest["samples"]
                .as_array()
                .expect("fixture samples array");
            assert!(!samples.is_empty(), "provide at least one private sample");
            samples
        }

        fn archive(&self, sample: &serde_json::Value) -> Rpf9Archive {
            Rpf9Archive::open(self.path(sample, "archive"), &self.keys).unwrap()
        }
    }

    fn private_fixture() -> PrivateFixture {
        let path = std::env::var_os("ARCHIVE_STREAM_FIXTURE_MANIFEST")
            .expect("set ARCHIVE_STREAM_FIXTURE_MANIFEST to a private JSON manifest");
        let path = Path::new(&path);
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let base = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let keys = Rpf9Keys::from_executable(
            base.join(
                manifest["executable"]
                    .as_str()
                    .expect("fixture executable path"),
            ),
        )
        .unwrap();
        PrivateFixture {
            base,
            manifest,
            keys,
        }
    }

    #[test]
    #[ignore = "requires caller-owned inputs; set ARCHIVE_STREAM_FIXTURE_MANIFEST"]
    fn local_fixture_native_metadata_and_entry_plans() {
        let fixture = private_fixture();
        let mut paths = std::collections::BTreeSet::new();
        for sample in fixture.samples() {
            paths.insert(fixture.path(sample, "archive"));
        }
        for path in paths {
            let archive = Rpf9Archive::open(path, &fixture.keys).unwrap();
            for slot in 0..archive.entries().len() {
                let plan = archive.entry(slot).unwrap();
                assert_eq!(
                    plan.segments
                        .iter()
                        .map(|segment| segment.decoded_size)
                        .sum::<u64>(),
                    archive.entries()[slot].size
                );
            }
        }
        if let Some(lookups) = fixture.manifest["lookups"].as_array() {
            for lookup in lookups {
                assert!(
                    fixture
                        .archive(lookup)
                        .find(lookup["path"].as_str().expect("lookup path"))
                        .is_ok()
                );
            }
        }
    }

    #[test]
    #[ignore = "requires caller-owned inputs; set ARCHIVE_STREAM_FIXTURE_MANIFEST"]
    fn local_fixture_samples_decode_with_bounded_io() {
        use std::io::{Read, Seek, SeekFrom};
        let fixture = private_fixture();
        for sample in fixture.samples() {
            let archive = fixture.archive(sample);
            let slot = usize::try_from(sample["slot"].as_u64().expect("fixture slot")).unwrap();
            let plan = archive.entry(slot).unwrap();
            let mut decoded = 0;
            for segment in &plan.segments {
                let mut cursor = crate::source::Cursor::new(Arc::clone(&plan.source));
                cursor.seek(SeekFrom::Start(segment.offset)).unwrap();
                let input = cursor.take(segment.stored_size);
                let count = match segment.codec {
                    Codec::Stored => {
                        io::copy(&mut input.take(segment.decoded_size), &mut io::sink()).unwrap()
                    }
                    Codec::Zlib => {
                        let mut decoder = flate2::read::ZlibDecoder::new(input);
                        let count = io::copy(&mut decoder, &mut io::sink()).unwrap();
                        assert_eq!(decoder.total_in(), segment.stored_size);
                        count
                    }
                    Codec::Deflate => {
                        let mut decoder = flate2::read::DeflateDecoder::new(input);
                        let count = io::copy(&mut decoder, &mut io::sink()).unwrap();
                        assert_eq!(decoder.total_in().next_multiple_of(16), segment.stored_size);
                        count
                    }
                };
                assert_eq!(count, segment.decoded_size);
                decoded += count;
            }
            assert_eq!(decoded, plan.len());
        }
    }

    #[test]
    #[ignore = "requires caller-owned inputs; set ARCHIVE_STREAM_FIXTURE_MANIFEST"]
    fn local_fixture_global_pool_matches_expected_hashes() {
        use sha2::{Digest, Sha256};
        let fixture = private_fixture();
        let pool = crate::Pool::global().unwrap();
        assert_eq!(pool.options().workers, 4);
        assert_eq!(pool.options().output_buffers, 12);
        let mut addresses = std::collections::HashMap::new();
        for sample in fixture.samples() {
            let archive = fixture.archive(sample);
            let slot = usize::try_from(sample["slot"].as_u64().expect("fixture slot")).unwrap();
            let entry = archive.entry(slot).unwrap();
            let expected = sample["sha256"]
                .as_str()
                .expect("independent expected SHA256");
            let mut stream = entry.stream().unwrap();
            let mut hash = Sha256::new();
            let mut decoded = 0;
            while let Some(chunk) = stream.next_chunk().unwrap() {
                assert_eq!(chunk.offset(), decoded);
                assert!(chunk.len() <= pool.options().buffer_size);
                assert!(chunk.buffer_id() < pool.options().output_buffers);
                let address = chunk.as_ptr() as usize;
                if let Some(previous) = addresses.insert(chunk.buffer_id(), address) {
                    assert_eq!(address, previous);
                }
                hash.update(chunk.as_bytes());
                decoded += chunk.len() as u64;
            }
            assert_eq!(decoded, entry.len());
            assert_eq!(format!("{:x}", hash.finalize()), expected);
        }
        assert!(addresses.len() <= pool.options().output_buffers);
    }
}
