//! Read-only NTFS access over a positional source. No mounts or helper processes.
use crate::Entry;
use crate::source::{Cursor, ReadAt, Source, read_exact_at};
use ::ntfs::indexes::NtfsFileNameIndex;
use ::ntfs::structured_values::{NtfsFileAttributeFlags, NtfsIndexRoot};
use ::ntfs::{Ntfs, NtfsAttribute, NtfsAttributeFlags, NtfsAttributeType, NtfsFile, NtfsReadSeek};
use std::fmt;
use std::io::{self, SeekFrom};
use std::sync::Arc;

#[derive(Debug)]
pub enum NtfsBridgeError {
    MissingFilesystem,
    MissingPath(String),
    MissingData(String),
}
impl fmt::Display for NtfsBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingFilesystem => f.write_str("no supported NTFS filesystem found"),
            Self::MissingPath(path) => write!(f, "NTFS path not found: {path}"),
            Self::MissingData(path) => write!(f, "NTFS file has no unnamed DATA stream: {path}"),
        }
    }
}
impl std::error::Error for NtfsBridgeError {}
fn missing(error: NtfsBridgeError) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, error)
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn unsupported(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Metadata {
    pub name: String,
    pub file_record_number: u64,
    pub is_directory: bool,
    /// Length reported by the directory index; `entry().len()` uses the DATA attribute.
    pub length: u64,
}

#[derive(Clone)]
pub struct NtfsVolume {
    source: Source,
    ntfs: Arc<Ntfs>,
}

impl NtfsVolume {
    pub fn open(source: Source, partition_offset: u64) -> io::Result<Self> {
        let length = ntfs_length(source.as_ref(), partition_offset)?
            .ok_or_else(|| missing(NtfsBridgeError::MissingFilesystem))?;
        let source: Source = Arc::new(Window {
            source,
            offset: partition_offset,
            length,
        });
        let mut cursor = Cursor::new(source.clone());
        let mut ntfs = Ntfs::new(&mut cursor)?;
        // Bound file-record metadata allocation and accept standard NTFS cluster sizes.
        if ntfs.file_record_size() > 65536 || ntfs.cluster_size() > 65536 {
            return Err(unsupported("NTFS records or clusters larger than 64 KiB"));
        }
        ntfs.read_upcase_table(&mut cursor)?;
        Ok(Self {
            source,
            ntfs: Arc::new(ntfs),
        })
    }

    /// Validates raw NTFS, primary MBR partitions, or a CRC-checked GPT.
    /// Offsets are bytes. No scan for embedded signatures is performed.
    pub fn discover(source: Source) -> io::Result<Vec<u64>> {
        discover(source)
    }

    fn resolve(&self, path: &str, cursor: &mut Cursor) -> io::Result<u64> {
        let mut number = 5;
        for part in path
            .split(['/', '\\'])
            .filter(|part| !part.is_empty() && *part != ".")
        {
            if part == ".." || part.contains(':') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "parent paths and alternate DATA streams are not supported",
                ));
            }
            let file = self.ntfs.file(cursor, number)?;
            if !file.is_directory() {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    path.to_owned(),
                ));
            }
            check_index_sizes(&file, cursor)?;
            let index = file.directory_index(cursor)?;
            let mut finder = index.finder();
            let entry = NtfsFileNameIndex::find(&mut finder, &self.ntfs, cursor, part)
                .ok_or_else(|| missing(NtfsBridgeError::MissingPath(path.to_owned())))??;
            number = entry.file_reference().file_record_number();
        }
        Ok(number)
    }

    pub fn list(&self, path: &str) -> io::Result<Vec<Metadata>> {
        let mut cursor = Cursor::new(self.source.clone());
        let number = self.resolve(path, &mut cursor)?;
        let directory = self.ntfs.file(&mut cursor, number)?;
        if !directory.is_directory() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                path.to_owned(),
            ));
        }
        check_index_sizes(&directory, &mut cursor)?;
        let index = directory.directory_index(&mut cursor)?;
        let mut entries = index.entries();
        let mut result = Vec::new();
        while let Some(entry) = entries.next(&mut cursor) {
            let entry = entry?;
            let key = entry
                .key()
                .ok_or_else(|| invalid("directory entry has no filename"))??;
            result.push(Metadata {
                name: key.name().to_string_lossy(),
                file_record_number: entry.file_reference().file_record_number(),
                is_directory: key.is_directory(),
                length: key.data_size(),
            });
        }
        Ok(result)
    }

    pub fn entry(&self, path: &str) -> io::Result<Entry> {
        let mut cursor = Cursor::new(self.source.clone());
        let number = self.resolve(path, &mut cursor)?;
        let file = self.ntfs.file(&mut cursor, number)?;
        if file.is_directory() {
            return Err(io::Error::new(io::ErrorKind::IsADirectory, path.to_owned()));
        }
        let flags = file.info()?.file_attributes();
        if flags.intersects(
            NtfsFileAttributeFlags::ENCRYPTED
                | NtfsFileAttributeFlags::COMPRESSED
                | NtfsFileAttributeFlags::REPARSE_POINT,
        ) {
            return Err(unsupported(
                "NTFS encrypted, compressed or reparse-point file",
            ));
        }
        let item = file
            .data(&mut cursor, "")
            .ok_or_else(|| missing(NtfsBridgeError::MissingData(path.to_owned())))??;
        let attribute = item.to_attribute()?;
        check_flags(&attribute)?;
        let length = attribute.value_length();
        let initialized = initialized_length(&self.source, &file, &attribute)?;
        let source: Source = Arc::new(FileData {
            volume: self.clone(),
            number,
            length,
            initialized,
        });
        Ok(Entry::stored(path, source, 0, length))
    }
}

fn check_index_sizes(file: &NtfsFile<'_>, cursor: &mut Cursor) -> io::Result<()> {
    let mut attributes = file.attributes();
    while let Some(item) = attributes.next(cursor) {
        let item = item?;
        let attribute = item.to_attribute()?;
        if attribute.ty()? == NtfsAttributeType::IndexRoot {
            let root: NtfsIndexRoot<'_> = attribute.resident_structured_value()?;
            if root.index_record_size() > 65536 {
                return Err(unsupported("NTFS index records larger than 64 KiB"));
            }
        }
    }
    Ok(())
}

fn check_flags(attribute: &NtfsAttribute<'_, '_>) -> io::Result<()> {
    if attribute.flags().contains(NtfsAttributeFlags::ENCRYPTED) {
        return Err(unsupported("NTFS EFS encrypted DATA"));
    }
    if attribute.flags().contains(NtfsAttributeFlags::COMPRESSED) {
        return Err(unsupported("NTFS compressed DATA"));
    }
    Ok(())
}

// ntfs 0.4 exposes data size but not initialized size. Read this header field and
// restore any sector-trailer fixups crossing it, using the record's USA table.
fn initialized_length(
    source: &Source,
    file: &NtfsFile<'_>,
    attribute: &NtfsAttribute<'_, '_>,
) -> io::Result<u64> {
    if attribute.is_resident() {
        return Ok(attribute.value_length());
    }
    let record = file
        .position()
        .value()
        .ok_or_else(|| invalid("missing file-record position"))?
        .get();
    let position = attribute
        .position()
        .value()
        .ok_or_else(|| invalid("missing attribute position"))?
        .get()
        .checked_add(56)
        .ok_or_else(|| invalid("attribute offset overflow"))?;
    let mut bytes = [0; 8];
    read_exact_at(source.as_ref(), position, &mut bytes)?;
    let mut header = [0; 8];
    read_exact_at(source.as_ref(), record, &mut header)?;
    let usa = u16::from_le_bytes([header[4], header[5]]) as u64;
    let usa_count = u16::from_le_bytes([header[6], header[7]]) as u64;
    // NTFS update sequences protect 512-byte blocks, including on 4Kn volumes.
    let sector_size = 512;
    for (index, byte) in bytes.iter_mut().enumerate() {
        let relative = position + index as u64 - record;
        if relative % sector_size >= sector_size - 2 {
            let sector = relative / sector_size + 1;
            if sector >= usa_count {
                return Err(invalid("invalid NTFS fixup array"));
            }
            let fixup = record + usa + sector * 2 + relative % sector_size - (sector_size - 2);
            read_exact_at(source.as_ref(), fixup, std::slice::from_mut(byte))?;
        }
    }
    let initialized = u64::from_le_bytes(bytes);
    if initialized > attribute.value_length() {
        return Err(invalid("NTFS initialized size exceeds DATA length"));
    }
    Ok(initialized)
}

struct FileData {
    volume: NtfsVolume,
    number: u64,
    length: u64,
    initialized: u64,
}
impl ReadAt for FileData {
    fn len(&self) -> u64 {
        self.length
    }
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        if offset >= self.length || buffer.is_empty() {
            return Ok(0);
        }
        let count = buffer
            .len()
            .min((self.length - offset).min(usize::MAX as u64) as usize);
        if offset >= self.initialized {
            buffer[..count].fill(0);
            return Ok(count);
        }
        let initialized_count =
            count.min((self.initialized - offset).min(usize::MAX as u64) as usize);
        let mut cursor = Cursor::new(self.volume.source.clone());
        let file = self.volume.ntfs.file(&mut cursor, self.number)?;
        let item = file
            .data(&mut cursor, "")
            .ok_or_else(|| missing(NtfsBridgeError::MissingData(self.number.to_string())))??;
        let attribute = item.to_attribute()?;
        check_flags(&attribute)?;
        let mut value = attribute.value(&mut cursor)?;
        value.seek(&mut cursor, SeekFrom::Start(offset))?;
        let read = value.read(&mut cursor, &mut buffer[..initialized_count])?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "NTFS DATA ended before its initialized length",
            ));
        }
        if read == initialized_count {
            buffer[read..count].fill(0);
            Ok(count)
        } else {
            Ok(read)
        }
    }
}

struct Window {
    source: Source,
    offset: u64,
    length: u64,
}
impl ReadAt for Window {
    fn len(&self) -> u64 {
        self.length
    }
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        if offset >= self.length {
            return Ok(0);
        }
        let count = buffer
            .len()
            .min((self.length - offset).min(usize::MAX as u64) as usize);
        self.source
            .read_at(self.offset + offset, &mut buffer[..count])
    }
}

fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().unwrap())
}
fn le64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes[..8].try_into().unwrap())
}
fn ntfs_length(source: &dyn ReadAt, offset: u64) -> io::Result<Option<u64>> {
    if source.len().saturating_sub(offset) < 512 {
        return Ok(None);
    }
    let mut boot = [0; 512];
    read_exact_at(source, offset, &mut boot)?;
    if &boot[3..11] != b"NTFS    " || boot[510..512] != [0x55, 0xaa] {
        return Ok(None);
    }
    let sector = u16::from_le_bytes([boot[11], boot[12]]) as u64;
    if !matches!(sector, 512 | 1024 | 2048 | 4096) {
        return Err(invalid("invalid NTFS sector size"));
    }
    let length = le64(&boot[40..])
        .checked_mul(sector)
        .ok_or_else(|| invalid("NTFS length overflow"))?;
    if length < 512
        || offset
            .checked_add(length)
            .is_none_or(|end| end > source.len())
    {
        return Err(invalid("NTFS partition extends beyond source"));
    }
    Ok(Some(length))
}

pub fn discover(source: Source) -> io::Result<Vec<u64>> {
    if ntfs_length(source.as_ref(), 0)?.is_some() {
        return Ok(vec![0]);
    }
    if source.len() < 512 {
        return Err(missing(NtfsBridgeError::MissingFilesystem));
    }
    let mut mbr = [0; 512];
    read_exact_at(source.as_ref(), 0, &mut mbr)?;
    if mbr[510..512] != [0x55, 0xaa] {
        return Err(missing(NtfsBridgeError::MissingFilesystem));
    }
    let partitions: Vec<_> = mbr[446..510]
        .as_chunks::<16>()
        .0
        .iter()
        .filter(|entry| entry[4] != 0)
        .collect();
    if partitions.iter().any(|entry| entry[4] == 0xee) {
        for sector in [512u64, 4096] {
            if source.len() < sector + 512 {
                continue;
            }
            let mut signature = [0; 8];
            read_exact_at(source.as_ref(), sector, &mut signature)?;
            if &signature == b"EFI PART" {
                return discover_gpt(source.as_ref(), sector);
            }
        }
        return Err(invalid("protective MBR without a GPT header"));
    }
    let mut offsets = Vec::new();
    for partition in partitions {
        if !matches!(partition[0], 0 | 0x80) {
            return Err(invalid("invalid MBR boot indicator"));
        }
        if matches!(partition[4], 0x05 | 0x0f | 0x85) {
            return Err(unsupported("extended MBR partition tables"));
        }
        let offset = u64::from(le32(&partition[8..])) * 512;
        let length = u64::from(le32(&partition[12..])) * 512;
        if offset < 512
            || length == 0
            || offset
                .checked_add(length)
                .is_none_or(|end| end > source.len())
        {
            return Err(invalid("invalid MBR partition range"));
        }
        if let Some(ntfs_size) = ntfs_length(source.as_ref(), offset)? {
            if ntfs_size > length {
                return Err(invalid("NTFS exceeds MBR partition"));
            }
            offsets.push(offset);
        }
    }
    if offsets.is_empty() {
        return Err(missing(NtfsBridgeError::MissingFilesystem));
    }
    Ok(offsets)
}

fn crc32(bytes: &[u8], mut crc: u32) -> u32 {
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb88320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    crc
}
fn discover_gpt(source: &dyn ReadAt, sector: u64) -> io::Result<Vec<u64>> {
    let mut header = [0; 4096];
    read_exact_at(source, sector, &mut header[..sector as usize])?;
    let size = le32(&header[12..]) as usize;
    if !(92..=sector as usize).contains(&size)
        || le64(&header[24..]) != 1
        || le32(&header[8..]) != 0x10000
        || le32(&header[20..]) != 0
    {
        return Err(invalid("invalid GPT header"));
    }
    let expected_crc = le32(&header[16..]);
    header[16..20].fill(0);
    if !crc32(&header[..size], !0) != expected_crc {
        return Err(invalid("GPT header CRC mismatch"));
    }
    let first = le64(&header[40..]);
    let last = le64(&header[48..]);
    let table_lba = le64(&header[72..]);
    let count = u64::from(le32(&header[80..]));
    let entry_size = u64::from(le32(&header[84..]));
    let backup = le64(&header[32..]);
    if first > last
        || backup <= last
        || backup >= source.len() / sector
        || last >= source.len() / sector
        || count == 0
        || count > 4096
        || !(128..=4096).contains(&entry_size)
        || entry_size % 128 != 0
    {
        return Err(unsupported("invalid or oversized GPT partition table"));
    }
    let table_start = table_lba
        .checked_mul(sector)
        .ok_or_else(|| invalid("GPT table overflow"))?;
    let length = count * entry_size;
    if table_lba < 2
        || table_start
            .checked_add(length)
            .is_none_or(|end| end > source.len() || end > first * sector)
    {
        return Err(invalid("GPT table outside metadata area"));
    }
    let mut entry = [0; 4096];
    let mut crc = !0;
    let mut offsets = Vec::new();
    for index in 0..count {
        let bytes = &mut entry[..entry_size as usize];
        read_exact_at(source, table_start + index * entry_size, bytes)?;
        crc = crc32(bytes, crc);
        if bytes[..16] == [0; 16] {
            continue;
        }
        let start = le64(&bytes[32..]);
        let end = le64(&bytes[40..]);
        if start < first || end > last || start > end {
            return Err(invalid("GPT partition outside usable range"));
        }
        let offset = start * sector;
        if let Some(length) = ntfs_length(source, offset)? {
            if length > (end - start + 1) * sector {
                return Err(invalid("NTFS exceeds GPT partition"));
            }
            offsets.push(offset);
        }
    }
    if !crc != le32(&header[88..]) {
        return Err(invalid("GPT table CRC mismatch"));
    }
    if offsets.is_empty() {
        return Err(missing(NtfsBridgeError::MissingFilesystem));
    }
    Ok(offsets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FileSource;
    use std::fs::{self, File};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Fixture(std::path::PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn fixture() -> Option<(Fixture, Source, Vec<u8>)> {
        if Command::new("mkntfs").arg("--version").output().is_err()
            || Command::new("ntfscp").arg("--version").output().is_err()
        {
            eprintln!("skipping NTFS image integration check: mkntfs/ntfscp unavailable");
            return None;
        }
        let directory = std::env::temp_dir().join(format!(
            "game-archive-ntfs-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        let fixture = Fixture(directory);
        let image = fixture.0.join("image.ntfs");
        File::create(&image)
            .unwrap()
            .set_len(32 * 1024 * 1024)
            .unwrap();
        let result = Command::new("mkntfs")
            .args(["-F", "-Q", "-q"])
            .arg(&image)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let large: Vec<_> = (0..200_000).map(|index| (index * 71 % 251) as u8).collect();
        for (name, bytes) in [
            ("Small.TXT", b"resident data".as_slice()),
            ("Large.bin", large.as_slice()),
            ("Caf\u{e9}.txt", b"unicode".as_slice()),
        ] {
            let input = fixture.0.join("input");
            fs::write(&input, bytes).unwrap();
            let result = Command::new("ntfscp")
                .arg(&image)
                .arg(&input)
                .arg(format!("/{name}"))
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
        let source: Source = Arc::new(FileSource::open(image).unwrap());
        Some((fixture, source, large))
    }

    struct Overlay {
        source: Source,
        edits: Vec<(u64, Vec<u8>)>,
    }
    impl ReadAt for Overlay {
        fn len(&self) -> u64 {
            self.source.len()
        }
        fn read_at(&self, offset: u64, bytes: &mut [u8]) -> io::Result<usize> {
            let count = self.source.read_at(offset, bytes)?;
            for (position, replacement) in &self.edits {
                let start = offset.max(*position);
                let end = (offset + count as u64).min(position + replacement.len() as u64);
                if start < end {
                    bytes[(start - offset) as usize..(end - offset) as usize].copy_from_slice(
                        &replacement[(start - position) as usize..(end - position) as usize],
                    );
                }
            }
            Ok(count)
        }
    }

    #[test]
    fn native_fixture_resident_nonresident_sparse_and_rejections() {
        let Some((_fixture, source, expected)) = fixture() else {
            return;
        };
        assert_eq!(discover(source.clone()).unwrap(), [0]);
        let volume = NtfsVolume::open(source.clone(), 0).unwrap();
        let listing = volume.list("/").unwrap();
        assert!(
            listing
                .iter()
                .any(|entry| entry.name == "Large.bin" && entry.length == expected.len() as u64)
        );
        let mut small = [0; 13];
        let resident = volume.entry("\\sMaLl.TxT").unwrap();
        read_exact_at(resident.source.as_ref(), 0, &mut small).unwrap();
        assert_eq!(&small, b"resident data");
        assert_eq!(volume.entry("CAF\u{c9}.TXT").unwrap().len(), 7);
        let large = volume.entry("large.BIN").unwrap();
        for offset in [0, 4093, 80_001, 199_970] {
            let mut bytes = [0; 30];
            read_exact_at(large.source.as_ref(), offset, &mut bytes).unwrap();
            assert_eq!(bytes, expected[offset as usize..offset as usize + 30]);
        }
        assert_eq!(
            volume.entry("absent").err().unwrap().kind(),
            io::ErrorKind::NotFound
        );
        let mut cursor = Cursor::new(source.clone());
        let number = volume.resolve("Large.bin", &mut cursor).unwrap();
        let file = volume.ntfs.file(&mut cursor, number).unwrap();
        let item = file.data(&mut cursor, "").unwrap().unwrap();
        let attribute = item.to_attribute().unwrap();
        assert!(!attribute.is_resident());
        let position = attribute.position().value().unwrap().get();
        for flags in [1u16, 0x4000] {
            let changed: Source = Arc::new(Overlay {
                source: source.clone(),
                edits: vec![(position + 12, flags.to_le_bytes().to_vec())],
            });
            let volume = NtfsVolume::open(changed, 0).unwrap();
            assert_eq!(
                volume.entry("Large.bin").err().unwrap().kind(),
                io::ErrorKind::Unsupported
            );
        }
        let mut mapping_offset = [0; 2];
        read_exact_at(source.as_ref(), position + 32, &mut mapping_offset).unwrap();
        let mapping = position + u16::from_le_bytes(mapping_offset) as u64;
        let clusters = expected.len().div_ceil(volume.ntfs.cluster_size() as usize);
        assert!(clusters < 256);
        let sparse: Source = Arc::new(Overlay {
            source: source.clone(),
            edits: vec![
                (position + 12, 0x8000u16.to_le_bytes().to_vec()),
                (mapping, vec![1, clusters as u8, 0]),
            ],
        });
        let sparse = NtfsVolume::open(sparse, 0)
            .unwrap()
            .entry("Large.bin")
            .unwrap();
        let mut bytes = [7; 512];
        read_exact_at(sparse.source.as_ref(), 4093, &mut bytes).unwrap();
        assert_eq!(bytes, [0; 512]);
        let uninitialized: Source = Arc::new(Overlay {
            source,
            edits: vec![(position + 56, 100u64.to_le_bytes().to_vec())],
        });
        let entry = NtfsVolume::open(uninitialized, 0)
            .unwrap()
            .entry("Large.bin")
            .unwrap();
        let mut bytes = [7; 200];
        read_exact_at(entry.source.as_ref(), 0, &mut bytes).unwrap();
        assert_eq!(&bytes[..100], &expected[..100]);
        assert_eq!(&bytes[100..], &[0; 100]);
    }

    struct Partitioned {
        prefix: Vec<u8>,
        source: Source,
    }
    impl ReadAt for Partitioned {
        fn len(&self) -> u64 {
            self.prefix.len() as u64 + self.source.len()
        }
        fn read_at(&self, offset: u64, bytes: &mut [u8]) -> io::Result<usize> {
            if offset < self.prefix.len() as u64 {
                let count = bytes.len().min(self.prefix.len() - offset as usize);
                bytes[..count]
                    .copy_from_slice(&self.prefix[offset as usize..offset as usize + count]);
                Ok(count)
            } else {
                self.source
                    .read_at(offset - self.prefix.len() as u64, bytes)
            }
        }
    }
    #[test]
    fn mbr_and_gpt_discovery_validate_real_partition_ranges_and_crcs() {
        let Some((_fixture, source, _)) = fixture() else {
            return;
        };
        let start_lba = 128u64;
        let sector = 512u64;
        let mut prefix = vec![0; (start_lba * sector) as usize];
        prefix[510..512].copy_from_slice(&[0x55, 0xaa]);
        prefix[450] = 7;
        prefix[454..458].copy_from_slice(&(start_lba as u32).to_le_bytes());
        prefix[458..462].copy_from_slice(&((source.len() / sector) as u32).to_le_bytes());
        let partitioned: Source = Arc::new(Partitioned {
            prefix: prefix.clone(),
            source: source.clone(),
        });
        assert_eq!(discover(partitioned.clone()).unwrap(), [start_lba * sector]);
        assert_eq!(
            NtfsVolume::open(partitioned, start_lba * sector)
                .unwrap()
                .entry("small.txt")
                .unwrap()
                .len(),
            13
        );
        prefix[450] = 0xee;
        let end_lba = start_lba + source.len() / sector - 1;
        let mut table = [0; 128];
        table[0] = 1; // Nonempty type GUID; discovery checks the partition's filesystem.
        table[32..40].copy_from_slice(&start_lba.to_le_bytes());
        table[40..48].copy_from_slice(&(end_lba - 1).to_le_bytes());
        prefix[1024..1152].copy_from_slice(&table);
        let header = &mut prefix[512..1024];
        header[..8].copy_from_slice(b"EFI PART");
        header[8..12].copy_from_slice(&0x10000u32.to_le_bytes());
        header[12..16].copy_from_slice(&92u32.to_le_bytes());
        header[24..32].copy_from_slice(&1u64.to_le_bytes());
        header[32..40].copy_from_slice(&end_lba.to_le_bytes());
        header[40..48].copy_from_slice(&start_lba.to_le_bytes());
        header[48..56].copy_from_slice(&(end_lba - 1).to_le_bytes());
        header[72..80].copy_from_slice(&2u64.to_le_bytes());
        header[80..84].copy_from_slice(&1u32.to_le_bytes());
        header[84..88].copy_from_slice(&128u32.to_le_bytes());
        header[88..92].copy_from_slice(&(!crc32(&table, !0)).to_le_bytes());
        let crc = !crc32(&header[..92], !0);
        header[16..20].copy_from_slice(&crc.to_le_bytes());
        let partitioned: Source = Arc::new(Partitioned {
            prefix: prefix.clone(),
            source: source.clone(),
        });
        assert_eq!(discover(partitioned).unwrap(), [start_lba * sector]);
        prefix[1024] ^= 1;
        let corrupt: Source = Arc::new(Partitioned { prefix, source });
        assert_eq!(
            discover(corrupt).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
