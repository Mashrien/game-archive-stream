// SPDX-License-Identifier: MIT
// Original Rust implementation. XVD/XVC format and mapping research:
// emoose/xvdtool (GPL-2.0); no upstream source is incorporated here.
// https://github.com/emoose/xvdtool

use crate::source::{FileSource, ReadAt, Source, read_exact_at};
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fmt, io,
    path::Path,
    sync::Arc,
};

const PAGE_SIZE: u64 = 0x1000;
const BLOCK_SIZE: u64 = 0xaa000;
const CONTAINER_HEADER_SIZE: u64 = 0x3000;
const INVALID_BAT: u32 = u32::MAX;
const MAX_BAT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_REGIONS: u32 = 65536;
const REGION_KEY_NONE: u16 = 0xffff;

/// Caller-owned key material. GUID map keys use the exact 16 on-disk bytes,
/// including the Windows GUID byte ordering; they are not GUID text bytes.
#[derive(Default, Clone)]
pub struct XvdKeys {
    /// Plaintext non-XVC content instance key, before the XTS key split.
    pub cik: Option<[u8; 32]>,
    /// AES-256 offline distribution keys, indexed by header ODK slot.
    pub odks: HashMap<u32, [u8; 32]>,
    /// Plaintext XVC CIKs, indexed by the descriptor's key GUID bytes.
    pub xvc_ciks: HashMap<[u8; 16], [u8; 32]>,
}
impl fmt::Debug for XvdKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("XvdKeys { redacted }")
    }
}
/// Preserved inside `io::Error` for callers that need structured diagnostics.
#[derive(Debug)]
pub enum XvdError {
    MissingKey { kind: &'static str, id: String },
    MissingRegion(u32),
    Unsupported(&'static str),
    Invalid(&'static str),
}
impl fmt::Display for XvdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingKey { kind, id } => write!(f, "missing {kind} key ({id})"),
            Self::MissingRegion(id) => write!(f, "XVC region {id} is not present"),
            Self::Unsupported(reason) => write!(f, "unsupported XVD variant: {reason}"),
            Self::Invalid(reason) => write!(f, "invalid XVD: {reason}"),
        }
    }
}
impl std::error::Error for XvdError {}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, XvdError::Invalid(reason))
}
fn unsupported(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, XvdError::Unsupported(reason))
}
fn add(a: u64, b: u64) -> io::Result<u64> {
    a.checked_add(b).ok_or_else(|| invalid("offset overflow"))
}
fn mul(a: u64, b: u64) -> io::Result<u64> {
    a.checked_mul(b).ok_or_else(|| invalid("length overflow"))
}
fn pages(bytes: u64) -> io::Result<u64> {
    Ok(add(bytes, PAGE_SIZE - 1)? / PAGE_SIZE)
}
fn page_bytes(bytes: u64) -> io::Result<u64> {
    mul(pages(bytes)?, PAGE_SIZE)
}
fn u32_at(b: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(b[offset..offset + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(b[offset..offset + 8].try_into().unwrap())
}
fn u16_at(b: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(b[offset..offset + 2].try_into().unwrap())
}
fn check_range(offset: u64, length: u64, total: u64) -> io::Result<()> {
    if add(offset, length)? > total {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "XVD range exceeds its backing source",
        ));
    }
    Ok(())
}
fn read_count(offset: u64, buffer: &[u8], total: u64) -> usize {
    if offset >= total {
        0
    } else {
        buffer
            .len()
            .min((total - offset).min(usize::MAX as u64) as usize)
    }
}

#[derive(Debug, Clone)]
pub struct XvdHeader {
    pub volume_flags: u32,
    pub format_version: u32,
    pub file_time_created: u64,
    pub drive_size: u64,
    pub vduid: [u8; 16],
    pub top_hash: [u8; 32],
    pub disk_type: u32,
    pub content_type: u32,
    pub embedded_xvd_length: u32,
    pub user_data_length: u32,
    pub xvc_data_length: u32,
    pub dynamic_header_length: u32,
    pub block_size: u32,
    pub mutable_data_page_count: u8,
    pub odk_keyslot_id: u32,
    pub has_wrapped_cik: bool,
}
impl XvdHeader {
    pub fn is_xvc(&self) -> bool {
        matches!(self.content_type, 1 | 6 | 15 | 16 | 24 | 25 | 26)
    }
    pub fn is_encrypted(&self) -> bool {
        self.volume_flags & 2 == 0
    }
    pub fn has_integrity(&self) -> bool {
        self.volume_flags & 4 == 0
    }
    pub fn sector_size(&self) -> u32 {
        if self.volume_flags & 8 != 0 {
            512
        } else {
            4096
        }
    }

    fn parse(bytes: &[u8; 4096]) -> io::Result<Self> {
        if &bytes[0x200..0x208] != b"msft-xvd" {
            return Err(invalid("bad magic"));
        }
        let header = Self {
            volume_flags: u32_at(bytes, 0x208),
            format_version: u32_at(bytes, 0x20c),
            file_time_created: u64_at(bytes, 0x210),
            drive_size: u64_at(bytes, 0x218),
            vduid: bytes[0x220..0x230].try_into().unwrap(),
            top_hash: bytes[0x240..0x260].try_into().unwrap(),
            disk_type: u32_at(bytes, 0x280),
            content_type: u32_at(bytes, 0x284),
            embedded_xvd_length: u32_at(bytes, 0x288),
            user_data_length: u32_at(bytes, 0x28c),
            xvc_data_length: u32_at(bytes, 0x290),
            dynamic_header_length: u32_at(bytes, 0x294),
            block_size: u32_at(bytes, 0x298),
            mutable_data_page_count: bytes[0x470],
            odk_keyslot_id: u32_at(bytes, 0x49c),
            has_wrapped_cik: bytes[0x34c..0x36c].iter().any(|&v| v != 0),
        };
        if header.format_version != 3 {
            return Err(unsupported("format version other than 3"));
        }
        if header.disk_type > 1 {
            return Err(unsupported("disk type other than fixed or dynamic"));
        }
        if header.block_size as u64 != BLOCK_SIZE {
            return Err(unsupported("block size other than 0xAA000"));
        }
        Ok(header)
    }
}

#[derive(Debug, Clone)]
pub struct XvdLayout {
    pub embedded_xvd_offset: u64,
    pub mutable_data_offset: u64,
    pub hash_tree_offset: u64,
    pub hash_tree_page_count: u64,
    pub hash_tree_levels: u32,
    pub user_data_offset: u64,
    pub xvc_info_offset: u64,
    pub dynamic_header_offset: u64,
    pub drive_data_offset: u64,
    pub number_of_hashed_pages: u64,
    level_page_counts: Vec<u64>,
}
impl XvdLayout {
    fn calculate(header: &XvdHeader) -> io::Result<Self> {
        let metadata_pages = add(
            add(
                pages(header.user_data_length as u64)?,
                pages(header.xvc_data_length as u64)?,
            )?,
            pages(header.dynamic_header_length as u64)?,
        )?;
        let number_of_hashed_pages = add(pages(header.drive_size)?, metadata_pages)?;
        let mut count = number_of_hashed_pages;
        let mut level_page_counts = Vec::new();
        while count > 0 {
            count = add(count, 169)? / 170;
            level_page_counts.push(count);
            if count == 1 {
                break;
            }
            if level_page_counts.len() == 4 {
                return Err(unsupported("more than four hash-tree levels"));
            }
        }
        let hash_tree_levels = level_page_counts.len() as u32;
        let mut hash_tree_page_count = level_page_counts
            .iter()
            .try_fold(0, |sum, &v| add(sum, v))?;
        if header.volume_flags & 0x10 != 0 {
            hash_tree_page_count = mul(hash_tree_page_count, 2)?;
        }
        let mutable_data_offset = add(
            CONTAINER_HEADER_SIZE,
            page_bytes(header.embedded_xvd_length as u64)?,
        )?;
        let hash_tree_offset = add(
            mutable_data_offset,
            mul(header.mutable_data_page_count as u64, PAGE_SIZE)?,
        )?;
        let user_data_offset = add(
            hash_tree_offset,
            if header.has_integrity() {
                mul(hash_tree_page_count, PAGE_SIZE)?
            } else {
                0
            },
        )?;
        let xvc_info_offset = add(
            user_data_offset,
            page_bytes(header.user_data_length as u64)?,
        )?;
        let dynamic_header_offset =
            add(xvc_info_offset, page_bytes(header.xvc_data_length as u64)?)?;
        let drive_data_offset = add(
            dynamic_header_offset,
            page_bytes(header.dynamic_header_length as u64)?,
        )?;
        Ok(Self {
            embedded_xvd_offset: CONTAINER_HEADER_SIZE,
            mutable_data_offset,
            hash_tree_offset,
            hash_tree_page_count,
            hash_tree_levels,
            user_data_offset,
            xvc_info_offset,
            dynamic_header_offset,
            drive_data_offset,
            number_of_hashed_pages,
            level_page_counts,
        })
    }

    fn leaf_entry_offset(&self, physical_page_index: u64) -> io::Result<u64> {
        if physical_page_index >= self.number_of_hashed_pages {
            return Err(invalid("hash page index out of bounds"));
        }
        // Stored top level first; all leaf pages are contiguous after upper levels.
        let upper_pages = self
            .level_page_counts
            .iter()
            .skip(1)
            .try_fold(0, |sum, &v| add(sum, v))?;
        let hash_page = add(upper_pages, physical_page_index / 170)?;
        add(
            add(self.hash_tree_offset, mul(hash_page, PAGE_SIZE)?)?,
            mul(physical_page_index % 170, 24)?,
        )
    }
}

#[derive(Debug, Clone)]
pub struct XvcInfo {
    pub content_id: [u8; 16],
    pub description: String,
    pub version: u32,
    pub flags: u32,
    pub encryption_key_ids: Vec<[u8; 16]>,
    pub update_segment_count: u32,
    pub region_specifier_count: u32,
}

#[derive(Debug, Clone)]
pub struct XvcRegion {
    pub id: u32,
    pub key_id: u16,
    pub flags: u32,
    pub first_segment_index: u32,
    pub description: String,
    pub offset: u64,
    pub length: u64,
    /// Mutable region flags, when present. Bit 0 is present, bit 1 available.
    pub presence: Option<u8>,
}
impl XvcRegion {
    pub fn is_encrypted(&self) -> bool {
        self.key_id != REGION_KEY_NONE
    }
}

fn utf16_z(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .take_while(|&c| c != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn parse_xvc(
    source: &dyn ReadAt,
    header: &XvdHeader,
    layout: &XvdLayout,
) -> io::Result<(XvcInfo, Vec<XvcRegion>)> {
    if header.xvc_data_length < 0xda8 {
        return Err(invalid("XVC descriptor is too short"));
    }
    let mut bytes = [0; 0xda8];
    read_exact_at(source, layout.xvc_info_offset, &mut bytes)?;
    let version = u32_at(&bytes, 0xd10);
    if !matches!(version, 1 | 2) {
        return Err(unsupported("XVC descriptor version other than 1 or 2"));
    }
    let region_count = u32_at(&bytes, 0xd14);
    if region_count > MAX_REGIONS {
        return Err(unsupported("more than 65536 XVC regions"));
    }
    let key_count = u16_at(&bytes, 0xd1e) as usize;
    if key_count > 192 {
        return Err(invalid("XVC key count exceeds descriptor capacity"));
    }
    let update_segment_count = u32_at(&bytes, 0xd3c);
    let region_specifier_count = if version >= 2 {
        u32_at(&bytes, 0xd50)
    } else {
        0
    };
    let table_end = add(
        add(
            add(0xda8, mul(region_count as u64, 0x80)?)?,
            mul(update_segment_count as u64, 12)?,
        )?,
        mul(region_specifier_count as u64, 0x188)?,
    )?;
    if table_end > header.xvc_data_length as u64 {
        return Err(invalid("XVC tables exceed metadata length"));
    }
    let encryption_key_ids = (0..key_count)
        .map(|i| bytes[0x10 + i * 16..0x20 + i * 16].try_into().unwrap())
        .collect();
    let info = XvcInfo {
        content_id: bytes[..16].try_into().unwrap(),
        description: utf16_z(&bytes[0xc10..0xd10]),
        version,
        flags: u32_at(&bytes, 0xd18),
        encryption_key_ids,
        update_segment_count,
        region_specifier_count,
    };
    if version >= 2
        && header.mutable_data_page_count > 0
        && region_count as u64 > mul(header.mutable_data_page_count as u64, PAGE_SIZE)?
    {
        return Err(invalid(
            "mutable metadata cannot hold region presence array",
        ));
    }
    let mut regions = Vec::with_capacity(region_count as usize);
    let mut ids = HashSet::with_capacity(region_count as usize);
    for i in 0..region_count {
        let mut b = [0; 0x80];
        read_exact_at(
            source,
            add(layout.xvc_info_offset, add(0xda8, mul(i as u64, 0x80)?)?)?,
            &mut b,
        )?;
        let mut presence = None;
        if version >= 2 && header.mutable_data_page_count > 0 {
            let mut value = [0];
            read_exact_at(
                source,
                add(layout.mutable_data_offset, i as u64)?,
                &mut value,
            )?;
            presence = Some(value[0]);
        }
        let region = XvcRegion {
            id: u32_at(&b, 0),
            key_id: u16_at(&b, 4),
            flags: u32_at(&b, 8),
            first_segment_index: u32_at(&b, 12),
            description: utf16_z(&b[0x10..0x50]),
            offset: u64_at(&b, 0x50),
            length: u64_at(&b, 0x58),
            presence,
        };
        if !ids.insert(region.id) {
            return Err(invalid("duplicate XVC region ID"));
        }
        add(region.offset, region.length)?;
        if region.is_encrypted() {
            if region.key_id as usize >= info.encryption_key_ids.len() {
                return Err(invalid("XVC key index exceeds key count"));
            }
            if !region.offset.is_multiple_of(PAGE_SIZE) || !region.length.is_multiple_of(PAGE_SIZE)
            {
                return Err(unsupported("encrypted XVC regions must be page aligned"));
            }
            if region.length > 0 && region.offset < layout.user_data_offset {
                return Err(unsupported("encrypted XVC region precedes data area"));
            }
            let region_end = add(region.offset, region.length)?;
            if region.length > 0
                && region.offset
                    < add(
                        layout.xvc_info_offset,
                        page_bytes(header.xvc_data_length as u64)?,
                    )?
                && region_end > layout.xvc_info_offset
            {
                return Err(invalid(
                    "encrypted region overlaps plaintext XVC descriptor",
                ));
            }
        }
        regions.push(region);
    }
    let mut ranges: Vec<_> = regions.iter().filter(|r| r.length > 0).collect();
    ranges.sort_unstable_by_key(|r| r.offset);
    for pair in ranges.windows(2) {
        if add(pair[0].offset, pair[0].length)? > pair[1].offset {
            return Err(invalid("overlapping XVC regions"));
        }
    }
    Ok((info, regions))
}

/// Read-only container metadata plus lazy decoded physical/virtual views.
/// No worker threads, extraction files, or mutable shared stream cursor are used.
pub struct Xvd {
    source: Source,
    header: Arc<XvdHeader>,
    layout: Arc<XvdLayout>,
    keys: Arc<XvdKeys>,
    wrapped_cik: [u8; 32],
    xvc_info: Option<Arc<XvcInfo>>,
    regions: Arc<Vec<XvcRegion>>,
}
impl Xvd {
    pub fn open(path: impl AsRef<Path>, keys: XvdKeys) -> io::Result<Self> {
        Self::from_source(Arc::new(FileSource::open(path)?), keys)
    }
    pub fn from_source(source: Source, keys: XvdKeys) -> io::Result<Self> {
        check_range(0, CONTAINER_HEADER_SIZE, source.len())?;
        let mut bytes = [0; 4096];
        read_exact_at(source.as_ref(), 0, &mut bytes)?;
        let header = Arc::new(XvdHeader::parse(&bytes)?);
        let layout = Arc::new(XvdLayout::calculate(&header)?);
        check_range(0, layout.drive_data_offset, source.len())?;
        let (xvc_info, regions) = if header.is_xvc() && header.xvc_data_length > 0 {
            let (info, regions) = parse_xvc(source.as_ref(), &header, &layout)?;
            (Some(Arc::new(info)), regions)
        } else if header.xvc_data_length > 0 {
            return Err(unsupported("XVC metadata on non-XVC content type"));
        } else {
            (None, Vec::new())
        };
        Ok(Self {
            source,
            header,
            layout,
            keys: Arc::new(keys),
            wrapped_cik: bytes[0x34c..0x36c].try_into().unwrap(),
            xvc_info,
            regions: Arc::new(regions),
        })
    }
    pub fn header(&self) -> &XvdHeader {
        &self.header
    }
    pub fn layout(&self) -> &XvdLayout {
        &self.layout
    }
    pub fn xvc_info(&self) -> Option<&XvcInfo> {
        self.xvc_info.as_deref()
    }
    pub fn regions(&self) -> &[XvcRegion] {
        &self.regions
    }

    fn check_supported_data(&self) -> io::Result<()> {
        if self.header.volume_flags & 0x10 != 0 {
            return Err(unsupported("resilient data/hash copies"));
        }
        if self.header.volume_flags & !0xff != 0 {
            return Err(unsupported("unknown volume flags"));
        }
        if self.header.is_xvc() && self.header.is_encrypted() && self.xvc_info.is_none() {
            return Err(invalid("encrypted XVC has no region descriptor"));
        }
        Ok(())
    }

    fn decoded_physical(&self) -> io::Result<Arc<DecodedPhysical>> {
        self.check_supported_data()?;
        let cik = if self.header.is_encrypted() && !self.header.is_xvc() {
            let key = if let Some(key) = self.keys.cik {
                key
            } else if let Some(odk) = self.keys.odks.get(&self.header.odk_keyslot_id) {
                let cipher = aes::Aes256::new_from_slice(odk).expect("fixed ODK key length");
                let mut key = self.wrapped_cik;
                for block in key.as_chunks_mut::<16>().0.iter_mut() {
                    cipher.decrypt_block(block.into());
                }
                key
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    XvdError::MissingKey {
                        kind: "CIK or ODK",
                        id: format!("ODK slot {}", self.header.odk_keyslot_id),
                    },
                ));
            };
            Some(XtsCipher::new(&key))
        } else {
            None
        };
        let xvc_ciphers = self
            .keys
            .xvc_ciks
            .iter()
            .map(|(id, key)| (*id, XtsCipher::new(key)))
            .collect();
        Ok(Arc::new(DecodedPhysical {
            source: self.source.clone(),
            header: self.header.clone(),
            layout: self.layout.clone(),
            xvc_info: self.xvc_info.clone(),
            regions: self.regions.clone(),
            cik,
            xvc_ciphers,
        }))
    }

    pub fn virtual_disk(&self) -> io::Result<Source> {
        let physical = self.decoded_physical()?;
        if self.header.is_xvc() {
            for region in self.regions.iter().filter(|r| {
                r.length > 0
                    && r.offset.saturating_add(r.length) > self.layout.dynamic_header_offset
            }) {
                physical.ensure_region(region)?;
            }
        }
        if self.header.disk_type == 0 {
            check_range(
                self.layout.drive_data_offset,
                self.header.drive_size,
                self.source.len(),
            )?;
            return Ok(Arc::new(VirtualDisk {
                physical,
                header: self.header.clone(),
                layout: self.layout.clone(),
                bat: Vec::new(),
                static_length: 0,
            }));
        }
        let entry_count = add(self.header.drive_size, BLOCK_SIZE - 1)? / BLOCK_SIZE;
        let required_bytes = mul(entry_count, 4)?;
        if required_bytes > self.header.dynamic_header_length as u64 {
            return Err(invalid("BAT is shorter than virtual block count"));
        }
        if required_bytes > MAX_BAT_BYTES {
            return Err(unsupported("BAT metadata exceeds 16 MiB limit"));
        }
        let mut bat = Vec::with_capacity(entry_count as usize);
        let mut offset = self.layout.dynamic_header_offset;
        let mut bytes_left = required_bytes;
        let mut page = [0; 4096];
        while bytes_left > 0 {
            let n = bytes_left.min(PAGE_SIZE) as usize;
            read_exact_at(physical.as_ref(), offset, &mut page[..n])?;
            bat.extend(
                page[..n]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|v| u32::from_le_bytes(*v)),
            );
            offset = add(offset, n as u64)?;
            bytes_left -= n as u64;
        }
        let static_length =
            if let Some(first_page) = bat.iter().copied().filter(|&v| v != INVALID_BAT).min() {
                let prefix_metadata = add(
                    page_bytes(self.header.dynamic_header_length as u64)?,
                    page_bytes(self.header.xvc_data_length as u64)?,
                )?;
                mul(first_page as u64, PAGE_SIZE)?
                    .checked_sub(prefix_metadata)
                    .ok_or_else(|| invalid("BAT target precedes drive backing"))?
            } else {
                // No allocation can reveal the static boundary. Derive the initial
                // partial block from total metadata alignment instead.
                let metadata_pages = add(
                    add(
                        pages(self.header.user_data_length as u64)?,
                        pages(self.header.xvc_data_length as u64)?,
                    )?,
                    pages(self.header.dynamic_header_length as u64)?,
                )?;
                mul((170 - metadata_pages % 170) % 170, PAGE_SIZE)?
            };
        if static_length >= BLOCK_SIZE {
            return Err(unsupported("dynamic static prefix spans a complete block"));
        }
        let static_length = static_length.min(self.header.drive_size);
        check_range(
            self.layout.drive_data_offset,
            static_length,
            self.source.len(),
        )?;
        let virtual_dynamic_size = self.header.drive_size - static_length;
        let dynamic_entries = add(virtual_dynamic_size, BLOCK_SIZE - 1)? / BLOCK_SIZE;
        for i in 0..dynamic_entries {
            let entry = bat[i as usize];
            if entry == INVALID_BAT {
                continue;
            }
            let physical_start = add(self.layout.xvc_info_offset, mul(entry as u64, PAGE_SIZE)?)?;
            if physical_start < add(self.layout.drive_data_offset, static_length)? {
                return Err(invalid("dynamic block overlaps static metadata"));
            }
            let n = (virtual_dynamic_size - mul(i, BLOCK_SIZE)?).min(BLOCK_SIZE);
            check_range(physical_start, n, self.source.len())?;
        }
        Ok(Arc::new(VirtualDisk {
            physical,
            header: self.header.clone(),
            layout: self.layout.clone(),
            bat,
            static_length,
        }))
    }

    /// Return decoded bytes for a named XVC region, without extracting it.
    pub fn region_source(&self, id: u32) -> io::Result<Source> {
        let region =
            self.regions.iter().find(|r| r.id == id).ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, XvdError::MissingRegion(id))
            })?;
        let physical = self.decoded_physical()?;
        physical.ensure_region(region)?;
        Ok(Arc::new(RegionSource {
            physical,
            offset: region.offset,
            length: region.length,
        }))
    }

    /// Check only the top hash page. This does not authenticate the RSA
    /// signature, lower hash-tree pages, or payload. None means no hash tree.
    pub fn verify_top_hash(&self) -> io::Result<Option<bool>> {
        if !self.header.has_integrity() || self.layout.hash_tree_page_count == 0 {
            return Ok(None);
        }
        if self.header.volume_flags & 0x10 != 0 {
            return Err(unsupported("resilient hash copies"));
        }
        let mut page = [0; 4096];
        read_exact_at(
            self.source.as_ref(),
            self.layout.hash_tree_offset,
            &mut page,
        )?;
        Ok(Some(
            Sha256::digest(page).as_slice() == self.header.top_hash,
        ))
    }
}

struct XtsCipher {
    tweak_cipher: aes::Aes128,
    data_cipher: aes::Aes128,
}
impl XtsCipher {
    fn new(key: &[u8; 32]) -> Self {
        Self {
            tweak_cipher: aes::Aes128::new_from_slice(&key[..16]).expect("fixed tweak key length"),
            data_cipher: aes::Aes128::new_from_slice(&key[16..]).expect("fixed data key length"),
        }
    }
    fn decrypt_unit(&self, data: &mut [u8], mut tweak: [u8; 16]) {
        debug_assert_eq!(data.len() % 16, 0);
        self.tweak_cipher.encrypt_block((&mut tweak).into());
        // AES-NI can interleave independent rounds across eight blocks. A
        // per-block decrypt call serializes those rounds and repeats dispatch.
        // Scratch stays on the stack and is reused across the complete unit.
        const BATCH: usize = 8;
        let mut blocks = [aes::cipher::Block::<aes::Aes128>::default(); BATCH];
        let mut masks = [0u128; BATCH];
        let mut mask = u128::from_le_bytes(tweak);
        for group in data.chunks_mut(16 * BATCH) {
            let count = group.len() / 16;
            for (i, input) in group.as_chunks::<16>().0.iter().enumerate() {
                masks[i] = mask;
                blocks[i].copy_from_slice(&(u128::from_le_bytes(*input) ^ mask).to_le_bytes());
                // XTS uses a little-endian GF(2^128) polynomial. Shift a whole
                // word and reduce without the old sixteen-byte carry loop.
                mask = (mask << 1) ^ ((mask >> 127) * 0x87);
            }
            self.data_cipher.decrypt_blocks(&mut blocks[..count]);
            for (i, output) in group.as_chunks_mut::<16>().0.iter_mut().enumerate() {
                let decoded = u128::from_le_bytes(blocks[i].as_slice().try_into().unwrap());
                *output = (decoded ^ masks[i]).to_le_bytes();
            }
        }
    }
}

struct DecodedPhysical {
    source: Source,
    header: Arc<XvdHeader>,
    layout: Arc<XvdLayout>,
    xvc_info: Option<Arc<XvcInfo>>,
    regions: Arc<Vec<XvcRegion>>,
    cik: Option<XtsCipher>,
    xvc_ciphers: HashMap<[u8; 16], XtsCipher>,
}
impl DecodedPhysical {
    fn region_cipher(&self, region: &XvcRegion) -> io::Result<Option<&XtsCipher>> {
        if !self.header.is_encrypted() || !region.is_encrypted() {
            return Ok(None);
        }
        if self.header.volume_flags & 0x40 == 0 {
            return Err(unsupported("XVC encryption without RegionIdInXts"));
        }
        let info = self
            .xvc_info
            .as_ref()
            .ok_or_else(|| invalid("missing XVC descriptor"))?;
        let id = info
            .encryption_key_ids
            .get(region.key_id as usize)
            .ok_or_else(|| invalid("invalid XVC key index"))?;
        self.xvc_ciphers.get(id).map(Some).ok_or_else(|| {
            let id_hex: String = id.iter().map(|v| format!("{v:02x}")).collect();
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                XvdError::MissingKey {
                    kind: "XVC CIK",
                    id: id_hex,
                },
            )
        })
    }
    fn ensure_region(&self, region: &XvcRegion) -> io::Result<()> {
        if region.presence.is_some_and(|v| v & 1 == 0) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                XvdError::MissingRegion(region.id),
            ));
        }
        check_range(region.offset, region.length, self.source.len())?;
        self.region_cipher(region)?;
        Ok(())
    }
    fn decode_page(
        &self,
        offset: u64,
        page: &mut [u8; 4096],
        cipher: &XtsCipher,
        header_id: u32,
        region_start: u64,
    ) -> io::Result<()> {
        read_exact_at(self.source.as_ref(), offset, page)?;
        let data_unit = if self.header.has_integrity() {
            let index = offset
                .checked_sub(self.layout.user_data_offset)
                .ok_or_else(|| invalid("encrypted page precedes data area"))?
                / PAGE_SIZE;
            let mut value = [0; 4];
            read_exact_at(
                self.source.as_ref(),
                add(self.layout.leaf_entry_offset(index)?, 20)?,
                &mut value,
            )?;
            u32::from_le_bytes(value)
        } else {
            let index = offset
                .checked_sub(region_start)
                .ok_or_else(|| invalid("encrypted page precedes section"))?
                / PAGE_SIZE;
            u32::try_from(index).map_err(|_| unsupported("XTS data-unit index exceeds 32 bits"))?
        };
        let mut tweak = [0; 16];
        tweak[..4].copy_from_slice(&data_unit.to_le_bytes());
        tweak[4..8].copy_from_slice(&header_id.to_le_bytes());
        tweak[8..].copy_from_slice(&self.header.vduid[..8]);
        cipher.decrypt_unit(page, tweak);
        Ok(())
    }
}
impl ReadAt for DecodedPhysical {
    fn len(&self) -> u64 {
        self.source.len()
    }
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let count = read_count(offset, buffer, self.len());
        let mut done = 0;
        while done < count {
            let position = add(offset, done as u64)?;
            let page_offset = position / PAGE_SIZE * PAGE_SIZE;
            let in_page = (position % PAGE_SIZE) as usize;
            let mut n = (4096 - in_page).min(count - done);
            let context = if self.header.is_encrypted()
                && !self.header.is_xvc()
                && page_offset >= self.layout.user_data_offset
            {
                Some((
                    self.cik
                        .as_ref()
                        .expect("non-XVC CIK resolved at construction"),
                    1,
                    self.layout.user_data_offset,
                ))
            } else if self.header.is_xvc() {
                if let Some(region) = self.regions.iter().find(|r| {
                    r.length > 0 && position >= r.offset && position - r.offset < r.length
                }) {
                    self.ensure_region(region)?;
                    n = n.min(
                        (region.length - (position - region.offset)).min(usize::MAX as u64)
                            as usize,
                    );
                    self.region_cipher(region)?
                        .map(|cipher| (cipher, region.id, region.offset))
                } else {
                    if let Some(next) = self
                        .regions
                        .iter()
                        .filter(|r| r.length > 0 && r.offset > position)
                        .map(|r| r.offset)
                        .min()
                    {
                        n = n.min((next - position).min(usize::MAX as u64) as usize);
                    }
                    None
                }
            } else {
                None
            };
            if let Some((cipher, id, start)) = context {
                let mut page = [0; 4096];
                self.decode_page(page_offset, &mut page, cipher, id, start)?;
                buffer[done..done + n].copy_from_slice(&page[in_page..in_page + n]);
            } else {
                read_exact_at(self.source.as_ref(), position, &mut buffer[done..done + n])?;
            }
            done += n;
        }
        Ok(count)
    }
}

struct RegionSource {
    physical: Arc<DecodedPhysical>,
    offset: u64,
    length: u64,
}
impl ReadAt for RegionSource {
    fn len(&self) -> u64 {
        self.length
    }
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let n = read_count(offset, buffer, self.length);
        if n > 0 {
            read_exact_at(
                self.physical.as_ref(),
                add(self.offset, offset)?,
                &mut buffer[..n],
            )?;
        }
        Ok(n)
    }
}

struct VirtualDisk {
    physical: Arc<DecodedPhysical>,
    header: Arc<XvdHeader>,
    layout: Arc<XvdLayout>,
    bat: Vec<u32>,
    static_length: u64,
}
impl ReadAt for VirtualDisk {
    fn len(&self) -> u64 {
        self.header.drive_size
    }
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let count = read_count(offset, buffer, self.len());
        let mut done = 0;
        while done < count {
            let virtual_offset = add(offset, done as u64)?;
            let (physical_offset, maximum) = if self.header.disk_type == 0 {
                (
                    Some(add(self.layout.drive_data_offset, virtual_offset)?),
                    (count - done) as u64,
                )
            } else if virtual_offset < self.static_length {
                (
                    Some(add(self.layout.drive_data_offset, virtual_offset)?),
                    self.static_length - virtual_offset,
                )
            } else {
                let dynamic_offset = virtual_offset - self.static_length;
                let in_block = dynamic_offset % BLOCK_SIZE;
                let entry = *self
                    .bat
                    .get((dynamic_offset / BLOCK_SIZE) as usize)
                    .ok_or_else(|| invalid("virtual offset exceeds BAT"))?;
                (
                    if entry == INVALID_BAT {
                        None
                    } else {
                        Some(add(
                            add(self.layout.xvc_info_offset, mul(entry as u64, PAGE_SIZE)?)?,
                            in_block,
                        )?)
                    },
                    BLOCK_SIZE - in_block,
                )
            };
            let n = maximum.min((count - done) as u64) as usize;
            if let Some(position) = physical_offset {
                read_exact_at(
                    self.physical.as_ref(),
                    position,
                    &mut buffer[done..done + n],
                )?;
            } else {
                buffer[done..done + n].fill(0);
            }
            done += n;
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::ReadAt;
    use std::io;
    use std::sync::Arc;

    struct Bytes(Vec<u8>);
    impl ReadAt for Bytes {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
            if offset >= self.len() {
                return Ok(0);
            }
            let n = buffer.len().min(self.0.len() - offset as usize);
            buffer[..n].copy_from_slice(&self.0[offset as usize..offset as usize + n]);
            Ok(n)
        }
    }
    fn put32(b: &mut [u8], off: usize, value: u32) {
        b[off..off + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn put64(b: &mut [u8], off: usize, value: u64) {
        b[off..off + 8].copy_from_slice(&value.to_le_bytes());
    }
    fn fixed_fixture() -> Vec<u8> {
        let mut b = vec![0; 0x6000];
        b[0x200..0x208].copy_from_slice(b"msft-xvd");
        put32(&mut b, 0x208, 2 | 4);
        put32(&mut b, 0x20c, 3);
        put64(&mut b, 0x218, 0x3000);
        put32(&mut b, 0x298, 0xaa000);
        for (i, v) in b[0x3000..].iter_mut().enumerate() {
            *v = (i % 251) as u8;
        }
        b
    }
    #[test]
    fn fixed_disk_reads_at_offsets_and_clamps_at_eof() {
        let bytes = fixed_fixture();
        let expected = bytes[0x3ffd..0x5007].to_vec();
        let xvd = Xvd::from_source(Arc::new(Bytes(bytes)), XvdKeys::default()).unwrap();
        let disk = xvd.virtual_disk().unwrap();
        assert_eq!(disk.len(), 0x3000);
        let mut result = vec![0; expected.len()];
        assert_eq!(disk.read_at(0xffd, &mut result).unwrap(), expected.len());
        assert_eq!(result, expected);
        assert_eq!(disk.read_at(0x2fff, &mut [0; 4]).unwrap(), 1);
        assert_eq!(disk.read_at(u64::MAX, &mut [0; 4]).unwrap(), 0);
    }

    fn open_bytes(bytes: Vec<u8>, keys: XvdKeys) -> Xvd {
        Xvd::from_source(Arc::new(Bytes(bytes)), keys).unwrap()
    }
    fn error_kind(result: io::Result<Source>) -> io::ErrorKind {
        result.err().expect("expected error").kind()
    }

    #[test]
    fn invalid_headers_and_ranges_fail_without_panicking() {
        let mut bad_magic = fixed_fixture();
        bad_magic[0x200] ^= 1;
        assert!(Xvd::from_source(Arc::new(Bytes(bad_magic)), XvdKeys::default()).is_err());
        let mut huge = fixed_fixture();
        put64(&mut huge, 0x218, u64::MAX);
        assert!(Xvd::from_source(Arc::new(Bytes(huge)), XvdKeys::default()).is_err());
        assert!(Xvd::from_source(Arc::new(Bytes(vec![0; 8])), XvdKeys::default()).is_err());
        let mut truncated = fixed_fixture();
        truncated.truncate(0x5000);
        let xvd = open_bytes(truncated, XvdKeys::default());
        assert_eq!(error_kind(xvd.virtual_disk()), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn encrypted_data_requires_a_key_and_key_debug_is_redacted() {
        let mut bytes = fixed_fixture();
        put32(&mut bytes, 0x208, 1 | 4);
        let xvd = open_bytes(bytes, XvdKeys::default());
        let err = xvd.virtual_disk().err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(matches!(
            err.get_ref().unwrap().downcast_ref::<XvdError>(),
            Some(XvdError::MissingKey { .. })
        ));
        let keys = XvdKeys {
            cik: Some([0x57; 32]),
            ..XvdKeys::default()
        };
        let debug = format!("{keys:?}");
        assert!(debug.contains("redacted"));
        assert!(!debug.contains("87, 87"));
    }

    fn dynamic_fixture() -> Vec<u8> {
        let block = 0xaa000;
        let mut b = vec![0; 0x6000 + 2 * block + 17];
        b[0x200..0x208].copy_from_slice(b"msft-xvd");
        put32(&mut b, 0x208, 2 | 4);
        put32(&mut b, 0x20c, 3);
        put64(&mut b, 0x218, (0x2000 + 3 * block + 17) as u64);
        put32(&mut b, 0x280, 1);
        put32(&mut b, 0x294, 16);
        put32(&mut b, 0x298, block as u32);
        put32(&mut b, 0x3000, 3 + 170);
        put32(&mut b, 0x3004, u32::MAX);
        put32(&mut b, 0x3008, 3);
        put32(&mut b, 0x300c, 3 + 340);
        b[0x4000..0x6000].fill(0x11);
        b[0x6000..0x6000 + block].fill(0x22);
        b[0x6000 + block..0x6000 + 2 * block].fill(0x33);
        b[0x6000 + 2 * block..].fill(0x44);
        b
    }

    #[test]
    fn dynamic_disk_handles_static_prefix_reordered_blocks_holes_and_partial_tail() {
        let xvd = open_bytes(dynamic_fixture(), XvdKeys::default());
        let disk = xvd.virtual_disk().unwrap();
        let mut transition = [0; 32];
        read_exact_at(disk.as_ref(), 0x1ff0, &mut transition).unwrap();
        assert_eq!(&transition[..16], &[0x11; 16]);
        assert_eq!(&transition[16..], &[0x33; 16]);
        read_exact_at(disk.as_ref(), 0x2000 + BLOCK_SIZE - 16, &mut transition).unwrap();
        assert_eq!(&transition[..16], &[0x33; 16]);
        assert_eq!(&transition[16..], &[0; 16]);
        read_exact_at(disk.as_ref(), 0x2000 + 2 * BLOCK_SIZE - 16, &mut transition).unwrap();
        assert_eq!(&transition[..16], &[0; 16]);
        assert_eq!(&transition[16..], &[0x22; 16]);
        assert_eq!(disk.read_at(disk.len() - 17, &mut transition).unwrap(), 17);
        assert_eq!(&transition[..17], &[0x44; 17]);
    }

    #[test]
    fn invalid_bat_targets_and_missing_bat_entries_are_rejected() {
        let mut bad_target = dynamic_fixture();
        put32(&mut bad_target, 0x300c, 0xfffffffe);
        assert_eq!(
            error_kind(open_bytes(bad_target, XvdKeys::default()).virtual_disk()),
            io::ErrorKind::UnexpectedEof
        );
        let mut bad_length = dynamic_fixture();
        put32(&mut bad_length, 0x294, 4);
        assert_eq!(
            error_kind(open_bytes(bad_length, XvdKeys::default()).virtual_disk()),
            io::ErrorKind::InvalidData
        );
    }

    fn test_key() -> [u8; 32] {
        let mut key = [0; 32];
        for (i, value) in key.iter_mut().enumerate() {
            *value = (i * 7 + 3) as u8;
        }
        key
    }

    // Fixture creation only. Production exposes decryption, never encryption.
    fn encrypt_test_unit(data: &mut [u8], key: &[u8; 32], mut tweak: [u8; 16]) {
        use aes::cipher::{BlockEncrypt, KeyInit};
        let tweak_cipher = aes::Aes128::new_from_slice(&key[..16]).unwrap();
        let data_cipher = aes::Aes128::new_from_slice(&key[16..]).unwrap();
        tweak_cipher.encrypt_block((&mut tweak).into());
        for block in data.as_chunks_mut::<16>().0.iter_mut() {
            for (byte, mask) in block.iter_mut().zip(tweak) {
                *byte ^= mask;
            }
            data_cipher.encrypt_block(block.into());
            for (byte, mask) in block.iter_mut().zip(tweak) {
                *byte ^= mask;
            }
            let mut carry = 0;
            for byte in &mut tweak {
                let next = *byte >> 7;
                *byte = (*byte << 1) | carry;
                carry = next;
            }
            if carry != 0 {
                tweak[0] ^= 0x87;
            }
        }
    }

    fn encrypt_non_xvc(bytes: &mut [u8], start: usize, key: &[u8; 32]) {
        let vduid: [u8; 8] = bytes[0x220..0x228].try_into().unwrap();
        for (index, page) in bytes[start..]
            .as_chunks_mut::<{ PAGE_SIZE as usize }>()
            .0
            .iter_mut()
            .enumerate()
        {
            let mut tweak = [0; 16];
            tweak[..4].copy_from_slice(&(index as u32).to_le_bytes());
            tweak[4..8].copy_from_slice(&1u32.to_le_bytes());
            tweak[8..].copy_from_slice(&vduid);
            encrypt_test_unit(page, key, tweak);
        }
    }

    #[test]
    fn known_cik_decrypts_fixed_disk_without_modifying_source() {
        let mut bytes = fixed_fixture();
        let expected = bytes[0x3000..].to_vec();
        put32(&mut bytes, 0x208, 1 | 4);
        bytes[0x220..0x230].fill(0x63);
        encrypt_non_xvc(&mut bytes, 0x3000, &test_key());
        let xvd = open_bytes(
            bytes,
            XvdKeys {
                cik: Some(test_key()),
                ..XvdKeys::default()
            },
        );
        let disk = xvd.virtual_disk().unwrap();
        let mut result = vec![0; expected.len()];
        read_exact_at(disk.as_ref(), 0, &mut result).unwrap();
        assert_eq!(result, expected);
    }

    #[test]
    fn caller_odk_unwraps_cik_with_aes256_ecb() {
        use aes::cipher::{BlockEncrypt, KeyInit};
        let mut bytes = fixed_fixture();
        let expected = bytes[0x3000..0x4000].to_vec();
        let odk = [0x81; 32];
        let cipher = aes::Aes256::new_from_slice(&odk).unwrap();
        let mut wrapped = test_key();
        for block in wrapped.as_chunks_mut::<16>().0.iter_mut() {
            cipher.encrypt_block(block.into());
        }
        bytes[0x34c..0x36c].copy_from_slice(&wrapped);
        put32(&mut bytes, 0x208, 1 | 4);
        put32(&mut bytes, 0x49c, 7);
        encrypt_non_xvc(&mut bytes, 0x3000, &test_key());
        let mut keys = XvdKeys::default();
        keys.odks.insert(7, odk);
        let disk = open_bytes(bytes, keys).virtual_disk().unwrap();
        let mut result = vec![0; expected.len()];
        read_exact_at(disk.as_ref(), 0, &mut result).unwrap();
        assert_eq!(result, expected);
    }

    #[test]
    fn encrypted_bat_is_decrypted_before_dynamic_translation() {
        let mut bytes = dynamic_fixture();
        bytes.resize((bytes.len() + 0xfff) & !0xfff, 0);
        put32(&mut bytes, 0x208, 1 | 4);
        encrypt_non_xvc(&mut bytes, 0x3000, &test_key());
        let disk = open_bytes(
            bytes,
            XvdKeys {
                cik: Some(test_key()),
                ..XvdKeys::default()
            },
        )
        .virtual_disk()
        .unwrap();
        let mut result = [0; 32];
        read_exact_at(disk.as_ref(), 0x1ff0, &mut result).unwrap();
        assert_eq!(&result[..16], &[0x11; 16]);
        assert_eq!(&result[16..], &[0x33; 16]);
    }

    fn xvc_fixture() -> Vec<u8> {
        let mut b = vec![0; 0x7000];
        b[0x200..0x208].copy_from_slice(b"msft-xvd");
        put32(&mut b, 0x208, 4 | 0x40);
        put32(&mut b, 0x20c, 3);
        put64(&mut b, 0x218, 0x2000);
        put32(&mut b, 0x284, 1);
        put32(&mut b, 0x290, 0x2000);
        put32(&mut b, 0x298, 0xaa000);
        b[0x3010..0x3020].fill(0x9a);
        put32(&mut b, 0x3d10, 2);
        put32(&mut b, 0x3d14, 2);
        b[0x3d1e..0x3d20].copy_from_slice(&1u16.to_le_bytes());
        let first = 0x3000 + 0xda8;
        for (i, (id, key_id, offset)) in [(5u32, 0xffffu16, 0x5000u64), (6, 0, 0x6000)]
            .into_iter()
            .enumerate()
        {
            let off = first + i * 0x80;
            put32(&mut b, off, id);
            b[off + 4..off + 6].copy_from_slice(&key_id.to_le_bytes());
            put32(&mut b, off + 8, 0x10);
            put64(&mut b, off + 0x50, offset);
            put64(&mut b, off + 0x58, 0x1000);
        }
        b[0x5000..0x6000].fill(0x36);
        b[0x6000..0x7000].fill(0x92);
        let mut tweak = [0; 16];
        tweak[4..8].copy_from_slice(&6u32.to_le_bytes());
        encrypt_test_unit(&mut b[0x6000..0x7000], &test_key(), tweak);
        b
    }

    #[test]
    fn xvc_lists_regions_and_reads_plaintext_without_other_region_keys() {
        let xvd = open_bytes(xvc_fixture(), XvdKeys::default());
        assert!(xvd.header().is_xvc());
        assert_eq!(xvd.regions().len(), 2);
        assert_eq!(xvd.xvc_info().unwrap().version, 2);
        let region = xvd.region_source(5).unwrap();
        let mut result = [0; 32];
        assert_eq!(region.read_at(0xff0, &mut result).unwrap(), 16);
        assert_eq!(&result[..16], &[0x36; 16]);
        assert_eq!(
            error_kind(xvd.region_source(6)),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(error_kind(xvd.region_source(100)), io::ErrorKind::NotFound);
    }

    #[test]
    fn xvc_key_guid_selects_key_and_returns_plaintext_region() {
        let mut keys = XvdKeys::default();
        keys.xvc_ciks.insert([0x9a; 16], test_key());
        let xvd = open_bytes(xvc_fixture(), keys);
        let source = xvd.region_source(6).unwrap();
        let mut result = [0; 31];
        read_exact_at(source.as_ref(), 17, &mut result).unwrap();
        assert_eq!(result, [0x92; 31]);
        let disk = xvd.virtual_disk().unwrap();
        read_exact_at(disk.as_ref(), 0x1000 + 17, &mut result).unwrap();
        assert_eq!(result, [0x92; 31]);
    }

    #[test]
    fn malformed_xvc_counts_overlap_and_duplicate_ids_are_rejected() {
        for (offset, value) in [(0x3d14, u32::MAX), (0x3da8 + 0x80, 5)] {
            let mut bytes = xvc_fixture();
            put32(&mut bytes, offset, value);
            assert!(Xvd::from_source(Arc::new(Bytes(bytes)), XvdKeys::default()).is_err());
        }
        let mut overlap = xvc_fixture();
        put64(&mut overlap, 0x3da8 + 0x80 + 0x50, 0x5000);
        assert!(Xvd::from_source(Arc::new(Bytes(overlap)), XvdKeys::default()).is_err());
    }

    #[test]
    fn absent_xvc_region_is_a_missing_region_error() {
        let mut bytes = xvc_fixture();
        put64(&mut bytes, 0x3da8 + 0x58, 0x8000);
        // Avoid overlap so the malformed physical length is diagnosed on access.
        put64(&mut bytes, 0x3da8 + 0x50, 0x10000);
        let xvd = open_bytes(bytes, XvdKeys::default());
        assert_eq!(
            error_kind(xvd.region_source(5)),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn plaintext_virtual_disk_honors_mutable_region_presence() {
        let mut bytes = xvc_fixture();
        put32(&mut bytes, 0x208, 2 | 4);
        // Insert one mutable page before the descriptor; region offsets shift.
        bytes.splice(0x3000..0x3000, [0u8; 4096]);
        bytes[0x470] = 1;
        bytes[0x3001] = 1;
        put64(&mut bytes, 0x4da8 + 0x50, 0x6000);
        put64(&mut bytes, 0x4da8 + 0x80 + 0x50, 0x7000);
        let xvd = open_bytes(bytes, XvdKeys::default());
        let disk = xvd.virtual_disk();
        if let Ok(disk) = disk {
            assert_eq!(
                disk.read_at(0, &mut [0; 8]).unwrap_err().kind(),
                io::ErrorKind::NotFound
            );
        } else {
            assert_eq!(disk.err().unwrap().kind(), io::ErrorKind::NotFound);
        }
    }

    #[test]
    fn unsupported_resiliency_and_xvc_tweak_variants_fail_explicitly() {
        let mut resilient = fixed_fixture();
        put32(&mut resilient, 0x208, 2 | 4 | 0x10);
        assert_eq!(
            error_kind(open_bytes(resilient, XvdKeys::default()).virtual_disk()),
            io::ErrorKind::Unsupported
        );
        let mut xvc = xvc_fixture();
        put32(&mut xvc, 0x208, 4);
        let mut keys = XvdKeys::default();
        keys.xvc_ciks.insert([0x9a; 16], test_key());
        assert_eq!(
            error_kind(open_bytes(xvc, keys).region_source(6)),
            io::ErrorKind::Unsupported
        );
    }

    #[test]
    fn hash_metadata_supplies_nonsequential_data_unit_and_top_hash_can_be_checked() {
        use sha2::{Digest, Sha256};
        let mut bytes = vec![0; 0x5000];
        bytes[0x200..0x208].copy_from_slice(b"msft-xvd");
        put32(&mut bytes, 0x208, 1);
        put32(&mut bytes, 0x20c, 3);
        put64(&mut bytes, 0x218, 0x1000);
        put32(&mut bytes, 0x298, 0xaa000);
        bytes[0x4000..].fill(0xa7);
        let mut tweak = [0; 16];
        tweak[..4].copy_from_slice(&0x12345678u32.to_le_bytes());
        tweak[4..8].copy_from_slice(&1u32.to_le_bytes());
        encrypt_test_unit(&mut bytes[0x4000..], &test_key(), tweak);
        let digest = Sha256::digest(&bytes[0x4000..]);
        bytes[0x3000..0x3014].copy_from_slice(&digest[..20]);
        put32(&mut bytes, 0x3014, 0x12345678);
        let top = Sha256::digest(&bytes[0x3000..0x4000]);
        bytes[0x240..0x260].copy_from_slice(&top);
        let xvd = open_bytes(
            bytes.clone(),
            XvdKeys {
                cik: Some(test_key()),
                ..XvdKeys::default()
            },
        );
        assert_eq!(xvd.verify_top_hash().unwrap(), Some(true));
        let mut result = [0; 32];
        read_exact_at(xvd.virtual_disk().unwrap().as_ref(), 7, &mut result).unwrap();
        assert_eq!(result, [0xa7; 32]);
        bytes[0x3000] ^= 1;
        assert_eq!(
            open_bytes(bytes, XvdKeys::default())
                .verify_top_hash()
                .unwrap(),
            Some(false)
        );
        assert_eq!(
            open_bytes(fixed_fixture(), XvdKeys::default())
                .verify_top_hash()
                .unwrap(),
            None
        );
    }

    fn hex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn xts_batch_matches_scalar_reference_at_boundaries() {
        let key = test_key();
        let cipher = XtsCipher::new(&key);
        // Includes single blocks, partial batches, full batches, whole sectors,
        // and an unaligned slice. The encryption reference retains bytewise
        // polynomial multiplication and independent per-block AES calls.
        for length in [0, 16, 32, 112, 128, 144, 240, 256, 512, 4096] {
            let original: Vec<u8> = (0..length).map(|i| (i * 37 + 19) as u8).collect();
            for tweak in [[0; 16], [0xff; 16], [0x87; 16]] {
                let mut storage = vec![0xa5; length + 2];
                storage[1..length + 1].copy_from_slice(&original);
                encrypt_test_unit(&mut storage[1..length + 1], &key, tweak);
                cipher.decrypt_unit(&mut storage[1..length + 1], tweak);
                assert_eq!(&storage[1..length + 1], original);
                assert_eq!(storage[0], 0xa5);
                assert_eq!(storage[length + 1], 0xa5);
            }
        }
    }

    #[test]
    fn xts_matches_ieee_1619_known_answer_vector() {
        // IEEE 1619-2007 test vector 1: zero keys, tweak, and 32-byte plaintext.
        // Public mathematical test result, also published in OpenSSL's vectors:
        // https://github.com/openssl/openssl/blob/OpenSSL_1_0_2-stable/crypto/evp/evptests.txt
        let cipher = XtsCipher::new(&[0; 32]);
        let mut ciphertext =
            hex("917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e");
        cipher.decrypt_unit(&mut ciphertext, [0; 16]);
        assert_eq!(ciphertext, [0; 32]);
    }
}
