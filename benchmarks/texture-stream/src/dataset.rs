//! Frozen selection of 64 real full-resolution BCn images from external TTPF pools.
//! Pool chunks enter the existing four-worker archive stream engine unchanged.
//! Format geometry and tile-pattern provenance: see THIRD_PARTY_NOTICES.md.
use anyhow::{Context, Result, bail, ensure};
use game_archive_stream::source::read_exact_at;
use game_archive_stream::{Codec, Entry, FileSource, Padding, Segment, Source};
use serde_json::Value;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
};

pub struct Dataset {
    pub textures: Vec<TextureRequest>,
    pub manifest: Value,
}

pub struct TextureRequest {
    pub id: String,
    pub source_file: PathBuf,
    pub entry: Entry,
    pub width: u32,
    pub height: u32,
    pub dxgi: u32,
    pub source_region_offset: u64,
    pub tiled_region_size: usize,
    pub gpu_bytes: usize,
    pub decoded_bytes: u64,
    pub stored_bytes: u64,
    tile: usize,
    element: usize,
}

struct PoolMetadata {
    source: Source,
    table: Vec<u8>,
    descriptors: Vec<u8>,
}

fn integer(value: &Value, name: &str) -> Result<u64> {
    value
        .get(name)
        .and_then(Value::as_u64)
        .with_context(|| format!("manifest integer {name}"))
}
fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("checked metadata"))
}
fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("checked metadata"))
}

impl PoolMetadata {
    fn open(path: &Path) -> Result<Self> {
        let source: Source = Arc::new(FileSource::open(path)?);
        let mut head = [0u8; 24];
        read_exact_at(source.as_ref(), 0, &mut head)?;
        ensure!(&head[..4] == b"RDS5", "not a TTPF pool");
        let count = u32_at(&head, 4) as usize;
        ensure!((3..=1_000_002).contains(&count), "invalid chunk count");
        ensure!(u64_at(&head, 8) >> 56 == 22, "unsupported pool index");
        let mut table = vec![0u8; (count - 1) * 8];
        read_exact_at(source.as_ref(), 24, &mut table)?;
        let last = u64_at(&table, table.len() - 8);
        ensure!(
            (last & 0x3ff_ffff) * 256 == source.len(),
            "pool length changed"
        );
        let at = (24 + table.len() as u64).next_multiple_of(256);
        let mut header = [0u8; 16];
        read_exact_at(source.as_ref(), at, &mut header)?;
        ensure!(
            &header[..4] == b"ETPF" && u32_at(&header, 4) == 634,
            "unsupported descriptors"
        );
        let count = u32_at(&header, 8) as usize;
        ensure!((1..=250_000).contains(&count), "invalid texture count");
        let mut descriptors = vec![0u8; count * 16];
        read_exact_at(source.as_ref(), at + 16, &mut descriptors)?;
        Ok(Self {
            source,
            table,
            descriptors,
        })
    }

    fn validate_texture(&self, number: usize, record: &Value) -> Result<()> {
        let at = number.checked_mul(16).context("texture index overflow")?;
        let raw = self
            .descriptors
            .get(at..at + 16)
            .context("texture disappeared")?;
        let a = u32_at(raw, 0);
        let b = u32_at(raw, 4);
        ensure!(
            u64::from((a & 0x3fff) + 1) == integer(record, "Width")?,
            "width changed"
        );
        ensure!(
            u64::from((a >> 14 & 0x3fff) + 1) == integer(record, "Height")?,
            "height changed"
        );
        ensure!(
            u64::from(b >> 3 & 0x7f) == integer(record, "DxgiFormat")?,
            "format changed"
        );
        ensure!(
            u64::from((a >> 28) + (b & 7)) == integer(record, "Mips")?,
            "mips changed"
        );
        ensure!(
            u64::from(b >> 23) == integer(record, "TilingMode")?,
            "tiling changed"
        );
        ensure!(
            (b >> 21 & 3) == 1 && (b >> 10 & 0x7ff) == 0,
            "not a plain 2D image"
        );
        Ok(())
    }

    fn validate_chunk(&self, chunk: &Value) -> Result<()> {
        let offset = integer(chunk, "FileOffset")?;
        let packed = integer(chunk, "PackedBytes")?;
        let address = integer(chunk, "Address")?;
        let size = integer(chunk, "Size")?;
        let codec = integer(chunk, "Codec")?;
        let found = self.table.windows(16).step_by(8).any(|pair| {
            let a = u64_at(pair, 0);
            let b = u64_at(pair, 8);
            let start = (a & 0x3ff_ffff) * 256;
            let end = (b & 0x3ff_ffff) * 256;
            let virtual_start = (a >> 30 & 0x3f_ffff) * 4096;
            let virtual_end = (b >> 30 & 0x3f_ffff) * 4096;
            start == offset
                && end.checked_sub(start + (a >> 52)) == Some(packed)
                && virtual_start == address
                && virtual_end.checked_sub(virtual_start) == Some(size)
                && (a >> 26 & 15) == codec
        });
        ensure!(found, "frozen chunk metadata changed");
        Ok(())
    }
}

/// Opens only selected pool tables and freezes the manifest before any timed work.
/// The caller-supplied manifest chooses identities, sizes, full top mips and exact
/// chunk ranges in advance; there is no timed payload scan or lower-mip fallback.
pub fn load(source_root: &Path, manifest_path: &Path) -> Result<Dataset> {
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(manifest_path).with_context(|| {
            format!(
                "read private benchmark manifest {}",
                manifest_path.display()
            )
        })?)?;
    let records = manifest["Textures"]
        .as_array()
        .context("texture manifest array")?;
    ensure!(
        records.len() == 64,
        "benchmark requires exactly 64 textures"
    );
    let mut pools = HashMap::<String, PoolMetadata>::new();
    let mut textures = Vec::with_capacity(records.len());
    for record in records {
        let relative = record["Pool"].as_str().context("pool path")?;
        ensure!(
            !Path::new(relative).is_absolute() && !relative.split('/').any(|p| p == ".."),
            "invalid pool path"
        );
        if !pools.contains_key(relative) {
            pools.insert(
                relative.into(),
                PoolMetadata::open(&source_root.join(relative))?,
            );
        }
        let pool = &pools[relative];
        let number = integer(record, "Index")? as usize;
        pool.validate_texture(number, record)?;
        let width = u32::try_from(integer(record, "Width")?)?;
        let height = u32::try_from(integer(record, "Height")?)?;
        let dxgi = u32::try_from(integer(record, "DxgiFormat")?)?;
        let element = match dxgi {
            71 | 72 | 80 | 81 => 8,
            74 | 75 | 77 | 78 | 83 | 84 | 95 | 96 | 98 | 99 => 16,
            _ => bail!("not BCn"),
        };
        let tile = if integer(record, "TilingMode")? >> 1 & 15 == 0 {
            65536
        } else {
            4096
        };
        let chunks = record["Chunks"].as_array().context("chunk ranges")?;
        ensure!(!chunks.is_empty(), "empty texture chunks");
        let mut segments = Vec::with_capacity(chunks.len());
        let first_address = integer(&chunks[0], "Address")?;
        let mut end = first_address;
        for chunk in chunks {
            pool.validate_chunk(chunk)?;
            ensure!(integer(chunk, "Address")? == end, "chunk gap");
            let decoded_size = integer(chunk, "Size")?;
            end = end
                .checked_add(decoded_size)
                .context("chunk address overflow")?;
            let codec = match integer(chunk, "Codec")? {
                0 => Codec::Stored,
                8 => Codec::Zlib,
                _ => bail!("BCPack excluded from baseline"),
            };
            segments.push(Segment {
                offset: integer(chunk, "FileOffset")?,
                stored_size: integer(chunk, "PackedBytes")?,
                decoded_size,
                codec,
                padding: Padding::Exact,
            });
        }
        let id = format!("{relative}@{number:06}");
        let source_region_offset = integer(record, "TopMipVirtualAddress")?
            .checked_sub(first_address)
            .context("mip before chunk")?;
        let tiled_region_size = usize::try_from(integer(record, "TopMipStoredRegionBytes")?)?;
        let gpu_bytes = usize::try_from(integer(record, "OutputBytes")?)?;
        ensure!(
            gpu_bytes == width.div_ceil(4) as usize * height.div_ceil(4) as usize * element,
            "invalid BCn payload size"
        );
        let decoded_bytes: u64 = segments.iter().map(|s| s.decoded_size).sum();
        let stored_bytes: u64 = segments.iter().map(|s| s.stored_size).sum();
        ensure!(
            source_region_offset + tiled_region_size as u64 <= decoded_bytes,
            "mip past chunks"
        );
        textures.push(TextureRequest {
            id: id.clone(),
            source_file: source_root.join(relative),
            entry: Entry {
                name: id,
                source: Arc::clone(&pool.source),
                segments,
            },
            width,
            height,
            dxgi,
            source_region_offset,
            tiled_region_size,
            gpu_bytes,
            decoded_bytes,
            stored_bytes,
            tile,
            element,
        });
    }
    Ok(Dataset { textures, manifest })
}

// Public GFX10 RB+ swizzle patterns, following the reference implementation.
const BC8_4K: [i8; 12] = [0, 0, 0, 1, -1, -2, 2, 3, -3, 4, -4, 5];
const BC16_4K: [i8; 12] = [0, 0, 0, 0, -1, -2, 1, 2, -3, 3, -4, 4];
const BC8_64K: [i8; 16] = [0, 0, 0, 1, -1, 2, 3, -2, -3, 4, -4, 5, -5, 6, -6, 7];
const BC16_64K: [i8; 16] = [0, 0, 0, 0, 1, -1, 2, -2, -3, 3, -4, 4, -5, 5, -6, 6];

#[derive(Clone, Copy)]
pub(crate) struct BlockLayout {
    tile: usize,
    element: usize,
    width: u32,
}

impl BlockLayout {
    pub(crate) fn for_texture(request: &TextureRequest) -> Self {
        Self {
            tile: request.tile,
            element: request.element,
            width: request.width,
        }
    }

    pub(crate) fn block_bytes(self) -> usize {
        self.element
    }

    /// Byte address of a BC block within the selected mip's tiled region.
    pub(crate) fn offset(self, x: usize, y: usize) -> usize {
        let pattern: &[i8] = match (self.tile, self.element) {
            (4096, 8) => &BC8_4K,
            (4096, 16) => &BC16_4K,
            (65536, 8) => &BC8_64K,
            (65536, 16) => &BC16_64K,
            _ => unreachable!("validated BC block layout"),
        };
        let log = self.element.trailing_zeros() as usize;
        let half = if self.tile == 4096 { 6 } else { 8 };
        let across = 1usize << (half - log / 2);
        let down = 1usize << (half - log.div_ceil(2));
        let tiles_across = (self.width.div_ceil(4) as usize).div_ceil(across);
        let tile = (y / down) * tiles_across + x / across;
        let within = pattern.iter().enumerate().fold(0, |acc, (bit, &source)| {
            let coordinate = if source > 0 { x } else { y };
            if source == 0 {
                acc
            } else {
                acc | (((coordinate >> (source.unsigned_abs() as usize - 1)) & 1) << bit)
            }
        });
        (tile * self.tile) | within
    }
}

/// Converts the full top mip from console tiles to ordinary GPU-ready BCn rows.
/// It does not decode BCn to RGBA or allocate smaller levels.
pub fn detile(request: &TextureRequest, tiled: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        tiled.len() == request.tiled_region_size,
        "wrong tiled mip length"
    );
    let pattern: &[i8] = match (request.tile, request.element) {
        (4096, 8) => &BC8_4K,
        (4096, 16) => &BC16_4K,
        (65536, 8) => &BC8_64K,
        (65536, 16) => &BC16_64K,
        _ => bail!("unsupported tile pattern"),
    };
    let log = request.element.trailing_zeros() as usize;
    let half = if request.tile == 4096 { 6 } else { 8 };
    let tile_across = 1usize << (half - log / 2);
    let tile_down = 1usize << (half - log.div_ceil(2));
    let across = request.width.div_ceil(4) as usize;
    let down = request.height.div_ceil(4) as usize;
    let tiles_across = across.div_ceil(tile_across);
    ensure!(
        tiles_across * down.div_ceil(tile_down) * request.tile == tiled.len(),
        "top mip tiling size mismatch"
    );
    let part = |coordinate: usize, x: bool| -> usize {
        pattern.iter().enumerate().fold(0, |acc, (bit, &source)| {
            if (x && source > 0) || (!x && source < 0) {
                acc | (((coordinate >> (source.unsigned_abs() as usize - 1)) & 1) << bit)
            } else {
                acc
            }
        })
    };
    let x_parts: Vec<_> = (0..across).map(|x| part(x, true)).collect();
    let mut out = vec![0u8; request.gpu_bytes];
    for y in 0..down {
        let row = (y / tile_down) * tiles_across;
        let y_part = part(y, false);
        for (x, x_part) in x_parts.iter().enumerate() {
            let at = ((row + x / tile_across) * request.tile) | x_part | y_part;
            let dest = (y * across + x) * request.element;
            out[dest..dest + request.element].copy_from_slice(
                tiled
                    .get(at..at + request.element)
                    .context("tile address outside mip")?,
            );
        }
    }
    Ok(out)
}
