//! Worker-side console detiling and BCn decoding before flat texels are published.
//! Scratch retains only one tiled mip (at most 8 MiB here) and four pixel rows.
use crate::dataset::{BlockLayout, TextureRequest};
use game_archive_stream::processor::{OutputProcessor, ProcessorScratch};
use std::io::{self, Write};

pub fn flat_format(request: &TextureRequest) -> u32 {
    match request.dxgi {
        80 => 61,
        83 => 49,
        98 => 28,
        99 => 29,
        _ => unreachable!("frozen BC4/5/7 formats"),
    }
}

pub fn flat_size(request: &TextureRequest) -> usize {
    request.width as usize * request.height as usize * channels(request.dxgi)
}

pub fn processor(request: &TextureRequest) -> Box<dyn OutputProcessor> {
    Box::new(Pixels {
        width: request.width as usize,
        height: request.height as usize,
        dxgi: request.dxgi,
        layout: BlockLayout::for_texture(request),
        source_offset: request.source_region_offset,
        tiled_size: request.tiled_region_size,
        next_offset: 0,
        copied: 0,
    })
}

/// Output geometry for callers allocating the destination/GPU image.
pub fn flat_dimensions(
    request: &TextureRequest,
    options: game_archive_stream::TextureOptions,
) -> io::Result<game_archive_stream::TextureSize> {
    options.output_dimensions(game_archive_stream::TextureSize::new(
        request.width,
        request.height,
    ))
}
pub fn flat_size_with_options(
    request: &TextureRequest,
    options: game_archive_stream::TextureOptions,
) -> io::Result<usize> {
    let dimensions = flat_dimensions(request, options)?;
    (dimensions.width as usize)
        .checked_mul(dimensions.height as usize)
        .and_then(|n| n.checked_mul(channels(request.dxgi)))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "texture output size overflow"))
}
pub fn processor_with_options(
    request: &TextureRequest,
    options: game_archive_stream::TextureOptions,
) -> io::Result<Box<dyn OutputProcessor>> {
    options.wrap_processor(
        processor(request),
        game_archive_stream::TextureSize::new(request.width, request.height),
        channels(request.dxgi),
    )
}

fn channels(dxgi: u32) -> usize {
    match dxgi {
        80 => 1,
        83 => 2,
        98 | 99 => 4,
        _ => unreachable!("frozen formats"),
    }
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

struct Pixels {
    width: usize,
    height: usize,
    dxgi: u32,
    layout: BlockLayout,
    source_offset: u64,
    tiled_size: usize,
    next_offset: u64,
    copied: usize,
}

impl OutputProcessor for Pixels {
    fn output_size(&self) -> u64 {
        (self.width * self.height * channels(self.dxgi)) as u64
    }

    fn begin(&mut self, scratch: &mut ProcessorScratch) -> io::Result<()> {
        self.next_offset = 0;
        self.copied = 0;
        scratch.storage.resize(self.tiled_size, 0);
        scratch.row.resize(self.width * channels(self.dxgi) * 4, 0);
        Ok(())
    }

    fn push(
        &mut self,
        offset: u64,
        input: &[u8],
        scratch: &mut ProcessorScratch,
        _out: &mut dyn Write,
    ) -> io::Result<()> {
        if offset != self.next_offset {
            return Err(invalid("nonsequential texture input"));
        }
        let input_end = offset
            .checked_add(input.len() as u64)
            .ok_or_else(|| invalid("texture input overflow"))?;
        let region_end = self
            .source_offset
            .checked_add(self.tiled_size as u64)
            .ok_or_else(|| invalid("texture region overflow"))?;
        let start = offset.max(self.source_offset);
        let end = input_end.min(region_end);
        if start < end {
            let length = (end - start) as usize;
            let target = (start - self.source_offset) as usize;
            let source = (start - offset) as usize;
            scratch
                .storage
                .get_mut(target..target + length)
                .ok_or_else(|| invalid("texture scratch outside region"))?
                .copy_from_slice(&input[source..source + length]);
            self.copied += length;
        }
        self.next_offset = input_end;
        Ok(())
    }

    fn finish(&mut self, scratch: &mut ProcessorScratch, out: &mut dyn Write) -> io::Result<()> {
        if self.copied != self.tiled_size || scratch.storage.len() != self.tiled_size {
            return Err(invalid("incomplete tiled texture"));
        }
        let components = channels(self.dxgi);
        let pitch = self.width * components;
        let mut decoded = [0u8; 64];
        for by in 0..self.height.div_ceil(4) {
            let rows = (self.height - by * 4).min(4);
            for bx in 0..self.width.div_ceil(4) {
                let address = self.layout.offset(bx, by);
                let block = scratch
                    .storage
                    .get(address..address + self.layout.block_bytes())
                    .ok_or_else(|| invalid("BC block outside tiled mip"))?;
                decode_block(self.dxgi, block, &mut decoded);
                let columns = (self.width - bx * 4).min(4);
                for y in 0..rows {
                    let source = y * 4 * components;
                    let target = y * pitch + bx * 4 * components;
                    scratch.row[target..target + columns * components]
                        .copy_from_slice(&decoded[source..source + columns * components]);
                }
            }
            out.write_all(&scratch.row[..rows * pitch])?;
        }
        Ok(())
    }
}

fn bc4(block: &[u8], pixels: &mut [u8; 16]) {
    let mut palette = [0u16; 8];
    palette[0] = u16::from(block[0]);
    palette[1] = u16::from(block[1]);
    if palette[0] > palette[1] {
        for i in 1..=6 {
            palette[i + 1] = ((7 - i) as u16 * palette[0] + i as u16 * palette[1]) / 7;
        }
    } else {
        for i in 1..=4 {
            palette[i + 1] = ((5 - i) as u16 * palette[0] + i as u16 * palette[1]) / 5;
        }
        palette[7] = 255;
    }
    let mut indices = u64::from_le_bytes(block[..8].try_into().expect("BC4 block")) >> 16;
    for pixel in pixels {
        *pixel = palette[(indices & 7) as usize] as u8;
        indices >>= 3;
    }
}

fn decode_block(dxgi: u32, block: &[u8], decoded: &mut [u8; 64]) {
    match dxgi {
        80 => {
            let mut red = [0u8; 16];
            bc4(block, &mut red);
            decoded[..16].copy_from_slice(&red);
        }
        83 => {
            let (mut red, mut green) = ([0u8; 16], [0u8; 16]);
            bc4(block, &mut red);
            bc4(&block[8..], &mut green);
            for i in 0..16 {
                decoded[i * 2..i * 2 + 2].copy_from_slice(&[red[i], green[i]]);
            }
        }
        98 | 99 => {
            let mut packed = [0u32; 16];
            texture2ddecoder::decode_bc7_block(block, &mut packed);
            // The decoder's color(r,g,b,a) is u32::from_le_bytes([b,g,r,a]).
            for (pixel, packed) in decoded.as_chunks_mut::<4>().0.iter_mut().zip(packed) {
                let [blue, green, red, alpha] = packed.to_le_bytes();
                pixel.copy_from_slice(&[red, green, blue, alpha]);
            }
        }
        _ => unreachable!("frozen BC4/5/7 formats"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bc4_interpolation_and_sixteen_pixel_order() {
        let mut block = [0u8; 8];
        block[0] = 255;
        let mut bits = 0u64;
        for i in 0..16 {
            bits |= ((i % 8) as u64) << (3 * i);
        }
        block[2..].copy_from_slice(&bits.to_le_bytes()[..6]);
        let mut out = [0u8; 16];
        bc4(&block, &mut out);
        assert_eq!(
            out,
            [
                255, 0, 218, 182, 145, 109, 72, 36, 255, 0, 218, 182, 145, 109, 72, 36
            ]
        );
        block[0] = 0;
        block[1] = 255;
        bc4(&block, &mut out);
        assert_eq!(&out[..8], &[0, 255, 51, 102, 153, 204, 0, 255]);
    }

    #[test]
    fn bc5_preserves_red_then_green_channels() {
        let mut block = [0u8; 16];
        block[0] = 201;
        block[8] = 53;
        let mut out = [0u8; 64];
        decode_block(83, &block, &mut out);
        assert!(out[..32].as_chunks::<2>().0.iter().all(|p| *p == [201, 53]));
    }

    #[test]
    fn bc7_mode_six_is_rgba_including_alpha() {
        // Mode 6, equal endpoints (R=200,G=40,B=100,A=240), zero indices.
        let mut block = [0u8; 16];
        let mut at = 0;
        let mut put = |value: u32, count: usize| {
            for bit in 0..count {
                block[(at + bit) / 8] |= (((value >> bit) & 1) as u8) << ((at + bit) % 8);
            }
            at += count;
        };
        put(1 << 6, 7);
        for value in [100, 100, 20, 20, 50, 50, 120, 120] {
            put(value, 7);
        }
        put(0, 2);
        let mut out = [0u8; 64];
        decode_block(98, &block, &mut out);
        assert!(
            out.as_chunks::<4>()
                .0
                .iter()
                .all(|p| *p == [200, 40, 100, 240])
        );
    }
}
