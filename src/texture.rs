// SPDX-License-Identifier: MIT
//! Configurable, worker-side half-resolution filtering of flat texture output.
use crate::processor::{OutputProcessor, ProcessorScratch};
use std::io::{self, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextureSize {
    pub width: u32,
    pub height: u32,
}
impl TextureSize {
    pub const fn new(width: u32, height: u32) -> Self {
        Self { width, height }
    }
}
pub const fn size(width: u32, height: u32) -> TextureSize {
    TextureSize::new(width, height)
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum TextureThreshold {
    Dimensions(TextureSize),
    Pixels(i32),
    Megapixels(f64),
}
impl From<TextureSize> for TextureThreshold {
    fn from(v: TextureSize) -> Self {
        Self::Dimensions(v)
    }
}
impl From<i32> for TextureThreshold {
    fn from(v: i32) -> Self {
        Self::Pixels(v)
    }
}
impl From<f32> for TextureThreshold {
    fn from(v: f32) -> Self {
        Self::Megapixels(f64::from(v))
    }
}
impl From<f64> for TextureThreshold {
    fn from(v: f64) -> Self {
        Self::Megapixels(v)
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct TextureOptions {
    threshold: Option<TextureThreshold>,
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
impl TextureOptions {
    /// Integer thresholds are total pixels; floats are decimal megapixels.
    /// A dimensions threshold is exceeded when either dimension exceeds it.
    pub fn new(threshold: impl Into<TextureThreshold>) -> io::Result<Self> {
        let threshold = threshold.into();
        let valid = match threshold {
            TextureThreshold::Dimensions(v) => v.width > 0 && v.height > 0,
            TextureThreshold::Pixels(v) => v > 0,
            TextureThreshold::Megapixels(v) => {
                v.is_finite() && v > 0.0 && (v * 1_000_000.0) < u64::MAX as f64
            }
        };
        if !valid {
            return Err(invalid("texture threshold must be finite and positive"));
        }
        Ok(Self {
            threshold: Some(threshold),
        })
    }
    pub fn threshold(&self) -> Option<TextureThreshold> {
        self.threshold
    }
    pub fn output_dimensions(&self, input: TextureSize) -> io::Result<TextureSize> {
        if input.width == 0 || input.height == 0 {
            return Err(invalid("texture dimensions must be nonzero"));
        }
        let pixels = u64::from(input.width) * u64::from(input.height);
        let reduce = match self.threshold {
            None => false,
            Some(TextureThreshold::Dimensions(v)) => {
                input.width > v.width || input.height > v.height
            }
            Some(TextureThreshold::Pixels(v)) => pixels > v as u64,
            Some(TextureThreshold::Megapixels(v)) => pixels as f64 > v * 1_000_000.0,
        };
        Ok(if reduce {
            size((input.width / 2).max(1), (input.height / 2).max(1))
        } else {
            input
        })
    }
    /// Wrap a flat R8/RG8/RGBA8 processor before passing it to stream_processed.
    /// Input and output geometry are distinct; allocate GPU images using the
    /// dimensions returned by output_dimensions(), never the source dimensions.
    pub fn wrap_processor(
        &self,
        inner: Box<dyn OutputProcessor>,
        input: TextureSize,
        channels: usize,
    ) -> io::Result<Box<dyn OutputProcessor>> {
        if ![1, 2, 4].contains(&channels) {
            return Err(invalid("expected R8, RG8 or RGBA8 texels"));
        }
        let output = self.output_dimensions(input)?;
        let bytes = u64::from(input.width)
            .checked_mul(u64::from(input.height))
            .and_then(|n| n.checked_mul(channels as u64))
            .ok_or_else(|| invalid("texture byte size overflow"))?;
        if bytes != inner.output_size() {
            return Err(invalid(
                "processor length does not match flat texture geometry",
            ));
        }
        if input == output {
            return Ok(inner);
        }
        let pitch = (input.width as usize)
            .checked_mul(channels)
            .ok_or_else(|| invalid("texture pitch overflow"))?;
        let output_pitch = (output.width as usize)
            .checked_mul(channels)
            .ok_or_else(|| invalid("texture pitch overflow"))?;
        let workspace = pitch
            .checked_mul(2)
            .and_then(|n| n.checked_add(output_pitch))
            .ok_or_else(|| invalid("texture scratch overflow"))?;
        Ok(Box::new(HalfPixels {
            inner,
            state: FilterState {
                output,
                channels,
                pitch,
                output_pitch,
                workspace,
                expected: bytes,
                received: 0,
                filled: 0,
                rows: 0,
                reducer: select_reducer(),
            },
            active: false,
        }))
    }
}
type RowReducer = unsafe fn(&[u8], &[u8], &mut [u8], usize);
fn select_reducer() -> RowReducer {
    let cpu = &crate::acceleration::acceleration().enabled;
    #[cfg(all(feature = "avx512", target_arch = "x86_64"))]
    if cpu.avx512 {
        return simd::avx512;
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if cpu.avx2_bmi2 {
        return simd::avx2;
    }
    let _ = cpu;
    scalar
}
fn scalar(top: &[u8], bottom: &[u8], out: &mut [u8], channels: usize) {
    for (i, value) in out.iter_mut().enumerate() {
        let x = i / channels;
        let c = i % channels;
        let first = x * 2 * channels + c;
        let second = (first + channels).min(top.len() - channels + c);
        let sum = u16::from(top[first])
            + u16::from(top[second])
            + u16::from(bottom[first])
            + u16::from(bottom[second]);
        *value = ((sum + 2) / 4) as u8;
    }
}
struct FilterState {
    output: TextureSize,
    channels: usize,
    pitch: usize,
    output_pitch: usize,
    workspace: usize,
    expected: u64,
    received: u64,
    filled: usize,
    rows: u32,
    reducer: RowReducer,
}
struct HalfWriter<'a> {
    state: &'a mut FilterState,
    scratch: &'a mut [u8],
    output: &'a mut dyn Write,
}
impl Write for HalfWriter<'_> {
    fn write(&mut self, mut bytes: &[u8]) -> io::Result<usize> {
        let count = bytes.len();
        if (count as u64) > self.state.expected - self.state.received {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "texture processor emitted excess bytes",
            ));
        }
        while !bytes.is_empty() {
            let n = bytes.len().min(self.state.pitch * 2 - self.state.filled);
            self.scratch[self.state.filled..self.state.filled + n].copy_from_slice(&bytes[..n]);
            self.state.filled += n;
            self.state.received += n as u64;
            bytes = &bytes[n..];
            if self.state.filled == self.state.pitch * 2
                || self.state.received == self.state.expected
            {
                if self.state.rows < self.state.output.height {
                    let (source, destination) = self.scratch.split_at_mut(self.state.pitch * 2);
                    let top = &source[..self.state.pitch];
                    let bottom = if self.state.filled >= self.state.pitch * 2 {
                        &source[self.state.pitch..]
                    } else {
                        top
                    };
                    let row = &mut destination[..self.state.output_pitch];
                    // SAFETY: construction selects only OS-supported instructions;
                    // rows are complete, and output length matches checked geometry.
                    unsafe { (self.state.reducer)(top, bottom, row, self.state.channels) };
                    self.output.write_all(row)?;
                    self.state.rows += 1;
                }
                self.state.filled = 0;
            }
        }
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
struct HalfPixels {
    inner: Box<dyn OutputProcessor>,
    state: FilterState,
    active: bool,
}
impl HalfPixels {
    fn filter(
        &mut self,
        scratch: &mut ProcessorScratch,
        output: &mut dyn Write,
        call: impl FnOnce(
            &mut dyn OutputProcessor,
            &mut ProcessorScratch,
            &mut dyn Write,
        ) -> io::Result<()>,
    ) -> io::Result<()> {
        if !self.active {
            return Err(invalid("texture processor has not begun"));
        }
        let mut storage = std::mem::take(&mut scratch.reduction);
        let result = if storage.len() < self.state.workspace {
            Err(invalid("texture filter scratch is too small"))
        } else {
            let mut writer = HalfWriter {
                state: &mut self.state,
                scratch: &mut storage,
                output,
            };
            call(self.inner.as_mut(), scratch, &mut writer)
        };
        scratch.reduction = storage;
        result
    }
}
impl OutputProcessor for HalfPixels {
    fn output_size(&self) -> u64 {
        u64::from(self.state.output.width)
            * u64::from(self.state.output.height)
            * self.state.channels as u64
    }
    fn begin(&mut self, scratch: &mut ProcessorScratch) -> io::Result<()> {
        self.active = false;
        self.state.received = 0;
        self.state.filled = 0;
        self.state.rows = 0;
        scratch.reduction.resize(self.state.workspace, 0);
        self.inner.begin(scratch)?;
        self.active = true;
        Ok(())
    }
    fn push(
        &mut self,
        offset: u64,
        input: &[u8],
        scratch: &mut ProcessorScratch,
        output: &mut dyn Write,
    ) -> io::Result<()> {
        self.filter(scratch, output, |inner, scratch, out| {
            inner.push(offset, input, scratch, out)
        })
    }
    fn finish(&mut self, scratch: &mut ProcessorScratch, output: &mut dyn Write) -> io::Result<()> {
        self.filter(scratch, output, |inner, scratch, out| {
            inner.finish(scratch, out)
        })?;
        self.active = false;
        if self.state.received != self.state.expected || self.state.rows != self.state.output.height
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incomplete flat texture",
            ));
        }
        Ok(())
    }
}
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod simd {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;
    fn shuffle(channels: usize) -> [u8; 16] {
        match channels {
            2 => [0, 2, 1, 3, 4, 6, 5, 7, 8, 10, 9, 11, 12, 14, 13, 15],
            4 => [0, 4, 1, 5, 2, 6, 3, 7, 8, 12, 9, 13, 10, 14, 11, 15],
            _ => [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        }
    }
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn avx2(top: &[u8], bottom: &[u8], out: &mut [u8], channels: usize) {
        let mut offset = 0;
        unsafe {
            let bytes = shuffle(channels);
            let shuf = _mm256_broadcastsi128_si256(_mm_loadu_si128(bytes.as_ptr().cast()));
            let ones = _mm256_set1_epi8(1);
            let round = _mm256_set1_epi16(2);
            while offset + 16 <= out.len() && top.len() >= offset * 2 + 32 {
                let a = _mm256_shuffle_epi8(
                    _mm256_loadu_si256(top.as_ptr().add(offset * 2).cast()),
                    shuf,
                );
                let b = _mm256_shuffle_epi8(
                    _mm256_loadu_si256(bottom.as_ptr().add(offset * 2).cast()),
                    shuf,
                );
                let sum =
                    _mm256_add_epi16(_mm256_maddubs_epi16(a, ones), _mm256_maddubs_epi16(b, ones));
                let mean = _mm256_srli_epi16::<2>(_mm256_add_epi16(sum, round));
                let packed = _mm_packus_epi16(
                    _mm256_castsi256_si128(mean),
                    _mm256_extracti128_si256::<1>(mean),
                );
                _mm_storeu_si128(out.as_mut_ptr().add(offset).cast(), packed);
                offset += 16;
            }
        }
        super::scalar(
            &top[offset * 2..],
            &bottom[offset * 2..],
            &mut out[offset..],
            channels,
        );
    }
    #[cfg(all(feature = "avx512", target_arch = "x86_64"))]
    #[target_feature(enable = "avx512f,avx512bw,avx2")]
    pub(super) unsafe fn avx512(top: &[u8], bottom: &[u8], out: &mut [u8], channels: usize) {
        let mut offset = 0;
        unsafe {
            let small = shuffle(channels);
            let mut bytes = [0u8; 64];
            for block in bytes.chunks_mut(16) {
                block.copy_from_slice(&small);
            }
            let shuf = _mm512_loadu_si512(bytes.as_ptr().cast());
            let ones = _mm512_set1_epi8(1);
            let round = _mm512_set1_epi16(2);
            while offset + 32 <= out.len() && top.len() >= offset * 2 + 64 {
                let a = _mm512_shuffle_epi8(
                    _mm512_loadu_si512(top.as_ptr().add(offset * 2).cast()),
                    shuf,
                );
                let b = _mm512_shuffle_epi8(
                    _mm512_loadu_si512(bottom.as_ptr().add(offset * 2).cast()),
                    shuf,
                );
                let sum =
                    _mm512_add_epi16(_mm512_maddubs_epi16(a, ones), _mm512_maddubs_epi16(b, ones));
                let mean = _mm512_srli_epi16::<2>(_mm512_add_epi16(sum, round));
                let packed = _mm512_cvtusepi16_epi8(mean);
                _mm256_storeu_si256(out.as_mut_ptr().add(offset).cast(), packed);
                offset += 32;
            }
            avx2(
                &top[offset * 2..],
                &bottom[offset * 2..],
                &mut out[offset..],
                channels,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Entry, Pool, ReadAt};
    use std::sync::Arc;
    struct Flat(u64);
    impl OutputProcessor for Flat {
        fn output_size(&self) -> u64 {
            self.0
        }
        fn begin(&mut self, _: &mut ProcessorScratch) -> io::Result<()> {
            Ok(())
        }
        fn push(
            &mut self,
            _: u64,
            input: &[u8],
            _: &mut ProcessorScratch,
            out: &mut dyn Write,
        ) -> io::Result<()> {
            out.write_all(input)
        }
        fn finish(&mut self, _: &mut ProcessorScratch, _: &mut dyn Write) -> io::Result<()> {
            Ok(())
        }
    }
    struct Bytes(Vec<u8>);
    impl ReadAt for Bytes {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
            let at = (offset as usize).min(self.0.len());
            let n = out.len().min(self.0.len() - at).min(137);
            out[..n].copy_from_slice(&self.0[at..at + n]);
            Ok(n)
        }
    }
    #[test]
    fn threshold_types_and_exact_boundaries() {
        let dimensions = TextureOptions::new(size(512, 768)).unwrap();
        assert_eq!(
            dimensions.output_dimensions(size(512, 768)).unwrap(),
            size(512, 768)
        );
        assert_eq!(
            dimensions.output_dimensions(size(513, 769)).unwrap(),
            size(256, 384)
        );
        // Same area, different shape: dimensions constrain each axis.
        assert_eq!(
            dimensions.output_dimensions(size(768, 512)).unwrap(),
            size(384, 256)
        );
        let pixels = TextureOptions::new(512 * 768).unwrap();
        assert_eq!(
            pixels.output_dimensions(size(768, 512)).unwrap(),
            size(768, 512)
        );
        assert_eq!(
            pixels.output_dimensions(size(1024, 768)).unwrap(),
            size(512, 384)
        );
        let megapixels = TextureOptions::new(0.25).unwrap();
        assert_eq!(
            megapixels.output_dimensions(size(500, 500)).unwrap(),
            size(500, 500)
        );
        assert_eq!(
            megapixels.output_dimensions(size(501, 500)).unwrap(),
            size(250, 250)
        );
        assert_eq!(TextureOptions::new(0.25f32).unwrap(), megapixels);
        assert_eq!(
            TextureOptions::new(1)
                .unwrap()
                .output_dimensions(size(4000, 4000))
                .unwrap(),
            size(2000, 2000)
        );
        assert!(TextureOptions::new(0).is_err());
        assert!(TextureOptions::new(-1).is_err());
        assert!(TextureOptions::new(f64::NAN).is_err());
        assert!(TextureOptions::new(f64::INFINITY).is_err());
        assert!(TextureOptions::new(size(0, 768)).is_err());
    }
    #[test]
    fn queued_half_output_and_simd_match_reference() {
        let options = TextureOptions::new(1).unwrap();
        for input in [size(257, 5), size(1, 5), size(7, 1)] {
            for channels in [1, 2, 4] {
                let source: Vec<_> = (0..input.width as usize * input.height as usize * channels)
                    .map(|i| (i * 37 + i / 113) as u8)
                    .collect();
                let output = options.output_dimensions(input).unwrap();
                let mut expected = Vec::new();
                for y in 0..output.height as usize {
                    for x in 0..output.width as usize {
                        for c in 0..channels {
                            let mut sum = 0u16;
                            for sy in [y * 2, (y * 2 + 1).min(input.height as usize - 1)] {
                                for sx in [x * 2, (x * 2 + 1).min(input.width as usize - 1)] {
                                    sum += u16::from(
                                        source[(sy * input.width as usize + sx) * channels + c],
                                    );
                                }
                            }
                            expected.push(((sum + 2) / 4) as u8);
                        }
                    }
                }
                let processor = options
                    .wrap_processor(Box::new(Flat(source.len() as u64)), input, channels)
                    .unwrap();
                assert_eq!(processor.output_size(), expected.len() as u64);
                let entry = Entry::stored(
                    "texture",
                    Arc::new(Bytes(source.clone())),
                    0,
                    source.len() as u64,
                );
                let mut stream = Pool::global()
                    .unwrap()
                    .stream_processed(&entry, processor)
                    .unwrap();
                let mut actual = Vec::new();
                while let Some(chunk) = stream.next_chunk().unwrap() {
                    assert_eq!(chunk.offset(), actual.len() as u64);
                    actual.extend_from_slice(chunk.as_bytes());
                    assert!(actual.len() <= expected.len());
                }
                assert_eq!(actual, expected);
                // Compare both available kernels independently, including odd tails.
                #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                if input.height > 1 {
                    let pitch = input.width as usize * channels;
                    let rowlen = output.width as usize * channels;
                    let mut row = vec![0; rowlen];
                    let cpu = &crate::acceleration::acceleration().enabled;
                    if cpu.avx2_bmi2 {
                        unsafe {
                            super::simd::avx2(
                                &source[..pitch],
                                &source[pitch..pitch * 2],
                                &mut row,
                                channels,
                            )
                        };
                        assert_eq!(row, expected[..rowlen]);
                    }
                    #[cfg(all(feature = "avx512", target_arch = "x86_64"))]
                    if cpu.avx512 {
                        unsafe {
                            super::simd::avx512(
                                &source[..pitch],
                                &source[pitch..pitch * 2],
                                &mut row,
                                channels,
                            )
                        };
                        assert_eq!(row, expected[..rowlen]);
                    }
                }
            }
        }
    }
}
