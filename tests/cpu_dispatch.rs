// SPDX-License-Identifier: MIT
use game_archive_stream::acceleration::{
    AccelerationOptions, SimdPolicy, acceleration, initialize_acceleration,
};
use std::io::{Read, Write};

#[test]
fn startup_dispatch_and_fallbacks() {
    if let Ok(mode) = std::env::var("ARCSTREAM_CPU_TEST_MODE") {
        let options = match mode.as_str() {
            "portable" => AccelerationOptions::portable(),
            "avx2" => AccelerationOptions {
                simd: SimdPolicy::UpTo256,
                ..Default::default()
            },
            _ => AccelerationOptions::default(),
        };
        let info = initialize_acceleration(options).unwrap();
        assert!(std::ptr::eq(info, acceleration()));
        assert!(std::ptr::eq(
            info,
            initialize_acceleration(options).unwrap()
        ));
        assert_eq!(info.options, options);
        if mode != "auto" {
            assert!(!info.enabled.avx512 && !info.enabled.vpclmulqdq);
        }
        if mode == "portable" {
            assert!(!info.enabled.avx2_bmi2 && !info.enabled.pclmulqdq);
        }
        #[cfg(all(feature = "avx512", target_arch = "x86_64"))]
        if mode == "auto" && info.detected.avx512 && info.detected.avx2_bmi2 {
            assert!(info.enabled.avx512);
        }
        let conflicting = AccelerationOptions {
            hardware_crc: !options.hardware_crc,
            ..options
        };
        assert_eq!(
            initialize_acceleration(conflicting).unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        let data: Vec<u8> = (0..17003).map(|i| (i * 37 + i / 113) as u8).collect();
        // Independent scalar checksums exercise wide blocks, tails, and offsets.
        for length in [0, 1, 31, 32, 63, 64, 65, 255, 256, 257, 5551, 5552, 17001] {
            let bytes = &data[1..length + 1];
            let (mut a, mut b) = (1u32, 0u32);
            let mut crc = !0u32;
            for &v in bytes {
                a = (a + u32::from(v)) % 65521;
                b = (b + a) % 65521;
                crc ^= u32::from(v);
                for _ in 0..8 {
                    crc = (crc >> 1) ^ (0xedb88320u32.wrapping_mul(crc & 1));
                }
            }
            assert_eq!(zlib_rs::adler32::adler32(1, bytes), (b << 16) | a);
            assert_eq!(zlib_rs::crc32::crc32(0, bytes), !crc);
        }
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&data).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut decoder = flate2::read::ZlibDecoder::new(compressed.as_slice());
        let mut decoded = Vec::new();
        decoder.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, data);
        eprintln!(
            "{mode}: avx2={}, avx512={}, vnni={}, vpclmul={}",
            info.enabled.avx2_bmi2,
            info.enabled.avx512,
            info.enabled.avx512_vnni,
            info.enabled.vpclmulqdq
        );
        return;
    }
    // Each policy needs a fresh process because configuration is immutable.
    for mode in ["auto", "avx2", "portable"] {
        assert!(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "startup_dispatch_and_fallbacks", "--nocapture"])
                .env("ARCSTREAM_CPU_TEST_MODE", mode)
                .status()
                .unwrap()
                .success()
        );
    }
}
