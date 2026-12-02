// Local modifications: see LOCAL_CHANGES.md in this crate.
//! Local extension: immutable startup policy and OS-aware CPU detection.
//! Original extension under MIT; upstream code retains its zlib license.
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SimdPolicy {
    #[default]
    Auto,
    UpTo256,
    Scalar,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccelerationOptions {
    pub simd: SimdPolicy,
    pub hardware_crc: bool,
}
impl Default for AccelerationOptions {
    fn default() -> Self {
        Self {
            simd: SimdPolicy::Auto,
            hardware_crc: true,
        }
    }
}
impl AccelerationOptions {
    /// Portable decompression/checksums. Does not configure AES or SHA crates.
    pub const fn portable() -> Self {
        Self {
            simd: SimdPolicy::Scalar,
            hardware_crc: false,
        }
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuCapabilities {
    pub avx2_bmi2: bool,
    pub avx512: bool,
    pub avx512_vnni: bool,
    pub pclmulqdq: bool,
    pub vpclmulqdq: bool,
    pub neon: bool,
    pub arm_crc: bool,
    pub sse: bool,
    pub sse42: bool,
    pub wasm_simd: bool,
    pub lsx: bool,
    /// Informational: independently cached/managed by the AES and SHA crates.
    pub aes_ni: bool,
    pub sha_ni: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccelerationInfo {
    pub options: AccelerationOptions,
    pub detected: CpuCapabilities,
    pub enabled: CpuCapabilities,
}
static STATE: OnceLock<AccelerationInfo> = OnceLock::new();

fn detect(options: AccelerationOptions) -> AccelerationInfo {
    let mut detected = CpuCapabilities::default();
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        // Rust's detection checks OS extended-state support as well as CPUID.
        detected.avx2_bmi2 = std::is_x86_feature_detected!("avx2")
            && std::is_x86_feature_detected!("bmi1")
            && std::is_x86_feature_detected!("bmi2");
        detected.avx512 =
            std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512bw");
        detected.avx512_vnni = detected.avx512 && std::is_x86_feature_detected!("avx512vnni");
        detected.pclmulqdq =
            std::is_x86_feature_detected!("pclmulqdq") && std::is_x86_feature_detected!("sse4.1");
        detected.vpclmulqdq =
            std::is_x86_feature_detected!("vpclmulqdq") && std::is_x86_feature_detected!("avx512f");
        detected.sse = std::is_x86_feature_detected!("sse");
        detected.sse42 = std::is_x86_feature_detected!("sse4.2");
        detected.aes_ni = std::is_x86_feature_detected!("aes");
        detected.sha_ni = std::is_x86_feature_detected!("sha");
    }
    #[cfg(target_arch = "aarch64")]
    {
        detected.neon = std::arch::is_aarch64_feature_detected!("neon");
        detected.arm_crc = std::arch::is_aarch64_feature_detected!("crc");
    }
    #[cfg(target_arch = "wasm32")]
    {
        detected.wasm_simd = cfg!(target_feature = "simd128");
    }
    #[cfg(all(target_arch = "loongarch64", feature = "lsx"))]
    {
        detected.lsx = std::arch::is_loongarch_feature_detected!("lsx");
    }
    let mut enabled = detected;
    if options.simd == SimdPolicy::Scalar {
        enabled.avx2_bmi2 = false;
        enabled.neon = false;
        enabled.wasm_simd = false;
        enabled.lsx = false;
        enabled.sse = false;
        enabled.sse42 = false;
    }
    // AVX-512 Adler tails use the AVX2/BMI kernel, so require both ISA groups.
    enabled.avx512 &= cfg!(all(feature = "avx512", target_arch = "x86_64"))
        && options.simd == SimdPolicy::Auto
        && enabled.avx2_bmi2;
    enabled.avx512_vnni &= enabled.avx512;
    enabled.pclmulqdq &= options.hardware_crc;
    enabled.arm_crc &= options.hardware_crc;
    enabled.vpclmulqdq &= cfg!(all(feature = "vpclmulqdq", target_arch = "x86_64"))
        && options.hardware_crc
        && options.simd == SimdPolicy::Auto
        && enabled.pclmulqdq;
    AccelerationInfo {
        options,
        detected,
        enabled,
    }
}

pub fn acceleration() -> &'static AccelerationInfo {
    let info = state();
    // Select function pointers after STATE is initialized, avoiding recursion.
    crate::adler32::initialize_cpu_dispatch();
    crate::inflate::initialize_cpu_dispatch();
    info
}
pub(crate) fn state() -> &'static AccelerationInfo {
    STATE.get_or_init(|| detect(AccelerationOptions::default()))
}
/// Configure once, before creating decoders or using this compression backend.
/// Repeating the same options is valid; conflicting later options are rejected.
pub fn initialize_acceleration(
    options: AccelerationOptions,
) -> std::io::Result<&'static AccelerationInfo> {
    let info = STATE.get_or_init(|| detect(options));
    if info.options != options {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "CPU acceleration was already initialized with different options",
        ));
    }
    Ok(acceleration())
}
