// SPDX-License-Identifier: MIT
//! Process-wide CPU detection and decompression policy, frozen at first use.
//!
//! Every compiled, supported path is enabled by default. Call
//! `initialize_acceleration` before creating any pool/decoder to restrict SIMD or
//! hardware CRC. AES/SHA have independent cached dispatch and are not disabled
//! by these decompression settings. A CPU-native compilation can itself contain
//! advanced instructions elsewhere; use portable compiler flags for fallback.
pub use zlib_rs::runtime::{
    AccelerationInfo, AccelerationOptions, CpuCapabilities, SimdPolicy, acceleration,
    initialize_acceleration,
};
