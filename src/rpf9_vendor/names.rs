// Derived source and modifications: see THIRD_PARTY_NOTICES.md.
// SPDX-License-Identifier: GPL-3.0-only
// See docs/RPF9.md for provenance and modifications.
//! Name-hash primitives observed in the supported executable.
//!
//! These identify *candidate* paths; hashes do not recover the original text.
//! The 32-bit leaf is normalized Jenkins one-at-a-time. The 64-bit leaves
//! return the first half of MurmurHash3 x64-128, seed zero, with an unusual
//! final length XOR: only the low byte of the length is used. This matters
//! for strings longer than 255 bytes. These are format algorithms, not keys.
//!
//! Native routines treat inputs as C strings. A NUL ends each input; a leading
//! double quote makes the Jenkins leaf stop at the matching quote. The Murmur
//! leaf does not have that quote rule. See `docs/rpf9-name-hashes.md` for the
//! observation and isolated native comparison boundaries.

/// ASCII path normalization shared by the observed native hash leaves.
pub fn normalize_byte(byte: u8) -> u8 {
    match byte {
        b'A'..=b'Z' => byte + (b'a' - b'A'),
        b'\\' => b'/',
        _ => byte,
    }
}

fn c_string(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len())]
}

/// Native normalized Jenkins name hash, with the leading-quote C-string rule.
pub fn hash32(bytes: &[u8]) -> u32 {
    let bytes = c_string(bytes);
    let bytes = if let Some(quoted) = bytes.strip_prefix(b"\"") {
        &quoted[..quoted
            .iter()
            .position(|b| *b == b'"')
            .unwrap_or(quoted.len())]
    } else {
        bytes
    };
    let mut hash = 0u32;
    for byte in bytes {
        hash = hash.wrapping_add(u32::from(normalize_byte(*byte)));
        hash = hash.wrapping_add(hash << 10);
        hash ^= hash >> 6;
    }
    hash = hash.wrapping_add(hash << 3);
    hash ^= hash >> 11;
    hash.wrapping_add(hash << 15)
}

/// Normalized 64-bit native name-hash leaf (ASCII case and slash folding).
pub fn hash64(bytes: &[u8]) -> u64 {
    murmur64(c_string(bytes), normalize_byte)
}

fn murmur64(bytes: &[u8], normalize: impl Fn(u8) -> u8) -> u64 {
    const C1: u64 = 0x87c3_7b91_1142_53d5;
    const C2: u64 = 0x4cf5_ad43_2745_937f;
    let mix1 = |value: u64| value.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
    let mix2 = |value: u64| value.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
    let word = |slice: &[u8]| {
        slice.iter().enumerate().fold(0u64, |value, (i, byte)| {
            value | (u64::from(normalize(*byte)) << (i * 8))
        })
    };
    let (mut h1, mut h2) = (0u64, 0u64);
    let (blocks, tail) = bytes.as_chunks::<16>();
    for chunk in blocks {
        h1 ^= mix1(word(&chunk[..8]));
        h1 = h1
            .rotate_left(27)
            .wrapping_add(h2)
            .wrapping_mul(5)
            .wrapping_add(0x52dc_e729);
        h2 ^= mix2(word(&chunk[8..]));
        h2 = h2
            .rotate_left(31)
            .wrapping_add(h1)
            .wrapping_mul(5)
            .wrapping_add(0x3849_5ab5);
    }
    if tail.len() > 8 {
        h2 ^= mix2(word(&tail[8..]));
    }
    if !tail.is_empty() {
        h1 ^= mix1(word(&tail[..tail.len().min(8)]));
    }
    // The observed native leaves explicitly zero-extend AL, not EAX.
    let length = u64::from(bytes.len() as u8);
    h1 ^= length;
    h2 ^= length;
    h1 = h1.wrapping_add(h2);
    h2 = h2.wrapping_add(h1);
    fmix(h1).wrapping_add(fmix(h2))
}

fn fmix(mut value: u64) -> u64 {
    value ^= value >> 33;
    value = value.wrapping_mul(0xff51_afd7_ed55_8ccd);
    value ^= value >> 33;
    value = value.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    value ^ (value >> 33)
}

/// The extensions of the built-in types, by number, after their family
/// prefix: `z`, `i` and `#` are aliases for each. 0 is `rpf`, without one.
const BUILT_IN: [&str; 19] = [
    "rpf", "mf", "dr", "ft", "dd", "td", "bn", "bd", "pd", "bs", "sd", "mt", "sc", "cs", "datb",
    "bdr", "bdd", "bft", "vert",
];
/// The number of the first type the game registers.
const REGISTERED_FROM: u8 = 64;
/// The extensions of the registered types, in the order of the executable's
/// table (pointers at VA 0x14618dd20 for the `#` family). Those that start
/// with `.` here have no family prefix.
const REGISTERED: [&str; 52] = [
    ".mrf", ".cut", ".gfx", "cd", "ld", "pmd", "pm", "ed", "pt", "map", "typ", "ch", "ldb", "jd",
    "ad", "nv", "nvs", "pl", "nd", "vr", "wr", "nh", "fd", "as", "sm", "script", "ascript", "sma",
    ".iasf", "fc", "lfc", "cg", "asd", ".rdb", "fbs", "cps", "sp", "tsl", "mmd", "fid", "msk",
    "hdat", "nmd", "smm", "ascd", "rd", "smam", "ldbmt", "nmd", "kit", "cgc", "cov",
];

/// The type of a lower-case extension without `.`; `None` for extensions that
/// stay in a file's name. The `y` extension family is not an alias. Of the two
/// types with the extension `nmd` this is the first.
pub fn extension_type(extension: &str) -> Option<u8> {
    if extension == "rpf" {
        return Some(0);
    }
    let rest = extension.strip_prefix(['z', 'i', '#']);
    let built_in = || {
        BUILT_IN
            .iter()
            .skip(1)
            .position(|e| Some(*e) == rest)
            .map(|i| i as u8 + 1)
    };
    let registered = || {
        let found = REGISTERED.iter().position(|e| match e.strip_prefix('.') {
            Some(whole) => whole == extension,
            None => Some(*e) == rest,
        });
        found.map(|i| i as u8 + REGISTERED_FROM)
    };
    built_in().or_else(registered)
}

/// The extension of a type, of the `#` family; the inverse of
/// [`extension_type`]. `None` for an unknown type. Used to name entries.
pub fn extension_for_type(type_id: u8) -> Option<String> {
    let extension = match type_id.checked_sub(REGISTERED_FROM) {
        Some(index) => REGISTERED.get(usize::from(index))?,
        None => BUILT_IN.get(usize::from(type_id))?,
    };
    Some(match extension.strip_prefix('.') {
        Some(whole) => whole.to_owned(),
        None if type_id == 0 => (*extension).to_owned(),
        None => format!("#{extension}"),
    })
}

/// The extension an entry of this type is shown with when its own is not
/// known: the canonical one, or `type<number>` for an unknown type.
pub fn type_extension(type_id: u8) -> String {
    match extension_for_type(type_id) {
        Some(ext) => ext,
        None if type_id == u8::MAX => "bin".to_owned(),
        None => format!("type{type_id}"),
    }
}
