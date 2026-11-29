//! Decoding a native header with a cipher of zero tables (every block decrypts to the one before it in the chain).

use super::*;
use crate::rpf9::vendor::header::decode_header;

fn cipher_with(keys: &[u32]) -> Cipher {
    let key = || Key {
        words: [0; 60],
        end: vec![0; 16 * 256],
    };
    Cipher {
        initial: vec![0; 16 * 256],
        middle: vec![0; 16 * 256],
        keys: keys.iter().map(|k| (*k, key())).collect(),
        header_iv: [0x12; 16],
        ctr_initial: vec![0; 16 * 256],
        ctr_middle: vec![0; 16 * 256],
        ctr_keys: BTreeMap::new(),
    }
}

fn set32(h: &mut [u8], at: usize, v: u32) {
    h[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// A selector-9 header laid out so that its decoded directory points at a descriptor for `key`.
fn encrypted_header(key: u32) -> Vec<u8> {
    let mut h = vec![0u8; 256];
    h[..4].copy_from_slice(b"9FPR");
    h[0x1a] = 4;
    set32(&mut h, 0x1c, 64);
    set32(&mut h, 0x30, 16);
    set32(&mut h, 8, 192);
    h[0x2e] = 9;
    // After decoding, directory entry 2 is the first eight bytes of the original first block:
    // type 1 and offset 0, so the descriptor sits at the blob (96).
    h[64..66].copy_from_slice(&1u16.to_le_bytes());
    // The descriptor decodes to the original bytes 80.. : key, length 16.
    h[80..84].copy_from_slice(&key.to_le_bytes());
    h[84..86].copy_from_slice(&16u16.to_le_bytes());
    h
}

#[test]
fn a_clear_header_is_left_as_it_is() {
    let cipher = cipher_with(&[]);
    let mut h = vec![0u8; 80];
    h[..4].copy_from_slice(b"9FPR");
    let before = h.clone();
    assert_eq!(decode_header(&cipher, &mut h), Some(()));
    assert_eq!(h, before);
}

#[test]
fn only_selectors_zero_and_nine_are_known() {
    let cipher = cipher_with(&[0x10000001]);
    let mut h = encrypted_header(7);
    h[0x2e] = 3;
    assert_eq!(decode_header(&cipher, &mut h), None);
    let mut no_magic = encrypted_header(7);
    no_magic[0] = 0;
    assert_eq!(decode_header(&cipher, &mut no_magic), None);
}

#[test]
fn a_header_of_the_supported_kind_is_decrypted_in_its_spans() {
    let cipher = cipher_with(&[0x10000001, 7]);
    let mut h = encrypted_header(7);
    let original = h.clone();
    assert_eq!(decode_header(&cipher, &mut h), Some(()));
    assert_eq!(
        h[64..80],
        [0x12; 16],
        "the first block of the directory becomes the initial vector"
    );
    assert_eq!(h[80..96], original[64..80]);
    assert_eq!(h[..64], original[..64], "the fixed part stays");
}

#[test]
fn a_header_without_the_directory_key_or_the_payload_key_is_not_decoded() {
    let mut h = encrypted_header(7);
    assert_eq!(
        decode_header(&cipher_with(&[7]), &mut h),
        None,
        "no key for the directory"
    );
    let mut h = encrypted_header(8);
    assert_eq!(
        decode_header(&cipher_with(&[0x10000001, 7]), &mut h),
        None,
        "no key for the payload"
    );
}

#[test]
fn a_header_with_an_inconsistent_layout_is_not_decoded() {
    let cipher = cipher_with(&[0x10000001, 7]);
    let mut h = encrypted_header(7);
    set32(&mut h, 8, 10);
    assert_eq!(decode_header(&cipher, &mut h), None);
}

#[test]
fn a_directory_without_a_type_one_descriptor_is_not_decoded() {
    let cipher = cipher_with(&[0x10000001, 7]);
    let mut h = encrypted_header(7);
    h[64] = 5;
    assert_eq!(decode_header(&cipher, &mut h), None);
}
