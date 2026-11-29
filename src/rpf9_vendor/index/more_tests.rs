//! The pure helpers of the native table reader: arithmetic, dimensions, records and chunk lists.

use super::*;

fn header_of(len: usize) -> Vec<u8> {
    let mut h = vec![0u8; len];
    h[..4].copy_from_slice(&MAGIC.to_le_bytes());
    h[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    h[8..12].copy_from_slice(&(len as u32 / 2).to_le_bytes());
    h[0x2c] = 2;
    h
}

fn set16(h: &mut [u8], at: usize, v: u16) {
    h[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn set32(h: &mut [u8], at: usize, v: u32) {
    h[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn alignment_rounds_up_to_a_power_of_two_and_reports_overflow() {
    assert_eq!(aligned(0, 4), Ok(0));
    assert_eq!(aligned(1, 4), Ok(4));
    assert_eq!(aligned(16, 16), Ok(16));
    assert_eq!(aligned(17, 16), Ok(32));
    assert_eq!(aligned(5, 1), Ok(5));
    assert_eq!(
        aligned(5, 3),
        Err("invalid native table alignment".to_owned())
    );
    assert_eq!(
        aligned(5, 0),
        Err("invalid native table alignment".to_owned())
    );
    assert_eq!(
        aligned(usize::MAX, 8),
        Err("native table overflow".to_owned())
    );
}

#[test]
fn sums_and_products_report_overflow() {
    assert_eq!(sum(2, 3), Ok(5));
    assert_eq!(product(4, 5), Ok(20));
    assert!(sum(usize::MAX, 1).is_err());
    assert!(product(usize::MAX, 2).is_err());
    assert_eq!(area_after(10, 10, 16), Ok(32));
    assert_eq!(matrix_bytes(2, 3, 4), Ok(24));
    assert!(matrix_bytes(usize::MAX, 2, 1).is_err());
}

#[test]
fn only_one_two_or_four_byte_cells_are_supported() {
    assert!(check_dims(1, 0, 3, 10).is_ok());
    assert!(check_dims(2, 3, 3, 10).is_ok());
    assert!(check_dims(4, 0, 0, 0).is_ok());
    for (width, secondary, tables, count) in [
        (0, 0, 1, 1),
        (3, 0, 1, 1),
        (8, 0, 1, 1),
        (2, 4, 3, 1),
        (2, 0, 1, MAX_ENTRIES + 1),
    ] {
        assert_eq!(
            check_dims(width, secondary, tables, count),
            Err("unsupported native table dimensions".to_owned()),
            "{width} {secondary} {tables} {count}"
        );
    }
    assert_eq!(
        check_dims(2, 0, 0, 5),
        Err("native entries have no tables".to_owned())
    );
}

#[test]
fn the_header_must_have_the_magic_its_own_length_and_fit_the_archive() {
    let ok = header_of(256);
    assert!(read_dims(&ok, 256).is_ok());
    assert!(read_dims(&ok[..63], 256).is_err());
    let mut wrong_magic = ok.clone();
    wrong_magic[0] ^= 1;
    assert_eq!(
        read_dims(&wrong_magic, 256).err().unwrap(),
        "not a native RPF9 header"
    );
    assert_eq!(
        read_dims(&ok, 255).err().unwrap(),
        "native header extent is invalid or too large"
    );
    let mut other_extent = ok.clone();
    set32(&mut other_extent, 4, 100);
    assert_eq!(
        read_dims(&other_extent, 1000).err().unwrap(),
        "native header extent is invalid or too large"
    );
}

#[test]
fn the_dimensions_are_read_from_their_fields() {
    let mut h = header_of(512);
    set16(&mut h, 0x1a, 3);
    set32(&mut h, 0x1c, 40);
    set16(&mut h, 0x20, 5);
    set16(&mut h, 0x22, 2);
    set32(&mut h, 0x24, 7);
    h[0x2c] = 4;
    h[0x2d] = 1;
    let d = read_dims(&h, 4096).unwrap();
    assert_eq!(
        (d.extent, d.split, d.directories, d.blob_size),
        (512, 256, 3, 40)
    );
    assert_eq!(
        (
            d.table_count,
            d.secondary,
            d.primary,
            d.count,
            d.width,
            d.wide_align
        ),
        (5, 2, 3, 7, 4, true)
    );
}

#[test]
fn the_areas_follow_each_other_with_their_alignment() {
    let mut h = header_of(1024);
    set16(&mut h, 0x1a, 2);
    set32(&mut h, 0x1c, 10);
    set16(&mut h, 0x20, 2);
    set32(&mut h, 0x24, 3);
    h[0x2c] = 2;
    let d = read_dims(&h, 4096).unwrap();
    let (descriptors, indices) = leading_areas(&d).unwrap();
    // 64 + 2 directory records (16 bytes) = 80, + blob 10 -> 96 (8-aligned), + 2 descriptors (48) -> 144.
    assert_eq!((descriptors, indices), (96, 144));
    let a = read_areas(&d).unwrap();
    assert_eq!((a.descriptors, a.indices), (96, 144));
    assert_eq!(a.data, 160, "144 + 12 bytes of indices, rounded up to 8");
    assert_eq!(a.secondary_indices, 512);
}

#[test]
fn a_wide_alignment_moves_the_areas_to_sixteen_bytes() {
    let mut h = header_of(1024);
    set16(&mut h, 0x1a, 1);
    set32(&mut h, 0x1c, 1);
    set16(&mut h, 0x20, 1);
    h[0x2d] = 1;
    let d = read_dims(&h, 4096).unwrap();
    let (descriptors, _) = leading_areas(&d).unwrap();
    assert_eq!(descriptors % 16, 0);
    assert_eq!(descriptors, 64 + 16 + 16);
}

#[test]
fn arrays_that_reach_past_the_header_are_rejected() {
    let mut h = header_of(128);
    set16(&mut h, 0x20, 1);
    set32(&mut h, 0x24, 1000);
    let d = read_dims(&h, 4096).unwrap();
    assert_eq!(
        read_areas(&d).err().unwrap(),
        "native table arrays lie outside the header"
    );
}

fn descriptor(type_hash: u64, records: u32, offset: u32, stride: u16) -> Vec<u8> {
    let mut d = vec![0u8; DESCRIPTOR_SIZE];
    d[..8].copy_from_slice(&type_hash.to_le_bytes());
    d[8..12].copy_from_slice(&records.to_le_bytes());
    d[12..16].copy_from_slice(&offset.to_le_bytes());
    d[16..18].copy_from_slice(&stride.to_le_bytes());
    d
}

#[test]
fn a_table_is_read_from_its_descriptor() {
    let d = descriptor(0xABCD, 4, 8, 16);
    let t = read_table(&d, 0, 0, 100, 1000).unwrap();
    assert_eq!(
        (t.type_hash, t.count, t.stride, t.start),
        (0xABCD, 4, 16, 108)
    );
    assert!(
        read_table(&descriptor(1, 0, 0, 0), 0, 0, 100, 100).is_ok(),
        "an empty table may sit at the limit"
    );
}

#[test]
fn tables_outside_their_section_or_without_a_stride_are_rejected() {
    for d in [
        descriptor(1, 4, 8, 16),
        descriptor(1, 1, 0, 0),
        descriptor(1, 1, 2000, 4),
        descriptor(1, u32::MAX, 0, 65535),
    ] {
        let err = read_table(&d, 0, 3, 100, 150).err().unwrap();
        assert_eq!(err, "native table 3 lies outside its header section");
    }
}

#[test]
fn index_cells_have_a_width_and_a_value_for_none() {
    let h = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
    assert_eq!(index_cell(&h, 0, 1), (1, 0xff));
    assert_eq!(index_cell(&h, 1, 2), (0x0302, 0xffff));
    assert_eq!(index_cell(&h, 0, 4), (0x0403_0201, u32::MAX));
}

#[test]
fn records_must_be_long_enough() {
    let header = vec![0u8; 64];
    let tables = [Table {
        type_hash: RAW,
        count: 1,
        stride: 8,
        start: 0,
    }];
    assert!(
        slot_record(&header, &tables, &[Some(0)], RAW, 16)
            .unwrap_err()
            .contains("is too short")
    );
    assert_eq!(
        slot_record(&header, &tables, &[Some(0)], RAW, 8)
            .unwrap()
            .unwrap()
            .len(),
        8
    );
    assert_eq!(
        slot_record(&header, &tables, &[None], RAW, 8).unwrap(),
        None
    );
    assert_eq!(
        slot_record(&header, &tables, &[Some(0)], CHUNKED, 8).unwrap(),
        None
    );
}

#[test]
fn a_slot_has_exactly_one_payload_record() {
    let r = [0u8; 32];
    assert!(slot_payload(0, Some(&r), None, None).is_ok());
    assert!(slot_payload(0, None, Some(&r), None).is_ok());
    assert!(slot_payload(0, None, None, Some(&r)).is_ok());
    for (a, b, c) in [
        (None, None, None),
        (Some(&r[..]), Some(&r[..]), None),
        (Some(&r[..]), None, Some(&r[..])),
        (None, Some(&r[..]), Some(&r[..])),
    ] {
        assert_eq!(
            slot_payload(3, a, b, c).err().unwrap(),
            "slot 3 has missing or conflicting payload records"
        );
    }
}

#[test]
fn payload_records_have_their_offsets_sizes_types_and_layouts() {
    let mut r = [0u8; 32];
    r[0..4].copy_from_slice(&0x1000_0010u32.to_le_bytes());
    r[4..8].copy_from_slice(&0x2000_0020u32.to_le_bytes());
    r[8..12].copy_from_slice(&5u32.to_le_bytes());
    r[12..16].copy_from_slice(&6u32.to_le_bytes());
    r[16] = 9;
    r[17] = 4;
    let p = resource_payload(&r);
    assert_eq!((p.offset, p.stored, p.type_id, p.layout), (96, 80, 9, 4));
    assert_eq!(p.size, 0x1000_0010 + 0x2000_0020);
    assert_eq!(
        p.storage,
        Storage::Resource {
            system_flags: 0x1000_0010,
            graphics_flags: 0x2000_0020
        }
    );

    let mut c = [0u8; 24];
    c[0..8].copy_from_slice(&0xFFFF_FF00_0000_0010u64.to_le_bytes());
    c[8..16].copy_from_slice(&0x30u64.to_le_bytes());
    c[16..24].copy_from_slice(&0x1234u64.to_le_bytes());
    c[5] = 7;
    c[6] = 2;
    let p = chunked_payload(&c);
    assert_eq!(
        (p.offset, p.stored, p.size, p.storage),
        (0x100, 0x300, 0x1234, Storage::Chunked)
    );

    let mut w = [0u8; 16];
    w[0..4].copy_from_slice(&3u32.to_le_bytes());
    w[4..8].copy_from_slice(&4u32.to_le_bytes());
    w[8..16].copy_from_slice(&0x7FFF_0000_0000_0042u64.to_le_bytes());
    w[14] = 11;
    w[15] = 1;
    let p = raw_payload(&w);
    assert_eq!((p.offset, p.stored, p.storage), (64, 48, Storage::Raw));
    assert_eq!(p.size, 0x42);
}

#[test]
fn payloads_must_lie_in_the_archive_behind_the_header() {
    assert!(check_payload(0, (200, 100, 500), 128, 300).is_ok());
    assert!(
        check_payload(0, (0, 0, 0), 128, 300).is_ok(),
        "an empty member has no place"
    );
    for (offset, stored, size) in [(250, 100, 1), (100, 100, 1), (u64::MAX, 2, 1), (0, 0, 5)] {
        assert_eq!(
            check_payload(2, (offset, stored, size), 128, 300)
                .err()
                .unwrap(),
            "slot 2 payload lies outside the archive"
        );
    }
}

#[test]
fn chunks_of_the_three_formats_are_decoded() {
    // Format 2: padded size in the high word, decoded size / 16 in the low word, offset from the previous chunk.
    let value = (u64::from(3u32 << 30 | 2 << 26 | 5) << 32) | 100;
    let chunk = decode_chunk(2, value, 0x40).unwrap();
    assert_eq!(
        chunk,
        Chunk {
            offset: 0x40,
            stored: (5 << 4) - 2,
            size: 100 << 4,
            zlib: true
        }
    );
    // Format 3: a wrapped 16-bit stored size and size, an explicit offset.
    let value = (u64::from(0x3000_0004u32) << 32) | (0xFFF0u64 << 16) | 0xFF00;
    let chunk = decode_chunk(3, value, 0).unwrap();
    assert_eq!(
        (chunk.offset, chunk.stored, chunk.size, chunk.zlib),
        (0x40, 0x10, 0x100, true)
    );
    // Format 4: 24-bit padded and decoded sizes.
    let value = (u64::from(3u32 << 24 | 1 << 20) << 32) | (0x100u64 << 24) | 0x80;
    let chunk = decode_chunk(4, value, 0x20).unwrap();
    assert_eq!(
        chunk,
        Chunk {
            offset: 0x20,
            stored: 0xFF,
            size: 0x80,
            zlib: true
        }
    );
}

#[test]
fn unknown_chunk_formats_and_codecs_and_negative_sizes_are_errors() {
    assert_eq!(
        decode_chunk(1, 0, 0).err().unwrap(),
        "chunk format 1 is not supported"
    );
    assert_eq!(
        decode_chunk(5, 0, 0).err().unwrap(),
        "chunk format 5 is not supported"
    );
    let codec_one = u64::from(1u32 << 30) << 32;
    assert_eq!(
        decode_chunk(2, codec_one, 0).err().unwrap(),
        "chunk codec 1 is not supported"
    );
    let padding_too_big = u64::from(15u32 << 26) << 32;
    assert_eq!(
        decode_chunk(2, padding_too_big, 0).err().unwrap(),
        "a chunk is shorter than its padding"
    );
}

#[test]
fn a_header_that_is_not_native_does_not_parse() {
    assert!(Catalog::parse(vec![0; 10], 100).is_err());
    assert_eq!(
        Catalog::parse(vec![0; 64], 100).err().unwrap(),
        "not a native RPF9 header"
    );
    let c = Catalog::parse(header_of(128), 4096).unwrap();
    assert!(c.entries.is_empty() && c.tables.is_empty());
    assert_eq!(c.split, 64);
    assert_eq!(c.chunks(0), Ok(None));
    assert_eq!(c.record(0, RAW), None);
}
