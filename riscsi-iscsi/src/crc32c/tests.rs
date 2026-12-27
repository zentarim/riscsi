use super::*;

/// The CRC Examples of RFC 7143 A.4, each CRC as its trailer bytes.
fn rfc_examples() -> Vec<(Vec<u8>, [u8; 4])> {
    let read10_pdu = vec![
        0x01, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00,
        0x00, 0x18, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00,
    ];
    vec![
        (vec![0x00; 32], [0xaa, 0x36, 0x91, 0x8a]),
        (vec![0xff; 32], [0x43, 0xab, 0xa8, 0x62]),
        ((0x00..=0x1f).collect(), [0x4e, 0x79, 0xdd, 0x46]),
        ((0x00..=0x1f).rev().collect(), [0x5c, 0xdb, 0x3f, 0x11]),
        (read10_pdu, [0x56, 0x3a, 0x96, 0xd9]),
    ]
}

/// Bytes from a fixed xorshift sequence, so a failure repeats.
fn pseudo_random_bytes(len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

/// Lengths around every multiple of 8 up to 80, then some segment sizes.
fn lengths() -> Vec<usize> {
    let mut lengths: Vec<usize> = (0..=80).collect();
    lengths.extend([4095, 4096, 4097, 8192, 65_535, 262_144]);
    lengths
}

#[test]
fn empty_is_zero() {
    assert_eq!(crc32c(&[]), 0);
    assert_eq!(digest_trailer(&[]), [0, 0, 0, 0]);
}

#[test]
fn check_vector_123456789() {
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
}

#[test]
fn trailer_is_little_endian() {
    let crc = crc32c(b"123456789");
    assert_eq!(digest_trailer(b"123456789"), crc.to_le_bytes());
}

#[test]
fn trailer_round_trip() {
    let payload = b"iscsi-bhs-or-padded-data";
    let trailer = digest_trailer(payload);
    assert_eq!(u32::from_le_bytes(trailer), crc32c(payload));
}

#[test]
fn trailers_match_the_rfc_examples() {
    for (bytes, trailer) in rfc_examples() {
        assert_eq!(digest_trailer(&bytes), trailer, "{bytes:02x?}");
    }
}

#[test]
fn the_table_matches_the_rfc_examples() {
    for (bytes, trailer) in rfc_examples() {
        assert_eq!(
            crc32c_by_table(&bytes),
            u32::from_le_bytes(trailer),
            "{bytes:02x?}"
        );
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn sse42_matches_the_rfc_examples() {
    if !std::arch::is_x86_feature_detected!("sse4.2") {
        eprintln!("skipped: this CPU has no SSE4.2");
        return;
    }
    for (bytes, trailer) in rfc_examples() {
        // SAFETY: SSE4.2 was detected above.
        let crc = unsafe { crc32c_sse42(&bytes) };
        assert_eq!(crc, u32::from_le_bytes(trailer), "{bytes:02x?}");
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn sse42_matches_the_table_at_every_length_and_alignment() {
    if !std::arch::is_x86_feature_detected!("sse4.2") {
        eprintln!("skipped: this CPU has no SSE4.2");
        return;
    }
    let lengths = lengths();
    let longest = lengths.iter().max().copied().unwrap_or_default();
    let bytes = pseudo_random_bytes(longest + 8);
    for len in lengths {
        for offset in 0..8 {
            let slice = &bytes[offset..offset + len];
            // SAFETY: SSE4.2 was detected above.
            let crc = unsafe { crc32c_sse42(slice) };
            assert_eq!(crc, crc32c_by_table(slice), "len {len} offset {offset}");
        }
    }
}

#[test]
fn the_picked_function_matches_the_table() {
    let bytes = pseudo_random_bytes(4103);
    for len in [0, 7, 48, 4096] {
        let slice = &bytes[7..7 + len];
        assert_eq!(crc32c(slice), crc32c_by_table(slice), "len {len}");
    }
}
