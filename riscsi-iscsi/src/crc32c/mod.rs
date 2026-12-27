//! CRC32C (Castagnoli) for iSCSI Header-Digest and Data-Digest trailers.
//!
//! Polynomial `0x1EDC6F41` (reflected `0x82F63B78`), init `0xffffffff`, final
//! invert, little-endian trailer (RFC 7143 §12.1).

use std::sync::LazyLock;

/// Reflected Castagnoli polynomial used to build [`TABLE`].
const CRC32C_POLY_LE: u32 = 0x82F6_3B78;

const fn crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut idx = 0;
    while idx < 256 {
        let mut crc = idx as u32;
        let mut bit = 0;
        while bit < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY_LE;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[idx] = crc;
        idx += 1;
    }
    table
}

const TABLE: [u32; 256] = crc32c_table();

/// A CRC32C over a whole buffer. `unsafe` because the SSE4.2 one may run only
/// on a CPU that has SSE4.2.
type Crc32cFn = unsafe fn(&[u8]) -> u32;

/// The CRC32C this CPU runs fastest, picked on first use.
static CRC32C: LazyLock<Crc32cFn> = LazyLock::new(pick);

#[cfg(target_arch = "x86_64")]
fn pick() -> Crc32cFn {
    if std::arch::is_x86_feature_detected!("sse4.2") {
        return crc32c_sse42;
    }
    crc32c_by_table
}

#[cfg(not(target_arch = "x86_64"))]
fn pick() -> Crc32cFn {
    crc32c_by_table
}

/// CRC32C of `bytes` (init `0xffffffff`, final invert).
#[must_use]
pub fn crc32c(bytes: &[u8]) -> u32 {
    // SAFETY: `pick` stores `crc32c_sse42` only after
    // `is_x86_feature_detected!("sse4.2")` found SSE4.2 on this CPU, and
    // `crc32c_by_table` asks nothing of the CPU.
    unsafe { (*CRC32C)(bytes) }
}

/// CRC32C one byte at a time through [`TABLE`].
fn crc32c_by_table(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in bytes {
        let index = ((crc ^ u32::from(byte)) & 0xff) as usize;
        crc = TABLE[index] ^ (crc >> 8);
    }
    !crc
}

/// CRC32C eight bytes at a time with the SSE4.2 `crc32` instruction, which
/// computes the same reflected Castagnoli CRC as [`TABLE`].
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
fn crc32c_sse42(bytes: &[u8]) -> u32 {
    use std::arch::x86_64::{_mm_crc32_u8, _mm_crc32_u64};

    let (words, tail) = bytes.as_chunks::<8>();
    let mut wide = u64::from(0xffff_ffffu32);
    for word in words {
        wide = _mm_crc32_u64(wide, u64::from_le_bytes(*word));
    }
    // The instruction leaves the upper 32 bits zero.
    let mut crc = wide as u32;
    for &byte in tail {
        crc = _mm_crc32_u8(crc, byte);
    }
    !crc
}

/// Four-byte little-endian CRC32C trailer for `bytes`.
#[must_use]
pub fn digest_trailer(bytes: &[u8]) -> [u8; 4] {
    crc32c(bytes).to_le_bytes()
}

#[cfg(test)]
mod tests;
