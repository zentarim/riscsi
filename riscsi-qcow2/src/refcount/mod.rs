//! Refcount block encode and decode.

use crate::error::Error;

pub(crate) fn entries_per_block(cluster_size: u64, refcount_order: u32) -> usize {
    let bits = 1_u64 << refcount_order;
    (cluster_size * 8 / bits) as usize
}

/// Refcount `index` of an encoded block, `1 << refcount_order` bits wide.
pub(crate) fn get(block: &[u8], index: usize, refcount_order: u32) -> u64 {
    let bits = 1_usize << refcount_order;
    if bits >= 8 {
        let width = bits / 8;
        let start = index * width;
        let mut word = [0_u8; 8];
        word[8 - width..].copy_from_slice(&block[start..start + width]);
        return u64::from_be_bytes(word);
    }
    let per_byte = 8 / bits;
    let shift = 8 - bits * (index % per_byte + 1);
    u64::from((block[index / per_byte] >> shift) & ((1_u8 << bits) - 1))
}

/// Set refcount `index` of an encoded block to `value`.
pub(crate) fn set(
    block: &mut [u8],
    index: usize,
    refcount_order: u32,
    value: u64,
) -> Result<(), Error> {
    let bits = 1_usize << refcount_order;
    check_fits(value, bits)?;
    if bits >= 8 {
        let width = bits / 8;
        let start = index * width;
        block[start..start + width].copy_from_slice(&value.to_be_bytes()[8 - width..]);
        return Ok(());
    }
    let per_byte = 8 / bits;
    let shift = 8 - bits * (index % per_byte + 1);
    let mask = ((1_u8 << bits) - 1) << shift;
    let byte = &mut block[index / per_byte];
    *byte = (*byte & !mask) | ((value as u8) << shift);
    Ok(())
}

fn check_fits(value: u64, bits: usize) -> Result<(), Error> {
    if bits < 64 && value >> bits != 0 {
        return Err(Error::InvalidImage(format!(
            "refcount {value} does not fit in {bits} bits"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
