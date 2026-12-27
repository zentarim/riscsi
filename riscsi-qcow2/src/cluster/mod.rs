//! Guest offset mapping and L1/L2 cluster descriptors.

use crate::error::Error;

pub(crate) const COPIED: u64 = 1 << 63;
pub(crate) const COMPRESSED: u64 = 1 << 62;
pub(crate) const ZERO: u64 = 1;
const OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClusterKind {
    Unallocated,
    /// Reads as zeros. A preallocated zero cluster keeps its host `offset`.
    Zero {
        offset: Option<u64>,
    },
    Compressed,
    Standard {
        offset: u64,
    },
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Geometry {
    pub cluster_bits: u32,
    pub cluster_size: u64,
    pub l2_entries: u64,
}

impl Geometry {
    pub(crate) fn new(cluster_bits: u32) -> Result<Self, Error> {
        if !(9..=21).contains(&cluster_bits) {
            return Err(Error::InvalidImage(format!(
                "cluster_bits {cluster_bits} is outside 9..=21"
            )));
        }
        let cluster_size = 1_u64 << cluster_bits;
        Ok(Self {
            cluster_bits,
            cluster_size,
            l2_entries: cluster_size / 8,
        })
    }

    pub(crate) fn l1_index(&self, guest: u64) -> u64 {
        (guest >> self.cluster_bits) / self.l2_entries
    }

    pub(crate) fn l2_index(&self, guest: u64) -> u64 {
        (guest >> self.cluster_bits) % self.l2_entries
    }

    pub(crate) fn offset_in_cluster(&self, guest: u64) -> u64 {
        guest & (self.cluster_size - 1)
    }

    pub(crate) fn cluster_index(&self, host: u64) -> Result<usize, Error> {
        if !host.is_multiple_of(self.cluster_size) {
            return Err(Error::InvalidImage(format!(
                "host offset {host} is not cluster aligned"
            )));
        }
        usize::try_from(host / self.cluster_size)
            .map_err(|_| Error::InvalidImage("cluster index does not fit".into()))
    }
}

pub(crate) fn classify(entry: u64) -> ClusterKind {
    if entry & COMPRESSED != 0 {
        return ClusterKind::Compressed;
    }
    if entry & ZERO != 0 {
        return ClusterKind::Zero {
            offset: table_offset(entry),
        };
    }
    let offset = entry & OFFSET_MASK;
    if offset == 0 {
        ClusterKind::Unallocated
    } else {
        ClusterKind::Standard { offset }
    }
}

pub(crate) fn table_offset(entry: u64) -> Option<u64> {
    let offset = entry & OFFSET_MASK;
    if offset == 0 { None } else { Some(offset) }
}

pub(crate) fn standard_entry(offset: u64) -> u64 {
    offset | COPIED
}

/// L2 entry whose guest cluster reads as zeros and hides the Backing file.
pub(crate) fn zero_entry() -> u64 {
    ZERO
}

pub(crate) fn parse_table(bytes: &[u8]) -> Result<Vec<u64>, Error> {
    if !bytes.len().is_multiple_of(8) {
        return Err(Error::InvalidImage(
            "table length is not a multiple of 8".into(),
        ));
    }
    Ok(bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|word| u64::from_be_bytes(*word))
        .collect())
}

pub(crate) fn encode_table(entries: &[u64]) -> Vec<u8> {
    let mut bytes = vec![0_u8; entries.len() * 8];
    for (index, entry) in entries.iter().copied().enumerate() {
        write_u64(&mut bytes, index * 8, entry);
    }
    bytes
}

/// The big-endian `u32` at `offset`.
pub(crate) fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    let word: [u8; 4] = bytes[offset..offset + 4]
        .try_into()
        .expect("four bytes are a u32");
    u32::from_be_bytes(word)
}

/// The big-endian `u64` at `offset`.
pub(crate) fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    let word: [u8; 8] = bytes[offset..offset + 8]
        .try_into()
        .expect("eight bytes are a u64");
    u64::from_be_bytes(word)
}

#[cfg(any(test, feature = "test-util"))]
pub(crate) fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

pub(crate) fn write_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
}

#[cfg(test)]
mod tests;
