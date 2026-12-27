//! Hand-built version-3 images for tests. No `qemu-img`.

use std::path::Path;

use crate::backing::BackingKind;
use crate::cluster::{self, COPIED, write_u32, write_u64};
use crate::header::{BACKING_FORMAT_MAGIC, MAGIC};
use crate::refcount;

/// What [`write_image`] should put on disk.
#[derive(Debug, Clone)]
pub struct ImageSpec {
    pub virtual_size: u64,
    pub cluster_bits: u32,
    /// Refcounts are `1 << refcount_order` bits wide, so a larger order
    /// counts fewer clusters per block.
    pub refcount_order: u32,
    pub backing_name: Option<String>,
    pub backing_kind: Option<BackingKind>,
    pub dirty: bool,
    /// When set, one allocated cluster is written at this guest offset.
    pub data_guest: Option<u64>,
    pub data: Vec<u8>,
    /// Refcount of the data cluster. 0 pairs with [`Self::dirty`]. Its L2
    /// entry has the COPIED bit unless this is 2 or more.
    pub data_refcount: u64,
    /// Point the L2 entry at the data cluster with the compressed bit set.
    pub compressed: bool,
    /// Set the zero bit on the data cluster's L2 entry, keeping its host
    /// offset: a preallocated zero cluster.
    pub preallocated_zero: bool,
    pub version: u32,
}

impl ImageSpec {
    pub fn empty(virtual_size: u64) -> Self {
        Self {
            virtual_size,
            cluster_bits: 9,
            refcount_order: 4,
            backing_name: None,
            backing_kind: None,
            dirty: false,
            data_guest: None,
            data: Vec::new(),
            data_refcount: 1,
            compressed: false,
            preallocated_zero: false,
            version: 3,
        }
    }
}

/// Write `spec` to `path`, creating or replacing the file.
pub fn write_image(path: &Path, spec: &ImageSpec) -> std::io::Result<()> {
    let bytes = build(spec);
    std::fs::write(path, bytes)
}

fn build(spec: &ImageSpec) -> Vec<u8> {
    let cluster = 1_usize << spec.cluster_bits;
    let l2_entries = cluster / 8;
    let has_data = spec.data_guest.is_some();
    let clusters = if has_data { 6 } else { 4 };
    let mut image = vec![0_u8; clusters * cluster];

    let l1_size = spec
        .virtual_size
        .div_ceil((l2_entries as u64) * (cluster as u64))
        .max(1);
    write_u32(&mut image, 0, u32::from_be_bytes(MAGIC));
    write_u32(&mut image, 4, spec.version);
    write_u32(&mut image, 20, spec.cluster_bits);
    write_u64(&mut image, 24, spec.virtual_size);
    write_u32(&mut image, 36, l1_size as u32);
    write_u64(&mut image, 40, (3 * cluster) as u64);
    write_u64(&mut image, 48, cluster as u64);
    write_u32(&mut image, 56, 1);
    write_u64(&mut image, 72, if spec.dirty { 1 } else { 0 });
    write_u32(&mut image, 96, spec.refcount_order);
    write_u32(&mut image, 100, 104);

    if let Some(name) = &spec.backing_name {
        let name_bytes = name.as_bytes();
        write_u64(&mut image, 8, 256);
        write_u32(&mut image, 16, name_bytes.len() as u32);
        image[256..256 + name_bytes.len()].copy_from_slice(name_bytes);
        if let Some(kind) = spec.backing_kind {
            let text: &[u8] = match kind {
                BackingKind::Raw => b"raw",
                BackingKind::Qcow2 => b"qcow2",
            };
            write_u32(&mut image, 104, BACKING_FORMAT_MAGIC);
            write_u32(&mut image, 108, text.len() as u32);
            image[112..112 + text.len()].copy_from_slice(text);
            let padded = text.len().div_ceil(8) * 8;
            write_u32(&mut image, 112 + padded, 0);
            write_u32(&mut image, 116 + padded, 0);
        }
    }

    write_u64(&mut image, cluster, (2 * cluster) as u64);

    let block = &mut image[2 * cluster..3 * cluster];
    for index in 0..clusters {
        let count = if index == 5 { spec.data_refcount } else { 1 };
        refcount::set(block, index, spec.refcount_order, count).expect("refcount block");
    }

    if has_data {
        let guest = spec.data_guest.expect("data guest");
        let guest_cluster = guest / cluster as u64;
        let l2_index = (guest_cluster as usize) % l2_entries;
        let l1_index = (guest_cluster as usize) / l2_entries;
        let mut l1 = vec![0_u64; l1_size as usize];
        l1[l1_index] = (4 * cluster) as u64 | COPIED;
        let encoded = cluster::encode_table(&l1);
        image[3 * cluster..3 * cluster + encoded.len()].copy_from_slice(&encoded);

        let mut l2 = vec![0_u64; l2_entries];
        let mut entry = (5 * cluster) as u64;
        if spec.data_refcount <= 1 {
            entry |= COPIED;
        }
        if spec.compressed {
            entry |= cluster::COMPRESSED;
        }
        if spec.preallocated_zero {
            entry |= cluster::ZERO;
        }
        l2[l2_index] = entry;
        let encoded = cluster::encode_table(&l2);
        image[4 * cluster..5 * cluster].copy_from_slice(&encoded);

        let data = if spec.data.is_empty() {
            vec![0x11_u8; cluster]
        } else {
            spec.data.clone()
        };
        image[5 * cluster..5 * cluster + data.len().min(cluster)].copy_from_slice(&data);
    }

    image
}

#[cfg(test)]
mod tests;
