//! QCOW2 version-3 header and header extensions.

use crate::backing::BackingKind;
use crate::cluster::{Geometry, read_u32, read_u64};
use crate::error::Error;

pub(crate) const MAGIC: [u8; 4] = *b"QFI\xfb";
pub(crate) const VERSION_3: u32 = 3;
pub(crate) const HEADER_MIN: usize = 104;
pub(crate) const BACKING_FORMAT_MAGIC: u32 = 0xE279_2ACA;

pub(crate) const INCOMPAT_DIRTY: u64 = 1 << 0;

/// Parsed version-3 header. Backing paths are still the bytes from the file.
#[derive(Debug)]
pub(crate) struct Header {
    pub virtual_size: u64,
    pub l1_size: u32,
    pub l1_table_offset: u64,
    pub refcount_table_offset: u64,
    pub refcount_table_clusters: u32,
    pub incompatible: u64,
    pub refcount_order: u32,
    /// Backing file name and the Backing format the header records for it,
    /// which open guesses when it is absent and allowed to (ADR-0145).
    pub backing: Option<(String, Option<BackingKind>)>,
}

impl Header {
    pub(crate) fn dirty(&self) -> bool {
        self.incompatible & INCOMPAT_DIRTY != 0
    }
}

/// The cluster geometry of a header whose first [`HEADER_MIN`] bytes are
/// `bytes`, once the magic and version are checked.
pub(crate) fn geometry(bytes: &[u8]) -> Result<Geometry, Error> {
    if bytes.len() < HEADER_MIN {
        return Err(Error::InvalidImage(format!(
            "header is {} bytes; version 3 needs {HEADER_MIN}",
            bytes.len()
        )));
    }
    let magic: [u8; 4] = bytes[0..4]
        .try_into()
        .expect("four bytes are a magic array");
    if magic != MAGIC {
        return Err(Error::InvalidImage("missing QCOW2 magic".into()));
    }
    let version = read_u32(bytes, 4);
    if version != VERSION_3 {
        return Err(Error::InvalidImage(format!(
            "version {version} is not supported"
        )));
    }
    Geometry::new(read_u32(bytes, 20))
}

/// Parse the header cluster, which starts at file offset 0.
pub(crate) fn parse_header(bytes: &[u8]) -> Result<Header, Error> {
    let geometry = geometry(bytes)?;
    let header_length = read_u32(bytes, 100);
    if header_length < HEADER_MIN as u32 {
        return Err(Error::InvalidImage(format!(
            "header_length {header_length} is shorter than {HEADER_MIN}"
        )));
    }
    if bytes.len() < header_length as usize {
        return Err(Error::InvalidImage(
            "file is shorter than header_length".into(),
        ));
    }
    let crypt_method = read_u32(bytes, 32);
    if crypt_method != 0 {
        return Err(Error::InvalidImage(
            "encrypted images are not supported".into(),
        ));
    }
    let nb_snapshots = read_u32(bytes, 60);
    if nb_snapshots != 0 {
        return Err(Error::InvalidImage(
            "images with snapshots are not supported".into(),
        ));
    }
    let refcount_order = read_u32(bytes, 96);
    if refcount_order > 6 {
        return Err(Error::InvalidImage(format!(
            "refcount_order {refcount_order} is outside 0..=6"
        )));
    }

    let incompatible = read_u64(bytes, 72);
    if incompatible & !INCOMPAT_DIRTY != 0 {
        return Err(Error::InvalidImage(format!(
            "unsupported incompatible features {incompatible:#x}"
        )));
    }

    let backing_file_offset = read_u64(bytes, 8);
    let backing_file_size = read_u32(bytes, 16);
    let format = parse_extensions(&bytes[header_length as usize..])?;
    let backing = match (backing_file_size, format) {
        (0, None) => None,
        (0, Some(_)) => {
            return Err(Error::InvalidImage(
                "backing_format is set without a backing file".into(),
            ));
        }
        (size, format) => Some((read_backing_name(bytes, backing_file_offset, size)?, format)),
    };
    let header = Header {
        virtual_size: read_u64(bytes, 24),
        l1_size: read_u32(bytes, 36),
        l1_table_offset: read_u64(bytes, 40),
        refcount_table_offset: read_u64(bytes, 48),
        refcount_table_clusters: read_u32(bytes, 56),
        incompatible,
        refcount_order,
        backing,
    };
    check_tables(&header, &geometry)?;
    Ok(header)
}

/// The L1 table must cover the virtual size, and both tables must start on
/// a cluster boundary, as QEMU requires.
fn check_tables(header: &Header, geometry: &Geometry) -> Result<(), Error> {
    let needed = header
        .virtual_size
        .div_ceil(geometry.cluster_size * geometry.l2_entries);
    if u64::from(header.l1_size) < needed {
        return Err(Error::InvalidImage(format!(
            "L1 table of {} entries does not cover virtual size {}; it needs {needed}",
            header.l1_size, header.virtual_size
        )));
    }
    for (name, offset) in [
        ("L1 table", header.l1_table_offset),
        ("refcount table", header.refcount_table_offset),
    ] {
        check_aligned(name, offset, geometry)?;
    }
    Ok(())
}

/// A table or cluster at `offset` must start on a cluster boundary.
pub(crate) fn check_aligned(name: &str, offset: u64, geometry: &Geometry) -> Result<(), Error> {
    if geometry.offset_in_cluster(offset) != 0 {
        return Err(Error::InvalidImage(format!(
            "{name} offset {offset:#x} is not cluster aligned"
        )));
    }
    Ok(())
}

fn parse_extensions(mut rest: &[u8]) -> Result<Option<BackingKind>, Error> {
    let mut format = None;
    loop {
        if rest.len() < 8 {
            break;
        }
        let kind = read_u32(rest, 0);
        let length = read_u32(rest, 4) as usize;
        rest = &rest[8..];
        if kind == 0 {
            break;
        }
        if rest.len() < length {
            return Err(Error::InvalidImage(
                "header extension overruns the cluster".into(),
            ));
        }
        let data = &rest[..length];
        let padded = length.div_ceil(8) * 8;
        if rest.len() < padded {
            return Err(Error::InvalidImage(
                "header extension padding overruns the cluster".into(),
            ));
        }
        rest = &rest[padded..];
        if kind == BACKING_FORMAT_MAGIC {
            let text = std::str::from_utf8(data)
                .map_err(|_| Error::InvalidImage("backing_format is not utf-8".into()))?;
            format = Some(match text {
                "raw" => BackingKind::Raw,
                "qcow2" => BackingKind::Qcow2,
                other => {
                    return Err(Error::InvalidImage(format!(
                        "backing_format {other} is not supported"
                    )));
                }
            });
        }
    }
    Ok(format)
}

fn read_backing_name(bytes: &[u8], offset: u64, size: u32) -> Result<String, Error> {
    let offset = usize::try_from(offset)
        .map_err(|_| Error::InvalidImage("backing file offset does not fit".into()))?;
    let end = offset
        .checked_add(size as usize)
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| {
            Error::InvalidImage("backing file name overruns the header cluster".into())
        })?;
    let name = std::str::from_utf8(&bytes[offset..end])
        .map_err(|_| Error::InvalidImage("backing file name is not utf-8".into()))?;
    if name.contains("://") {
        return Err(Error::InvalidImage(
            "remote backing files are not supported".into(),
        ));
    }
    if name.is_empty() {
        return Err(Error::InvalidImage("backing file name is empty".into()));
    }
    Ok(name.to_string())
}

#[cfg(test)]
mod tests;
