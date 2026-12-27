//! What GET LBA STATUS learns of a Block Device's map (ADR-0114).
//!
//! A scan writes the extents it finds into the medium buffer of its command,
//! so it runs as any other medium transfer, and [`read_lba_status`] reads them
//! back once it has finished.

use uring::{Buffer, Buffers, Completion, IORing};

use crate::error::Error;
use crate::transfer::{MediumTransfer, TransferStep};

/// Bytes of the buffer before the first extent: where the scan stopped, and
/// how many extents follow.
const HEADER_LEN: usize = 16;
/// Bytes of one extent: its LBA, its block count and its state.
const EXTENT_LEN: usize = 24;

/// What one run of LBAs is on the medium.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LbaState {
    /// Each LBA holds stored data, the Block Device's own or a Backing
    /// file's.
    Mapped,
    /// Each LBA holds no stored data, and a read of it returns zeros.
    Deallocated,
    /// The backend cannot tell.
    Unknown,
}

impl LbaState {
    const fn code(self) -> u8 {
        match self {
            Self::Mapped => 0,
            Self::Deallocated => 1,
            Self::Unknown => 2,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Mapped),
            1 => Some(Self::Deallocated),
            2 => Some(Self::Unknown),
            _ => None,
        }
    }

    /// The state of a logical block whose bytes are in `self` and `other`:
    /// it is deallocated only when all of them are.
    const fn with(self, other: Self) -> Self {
        match (self, other) {
            (Self::Mapped, _) | (_, Self::Mapped) => Self::Mapped,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            _ => Self::Deallocated,
        }
    }
}

/// A run of LBAs in one state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LbaExtent {
    pub lba: u64,
    pub blocks: u64,
    pub state: LbaState,
}

/// Which states a scan reports, and how many extents of them it may return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LbaStatusAsk {
    pub mapped: bool,
    pub deallocated: bool,
    pub unknown: bool,
    /// The most extents to return.
    pub extents: usize,
}

impl LbaStatusAsk {
    const fn wants(&self, state: LbaState) -> bool {
        match state {
            LbaState::Mapped => self.mapped,
            LbaState::Deallocated => self.deallocated,
            LbaState::Unknown => self.unknown,
        }
    }
}

/// What a finished scan found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LbaStatusScan {
    /// Every LBA below this one was looked at: the capacity in blocks when
    /// the scan reached the end of the medium.
    pub end_lba: u64,
    /// The extents of the asked states, in LBA order.
    pub extents: Vec<LbaExtent>,
}

/// Read back what a finished scan wrote into `buf`.
pub fn read_lba_status(buf: &[u8]) -> Result<LbaStatusScan, Error> {
    let corrupt = || Error::InvalidIo("LBA status buffer is malformed".into());
    let header = buf.get(..HEADER_LEN).ok_or_else(corrupt)?;
    let end_lba = u64::from_le_bytes(header[..8].try_into().map_err(|_| corrupt())?);
    let count = u32::from_le_bytes(header[8..12].try_into().map_err(|_| corrupt())?) as usize;
    let records = buf
        .get(HEADER_LEN..HEADER_LEN + count * EXTENT_LEN)
        .ok_or_else(corrupt)?;
    let extents = records
        .as_chunks::<EXTENT_LEN>()
        .0
        .iter()
        .map(|record| {
            Ok(LbaExtent {
                lba: u64::from_le_bytes(record[..8].try_into().map_err(|_| corrupt())?),
                blocks: u64::from_le_bytes(record[8..16].try_into().map_err(|_| corrupt())?),
                state: LbaState::from_code(record[16]).ok_or_else(corrupt)?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(LbaStatusScan { end_lba, extents })
}

/// The extents of a scan, built from runs of bytes and written into its
/// buffer.
///
/// A logical block is mapped when any of its bytes is, and deallocated only
/// when all of them are. Adjacent blocks in one asked state make one extent.
/// Once the asked number of extents is reached, a run that would start
/// another ends the scan at its LBA.
pub(crate) struct ExtentLog {
    ask: LbaStatusAsk,
    block_size: u64,
    /// The most extents the ask and the buffer allow.
    room: usize,
    /// Byte offset of the next run.
    next: u64,
    /// The state of the bytes so far of the block `next` falls inside.
    partial: Option<LbaState>,
    /// The asked extent still growing.
    open: Option<LbaExtent>,
    written: usize,
    /// The LBA where the scan ended because the extents were all taken.
    stopped: Option<u64>,
}

impl ExtentLog {
    /// A log for a scan from byte `offset`, a logical block boundary, into a
    /// buffer of `buffer_len` bytes.
    pub(crate) fn new(ask: LbaStatusAsk, block_size: u64, offset: u64, buffer_len: usize) -> Self {
        let fits = buffer_len.saturating_sub(HEADER_LEN) / EXTENT_LEN;
        Self {
            ask,
            block_size: block_size.max(1),
            room: ask.extents.min(fits),
            next: offset,
            partial: None,
            open: None,
            written: 0,
            stopped: None,
        }
    }

    /// The scan has taken every extent it may return.
    pub(crate) const fn is_full(&self) -> bool {
        self.stopped.is_some()
    }

    /// An extent of an asked state has started.
    pub(crate) const fn found(&self) -> bool {
        self.written > 0 || self.open.is_some()
    }

    /// The next `len` bytes are in `state`.
    pub(crate) fn add(&mut self, buf: &mut [u8], len: u64, state: LbaState) {
        let mut left = len;
        while left > 0 && self.stopped.is_none() {
            let in_block = self.next % self.block_size;
            let lba = self.next / self.block_size;
            if in_block != 0 || left < self.block_size {
                let piece = left.min(self.block_size - in_block);
                let combined = self.partial.map_or(state, |partial| partial.with(state));
                self.next += piece;
                left -= piece;
                if self.next.is_multiple_of(self.block_size) {
                    self.partial = None;
                    self.blocks(buf, lba, 1, combined);
                } else {
                    self.partial = Some(combined);
                }
                continue;
            }
            let blocks = left / self.block_size;
            self.next += blocks * self.block_size;
            left -= blocks * self.block_size;
            self.blocks(buf, lba, blocks, state);
        }
    }

    /// Write what the scan found, up to where it got.
    pub(crate) fn finish(mut self, buf: &mut [u8]) {
        let end_lba = self.stopped.unwrap_or(self.next / self.block_size);
        self.close(buf);
        buf[..8].copy_from_slice(&end_lba.to_le_bytes());
        let count = u32::try_from(self.written).unwrap_or(u32::MAX);
        buf[8..12].copy_from_slice(&count.to_le_bytes());
    }

    fn blocks(&mut self, buf: &mut [u8], lba: u64, blocks: u64, state: LbaState) {
        if !self.ask.wants(state) {
            self.close(buf);
            return;
        }
        if let Some(open) = self.open.as_mut()
            && open.state == state
            && open.lba + open.blocks == lba
        {
            open.blocks += blocks;
            return;
        }
        if self.written + usize::from(self.open.is_some()) >= self.room {
            self.stopped = Some(lba);
            return;
        }
        self.close(buf);
        self.open = Some(LbaExtent { lba, blocks, state });
    }

    fn close(&mut self, buf: &mut [u8]) {
        let Some(extent) = self.open.take() else {
            return;
        };
        let at = HEADER_LEN + self.written * EXTENT_LEN;
        let record = &mut buf[at..at + EXTENT_LEN];
        record[..8].copy_from_slice(&extent.lba.to_le_bytes());
        record[8..16].copy_from_slice(&extent.blocks.to_le_bytes());
        record[16] = extent.state.code();
        record[17..].fill(0);
        self.written += 1;
    }
}

/// A scan answered without any ring operation: it finishes on its first
/// poll.
pub(crate) struct AnsweredScan {
    buffers: Vec<Buffer>,
}

impl AnsweredScan {
    pub(crate) fn new(buf: Buffer, scratch: Option<Buffer>) -> Self {
        let mut buffers = vec![buf];
        buffers.extend(scratch);
        Self { buffers }
    }

    /// The buffer the scan writes into.
    pub(crate) fn buffer_mut(&mut self) -> &mut [u8] {
        self.buffers[0].as_mut_slice()
    }
}

impl MediumTransfer for AnsweredScan {
    fn poll(&mut self, _ring: &IORing, done: Option<Completion>) -> Result<TransferStep, Error> {
        if done.is_some() {
            return Err(Error::InvalidIo(
                "an answered LBA status scan has no operation".into(),
            ));
        }
        Ok(TransferStep::Finished)
    }

    fn take_all(&mut self) -> Buffers {
        std::mem::take(&mut self.buffers).into_iter().collect()
    }
}

#[cfg(test)]
mod tests;
