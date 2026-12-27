//! The Send batch of a Connection: the PDUs that go on its socket together,
//! in one `sendmsg` that the Target thread makes itself (ADR-0152).

use riscsi_blockdev::ZeroCopy;
use uring::{send_direct, send_direct_more};

use super::*;

/// The most PDUs of one Send batch: each is a header and at most one data
/// segment, and one send takes [`MAX_SEND_RANGES`] of them.
pub(super) const MAX_BATCH_PDUS: usize = MAX_SEND_RANGES / 2;

/// A Send batch this long takes no further PDU: loopback puts at most 64 KiB
/// in one segment, so a longer one saves nothing.
pub(super) const FULL_BATCH_BYTES: usize = 64 * 1024;

/// A Data-In PDU with this much data may go in a zero-copy send (ADR-0154).
pub(super) const ZERO_COPY_BYTES: usize = 64 * 1024;

/// The PDUs that are on their way to the socket. Each has its sequence
/// numbers, so nothing can go ahead of it or drop it any more.
pub(super) struct SendBatch {
    /// The headers and data segments, in wire order. It keeps its capacity,
    /// so a warmed-up Connection allocates nothing for it.
    ranges: Vec<Transfer>,
    bytes: usize,
    pdus: usize,
    /// It takes no further PDU until it has been sent.
    full: bool,
    /// The last range is an IoBuf that nothing else needs, long enough for a
    /// zero-copy send.
    zero_copy: bool,
}

impl SendBatch {
    pub(super) fn new() -> Self {
        Self {
            ranges: Vec::with_capacity(MAX_SEND_RANGES),
            bytes: 0,
            pdus: 0,
            full: false,
            zero_copy: false,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.pdus == 0
    }

    pub(super) fn is_full(&self) -> bool {
        self.full
    }

    /// Everything in it is sent or given up: the ranges are taken out next.
    fn reset(&mut self) {
        self.bytes = 0;
        self.pdus = 0;
        self.full = false;
        self.zero_copy = false;
    }
}

/// How far a Send batch got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    /// All of it is on the socket.
    Whole,
    /// The socket had no room for the rest, which the ring now sends.
    Short,
    /// The Connection had nothing to send, or closed on the error.
    Nothing,
}

impl ConnectionSlot {
    /// Every PDU this Connection has numbered is on the socket.
    pub(super) fn all_sent(&self) -> bool {
        self.batch.is_empty() && !self.rest_on_ring && self.sending.is_none()
    }

    /// Something here goes on once a send ends, so the Connection's turn has
    /// to look.
    fn waits_on_send(&self) -> bool {
        self.sending.is_some()
            || self.held
            || !self.outgoing.is_empty()
            || self.fence.is_some()
            || !self.attention_fences.is_empty()
            || self.logout.is_some()
            || self.solicit_due
            || self.window_update_due
            || self.cleared_tasks_due
    }
}

impl TargetThreadState {
    /// Put one PDU, its header and its data segment if it has one, in the
    /// Connection's Send batch, whose socket is free. On failure the buffers
    /// go back and the Connection closes.
    pub(super) fn put_on_socket(
        &mut self,
        ring: &IORing,
        index: usize,
        (header, header_len): (Buffer, usize),
        data: Option<Segment>,
    ) {
        // One header buffer for each PDU, and the region holds this many.
        let most = MAX_BATCH_PDUS.min(self.pdu_buffer_depth);
        let connection = self
            .connections
            .get_mut(index)
            .and_then(Option::as_mut)
            .filter(|connection| !connection.closing);
        let Some(connection) = connection else {
            ring.give_back(header);
            if let Some(data) = data {
                ring.give_back(data.buffer);
            }
            return;
        };
        let header = Transfer::new(header, 0, header_len);
        let data = data.map(|data| Transfer::new(data.buffer, data.start, data.len));
        let (header, data) = match (header, data) {
            (Ok(header), None) => (header, None),
            (Ok(header), Some(Ok(data))) => (header, Some(data)),
            (header, data) => {
                let buffer = |range: Result<Transfer, uring::TransferError>| match range {
                    Ok(range) => range.into_buffer(),
                    Err(error) => error.buffer,
                };
                ring.give_back(buffer(header));
                if let Some(data) = data {
                    ring.give_back(buffer(data));
                }
                self.fault_close(ring, index, CloseCause::Internal(SEND_NOT_SCHEDULED));
                return;
            }
        };
        let first = connection.batch.is_empty();
        let batch = &mut connection.batch;
        batch.bytes += header.len();
        batch.ranges.push(header);
        batch.pdus += 1;
        // A send run that goes on waits for this PDU's buffer, or for the end
        // of its send.
        let mut full = connection.sending.is_some();
        if let Some(data) = data {
            batch.bytes += data.len();
            // The region has one such buffer for a send (ADR-0041).
            let pdu_buffer = data.buffer().region() == connection.data_region;
            full |= pdu_buffer;
            batch.zero_copy = data.len() >= ZERO_COPY_BYTES
                && !pdu_buffer
                && connection.sending.is_none()
                && !connection.copy_report.copied();
            batch.ranges.push(data);
        }
        batch.full = full || batch.pdus >= most || batch.bytes >= FULL_BATCH_BYTES;
        if first {
            self.batched.push(index);
        }
    }

    /// Send every Send batch, as the last thing before the ring waits. No turn
    /// runs now, so a Connection where more is to do gets one. Returns whether
    /// there was any batch.
    pub(super) fn send_batches(&mut self, ring: &IORing) -> bool {
        let any = !self.batched.is_empty();
        while let Some(index) = self.batched.pop() {
            let due = match self.send_batch(ring, index) {
                Sent::Whole => self
                    .connections
                    .get(index)
                    .and_then(Option::as_ref)
                    .is_some_and(ConnectionSlot::waits_on_send),
                // The turn submits the ring's send.
                Sent::Short => true,
                // A Connection that closed may have held commands back.
                Sent::Nothing => {
                    self.kick_waiting();
                    false
                }
            };
            if due {
                self.kick(index);
            }
        }
        any
    }

    /// Send the batch of the Connection whose turn this is, if it is full,
    /// and go on with what waited for it.
    pub(super) fn send_full_batch(&mut self, ring: &IORing, index: usize) {
        let full = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .is_some_and(|connection| connection.batch.is_full());
        if !full {
            return;
        }
        if let Some(position) = self.batched.iter().position(|other| *other == index) {
            self.batched.swap_remove(position);
        }
        if self.send_batch(ring, index) == Sent::Whole {
            self.after_send(ring, index);
        }
        // What followed a status, or a close, may let a command go on.
        self.kick_waiting();
    }

    /// Send the batch of the Connection at `index` with one direct send, or
    /// with one for all but the data segment at its end and a zero-copy send
    /// for that.
    fn send_batch(&mut self, ring: &IORing, index: usize) -> Sent {
        #[cfg(test)]
        let token = self.alloc_seq();
        #[cfg(test)]
        let recorder = self.recorder.clone();
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            return Sent::Nothing;
        };
        if connection.batch.is_empty() {
            return Sent::Nothing;
        }
        if connection.batch.zero_copy
            && let Some(sent) = self.send_zero_copy(ring, index)
        {
            return sent;
        }
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            return Sent::Nothing;
        };
        let Some(fd) = connection.fd.as_ref() else {
            self.fail_send(ring, index, CloseCause::Internal(SEND_NOT_SCHEDULED));
            return Sent::Nothing;
        };
        let sent = match send_direct(fd.as_fd(), &connection.batch.ranges) {
            Ok(sent) => sent,
            Err(error) => {
                self.fail_send(ring, index, CloseCause::Send(error));
                return Sent::Nothing;
            }
        };
        #[cfg(test)]
        trace_sent(
            recorder.as_ref(),
            token,
            connection.header_region,
            &connection.batch.ranges,
            sent,
        );
        // It counts as the Connection moving for its ping (ADR-0148).
        connection.nop.note_moved();
        if sent < connection.batch.bytes {
            let remaining = connection.batch.bytes;
            let ranges = std::mem::take(&mut connection.batch.ranges);
            connection.batch.reset();
            self.send_rest(ring, index, ranges, (sent, remaining));
            return Sent::Short;
        }
        connection.batch.reset();
        if connection.sending.is_none() {
            ring.give_back_ranges(&mut connection.batch.ranges);
        } else {
            let ranges = std::mem::take(&mut connection.batch.ranges);
            self.finish_ranges(ring, index, ranges);
        }
        Sent::Whole
    }

    /// Whether the IoBuf of `region` may go out in a zero-copy send. When
    /// that only lacks a spare IoBuf, more are added for the next one.
    fn allows_zero_copy(&mut self, ring: &IORing, region: BufferRegionId) -> bool {
        let entries = self.buffered_ios.iter().flatten();
        let spare_regions: usize = entries.map(|entry| entry.io.spare_regions()).sum();
        let mut entries = self.buffered_ios.iter_mut().flatten();
        // An Orphaned medium region has no binding, and its IoBufs are copied.
        let Some(entry) = entries.find(|entry| entry.io.has_region(region)) else {
            return false;
        };
        match entry.io.zero_copy(ring) {
            ZeroCopy::Allowed => true,
            ZeroCopy::NoSpare => {
                if spare_regions < SPARE_REGION_CAP as usize {
                    entry.io.add_spares(ring);
                }
                false
            }
            ZeroCopy::Refused => false,
        }
    }

    /// Send the batch of the Connection at `index`, whose last range goes in a
    /// zero-copy send behind the rest of it. `None` when it has to be copied,
    /// and nothing has been sent then.
    #[cold]
    #[inline(never)]
    fn send_zero_copy(&mut self, ring: &IORing, index: usize) -> Option<Sent> {
        let connection = self.connections.get(index)?.as_ref()?;
        let region = connection.batch.ranges.last()?.buffer().region();
        if !self.allows_zero_copy(ring, region) {
            return None;
        }
        let token = self.alloc_seq();
        #[cfg(test)]
        let recorder = self.recorder.clone();
        let connection = self.connections.get_mut(index)?.as_mut()?;
        let fd = connection.fd.as_ref()?;
        let raw = fd.as_raw_fd();
        let (data, before) = connection.batch.ranges.split_last()?;
        let before_bytes = connection.batch.bytes - data.len();
        let sent = match send_direct_more(fd.as_fd(), before) {
            Ok(sent) => sent,
            Err(error) => {
                self.fail_send(ring, index, CloseCause::Send(error));
                return Some(Sent::Nothing);
            }
        };
        // It counts as the Connection moving for its ping (ADR-0148).
        connection.nop.note_moved();
        if sent < before_bytes {
            // The socket is full, so what is left waits for it together.
            let remaining = connection.batch.bytes;
            #[cfg(test)]
            trace_sent(
                recorder.as_ref(),
                token,
                connection.header_region,
                &connection.batch.ranges,
                sent,
            );
            let ranges = std::mem::take(&mut connection.batch.ranges);
            connection.batch.reset();
            self.send_rest(ring, index, ranges, (sent, remaining));
            return Some(Sent::Short);
        }
        #[cfg(test)]
        trace_sent(
            recorder.as_ref(),
            token,
            connection.header_region,
            &connection.batch.ranges,
            connection.batch.bytes,
        );
        let data = connection.batch.ranges.pop()?;
        connection.batch.reset();
        ring.give_back_ranges(&mut connection.batch.ranges);
        let remaining = data.len();
        connection.rest_on_ring = true;
        connection.transmit = Some(InflightPdu {
            token,
            future: ring.send_zero_copy(raw, data, connection.copy_report.clone()),
            role: BufferRole::ZeroCopy,
            offset: 0,
            remaining,
        });
        connection.inflight_sockets += 1;
        Some(Sent::Short)
    }

    /// The zero-copy send of `remaining` bytes has ended. The ring returns the
    /// IoBuf once the initiator has acknowledged them. The kernel goes on
    /// after a short send by itself, so one that ends short has failed.
    #[cold]
    #[inline(never)]
    pub(super) fn on_zero_copy_sent(
        &mut self,
        ring: &IORing,
        index: usize,
        remaining: usize,
        result: Transferred,
    ) {
        let Transferred { value, carried } = result;
        let fault = match value {
            Ok(sent) if sent == remaining => None,
            Ok(_) => Some(io::ErrorKind::WriteZero.into()),
            Err(error) => Some(error),
        };
        // It comes back only when the kernel never took it.
        if let Carried::Buffer(buffer) = carried {
            ring.give_back(buffer);
        }
        if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
            connection.rest_on_ring = false;
        }
        match fault {
            Some(error) => self.fail_send(ring, index, CloseCause::Send(error)),
            None => self.after_send(ring, index),
        }
    }

    /// Only the first `sent` of the `remaining` bytes in `ranges` are on the
    /// socket. Give back what went whole, and let the ring send the rest once
    /// there is room. No PDU goes on the socket until it has.
    #[cold]
    #[inline(never)]
    fn send_rest(
        &mut self,
        ring: &IORing,
        index: usize,
        mut ranges: Vec<Transfer>,
        (sent, remaining): (usize, usize),
    ) {
        let mut left = sent;
        let whole = ranges
            .iter()
            .take_while(|range| {
                let gone = range.len() <= left;
                if gone {
                    left -= range.len();
                }
                gone
            })
            .count();
        for range in ranges.drain(..whole) {
            ring.give_back(range.into_buffer());
        }
        if left > 0 {
            let first = ranges.remove(0);
            let (offset, len) = (first.offset() + left, first.len() - left);
            match Transfer::new(first.into_buffer(), offset, len) {
                Ok(rest) => ranges.insert(0, rest),
                Err(error) => ring.give_back(error.buffer),
            }
        }
        let token = self.alloc_seq();
        let connection = self.connections.get_mut(index).and_then(Option::as_mut);
        let Some((connection, raw)) = connection.and_then(|connection| {
            let raw = connection.fd.as_ref()?.as_raw_fd();
            Some((connection, raw))
        }) else {
            ring.give_back_ranges(&mut ranges);
            return;
        };
        connection.rest_on_ring = true;
        connection.transmit = Some(InflightPdu {
            token,
            future: ring.send(raw, ranges).into_transferred(),
            role: BufferRole::Rest,
            offset: 0,
            remaining: remaining - sent,
        });
        connection.inflight_sockets += 1;
    }

    /// The ring's send of `remaining` bytes that a direct send left over has
    /// ended.
    pub(super) fn on_rest_sent(
        &mut self,
        ring: &IORing,
        index: usize,
        remaining: usize,
        result: Transferred,
    ) {
        let Transferred { value, carried } = result;
        let ranges = match carried {
            Carried::Ranges(ranges) => ranges,
            Carried::Buffer(buffer) => {
                ring.give_back(buffer);
                Vec::new()
            }
        };
        let fault = match value {
            Err(error) => Some(CloseCause::Send(error)),
            Ok(0) => Some(CloseCause::Send(io::ErrorKind::WriteZero.into())),
            Ok(sent) if sent > remaining || ranges.is_empty() => Some(CloseCause::Internal(
                "a send returned more bytes than it was given",
            )),
            Ok(sent) if sent < remaining => {
                self.send_rest(ring, index, ranges, (sent, remaining));
                return;
            }
            Ok(_) => None,
        };
        self.finish_ranges(ring, index, ranges);
        if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
            connection.rest_on_ring = false;
        }
        match fault {
            Some(cause) => self.fail_send(ring, index, cause),
            None => self.after_send(ring, index),
        }
    }

    /// Give back the buffers of a send that has ended, a read's IoBuf to the
    /// send run that goes on with it, and keep the `Vec` for the next batch.
    ///
    /// Only the last range can be of that run: its PDU ends a batch. One
    /// before it may be the IoBuf of another read.
    fn finish_ranges(&mut self, ring: &IORing, index: usize, mut ranges: Vec<Transfer>) {
        let last = ranges.pop();
        ring.give_back_ranges(&mut ranges);
        if let Some(last) = last {
            self.put_back_data(ring, index, last.into_buffer());
        }
        if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
            connection.batch.ranges = ranges;
        }
    }

    /// Everything numbered is on the socket: the send run goes on, and then
    /// what waited for the socket.
    fn after_send(&mut self, ring: &IORing, index: usize) {
        self.resume_send_run(ring, index);
        self.release_held(ring, index);
        // A READ that could not be scheduled is retried here.
        if self.resume_receive(ring, index).is_err() {
            self.fault_close(ring, index, CloseCause::Internal(RECEIVE_NOT_SCHEDULED));
        }
    }

    /// Go on with the send run whose last PDU has been sent, if there is one:
    /// with its next PDU, or with what follows its status.
    pub(super) fn resume_send_run(&mut self, ring: &IORing, index: usize) {
        let due = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .is_some_and(|connection| {
                connection.sending.is_some()
                    && connection.batch.is_empty()
                    && !connection.rest_on_ring
                    && !connection.closing
            });
        if !due {
            return;
        }
        if !self.sending_has_rest(index) {
            self.finish_burst(ring, index);
        } else if self.packetize_and_send(ring, index).is_err() {
            self.fault_close(ring, index, CloseCause::Internal(SEND_NOT_SCHEDULED));
        }
    }

    /// A send failed, which closes the Connection.
    #[cold]
    #[inline(never)]
    fn fail_send(&mut self, ring: &IORing, index: usize, cause: CloseCause) {
        self.discard_batch(ring, index);
        self.fault_close(ring, index, cause);
    }

    /// Send what a Connection that closes has numbered, as far as the socket
    /// takes it now, and give the buffers back.
    pub(super) fn send_last_batch(&mut self, ring: &IORing, index: usize) {
        let Some(connection) = self.connections.get(index).and_then(Option::as_ref) else {
            return;
        };
        if connection.batch.is_empty() {
            return;
        }
        if let Some(fd) = connection.fd.as_ref() {
            // The Connection closes whatever comes of it.
            let _ = send_direct(fd.as_fd(), &connection.batch.ranges);
        }
        self.discard_batch(ring, index);
    }

    /// Go on as if one direct send had put the first `sent` bytes of the batch
    /// on the socket.
    #[cfg(test)]
    pub(super) fn pretend_sent(&mut self, ring: &IORing, index: usize, sent: usize) {
        let connection = self.connections[index].as_mut().expect("connection");
        let remaining = connection.batch.bytes;
        let ranges = std::mem::take(&mut connection.batch.ranges);
        connection.batch.reset();
        self.send_rest(ring, index, ranges, (sent, remaining));
    }

    /// Give back every buffer in the batch, which is not sent.
    pub(super) fn discard_batch(&mut self, ring: &IORing, index: usize) {
        if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
            connection.batch.reset();
            ring.give_back_ranges(&mut connection.batch.ranges);
        }
    }
}

/// Record each PDU that has bytes among the first `sent` of `ranges`, as the
/// test's trace of what went on the socket. A PDU starts at its header.
#[cfg(test)]
pub(super) fn trace_sent(
    recorder: Option<&IoRecorder>,
    token: u64,
    header_region: BufferRegionId,
    ranges: &[Transfer],
    sent: usize,
) {
    let Some(recorder) = recorder else {
        return;
    };
    // Snapshot before copying a buffer, so that the trace's own allocations
    // are not charged to the interval that ends here.
    let allocs = crate::alloc_count::allocations();
    let copies = command::payload_copies();
    let mut left = sent;
    let mut at = 0;
    while at < ranges.len() && left > 0 {
        let first = &ranges[at];
        let joined = first.buffer().region() == header_region
            && ranges
                .get(at + 1)
                .is_some_and(|next| next.buffer().region() != header_region);
        let end = at + 1 + usize::from(joined);
        let len: usize = ranges[at..end].iter().map(Transfer::len).sum();
        let transferred = len.min(left);
        recorder.borrow_mut()(IoTrace {
            kind: "write",
            token,
            transferred,
            buffer_index: first.buffer().index(),
            bytes: first.buffer().as_slice().to_vec(),
            joined,
            allocs,
            copies,
        });
        left -= transferred;
        at = end;
    }
}
