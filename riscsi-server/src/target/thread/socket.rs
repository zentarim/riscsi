//! PDU receive and transmit on a Connection's socket (ADR-0040, ADR-0041).

use super::*;

/// The kinds of request of which a Connection takes one at a time while its
/// answer waits in the Transmit queue (RFC 7143 4.2.2.1). A second one waits
/// first in the Receive buffer (`held`), and taking PDUs stops until the
/// first answer is on the socket.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Asked {
    /// A NOP-Out that asks for a NOP-In.
    Nop,
    Text,
    TaskManagement,
}

impl Asked {
    /// The kind of request a PDU of the initiator is, from its BHS.
    pub(super) fn of_request(bhs: &[u8]) -> Option<Self> {
        let opcode = *bhs.first()? & 0x3F;
        if opcode == PduOpcode::NopOut as u8 {
            let itt = bhs.get(16..20)?;
            (itt != RESERVED_TTT.to_be_bytes()).then_some(Self::Nop)
        } else if opcode == PduOpcode::TextRequest as u8 {
            Some(Self::Text)
        } else if opcode == PduOpcode::ScsiTaskManagement as u8 {
            Some(Self::TaskManagement)
        } else {
            None
        }
    }
}

impl Outgoing {
    /// The kind of request this PDU answers.
    fn answers(&self) -> Option<Asked> {
        match self {
            Self::NopIn { .. } => Some(Asked::Nop),
            Self::Text(_) => Some(Asked::Text),
            Self::TaskManagement { .. } => Some(Asked::TaskManagement),
            Self::Reject { header, .. } => Asked::of_request(header),
            Self::Status { .. } | Self::R2t { .. } | Self::Ping => None,
        }
    }
}

impl Incoming {
    /// The BHS of the first PDU not yet taken, if all of it has arrived.
    fn first_bhs(&self) -> Option<[u8; BHS_LENGTH]> {
        let buffer = self.buffer.as_ref()?;
        copy_bhs(buffer.as_slice().get(self.start..self.end)?)
    }

    /// The first `len` bytes not yet taken, if all of them have arrived.
    fn first_bytes(&self, len: usize) -> Option<&[u8]> {
        let buffer = self.buffer.as_ref()?;
        let end = self.start.checked_add(len).filter(|&end| end <= self.end)?;
        buffer.as_slice().get(self.start..end)
    }
}

impl ConnectionSlot {
    /// The next PDU can be taken from the Receive buffer: it is here, no
    /// receive is in flight, no PDU waits, and the Connection is open.
    fn takes_incoming(&self) -> bool {
        !self.closing
            && !self.held
            && self.receive.is_none()
            && self.parked_header.is_none()
            && self.incoming.buffer.is_some()
    }

    /// A PDU can go on the socket now: the Send batch takes it, no command's
    /// Data-In is under way, and the ring sends nothing.
    pub(super) fn socket_free(&self) -> bool {
        !self.rest_on_ring && self.sending.is_none() && !self.batch.is_full()
    }

    /// Take the first status in the Transmit queue that `pick` chooses, with
    /// the Data-In it would have carried and what would have followed it.
    pub(super) fn take_queued_status(
        &mut self,
        mut pick: impl FnMut(&Admitted) -> bool,
    ) -> Option<(Admitted, DataIn, AfterSend)> {
        let position = self.outgoing.iter().position(
            |outgoing| matches!(outgoing, Outgoing::Status { admitted, .. } if pick(admitted)),
        )?;
        match self.outgoing.remove(position)? {
            Outgoing::Status {
                admitted,
                data_in,
                after,
                ..
            } => Some((admitted, data_in, after)),
            _ => None,
        }
    }

    /// The statuses in the Transmit queue, which have not started.
    pub(super) fn queued_responses_mut(&mut self) -> impl Iterator<Item = &mut Respond> {
        self.outgoing
            .iter_mut()
            .filter_map(|outgoing| match outgoing {
                Outgoing::Status { response, .. } => Some(response),
                _ => None,
            })
    }
}

impl TargetThreadState {
    /// Take every complete PDU the Receive buffer holds, in order, then
    /// read more into it (ADR-0041). Nothing is taken while a READ or the
    /// receive of a data segment is in flight, while the first PDU waits
    /// (`held`), or once the Connection closes.
    pub(super) fn resume_receive(&mut self, ring: &IORing, index: usize) -> Result<(), String> {
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            return Err("connection missing".into());
        };
        if !connection.takes_incoming() || connection.incoming.parsing {
            return Ok(());
        }
        connection.incoming.parsing = true;
        while self.take_incoming(ring, index) {}
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            return Ok(());
        };
        connection.incoming.parsing = false;
        if !connection.takes_incoming() {
            return Ok(());
        }
        self.read_incoming(ring, index)
    }

    /// Take the first PDU in the Receive buffer, if it is all there and can
    /// be taken now. Returns whether the next one may be taken too.
    fn take_incoming(&mut self, ring: &IORing, index: usize) -> bool {
        let Some(connection) = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .filter(|connection| connection.takes_incoming())
        else {
            return false;
        };
        let header_digest = connection.header_digest;
        let header_len = bhs_buffer_len(header_digest);
        let max_recv = connection.max_recv_data_segment_length;
        let Incoming {
            buffer: Some(buffer),
            start,
            end,
            ..
        } = &connection.incoming
        else {
            return false;
        };
        if end - start < header_len {
            return false;
        }
        let bytes = &buffer.as_slice()[*start..*start + header_len];
        let bhs =
            copy_bhs(bytes).filter(|_| header_accepted(bytes, header_digest, header_len, max_recv));
        let Some(bhs) = bhs else {
            return self.take_refused(ring, index);
        };
        // Read before anything can hold this PDU: an initiator waiting for a
        // response may send nothing after it (ADR-0075).
        if self.note_exp_stat_sn(index, bhs_exp_stat_sn(&bhs)) {
            self.release_held(ring, index);
        }
        let holds = self.holds_incoming(index, &bhs);
        let Some(connection) = self
            .connections
            .get_mut(index)
            .and_then(Option::as_mut)
            .filter(|connection| connection.takes_incoming())
        else {
            return false;
        };
        if holds {
            connection.held = true;
            return false;
        }
        connection.incoming.start += header_len;
        self.take_header(ring, index, bhs);
        true
    }

    /// The first PDU in the Receive buffer has a header that
    /// [`header_accepted`] refuses. One whose opcode the Session does not
    /// serve is taken as far as its data segment, to be rejected (ADR-0151).
    /// Any other closes the Connection. Returns whether the next PDU may be
    /// taken too.
    #[cold]
    #[inline(never)]
    fn take_refused(&mut self, ring: &IORing, index: usize) -> bool {
        let Some(connection) = self.connections.get(index).and_then(Option::as_ref) else {
            return false;
        };
        let header_digest = connection.header_digest;
        let header_len = bhs_buffer_len(header_digest);
        let max_recv = connection.max_recv_data_segment_length;
        let Some(bytes) = connection.incoming.first_bytes(header_len) else {
            return false;
        };
        let Some(bhs) = unserved_header(bytes, header_digest, header_len, max_recv) else {
            let cause = header_fault(bytes, header_digest, header_len, max_recv);
            self.fault_close(ring, index, cause);
            return false;
        };
        // Of the PDUs riscsi does not serve, only a SNACK Request has a
        // layout RFC 7143 gives, with ExpStatSN where every initiator PDU
        // has it (11.16).
        if bhs_opcode(&bhs) == PduOpcode::SnackRequest as u8
            && self.note_exp_stat_sn(index, bhs_exp_stat_sn(&bhs))
        {
            self.release_held(ring, index);
        }
        let holds = self.holds_incoming(index, &bhs);
        let Some(connection) = self
            .connections
            .get_mut(index)
            .and_then(Option::as_mut)
            .filter(|connection| connection.takes_incoming())
        else {
            return false;
        };
        if holds {
            connection.held = true;
            return false;
        }
        connection.incoming.start += header_len;
        let data_len = data_segment_read_len(bhs_data_segment_length(&bhs), connection.data_digest);
        if data_len == 0 {
            self.accept_pdu(ring, index, bhs, None);
            return true;
        }
        // The data segment is read whole, so that the next PDU frames, and
        // its Data-Digest checked (RFC 7143 7.8).
        let Some(data) = self.checkout_data(ring, index, PduDirection::Receive) else {
            self.fault_close(
                ring,
                index,
                CloseCause::Internal("no buffer for a data segment"),
            );
            return false;
        };
        self.fill_segment(ring, index, bhs, (data, BufferRole::Data), (0, data_len));
        true
    }

    /// Schedule a READ into the free end of the Receive buffer, after moving
    /// the bytes of a partial BHS that it still holds to its front.
    fn read_incoming(&mut self, ring: &IORing, index: usize) -> Result<(), String> {
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            return Err("connection missing".into());
        };
        let Some(mut buffer) = connection.incoming.buffer.take() else {
            return Ok(());
        };
        let Incoming { start, end, .. } = connection.incoming;
        if start > 0 {
            buffer.as_mut_slice().copy_within(start..end, 0);
        }
        let kept = end - start;
        connection.incoming.start = 0;
        connection.incoming.end = kept;
        let request = SocketRequest {
            role: BufferRole::Incoming,
            offset: kept,
            remaining: buffer.len() - kept,
        };
        match self.schedule_receive(ring, index, buffer, request) {
            Ok(()) => Ok(()),
            Err(failed) => {
                if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
                    connection.incoming.buffer = Some(failed);
                } else {
                    ring.give_back(failed);
                }
                Err("receive schedule failed".into())
            }
        }
    }

    /// Schedule one receive. On failure the buffer is returned to the caller,
    /// not to the region.
    fn schedule_receive(
        &mut self,
        ring: &IORing,
        index: usize,
        buffer: Buffer,
        request: SocketRequest,
    ) -> Result<(), Buffer> {
        if request.remaining == 0 {
            return Err(buffer);
        }
        let transfer = match Transfer::new(buffer, request.offset, request.remaining) {
            Ok(transfer) => transfer,
            Err(error) => return Err(error.buffer),
        };
        let raw = self.connections.get(index).and_then(|slot| {
            slot.as_ref()
                .and_then(|connection| connection.fd.as_ref().map(AsRawFd::as_raw_fd))
        });
        let Some(raw) = raw else {
            return Err(transfer.into_buffer());
        };
        let token = self.alloc_seq();
        // An IoBuf is received into by address: its region may be orphaned
        // while the receive is in flight (ADR-0136).
        let future = if request.role.is_iobuf() {
            ring.receive(raw, transfer).into_transferred()
        } else {
            ring.read(raw, transfer).into_transferred()
        };
        let inflight = InflightPdu {
            token,
            future,
            role: request.role,
            offset: request.offset,
            remaining: request.remaining,
        };
        if let Some(connection) = self.connections[index].as_mut() {
            connection.receive = Some(inflight);
            connection.inflight_sockets += 1;
        }
        Ok(())
    }

    /// Give back a buffer a transmit held: a read's IoBuf to its send run,
    /// whose next Data-In goes from it, and a PDU buffer to its region.
    pub(super) fn put_back_data(&mut self, ring: &IORing, index: usize, buffer: Buffer) {
        let region = buffer.region();
        let refused = match self.connections.get_mut(index).and_then(Option::as_mut) {
            Some(connection)
                if region != connection.data_region && region != connection.header_region =>
            {
                match connection.sending.as_mut() {
                    Some(run) => run.data_in.take_back(buffer),
                    None => Err(buffer),
                }
            }
            _ => Err(buffer),
        };
        if let Err(buffer) = refused {
            ring.give_back(buffer);
        }
    }

    pub(super) fn on_socket(&mut self, ring: &IORing, index: usize, done: SocketDone) -> Step {
        let closing = self
            .connections
            .get(index)
            .and_then(|slot| slot.as_ref())
            .is_none_or(|connection| connection.closing);
        if closing {
            return self.finish_pdu_abort(ring, index, done.direction, done.result);
        }
        self.dec_socket(index);
        // Taken apart here, so that the handlers need no SocketDone of their
        // own.
        let SocketDone {
            direction,
            role,
            offset,
            remaining,
            result,
        } = done;
        match direction {
            PduDirection::Receive => {
                self.on_receive_event(ring, index, role, offset, remaining, result)
            }
            PduDirection::Transmit if role == BufferRole::ZeroCopy => {
                self.on_zero_copy_sent(ring, index, remaining, result);
                Step::Continue
            }
            PduDirection::Transmit => {
                self.on_rest_sent(ring, index, remaining, result);
                Step::Continue
            }
        }
    }

    pub(super) fn on_receive_event(
        &mut self,
        ring: &IORing,
        index: usize,
        role: BufferRole,
        offset: usize,
        remaining: usize,
        result: Transferred,
    ) -> Step {
        let Transferred {
            value,
            carried: Carried::Buffer(buffer),
        } = result
        else {
            // A read holds one buffer.
            give_back_transferred(ring, result);
            self.fault_close(
                ring,
                index,
                CloseCause::Internal("a receive carried no buffer"),
            );
            return Step::Continue;
        };
        // A peer that closes with data unread resets the connection, and that
        // ends it as surely as a zero-length read: no read is armed after this.
        let Ok(transferred) = value else {
            self.idle_receive(ring, index, buffer);
            self.fault_close(ring, index, failure(value, CloseCause::Receive));
            return Step::Continue;
        };
        // A zero-length read is the peer closing the TCP connection.
        if transferred == 0 || transferred > remaining {
            self.idle_receive(ring, index, buffer);
            let cause = if transferred == 0 {
                CloseCause::PeerClosed
            } else {
                CloseCause::Internal("a receive returned more bytes than it asked for")
            };
            self.fault_close(ring, index, cause);
            return Step::Continue;
        }
        if role == BufferRole::Incoming {
            self.finish_incoming(ring, index, buffer, transferred);
            return Step::Continue;
        }
        if transferred < remaining {
            self.go_on_receiving(
                ring,
                index,
                buffer,
                SocketRequest {
                    role,
                    offset: offset + transferred,
                    remaining: remaining - transferred,
                },
            );
            return Step::Continue;
        }
        let header = self
            .connections
            .get_mut(index)
            .and_then(Option::as_mut)
            .and_then(|connection| connection.parked_header.take());
        match header {
            Some(bhs) => self.finish_segment(ring, index, bhs, (buffer, role)),
            None => {
                self.give_back_unreceived(ring, index, role, buffer);
                self.fault_close(
                    ring,
                    index,
                    CloseCause::Internal("a received data segment had no header"),
                );
            }
        }
        Step::Continue
    }

    /// A PDU with this header has to wait, and no PDU behind it is taken
    /// until it is. This bounds the Transmit queue:
    ///
    /// - A request waits while the answer to one of its kind is still in the
    ///   queue, or a Task Management Function while ABORT TASK waits for its
    ///   Ring operation (RFC 7143 4.2.2.1).
    /// - Every header waits while a Reject is still in the queue, since any
    ///   PDU can earn one. A Reject is never fenced, so it only waits for
    ///   the socket.
    /// - Every header waits once a Logout Request or a TARGET COLD RESET has
    ///   been accepted (ADR-0095).
    ///
    /// Nothing else stops taking PDUs: what clears a Response Fence can only
    /// arrive if PDUs are taken.
    pub(super) fn holds_incoming(&self, index: usize, bhs: &[u8]) -> bool {
        let Some(connection) = self.connections.get(index).and_then(Option::as_ref) else {
            return false;
        };
        if connection.logout.is_some() {
            return true;
        }
        if connection.outgoing.is_empty() && connection.pending_abort.is_none() {
            return false;
        }
        if connection
            .outgoing
            .iter()
            .any(|outgoing| matches!(outgoing, Outgoing::Reject { .. }))
        {
            return true;
        }
        let Some(asked) = Asked::of_request(bhs) else {
            return false;
        };
        (asked == Asked::TaskManagement && connection.pending_abort.is_some())
            || connection
                .outgoing
                .iter()
                .any(|outgoing| outgoing.answers() == Some(asked))
    }

    /// The socket is free, so what waited for it can go, oldest first.
    pub(super) fn release_held(&mut self, ring: &IORing, index: usize) {
        // Before anything that waited: a status it drops must not go out.
        self.end_cleared_tasks(ring, index);
        // First, since it may clear the fence of a status held here, and the
        // Task Management Function Response goes ahead of that status.
        self.advance_fence(ring, index);
        self.send_queued(ring, index);
        self.send_window_update(ring, index);
        // After the status and the Task Management Function Response, which go
        // out ahead of the Logout Response.
        self.advance_logout(ring, index);
        // What was held ahead of a CmdSN gap came before the held PDU.
        self.deliver_due(ring, index);
        let due = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .filter(|connection| !connection.closing && connection.held)
            .and_then(|connection| connection.incoming.first_bhs())
            .is_some_and(|bhs| !self.holds_incoming(index, &bhs));
        if !due {
            return;
        }
        if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
            connection.held = false;
        }
        if self.resume_receive(ring, index).is_err() {
            self.fault_close(ring, index, CloseCause::Internal(RECEIVE_NOT_SCHEDULED));
        }
    }

    /// Where the PDU that goes on the socket next stands in the Transmit
    /// queue. A status behind the Response Fence of its LU waits, and what is
    /// behind it passes. So does the status the fence holds itself, which
    /// goes in the fence's own step (ADR-0118).
    #[inline(never)]
    fn next_queued(&self, index: usize) -> Option<usize> {
        let connection = self.connections.get(index)?.as_ref()?;
        if connection
            .fence
            .as_ref()
            .is_some_and(ResponseFence::holds_status)
        {
            return self.next_queued_past_held(index);
        }
        connection
            .outgoing
            .iter()
            .position(|outgoing| match outgoing {
                Outgoing::Status { admitted, .. } => !self.fences(index, &admitted.lun),
                _ => true,
            })
    }

    /// [`Self::next_queued`] while the Connection's fence holds a status of
    /// its own, which only the fence's step sends.
    #[cold]
    #[inline(never)]
    fn next_queued_past_held(&self, index: usize) -> Option<usize> {
        let connection = self.connections.get(index)?.as_ref()?;
        let fence = connection.fence.as_ref()?;
        connection
            .outgoing
            .iter()
            .position(|outgoing| match outgoing {
                Outgoing::Status { admitted, .. } => {
                    !self.fences(index, &admitted.lun) && !fence.awaits_response(admitted.itt)
                }
                _ => true,
            })
    }

    /// Queue a PDU, or send it at once when the socket is free and nothing
    /// waits ahead of it. First ready, first sent.
    pub(super) fn queue(&mut self, ring: &IORing, index: usize, outgoing: Outgoing) {
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            return;
        };
        if connection.closing {
            return;
        }
        if connection.outgoing.is_empty() && connection.socket_free() {
            self.send_outgoing(ring, index, outgoing);
            return;
        }
        connection.outgoing.push_back(outgoing);
        self.send_queued(ring, index);
    }

    /// Put what the Transmit queue holds on the socket, oldest first, while
    /// the socket is free.
    pub(super) fn send_queued(&mut self, ring: &IORing, index: usize) {
        loop {
            let waiting = self
                .connections
                .get(index)
                .and_then(Option::as_ref)
                .is_some_and(|connection| !connection.outgoing.is_empty());
            if !waiting || !self.side_transmit_free(index) {
                return;
            }
            let Some(position) = self.next_queued(index) else {
                return;
            };
            let outgoing = self.connections[index]
                .as_mut()
                .and_then(|connection| connection.outgoing.remove(position));
            let Some(outgoing) = outgoing else {
                return;
            };
            self.send_outgoing(ring, index, outgoing);
        }
    }

    /// Put one PDU of the Transmit queue on the socket, which is free.
    fn send_outgoing(&mut self, ring: &IORing, index: usize, outgoing: Outgoing) {
        match outgoing {
            Outgoing::Status {
                admitted,
                response,
                admission,
                data_in,
                after,
            } => {
                self.start_status(ring, index, admitted, response, admission, data_in, after);
            }
            Outgoing::R2t { task_index, itt } => {
                if matches!(
                    self.send_r2t(ring, index, task_index, itt),
                    SendStart::NoBuffer
                ) {
                    self.fault_close(ring, index, CloseCause::Internal("no buffer for an R2T"));
                }
            }
            Outgoing::TaskManagement { itt, response } => {
                let (stat_sn, exp_cmd_sn) = self.sn_pair(index);
                let max_cmd_sn = self.max_cmd_sn(index);
                let bhs =
                    encode_task_management_response(itt, response, stat_sn, exp_cmd_sn, max_cmd_sn);
                self.send_side_pdu(ring, index, &bhs, &[], true);
            }
            Outgoing::NopIn { itt, payload } => {
                self.send_nop_in(ring, index, itt, RESERVED_TTT, &payload, true);
            }
            Outgoing::Ping => self.send_nop_ping(ring, index),
            Outgoing::Reject { reason, header } => {
                let (stat_sn, exp_cmd_sn) = self.sn_pair(index);
                let max_cmd_sn = self.max_cmd_sn(index);
                let reject = encode_reject(reason, stat_sn, exp_cmd_sn, max_cmd_sn, BHS_LENGTH);
                self.send_side_pdu(ring, index, &reject, &header, true);
            }
            Outgoing::Text(reply) => self.send_text_response(ring, index, reply),
        }
    }

    /// Drop every status in the Transmit queue, as a Connection that closes
    /// or logs out does. Each task slot is given up with its status.
    pub(super) fn drop_queued_statuses(&mut self, ring: &IORing, index: usize) {
        while let Some((admitted, data_in, after)) = self
            .connections
            .get_mut(index)
            .and_then(Option::as_mut)
            .and_then(|connection| connection.take_queued_status(|_| true))
        {
            data_in.release(ring);
            after.release(ring);
            self.free_idle_task(admitted.task_index);
            self.end_in_flight(index, admitted.itt);
        }
    }

    /// Go on with a short receive: `request` names what is left of it in
    /// `buffer`, which goes under a new token.
    fn go_on_receiving(
        &mut self,
        ring: &IORing,
        index: usize,
        buffer: Buffer,
        request: SocketRequest,
    ) {
        let role = request.role;
        if let Err(failed) = self.schedule_receive(ring, index, buffer, request) {
            self.give_back_unreceived(ring, index, role, failed);
            self.fault_close(ring, index, CloseCause::Internal(RECEIVE_NOT_SCHEDULED));
        }
    }

    /// A READ put `transferred` more bytes in the Receive buffer.
    fn finish_incoming(&mut self, ring: &IORing, index: usize, buffer: Buffer, transferred: usize) {
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            ring.give_back(buffer);
            return;
        };
        connection.receive = None;
        connection.incoming.buffer = Some(buffer);
        connection.incoming.end += transferred;
        if self.resume_receive(ring, index).is_err() {
            self.fault_close(ring, index, CloseCause::Internal(RECEIVE_NOT_SCHEDULED));
        }
    }

    /// Take a PDU whose header `bhs` has left the Receive buffer, with its
    /// data segment if it has one.
    fn take_header(&mut self, ring: &IORing, index: usize, bhs: [u8; BHS_LENGTH]) {
        let Some(connection) = self.connections[index]
            .as_ref()
            .filter(|connection| !connection.closing)
        else {
            return;
        };
        let data_digest = connection.data_digest;
        let dsl = bhs_data_segment_length(&bhs);
        let data_len = data_segment_read_len(dsl, data_digest);
        if data_len == 0 {
            self.accept_pdu(ring, index, bhs, None);
            return;
        }
        if let Some((medium, filled)) = self.lend_for_data_out(index, &bhs, (dsl, data_len)) {
            let range = (filled, data_len);
            self.fill_segment(ring, index, bhs, (medium, BufferRole::Collect), range);
            return;
        }
        if let Some(medium) = self.lend_for_immediate(ring, index, &bhs, (dsl, data_len)) {
            let range = (0, data_len);
            self.fill_segment(ring, index, bhs, (medium, BufferRole::Immediate), range);
            return;
        }
        let Some(data) = self.checkout_data(ring, index, PduDirection::Receive) else {
            self.fault_close(
                ring,
                index,
                CloseCause::Internal("no buffer for a data segment"),
            );
            return;
        };
        self.fill_segment(ring, index, bhs, (data, BufferRole::Data), (0, data_len));
    }

    /// Put the `len` bytes of the data segment of `bhs`, its pad bytes and
    /// Data-Digest included, in `target` at `start`: copy those the Receive
    /// buffer already holds, and receive the rest straight into `target`.
    /// `role` says whose `target` is: a Connection PDU buffer, the IoBuf of
    /// the command a Data-Out continues, or the IoBuf taken for a write's
    /// Immediate data (ADR-0136).
    fn fill_segment(
        &mut self,
        ring: &IORing,
        index: usize,
        bhs: [u8; BHS_LENGTH],
        (mut target, role): (Buffer, BufferRole),
        (start, len): (usize, usize),
    ) {
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            ring.give_back(target);
            return;
        };
        let incoming = &mut connection.incoming;
        let present = incoming.end.saturating_sub(incoming.start).min(len);
        if present > 0 {
            let Some(buffer) = incoming.buffer.as_ref() else {
                ring.give_back(target);
                return;
            };
            let from = incoming.start;
            target.as_mut_slice()[start..start + present]
                .copy_from_slice(&buffer.as_slice()[from..from + present]);
            incoming.start += present;
            copy_note(present);
        }
        if present == len {
            self.finish_segment(ring, index, bhs, (target, role));
            return;
        }
        connection.parked_header = Some(bhs);
        let request = SocketRequest {
            role,
            offset: start + present,
            remaining: len - present,
        };
        if let Err(failed) = self.schedule_receive(ring, index, target, request) {
            self.give_back_unreceived(ring, index, role, failed);
            self.fault_close(ring, index, CloseCause::Internal(RECEIVE_NOT_SCHEDULED));
        }
    }

    /// The whole data segment of `bhs` is in `data`, as `role` names it. Its
    /// Data-Digest is checked where the bytes are, before they count for the
    /// command (ADR-0136).
    fn finish_segment(
        &mut self,
        ring: &IORing,
        index: usize,
        bhs: [u8; BHS_LENGTH],
        (data, role): (Buffer, BufferRole),
    ) {
        // A Data-Out was lent its IoBuf only at the Buffer Offset it names.
        let start = match role {
            BufferRole::Collect => scsi_data_out_buffer_offset(&bhs) as usize,
            _ => 0,
        };
        if !self.data_segment_accepted(index, &bhs, data.as_slice(), start) {
            self.refuse_segment(ring, index, bhs, (data, role));
            return;
        }
        match role {
            BufferRole::Data => self.accept_pdu(ring, index, bhs, Some(data)),
            BufferRole::Collect => self.finish_collect_data(ring, index, bhs, data),
            BufferRole::Immediate => self.finish_immediate_data(ring, index, bhs, data),
            BufferRole::Incoming | BufferRole::Rest | BufferRole::ZeroCopy => ring.give_back(data),
        }
    }

    /// The data segment of `bhs`, in `data`, failed its Data-Digest. Its
    /// buffer goes back first, so that a command that ends here has its IoBuf.
    #[cold]
    #[inline(never)]
    fn refuse_segment(
        &mut self,
        ring: &IORing,
        index: usize,
        bhs: [u8; BHS_LENGTH],
        (data, role): (Buffer, BufferRole),
    ) {
        if role == BufferRole::Collect {
            let task = self.data_out_task(index, &bhs);
            self.return_lent(ring, task, data);
        } else {
            ring.give_back(data);
        }
        self.on_data_digest_error(ring, index, bhs);
    }

    /// Give back a buffer a data segment was to go to and did not: an IoBuf
    /// to the command that lent it, or to its region.
    fn give_back_unreceived(
        &mut self,
        ring: &IORing,
        index: usize,
        role: BufferRole,
        target: Buffer,
    ) {
        if role == BufferRole::Collect {
            let task = self.parked_data_out_task(index);
            self.return_lent(ring, task, target);
        } else {
            ring.give_back(target);
        }
    }

    /// The task of the Data-Out whose data segment is being received.
    fn parked_data_out_task(&self, index: usize) -> Option<usize> {
        let bhs = self
            .connections
            .get(index)?
            .as_ref()?
            .parked_header
            .as_ref()?;
        self.data_out_task(index, bhs)
    }

    /// Whether the data segment of `bhs`, which starts at `start` of `bytes`,
    /// passes its Data-Digest, or its Connection has none.
    fn data_segment_accepted(
        &self,
        index: usize,
        bhs: &[u8; BHS_LENGTH],
        bytes: &[u8],
        start: usize,
    ) -> bool {
        let Some(connection) = self.connections[index].as_ref() else {
            return false;
        };
        if connection.data_digest != Digest::Crc32c {
            return true;
        }
        let dsl = bhs_data_segment_length(bhs);
        let read_len = data_segment_read_len(dsl, connection.data_digest);
        data_digest_matches(bytes.get(start..).unwrap_or_default(), dsl, read_len)
    }

    pub(super) fn idle_receive(&mut self, ring: &IORing, index: usize, buffer: Buffer) {
        self.give_receive_buffers(ring, index);
        if let Some(connection) = self
            .connections
            .get_mut(index)
            .and_then(|slot| slot.as_mut())
        {
            connection.receive = None;
        }
        ring.give_back(buffer);
    }

    /// Whether a PDU can go on the socket now.
    pub(super) fn side_transmit_free(&self, index: usize) -> bool {
        self.connections
            .get(index)
            .and_then(Option::as_ref)
            .is_some_and(|connection| !connection.closing && connection.socket_free())
    }

    /// Put one PDU that no command's send run carries on the socket.
    pub(super) fn send_side_pdu(
        &mut self,
        ring: &IORing,
        index: usize,
        bhs: &[u8; BHS_LENGTH],
        payload: &[u8],
        advance_stat_sn: bool,
    ) {
        let Some(mut header) = self.checkout_header(ring, index) else {
            self.fault_close(
                ring,
                index,
                CloseCause::Internal("no buffer for a PDU header"),
            );
            return;
        };
        let Some(header_len) = seal_header(&mut header, bhs, self.header_digest(index)) else {
            ring.give_back(header);
            self.fault_close(
                ring,
                index,
                CloseCause::Internal("a PDU header did not fit its buffer"),
            );
            return;
        };
        let mut data = None;
        if !payload.is_empty() {
            let Some(mut buffer) = self.checkout_data(ring, index, PduDirection::Transmit) else {
                ring.give_back(header);
                self.fault_close(
                    ring,
                    index,
                    CloseCause::Internal("no buffer for a data segment"),
                );
                return;
            };
            let Some(len) = seal_data(&mut buffer, payload, self.data_digest(index)) else {
                ring.give_back(header);
                ring.give_back(buffer);
                self.fault_close(
                    ring,
                    index,
                    CloseCause::Internal("a data segment did not fit its buffer"),
                );
                return;
            };
            data = Some(Segment {
                buffer,
                start: 0,
                len,
            });
        }
        if advance_stat_sn {
            self.commit_stat_sn(index);
        }
        self.put_on_socket(ring, index, (header, header_len), data);
    }

    /// Give back the Receive buffer, with the bytes in it, as a Connection
    /// that closes does.
    pub(super) fn give_receive_buffers(&mut self, ring: &IORing, index: usize) {
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            return;
        };
        connection.parked_header = None;
        connection.held = false;
        let incoming = std::mem::take(&mut connection.incoming);
        if let Some(buffer) = incoming.buffer {
            ring.give_back(buffer);
        }
    }

    pub(super) fn take_receive(&mut self, index: usize) -> Option<InflightPdu> {
        self.connections
            .get_mut(index)
            .and_then(Option::as_mut)
            .and_then(|connection| connection.receive.take())
    }

    pub(super) fn take_transmit(&mut self, index: usize) -> Option<InflightPdu> {
        self.connections
            .get_mut(index)
            .and_then(Option::as_mut)
            .and_then(|connection| connection.transmit.take())
    }

    #[cfg(test)]
    pub(super) fn trace_socket(&self, index: usize, token: u64, done: &SocketDone) {
        let Some(recorder) = self.recorder.as_ref() else {
            return;
        };
        let Ok(transferred) = done.result.value else {
            return;
        };
        let buffer = match &done.result.carried {
            Carried::Buffer(buffer) => buffer,
            Carried::Ranges(ranges) => {
                if let Some(connection) = self.connections.get(index).and_then(Option::as_ref) {
                    let region = connection.header_region;
                    batch::trace_sent(Some(recorder), token, region, ranges, transferred);
                }
                return;
            }
        };
        // Snapshot before copying the buffer so this completion's trace allocation
        // is not charged to the interval that ends here.
        let allocs = crate::alloc_count::allocations();
        let copies = command::payload_copies();
        recorder.borrow_mut()(IoTrace {
            kind: "read",
            token,
            transferred,
            buffer_index: buffer.index(),
            bytes: buffer.as_slice().to_vec(),
            joined: false,
            allocs,
            copies,
        });
    }
}

/// The cause of a failed socket transfer: `wrap` of its error.
#[cold]
#[inline(never)]
fn failure(value: io::Result<usize>, wrap: fn(io::Error) -> CloseCause) -> CloseCause {
    match value {
        Err(error) => wrap(error),
        Ok(_) => CloseCause::Internal("a socket transfer failed without an error"),
    }
}

/// Why [`header_accepted`] refuses these header bytes, from the same checks in
/// the same order.
#[cold]
#[inline(never)]
pub(super) fn header_fault(
    bytes: &[u8],
    header_digest: Digest,
    header_len: usize,
    max_recv: usize,
) -> CloseCause {
    if header_len < BHS_LENGTH || bytes.len() < header_len {
        return CloseCause::Internal("a PDU header was shorter than its BHS");
    }
    if header_digest == Digest::Crc32c {
        let trailer: Option<[u8; DIGEST_LENGTH]> = bytes[BHS_LENGTH..header_len].try_into().ok();
        if trailer != Some(digest_trailer(&bytes[..BHS_LENGTH])) {
            return CloseCause::Header(HeaderFault::Digest);
        }
    }
    let bhs = &bytes[..BHS_LENGTH];
    match validate_ffp_initiator_bhs(bhs) {
        Ok(_) => {}
        // A PDU whose opcode is not served is rejected, not closed for, unless
        // its data segment is too long (ADR-0151).
        Err(riscsi_iscsi::Error::InvalidPdu(riscsi_iscsi::UNSUPPORTED_OPCODE)) => {}
        Err(error) => {
            let reason = match error {
                riscsi_iscsi::Error::InvalidPdu(reason) => reason,
                _ => "refused",
            };
            let opcode = bhs_opcode(bhs);
            return CloseCause::Header(HeaderFault::of_bhs(opcode, reason));
        }
    }
    let length = bhs_data_segment_length(bhs);
    if length > max_recv {
        let limit = max_recv;
        return CloseCause::Header(HeaderFault::OverLimit { length, limit });
    }
    CloseCause::Internal("a PDU header was refused for no cause found")
}

/// The BHS of header bytes that [`header_accepted`] refuses only for an
/// opcode the Session does not serve, which is rejected (ADR-0151).
#[cold]
#[inline(never)]
pub(super) fn unserved_header(
    bytes: &[u8],
    header_digest: Digest,
    header_len: usize,
    max_recv: usize,
) -> Option<[u8; BHS_LENGTH]> {
    if header_len < BHS_LENGTH || bytes.len() < header_len {
        return None;
    }
    if header_digest == Digest::Crc32c
        && bytes[BHS_LENGTH..header_len] != digest_trailer(&bytes[..BHS_LENGTH])
    {
        return None;
    }
    let bhs = copy_bhs(bytes)?;
    let unserved = matches!(
        validate_ffp_initiator_bhs(&bhs),
        Err(riscsi_iscsi::Error::InvalidPdu(
            riscsi_iscsi::UNSUPPORTED_OPCODE
        ))
    );
    (unserved && bhs_data_segment_length(&bhs) <= max_recv).then_some(bhs)
}

/// Header bytes are a Full Feature Phase BHS this connection can accept.
pub(super) fn header_accepted(
    bytes: &[u8],
    header_digest: Digest,
    header_len: usize,
    max_recv: usize,
) -> bool {
    if header_len < BHS_LENGTH || bytes.len() < header_len {
        return false;
    }
    if header_digest == Digest::Crc32c {
        let Ok(trailer) = bytes[BHS_LENGTH..header_len].try_into() else {
            return false;
        };
        let trailer: [u8; DIGEST_LENGTH] = trailer;
        if digest_trailer(&bytes[..BHS_LENGTH]) != trailer {
            return false;
        }
    }
    if validate_ffp_initiator_bhs(&bytes[..BHS_LENGTH]).is_err() {
        return false;
    }
    bhs_data_segment_length(&bytes[..BHS_LENGTH]) <= max_recv
}

pub(super) fn data_digest_matches(bytes: &[u8], dsl: usize, read_len: usize) -> bool {
    let padded = data_segment_padded_len(dsl);
    if read_len < padded + DIGEST_LENGTH || bytes.len() < read_len {
        return false;
    }
    let Ok(trailer) = bytes[padded..read_len].try_into() else {
        return false;
    };
    let trailer: [u8; DIGEST_LENGTH] = trailer;
    digest_trailer(&bytes[..padded]) == trailer
}

/// Stop the transfer in `slot`. One that was submitted stays there until its
/// completion. One that was not never is: this drops it, which gives its
/// buffers back, and returns `true`.
pub(super) fn cancel_socket(slot: &mut Option<InflightPdu>) -> bool {
    let unsubmitted = slot
        .as_mut()
        .is_some_and(|inflight| !inflight.future.cancel());
    if unsubmitted {
        *slot = None;
    }
    unsubmitted
}
