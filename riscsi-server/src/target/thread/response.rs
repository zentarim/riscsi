//! SCSI Response, Data-In, and R2T PDUs for a command, in order on the socket.

use super::*;

impl TargetThreadState {
    pub(super) fn emit_response(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        response: Respond,
        admission: bool,
    ) {
        self.emit_data_in(
            ring,
            index,
            admitted,
            response,
            admission,
            None,
            AfterSend::Nothing,
        );
    }

    /// [`Self::emit_response`] for a stop or SYNCHRONIZE CACHE with
    /// `IMMED=1`: the flush runs once the status is on the socket.
    pub(super) fn emit_response_then_flush(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        response: Respond,
        flush: (DeviceSlot, ImmediateFlush),
    ) {
        self.emit_data_in(
            ring,
            index,
            admitted,
            response,
            true,
            None,
            AfterSend::Flush(flush.0, flush.1),
        );
    }

    /// [`Self::emit_response`] for a FORMAT UNIT with `IMMED=1`: the format
    /// keeps its task and its claim on the LU, and runs on the Background turn
    /// once its GOOD is on the socket (ADR-0099).
    pub(super) fn emit_response_then_format(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        response: Respond,
        format: FormatAfter,
    ) {
        self.emit_data_in(
            ring,
            index,
            admitted,
            response,
            false,
            None,
            AfterSend::Format(Box::new(format)),
        );
    }

    /// [`Self::emit_response`] for a read, whose Data-In is the first `len`
    /// bytes of `medium` and is sent from there (ADR-0087).
    pub(super) fn emit_read(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        response: Respond,
        medium: (IoBuf, usize),
    ) {
        self.emit_data_in(
            ring,
            index,
            admitted,
            response,
            false,
            Some(medium),
            AfterSend::Nothing,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_data_in(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        mut response: Respond,
        admission: bool,
        medium: Option<(IoBuf, usize)>,
        after: AfterSend,
    ) {
        // A format whose status goes first still holds the LU until it ends.
        if !matches!(after, AfterSend::Format(_)) {
            self.leave_task_set(admitted.task_index);
        }
        let mut data_in = match medium {
            Some((buffer, len)) => DataIn::Medium { buffer, len },
            None => DataIn::Bytes(std::mem::take(&mut response.data)),
        };
        let fenced = self.fences(index, &admitted.lun);
        let connection = self.connections.get_mut(index).and_then(Option::as_mut);
        if let Some(connection) = connection.filter(|connection| {
            fenced || !connection.outgoing.is_empty() || !connection.socket_free()
        }) {
            // A status behind a fence waits on the initiator, so it holds no
            // IoBuf. One behind the socket goes as soon as the socket is free.
            if fenced {
                data_in.copy_out(ring);
            }
            connection.outgoing.push_back(Outgoing::Status {
                admitted,
                response,
                admission,
                data_in,
                after,
            });
            self.advance_fence(ring, index);
            // What waits only behind a fenced status passes it.
            self.send_queued(ring, index);
            // A fence on another Connection of the Session may hold it, and
            // has to ask for its acknowledgement there.
            if fenced {
                self.kick_other_members(index);
            }
            return;
        }
        self.start_status(ring, index, admitted, response, admission, data_in, after);
    }

    /// Put a command's Data-In and status on the socket, which is free.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_status(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        response: Respond,
        admission: bool,
        data_in: DataIn,
        after: AfterSend,
    ) {
        let stat_sn = self.sn_pair(index).0;
        match self.start_response(ring, index, &admitted, &response, data_in, after) {
            // Past this point a failure closes the Connection, and the Session
            // and its conditions go with it. Nothing else can lose the status,
            // so this is where it may clear what it reports.
            SendStart::Done => {
                if response.clears.is_some_and(Clearing::needs_fence) {
                    self.fence_status(index, admitted.lun, stat_sn);
                }
                self.apply_clearing(index, response.clears);
            }
            SendStart::NoBuffer if admission && response.status != STATUS_TASK_SET_FULL => {
                let fallback = task_set_full(admitted.edtl);
                let data_in = DataIn::Bytes(Vec::new());
                if matches!(
                    self.start_response(
                        ring,
                        index,
                        &admitted,
                        &fallback,
                        data_in,
                        AfterSend::Nothing
                    ),
                    SendStart::NoBuffer
                ) {
                    self.free_idle_task(admitted.task_index);
                    self.end_in_flight(index, admitted.itt);
                    self.fault_close(
                        ring,
                        index,
                        CloseCause::Internal("no buffer for a response"),
                    );
                }
            }
            SendStart::NoBuffer => {
                self.free_idle_task(admitted.task_index);
                self.end_in_flight(index, admitted.itt);
                self.fault_close(
                    ring,
                    index,
                    CloseCause::Internal("no buffer for a response"),
                );
            }
        }
    }

    pub(super) fn emit_check(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        sense: SenseData,
        admission: bool,
    ) {
        // A transfer that fails on a disk that is gone reports the lost
        // medium instead (ADR-0109).
        let sense = if sense == SenseData::medium_error() {
            self.medium_error_sense(&admitted.lun)
        } else {
            sense
        };
        let (_wire, residual) = Residual::from_lengths(admitted.edtl, 0);
        self.emit_response(
            ring,
            index,
            admitted,
            Respond {
                status: STATUS_CHECK_CONDITION,
                sense: Some(sense),
                data: Vec::new(),
                residual,
                clears: None,
            },
            admission,
        );
    }

    /// Start the status of `response`, after `data_in` as Data-In when it is
    /// not empty. `response.data` is not read. A failure here returns the
    /// IoBuf of `data_in` to its region, and leaves the command in flight.
    pub(super) fn start_response(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: &Admitted,
        response: &Respond,
        data_in: DataIn,
        after: AfterSend,
    ) -> SendStart {
        if data_in.len() == 0 {
            data_in.release(ring);
            return self.start_scsi_response(ring, index, admitted, response, after);
        }
        let keep = after.keeps_task();
        if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
            connection.sending = Some(SendRun {
                admitted: *admitted,
                current_is_status: false,
                data_in,
                buffer_offset: 0,
                next_data_sn: 0,
                status: response.status,
                residual: response.residual,
                after,
            });
        } else {
            data_in.release(ring);
            after.release(ring);
            return SendStart::NoBuffer;
        }
        match self.packetize_and_send(ring, index) {
            Ok(()) => {
                self.run_started(admitted.task_index, keep);
                SendStart::Done
            }
            Err(()) => {
                if let Some(run) = self.take_send_run(index) {
                    run.release(ring);
                }
                SendStart::NoBuffer
            }
        }
    }

    /// A command's Data-In or status has started, so its task is past
    /// aborting. Its slot is free for the next command, unless the flush of
    /// an `IMMED=1` stop or SYNCHRONIZE CACHE, or a format with `IMMED=1`,
    /// still needs it.
    fn run_started(&mut self, task_index: usize, keep: bool) {
        if !keep {
            self.free_idle_task(task_index);
        } else if let Some(task) = self.tasks.get_mut(task_index) {
            task.answered = true;
        }
    }

    pub(super) fn start_scsi_response(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: &Admitted,
        response: &Respond,
        after: AfterSend,
    ) -> SendStart {
        let sense = response
            .sense
            .as_ref()
            .map(|sense| sense.bytes())
            .unwrap_or_default();
        if !sense.is_empty() && !self.segment_fits(index, sense.len()) {
            after.release(ring);
            return SendStart::NoBuffer;
        }
        let Some(mut header) = self.checkout_header(ring, index) else {
            after.release(ring);
            return SendStart::NoBuffer;
        };
        let mut data = None;
        if !sense.is_empty() {
            let Some(buffer) = self.checkout_data(ring, index, PduDirection::Transmit) else {
                ring.give_back(header);
                after.release(ring);
                return SendStart::NoBuffer;
            };
            data = Some(buffer);
        }
        // The status gives its place in the window back before it carries
        // MaxCmdSN.
        self.end_in_flight(index, admitted.itt);
        let fields = self.status_fields(index, admitted.itt, response.status, response.residual);
        let pdu = encode_scsi_response(fields, &sense);
        let sealed = seal_header(&mut header, &pdu.bhs, self.header_digest(index));
        let data_len = match data.as_mut() {
            Some(buffer) => seal_data(buffer, &pdu.sense_segment, self.data_digest(index)),
            None => Some(0),
        };
        let (Some(header_len), Some(data_len)) = (sealed, data_len) else {
            self.begin_in_flight(index);
            ring.give_back(header);
            if let Some(buffer) = data {
                ring.give_back(buffer);
            }
            after.release(ring);
            return SendStart::NoBuffer;
        };
        self.commit_stat_sn(index);
        // The run is over with its status, unless something follows it.
        let keep = after.keeps_task();
        if keep && let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
            connection.sending = Some(SendRun {
                admitted: *admitted,
                current_is_status: true,
                data_in: DataIn::Bytes(Vec::new()),
                buffer_offset: 0,
                next_data_sn: 0,
                status: response.status,
                residual: response.residual,
                after,
            });
        } else {
            after.release(ring);
        }
        self.run_started(admitted.task_index, keep);
        let data = data.map(|buffer| Segment {
            buffer,
            start: 0,
            len: data_len,
        });
        self.put_on_socket(ring, index, (header, header_len), data);
        SendStart::Done
    }

    /// The collecting command at `admitted` takes its Immediate data, if any,
    /// and sends its R2T for the rest, at once when the socket is free, or
    /// from the Transmit queue. The command collects from here on, so a
    /// Data-Out or a Task Management Function that arrives early finds it.
    /// Immediate data that covers the transfer needs no R2T (ADR-0103).
    pub(super) fn start_r2t(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: &Admitted,
        mut collect: CollectWrite,
    ) -> SendStart {
        if self.immediate.is_some() {
            self.take_immediate(ring, &mut collect);
            if collect.filled == collect.total {
                // A Burst ends inside the medium buffer (ADR-0048).
                collect.burst_end = collect.total as u32;
                self.install(index, admitted, LiveStage::Collecting(collect));
                self.schedule_collected(ring, admitted.task_index);
                return SendStart::Done;
            }
        }
        let (max_burst, direct) = self.connections.get(index).and_then(Option::as_ref).map_or(
            (MAX_BURST_LENGTH as usize, false),
            |connection| {
                let direct = !connection.closing
                    && connection.outgoing.is_empty()
                    && connection.socket_free();
                (connection.max_burst_length, direct)
            },
        );
        // MaxBurstLength is at most 16777215 (RFC 7143 13.13), so it fits.
        collect.burst_end = collect.total.min(collect.filled + max_burst) as u32;
        self.install(index, admitted, LiveStage::Collecting(collect));
        if !direct {
            self.queue(
                ring,
                index,
                Outgoing::R2t {
                    task_index: admitted.task_index,
                    itt: admitted.itt,
                },
            );
            return SendStart::Done;
        }
        match self.send_r2t(ring, index, admitted.task_index, admitted.itt) {
            SendStart::Done => SendStart::Done,
            SendStart::NoBuffer => {
                if let Some(command) = self.take_command(admitted.task_index) {
                    self.release_stage(ring, command.stage);
                }
                SendStart::NoBuffer
            }
        }
    }

    /// Put the R2T of the task at `task_index` on the socket, which is free,
    /// while that task still collects for the tag `itt`. It solicits the
    /// Burst from what the task holds to where that Burst ends. A task whose
    /// LUN was destroyed still solicits the sequence it discards (ADR-0089).
    pub(super) fn send_r2t(
        &mut self,
        ring: &IORing,
        index: usize,
        task_index: usize,
        itt: u32,
    ) -> SendStart {
        let solicited = self
            .command_ref(task_index)
            .filter(|command| command.itt == itt && command.connection.is(index))
            .and_then(|command| match &command.stage {
                LiveStage::Collecting(collect) => Some((
                    command.lun,
                    collect.ttt,
                    collect.r2t_sn,
                    collect.filled,
                    collect.burst_end(),
                )),
                LiveStage::Discarding(discard) => Some((
                    command.lun,
                    discard.ttt,
                    discard.r2t_sn,
                    discard.filled,
                    discard.end,
                )),
                LiveStage::Medium(_) => None,
            });
        let Some((lun, ttt, r2t_sn, start, end)) = solicited else {
            return SendStart::Done;
        };
        // A command's data never reaches 4 GiB: its medium buffer holds it.
        let burst = R2tBurst {
            r2t_sn,
            buffer_offset: u32::try_from(start).unwrap_or(u32::MAX),
            desired_length: u32::try_from(end - start).unwrap_or(u32::MAX),
        };
        let (stat_sn, exp_cmd_sn) = self.sn_pair(index);
        let bhs = encode_r2t(
            itt,
            &lun,
            ttt,
            stat_sn,
            exp_cmd_sn,
            self.max_cmd_sn(index),
            burst,
        );
        let Some(mut header) = self.checkout_header(ring, index) else {
            return SendStart::NoBuffer;
        };
        let Some(header_len) = seal_header(&mut header, &bhs, self.header_digest(index)) else {
            ring.give_back(header);
            return SendStart::NoBuffer;
        };
        self.put_on_socket(ring, index, (header, header_len), None);
        SendStart::Done
    }

    pub(super) fn packetize_and_send(&mut self, ring: &IORing, index: usize) -> Result<(), ()> {
        let chunk = self.next_chunk(index).ok_or(())?;
        let built = match self.fill_data_in(ring, index, &chunk) {
            Ok(built) => built,
            Err(()) => {
                self.restore_chunk(index, &chunk);
                return Err(());
            }
        };
        if chunk.final_pdu {
            self.commit_stat_sn(index);
        }
        // The run is over with its status, unless something follows it. An
        // IoBuf it still holds has been copied from.
        if chunk.final_pdu
            && let Some(run) = self.connections[index]
                .as_mut()
                .and_then(|connection| connection.sending.take_if(|run| !run.after.keeps_task()))
        {
            run.release(ring);
        }
        if let Some(run) = self.send_run_mut(index) {
            run.current_is_status = chunk.final_pdu;
        }
        self.put_on_socket(ring, index, (built.header, built.header_len), built.data);
        Ok(())
    }

    /// The next Data-In PDU of the run. One sent from the IoBuf is as long
    /// as the initiator's MaxRecvDataSegmentLength lets it be, and a whole
    /// number of words, since only a copy into a PDU buffer gives it pad
    /// bytes. The last one to three bytes of a read of any other length are
    /// copied, as is every PDU of a run with a data digest (ADR-0087).
    fn next_chunk(&mut self, index: usize) -> Option<Chunk> {
        if let Some(limit) = self.iobuf_chunk_limit(index) {
            let chunk = self.peel_chunk(index, limit)?;
            if chunk.len.is_multiple_of(4) {
                return Some(chunk);
            }
            self.restore_chunk(index, &chunk);
            let words = chunk.len & !3;
            if words > 0 {
                return self.peel_chunk(index, words);
            }
        }
        let limit = self.pdu_chunk_limit(index)?;
        self.peel_chunk(index, limit)
    }

    /// The most bytes a Data-In PDU sent from the IoBuf may carry, if the
    /// run sends from one: the initiator's MaxRecvDataSegmentLength. A data
    /// digest needs a trailer, so a run with one copies (ADR-0087).
    fn iobuf_chunk_limit(&self, index: usize) -> Option<usize> {
        let connection = self.connections.get(index)?.as_ref()?;
        let run = connection.sending.as_ref()?;
        let from_iobuf = connection.data_digest == Digest::None && run.data_in.in_iobuf();
        (from_iobuf && connection.send_limit > 0).then_some(connection.send_limit)
    }

    /// The last PDU of a send run is on the wire. The flush of an `IMMED=1`
    /// stop runs from here, after its status, and so does a format with
    /// `IMMED=1`, on the Background turn.
    pub(super) fn finish_burst(&mut self, ring: &IORing, index: usize) {
        let Some(run) = self.take_send_run(index) else {
            return;
        };
        let SendRun {
            admitted,
            current_is_status,
            data_in,
            after,
            ..
        } = run;
        data_in.release(ring);
        if !current_is_status {
            if after.keeps_task() {
                self.free_idle_task(admitted.task_index);
            }
            after.release(ring);
            self.end_in_flight(index, admitted.itt);
            self.fault_close(
                ring,
                index,
                CloseCause::Internal("a send run ended without its status"),
            );
            return;
        }
        if let AfterSend::Format(format) = after {
            self.run_in_background(ring, &admitted, *format);
            return;
        }
        if let AfterSend::Flush(device, of) = after {
            self.install(
                index,
                &admitted,
                LiveStage::Medium(MediumKind::Flush {
                    device,
                    residual: Residual::Exact,
                    after: AfterFlush::Silent(of),
                }),
            );
            self.start_flush(ring, admitted.task_index);
        }
    }

    pub(super) fn fill_data_in(
        &mut self,
        ring: &IORing,
        index: usize,
        chunk: &Chunk,
    ) -> Result<FilledPdu, ()> {
        let (itt, lun) = self
            .send_run_ref(index)
            .map(|run| (run.admitted.itt, run.admitted.lun))
            .ok_or(())?;
        let Some(mut header) = self.checkout_header(ring, index) else {
            return Err(());
        };
        let digest = self.data_digest(index);
        let start = chunk.offset as usize;
        // From the IoBuf when nothing has to follow the bytes, or else
        // copied into a PDU buffer with its pad bytes and digest (ADR-0087).
        let from_iobuf = digest == Digest::None
            && chunk.len.is_multiple_of(4)
            && self
                .send_run_ref(index)
                .is_some_and(|run| run.data_in.in_iobuf());
        let data = if from_iobuf {
            None
        } else {
            let Some(mut data) = self.checkout_data(ring, index, PduDirection::Transmit) else {
                ring.give_back(header);
                return Err(());
            };
            let payload = self.send_run_ref(index).and_then(|run| {
                run.data_in
                    .as_slice()
                    .and_then(|bytes| bytes.get(start..start + chunk.len))
            });
            let Some(data_len) = payload.and_then(|payload| seal_data(&mut data, payload, digest))
            else {
                ring.give_back(header);
                ring.give_back(data);
                return Err(());
            };
            Some(Segment {
                buffer: data,
                start: 0,
                len: data_len,
            })
        };
        // The status gives its place in the window back before it carries
        // MaxCmdSN. A Data-In before it leaves the command in flight.
        if chunk.final_pdu {
            self.end_in_flight(index, itt);
        }
        let (stat_sn, exp_cmd_sn) = self.sn_pair(index);
        let max_cmd_sn = self.max_cmd_sn(index);
        let fields = if chunk.final_pdu {
            ScsiStatusFields {
                itt,
                stat_sn,
                exp_cmd_sn,
                max_cmd_sn,
                status: chunk.status,
                residual: chunk.residual,
            }
        } else {
            ScsiStatusFields {
                itt,
                stat_sn: 0,
                exp_cmd_sn,
                max_cmd_sn,
                status: 0,
                residual: Residual::Exact,
            }
        };
        let bhs = encode_data_in(
            fields,
            &lun,
            chunk.data_sn,
            chunk.offset,
            chunk.len,
            chunk.burst_end,
            chunk.final_pdu,
        );
        let Some(header_len) = seal_header(&mut header, &bhs, self.header_digest(index)) else {
            if chunk.final_pdu {
                self.begin_in_flight(index);
            }
            ring.give_back(header);
            if let Some(data) = data {
                ring.give_back(data.buffer);
            }
            return Err(());
        };
        let data = match data {
            Some(data) => data,
            None => {
                let lent = self.send_run_mut(index).and_then(|run| run.data_in.lend());
                let Some(buffer) = lent else {
                    if chunk.final_pdu {
                        self.begin_in_flight(index);
                    }
                    ring.give_back(header);
                    return Err(());
                };
                Segment {
                    buffer,
                    start,
                    len: chunk.len,
                }
            }
        };
        Ok(FilledPdu {
            header,
            header_len,
            data: Some(data),
        })
    }

    /// The next Data-In PDU of the run: at most `limit` bytes, and never
    /// across the end of a Burst, which its F bit marks (RFC 7143 11.7.1).
    pub(super) fn peel_chunk(&mut self, index: usize, limit: usize) -> Option<Chunk> {
        let max_burst = self.max_burst_length(index);
        let run = self.send_run_mut(index)?;
        let offset = run.buffer_offset as usize;
        let left = run.data_in.len().saturating_sub(offset);
        if left == 0 || limit == 0 || max_burst == 0 {
            return None;
        }
        // A run that fits one Burst, the usual case, needs no division.
        let burst_left = if run.data_in.len() <= max_burst {
            left
        } else {
            max_burst - offset % max_burst
        };
        let chunk_len = left.min(limit).min(burst_left);
        let chunk = Chunk {
            len: chunk_len,
            offset: run.buffer_offset,
            data_sn: run.next_data_sn,
            final_pdu: chunk_len == left,
            burst_end: chunk_len == left || chunk_len == burst_left,
            status: run.status,
            residual: run.residual,
            prev_offset: run.buffer_offset,
            prev_data_sn: run.next_data_sn,
        };
        run.buffer_offset = run.buffer_offset.saturating_add(chunk_len as u32);
        run.next_data_sn = run.next_data_sn.wrapping_add(1);
        Some(chunk)
    }

    pub(super) fn restore_chunk(&mut self, index: usize, chunk: &Chunk) {
        if let Some(run) = self.send_run_mut(index) {
            run.buffer_offset = chunk.prev_offset;
            run.next_data_sn = chunk.prev_data_sn;
        }
    }

    pub(super) fn sending_has_rest(&self, index: usize) -> bool {
        self.send_run_ref(index)
            .is_some_and(|run| run.data_in.len() > run.buffer_offset as usize)
    }

    /// The send run on this Connection's socket.
    pub(super) fn send_run_ref(&self, index: usize) -> Option<&SendRun> {
        self.connections.get(index)?.as_ref()?.sending.as_ref()
    }

    pub(super) fn send_run_mut(&mut self, index: usize) -> Option<&mut SendRun> {
        self.connections.get_mut(index)?.as_mut()?.sending.as_mut()
    }

    pub(super) fn take_send_run(&mut self, index: usize) -> Option<SendRun> {
        self.connections.get_mut(index)?.as_mut()?.sending.take()
    }

    /// The status fields of a SCSI Response. The status already gave its
    /// place in the window back, so MaxCmdSN counts it free.
    pub(super) fn status_fields(
        &self,
        index: usize,
        itt: u32,
        status: u8,
        residual: Residual,
    ) -> ScsiStatusFields {
        let (stat_sn, exp_cmd_sn) = self.sn_pair(index);
        ScsiStatusFields {
            itt,
            stat_sn,
            exp_cmd_sn,
            max_cmd_sn: self.max_cmd_sn(index),
            status,
            residual,
        }
    }

    pub(super) fn commit_stat_sn(&mut self, index: usize) {
        if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
            connection.stat_sn = connection.stat_sn.wrapping_add(1);
        }
    }

    /// The MaxBurstLength of the Connection at `index`'s Session.
    pub(super) fn max_burst_length(&self, index: usize) -> usize {
        self.connections
            .get(index)
            .and_then(Option::as_ref)
            .map_or(MAX_BURST_LENGTH as usize, |connection| {
                connection.max_burst_length
            })
    }

    /// The most Immediate data a command on the Connection at `index` may
    /// carry, 0 when its Session agreed ImmediateData=No (ADR-0103).
    /// The Session's `immediate_limit` and `iscsi_protocol_level`, in one
    /// lookup of the Connection, since every command asks for both.
    pub(super) fn command_terms(&self, index: usize) -> (u32, u8) {
        self.connections
            .get(index)
            .and_then(Option::as_ref)
            .map_or((0, ISCSI_PROTOCOL_LEVEL), |connection| {
                (connection.immediate_limit, connection.iscsi_protocol_level)
            })
    }

    pub(super) fn pdu_chunk_limit(&self, index: usize) -> Option<usize> {
        let connection = self.connections.get(index)?.as_ref()?;
        let buffer_len = data_buffer_len(
            connection.max_recv_data_segment_length,
            connection.data_digest,
        );
        let limit = chunk_limit(connection.send_limit, buffer_len, connection.data_digest);
        (limit > 0).then_some(limit)
    }

    pub(super) fn checkout_header(&mut self, ring: &IORing, index: usize) -> Option<Buffer> {
        let region = self.connections.get(index)?.as_ref()?.header_region;
        ring.checkout(region).ok()
    }

    /// Check out a data-segment buffer for the PDU `direction` moves. The
    /// region holds one for each direction (ADR-0041), so a failure is a bug
    /// and is logged; the caller closes the Connection or answers without it.
    /// Inlined, so that the cold caller does not take it off the I/O path.
    #[inline(always)]
    pub(super) fn checkout_data(
        &mut self,
        ring: &IORing,
        index: usize,
        direction: PduDirection,
    ) -> Option<Buffer> {
        let connection = self.connections.get(index)?.as_ref()?;
        match ring.checkout(connection.data_region) {
            Ok(buffer) => Some(buffer),
            Err(error) => {
                data_checkout_failed(connection.address, direction, &error);
                None
            }
        }
    }
}

#[cold]
fn data_checkout_failed(
    address: ConnectionAddress,
    direction: PduDirection,
    error: &dyn std::fmt::Display,
) {
    log::warn!(
        "Connection {address}: no data-segment buffer to {} a PDU: {error}",
        match direction {
            PduDirection::Receive => "receive",
            PduDirection::Transmit => "transmit",
        }
    );
}

/// One Data-In PDU's share of the command's Data-In: `len` bytes from
/// `offset`.
pub(super) struct Chunk {
    pub(super) len: usize,
    pub(super) offset: u32,
    pub(super) data_sn: u32,
    /// The last PDU of the run, which carries the status.
    pub(super) final_pdu: bool,
    /// The last PDU of a Burst, with the F bit.
    pub(super) burst_end: bool,
    pub(super) status: u8,
    pub(super) residual: Residual,
    pub(super) prev_offset: u32,
    pub(super) prev_data_sn: u32,
}

pub(super) struct FilledPdu {
    pub(super) header: Buffer,
    pub(super) header_len: usize,
    pub(super) data: Option<Segment>,
}

pub(super) enum SendStart {
    /// A PDU is queued, or the connection was closed.
    Done,
    /// No buffer was available and nothing was queued.
    NoBuffer,
}

pub(super) fn good_response(residual: Residual) -> Respond {
    Respond {
        status: STATUS_GOOD,
        sense: None,
        data: Vec::new(),
        residual,
        clears: None,
    }
}

pub(super) fn task_set_full(edtl: u32) -> Respond {
    let (_wire, residual) = Residual::from_lengths(edtl, 0);
    Respond {
        status: STATUS_TASK_SET_FULL,
        sense: None,
        data: Vec::new(),
        residual,
        clears: None,
    }
}

pub(super) fn seal_header(
    buffer: &mut Buffer,
    bhs: &[u8; BHS_LENGTH],
    digest: Digest,
) -> Option<usize> {
    let len = bhs_buffer_len(digest);
    if buffer.len() < len {
        return None;
    }
    let mut wire = [0u8; BHS_LENGTH + 4];
    wire[..BHS_LENGTH].copy_from_slice(bhs);
    if digest == Digest::Crc32c {
        let trailer = digest_trailer(&wire[..BHS_LENGTH]);
        wire[BHS_LENGTH..len].copy_from_slice(&trailer);
    }
    buffer.as_mut_slice()[..len].copy_from_slice(&wire[..len]);
    Some(len)
}

pub(super) fn seal_data(buffer: &mut Buffer, payload: &[u8], digest: Digest) -> Option<usize> {
    let wire = data_segment_read_len(payload.len(), digest);
    let padded = data_segment_padded_len(payload.len());
    if wire == 0 || buffer.len() < wire {
        return None;
    }
    {
        let bytes = buffer.as_mut_slice();
        copy_note(payload.len());
        bytes[..payload.len()].copy_from_slice(payload);
        bytes[payload.len()..padded].fill(0);
    }
    if digest == Digest::Crc32c {
        let trailer = digest_trailer(&buffer.as_slice()[..padded]);
        buffer.as_mut_slice()[padded..wire].copy_from_slice(&trailer);
    }
    Some(wire)
}

pub(super) fn chunk_limit(mrdsl: usize, buffer_len: usize, digest: Digest) -> usize {
    let mut limit = mrdsl.min(buffer_len);
    while limit > 0 && data_segment_read_len(limit, digest) > buffer_len {
        limit -= 1;
    }
    limit
}
