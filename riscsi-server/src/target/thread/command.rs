//! Full Feature Phase commands on a Normal Session Connection, one per task
//! slot, as many at once as the Session's Command window holds (ADR-0090)
//! and taken in CmdSN order (ADR-0093).

use super::*;

/// A SCSI Command as the planner sees it when it arrives, or when its wait
/// ends.
struct Arrival {
    plan: Plan,
    lun: LunNumber,
    /// None for a command that enters no Task Set.
    attribute: Option<Attribute>,
    reach: Option<Reach>,
    pending: Pending,
}

/// The conditions of an I_T_L that a command reports in place of running.
#[derive(Clone, Copy, Default)]
pub(super) struct Pending {
    attention: Option<UnitAttention>,
    deferred: Option<SenseData>,
}

/// A command held before it did anything.
pub(super) struct Held {
    bhs: [u8; BHS_LENGTH],
    /// What was pending when it arrived.
    pending: Pending,
}

/// Command accepted into the task set, or `usize::MAX` when no slot was free.
#[derive(Clone, Copy)]
pub(super) struct Admitted {
    pub(super) task_index: usize,
    pub(super) itt: u32,
    pub(super) lun: [u8; 8],
    pub(super) edtl: u32,
}

#[cfg(test)]
thread_local! {
    /// The level and the line of each close on this thread, in order.
    pub(super) static CLOSE_LINES: std::cell::RefCell<Vec<(super::super::close::CloseLevel, String)>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// The cause of each Reject that warns, in order.
    pub(super) static REJECT_LINES: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

impl TargetThreadState {
    /// Handle one received PDU, whose BHS is `bhs`. Its data buffer goes back
    /// before the PDU takes effect, because that may close the Connection
    /// and unregister its region (ADR-0041). A Data-Out's bytes that came to
    /// a PDU buffer are copied into the medium buffer first (ADR-0136), and
    /// only a NOP-Out or Text Request keeps a copy of its data segment. A
    /// SCSI Command's data buffer waits in `immediate` while the command is
    /// delivered, and a close gives it back (ADR-0103).
    pub(super) fn accept_pdu(
        &mut self,
        ring: &IORing,
        index: usize,
        bhs: [u8; BHS_LENGTH],
        data: Option<Buffer>,
    ) {
        let opcode = bhs_opcode(&bhs);
        let Some(segment) = data_segment_of(&bhs, data.as_ref()) else {
            if let Some(data) = data {
                ring.give_back(data);
            }
            self.fault_close(
                ring,
                index,
                CloseCause::Internal("a data segment was missing from its buffer"),
            );
            return;
        };
        let dsl = segment.len();
        let mut intake = DataOutIntake::Unexpected;
        let mut task = None;
        let mut payload = Vec::new();
        if opcode == PduOpcode::ScsiDataOut as u8 {
            task = self.data_out_task(index, &bhs);
            intake = self.take_data_out(index, task, &bhs, DataOutBytes::Segment(segment));
        } else if opcode == PduOpcode::NopOut as u8 || opcode == PduOpcode::TextRequest as u8 {
            copy_note(dsl);
            payload.extend_from_slice(segment);
        }
        if let Some(data) = data {
            if opcode == PduOpcode::ScsiCommand as u8 && dsl != 0 {
                self.immediate = Some(ImmediateSegment::Read {
                    connection: index,
                    buffer: data,
                    len: dsl,
                });
            } else {
                ring.give_back(data);
            }
        }
        if opcode == PduOpcode::ScsiDataOut as u8 {
            self.on_data_out(ring, index, task, &bhs, dsl, intake);
        } else if !carries_cmd_sn(opcode) {
            self.reject_unserved(ring, index, bhs);
        } else {
            self.take_numbered(ring, index, bhs, payload);
        }
        // Whatever this PDU started, the next PDU can be taken during it. A
        // failure here is retried when a transmit ends.
        let _ = self.resume_receive(ring, index);
    }

    /// Take a PDU that carries a CmdSN where that CmdSN puts it (ADR-0093).
    #[inline(always)]
    pub(super) fn take_numbered(
        &mut self,
        ring: &IORing,
        index: usize,
        bhs: [u8; BHS_LENGTH],
        payload: Vec<u8>,
    ) {
        match self.cmd_sn_place(index, &bhs) {
            Place::Due => self.deliver_pdu(ring, index, bhs, &payload),
            Place::Ahead if self.immediate.is_some() => {
                let payload = self.hold_immediate(ring);
                self.take_ahead(ring, index, bhs, payload);
            }
            Place::Ahead => self.take_ahead(ring, index, bhs, payload),
            // RFC 7143 4.2.2.1: outside the window, or a duplicate inside it,
            // is silently ignored.
            Place::Ignored => {}
        }
        // What the command did not take goes back before the next PDU.
        if let Some(immediate) = self.immediate.take() {
            immediate.release(ring);
        }
        // This PDU may have closed the gap that others were held behind.
        self.deliver_due(ring, index);
    }

    /// Copy the Immediate data of a command held ahead of a CmdSN gap, and
    /// give its data buffer back (ADR-0093, ADR-0103).
    #[cold]
    fn hold_immediate(&mut self, ring: &IORing) -> Vec<u8> {
        let Some(immediate) = self.immediate.take() else {
            return Vec::new();
        };
        let bytes = immediate.bytes().to_vec();
        copy_note(bytes.len());
        immediate.release(ring);
        bytes
    }

    /// Give back the Immediate data the Connection at `index` read, before
    /// its regions go.
    pub(super) fn release_immediate_of(&mut self, ring: &IORing, index: usize) {
        if matches!(
            self.immediate,
            Some(ImmediateSegment::Read { connection, .. }) if connection == index
        ) && let Some(immediate) = self.immediate.take()
        {
            immediate.release(ring);
        }
    }

    /// Take the Immediate data of the command being delivered into `collect`
    /// at offset 0, at most the bytes the command collects (ADR-0103). The
    /// rest, past the CDB's byte count, is dropped (ADR-0056).
    pub(super) fn take_immediate(&mut self, ring: &IORing, collect: &mut CollectWrite) {
        let Some(immediate) = self.immediate.take() else {
            return;
        };
        // Received into the IoBuf the command already holds (ADR-0136).
        if let ImmediateSegment::InPlace { len } = immediate {
            collect.filled = len.min(collect.total);
            return;
        }
        let bytes = immediate.bytes();
        let len = bytes.len().min(collect.total);
        if let Some(dest) = collect
            .medium
            .as_mut()
            .and_then(|medium| medium.as_mut_slice().get_mut(..len))
        {
            copy_note(len);
            dest.copy_from_slice(&bytes[..len]);
            collect.filled = len;
        }
        immediate.release(ring);
    }

    /// Hand a PDU that carries a CmdSN to what handles it, now that its CmdSN
    /// lets it be taken.
    #[inline]
    pub(super) fn deliver_pdu(
        &mut self,
        ring: &IORing,
        index: usize,
        bhs: [u8; BHS_LENGTH],
        payload: &[u8],
    ) {
        let opcode = bhs_opcode(&bhs);
        if opcode == PduOpcode::ScsiCommand as u8 {
            self.on_scsi_command(ring, index, bhs);
        } else if opcode == PduOpcode::NopOut as u8 {
            self.on_nop_out(ring, index, &bhs, payload);
        } else if opcode == PduOpcode::ScsiTaskManagement as u8 {
            self.on_task_management(ring, index, &bhs);
        } else if opcode == PduOpcode::LogoutRequest as u8 {
            self.on_logout(ring, index, &bhs);
        } else if opcode == PduOpcode::TextRequest as u8 {
            self.on_text_request(ring, index, &bhs, payload);
        } else {
            self.fault_close(
                ring,
                index,
                CloseCause::Internal("a PDU reached no handler"),
            );
        }
    }

    pub(super) fn on_scsi_command(&mut self, ring: &IORing, index: usize, bhs: [u8; BHS_LENGTH]) {
        // Only a reused tag ends this: a Third-party Session has not been told
        // of its abort, so its Data-Out can land behind its next command.
        if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
            connection.aborted.forget(bhs_itt(&bhs));
        }
        if self.function_takes(index, &bhs) {
            self.end_under_function(ring, index, &bhs);
            return;
        }
        // TEST UNIT READY looks for the disk itself (ADR-0109).
        if bhs[CDB_OPCODE] == OPCODE_TEST_UNIT_READY {
            self.probe_loss(&bhs_lun(&bhs));
        }
        let arrival = self.plan_arrival(index, &bhs, None);
        if matches!(arrival.plan, Plan::Close) {
            self.fault_close(ring, index, command_close_cause(&bhs));
            return;
        }
        let Some(address) = self.address(index) else {
            self.fault_close(
                ring,
                index,
                CloseCause::Internal("a Connection had no address"),
            );
            return;
        };
        // An overlapped tag on any Connection of the Session (RFC 7143 11.2.1.8).
        let itt = bhs_itt(&bhs);
        let Ok(free_slot) = self.tasks.admission_slot(address.tsih, itt) else {
            self.fault_close(ring, index, CloseCause::DuplicateItt { itt });
            return;
        };
        let lun = arrival.lun;
        let itl_found = self.find_itl(index, lun).is_some();
        let configured = self
            .luns
            .get(lun.get() as usize)
            .and_then(Option::as_ref)
            .is_some();
        if configured != itl_found {
            self.fault_close(
                ring,
                index,
                CloseCause::Internal("the LUN table disagreed with the I_T_L nexus list"),
            );
            return;
        }
        if bhs_immediate(&bhs) {
            if !self.begin_immediate(index, itt) {
                self.reject_second_immediate(ring, index, bhs);
                return;
            }
        } else {
            self.bump_exp_cmd_sn(index);
            self.begin_in_flight(index);
        }
        let mut task = ScsiTask::new(lun, Some(address), itt);
        task.order = self.next_task_order;
        match arrival.attribute {
            Some(attribute) => task.attribute = attribute,
            None => {
                task.ended = true;
                self.note_missing_lun_command(index, &bhs);
            }
        }
        let Some(task_index) = free_slot else {
            let admitted = Admitted {
                task_index: usize::MAX,
                itt,
                lun: bhs_lun(&bhs),
                edtl: scsi_command_expected_data_transfer_length(&bhs),
            };
            self.emit_response(ring, index, admitted, task_set_full(admitted.edtl), true);
            return;
        };
        self.tasks.set(task_index, Some(task));
        self.next_task_order += 1;
        let admitted = Admitted {
            task_index,
            itt,
            lun: bhs_lun(&bhs),
            edtl: scsi_command_expected_data_transfer_length(&bhs),
        };
        self.start_command(ring, index, admitted, bhs, arrival);
    }

    /// A function of the Session on this command's LU waits for the commands
    /// below its CmdSN, and this is one (RFC 7143 4.2.3.3). It takes its place
    /// in the CmdSN order and ends without running: the function's response
    /// is its end. No PDU answers it, so a NOP-In carries the MaxCmdSN it
    /// moved. An immediate one has no place in that order, and moves nothing.
    #[cold]
    fn end_under_function(&mut self, ring: &IORing, index: usize, bhs: &[u8; BHS_LENGTH]) {
        if bhs_immediate(bhs) {
            return;
        }
        self.bump_exp_cmd_sn(index);
        if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
            connection.window_update_due = true;
        }
        self.send_window_update(ring, index);
    }

    /// The unit attention and the deferred error a command on this I_T_L
    /// would report now.
    fn pending_conditions(&self, index: usize, presence: LunPresence, lun: LunNumber) -> Pending {
        // `presence_of` gives number 0 for a LUN it cannot decode, which must
        // not read the conditions of LUN 0.
        if presence == LunPresence::Missing {
            return Pending::default();
        }
        let attention = self.oldest_attention(index, lun);
        let deferred = self.deferred_error(index, lun);
        if attention.is_none() && deferred.is_none() {
            return Pending::default();
        }
        // A status clears what it reports when it goes on the socket. Until
        // then the condition is still there, and already has its command.
        Pending {
            attention: attention.filter(|kind| {
                !self.report_is_queued(index, Clearing::Reported { lun, kind: *kind })
            }),
            deferred: deferred
                .filter(|_| !self.report_is_queued(index, Clearing::Deferred { lun })),
        }
    }

    /// Whether a status that clears `clearing` waits in a Transmit queue of
    /// this Connection's Session.
    #[cold]
    fn report_is_queued(&self, index: usize, clearing: Clearing) -> bool {
        let Some(tsih) = self.address(index).map(|address| address.tsih) else {
            return false;
        };
        self.connections
            .iter()
            .flatten()
            .filter(|connection| connection.address.tsih == tsih)
            .flat_map(|connection| connection.outgoing.iter())
            .any(|outgoing| {
                matches!(outgoing, Outgoing::Status { response, .. }
                    if response.clears == Some(clearing))
            })
    }

    /// What a SCSI Command does on the LU as it is now. A command that was
    /// held reports only what was pending when it `arrived`: a condition
    /// raised while it waited is left for the next command, and one that
    /// another command has reported since is not repeated.
    fn plan_arrival(
        &self,
        index: usize,
        bhs: &[u8; BHS_LENGTH],
        arrived: Option<Pending>,
    ) -> Arrival {
        let (presence, lun_number) = self.presence_of(&bhs_lun(bhs));
        let lun = LunNumber::new(lun_number);
        let now = self.pending_conditions(index, presence, lun);
        let pending = match arrived {
            None => now,
            Some(arrived) => Pending {
                attention: now.attention.filter(|_| now.attention == arrived.attention),
                deferred: now.deferred.filter(|_| now.deferred == arrived.deferred),
            },
        };
        let target_port = self.target_port(index);
        let (immediate_limit, iscsi_protocol_level) = self.command_terms(index);
        // Checked as the command is enabled, which a held command is only
        // now (SPC-3 5.6.1, ADR-0118).
        let reservation = if self.registrations.is_reserved(lun)
            && matches!(
                presence,
                LunPresence::Bound { .. } | LunPresence::Unbound { .. }
            ) {
            self.restriction_of(index, lun)
        } else {
            None
        };
        let plan = plan_command(
            bhs,
            &CommandContext {
                presence,
                lun_number,
                identity: &self.inquiry,
                target_port,
                lun0_peripheral: self.lun0_peripheral_type,
                inventory: self.inventory(index),
                attention: pending.attention,
                deferred: pending.deferred,
                immediate_limit,
                iscsi_protocol_level,
                reservation,
            },
        );
        // A LUN that does not exist has no Task Set to enter.
        let attribute = task_attribute(bhs).filter(|_| presence != LunPresence::Missing);
        Arrival {
            reach: plan.reach(presence),
            plan,
            lun,
            attribute,
            pending,
        }
    }

    /// Start an admitted command. One that solicits no Data-Out is held, with
    /// nothing but its header, while a task it must wait for has not ended
    /// (ADR-0092). One that does collects first, and waits once it has all.
    fn start_command(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        bhs: [u8; BHS_LENGTH],
        arrival: Arrival,
    ) {
        let Arrival {
            plan,
            reach,
            pending,
            ..
        } = arrival;
        if let Some(task) = self.tasks.get_mut(admitted.task_index) {
            task.reach = reach;
        }
        // FORMAT UNIT waits in its own stage, and refuses new commands from
        // the start of that wait.
        let gated = !plan.collects() && !matches!(plan, Plan::Format { .. });
        if gated && !self.may_start(admitted.task_index) {
            let held = Box::new(Held { bhs, pending });
            self.hold_command(index, &admitted, Deferred::Command(held));
            return;
        }
        match plan {
            Plan::Close => {
                let nothing =
                    LiveStage::Medium(MediumKind::Waiting(Deferred::Gone(Cutoff::Destroyed)));
                self.end_without_status(ring, index, admitted, nothing);
                self.fault_close(ring, index, command_close_cause(&bhs));
            }
            Plan::Respond(response) => {
                if response.sense == Some(SenseData::medium_not_present()) {
                    self.notice_refused_loss(&admitted.lun);
                }
                self.emit_response(ring, index, admitted, response, true);
            }
            Plan::Read(range) => self.start_read(ring, index, admitted, range, false),
            Plan::Verify { range, data_out: 0 } => {
                self.start_read(ring, index, admitted, range, true);
            }
            Plan::Verify { range, data_out } => {
                let read_first = ReadFirst::Verify {
                    read: range.bytes as u32,
                };
                self.start_sequence(ring, index, admitted, read_first, range, data_out);
            }
            Plan::Write(range) => self.start_write(ring, index, admitted, range),
            Plan::Flush { residual, immed } => {
                self.start_sync_cache(ring, index, admitted, residual, immed);
            }
            Plan::ParameterList(transfer) => {
                self.start_parameter_list(ring, index, admitted, transfer)
            }
            Plan::Format {
                capacity_blocks,
                residual,
            } => {
                let format = FormatStart {
                    capacity_blocks,
                    residual,
                    immed: false,
                };
                self.start_format(ring, index, admitted, format, true);
            }
            Plan::Sequence { kind, range } => {
                let data_out = kind.data_bytes(range.bytes);
                let read_first = ReadFirst::Sequence(kind);
                self.start_sequence(ring, index, admitted, read_first, range, data_out);
            }
            Plan::WriteSameZeros { same, residual } => {
                self.start_write_same_of_zeros(ring, index, admitted, same, residual);
            }
            Plan::MediumRemoval { prevent, residual } => {
                self.medium_removal(ring, index, admitted, prevent, residual);
            }
            Plan::StartStop {
                stop,
                loej,
                flush,
                residual,
            } => self.start_stop(ring, index, admitted, (stop, loej, flush), residual),
            Plan::CopyResults {
                action,
                list_id,
                allocation_length,
            } => self.copy_results_of(ring, index, admitted, action, (list_id, allocation_length)),
            Plan::LbaStatus(plan) => self.start_lba_status(ring, index, admitted, plan),
            Plan::PersistentReserveIn {
                service_action,
                allocation_length,
            } => {
                self.persistent_reserve_in(ring, index, admitted, service_action, allocation_length)
            }
        }
    }

    /// A held command may go on: see what it does on the LU as it is now.
    pub(super) fn restart_command(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        held: Held,
    ) {
        let Held { bhs, pending } = held;
        let arrival = self.plan_arrival(index, &bhs, Some(pending));
        self.start_command(ring, index, admitted, bhs, arrival);
    }

    /// The task a Data-Out names: the slot its Target Transfer Tag names,
    /// when the command there is on this Connection and has the PDU's
    /// Initiator Task Tag. Data-Out of several tasks may interleave on one
    /// Connection, and each finds its own without a scan.
    pub(super) fn data_out_task(&self, index: usize, bhs: &[u8; BHS_LENGTH]) -> Option<usize> {
        let task_index = ttt_task(scsi_data_out_ttt(bhs))?;
        self.command_ref(task_index)
            .filter(|command| command.connection.is(index) && command.itt == bhs_itt(bhs))
            .map(|_| task_index)
    }

    /// Take a Data-Out's bytes into the medium buffer of the command that is
    /// collecting them, when it is the next one that command expects. Nothing
    /// else changes here, so the PDU's buffer can go back before
    /// [`Self::on_data_out`] acts on the result.
    pub(super) fn take_data_out(
        &mut self,
        index: usize,
        task: Option<usize>,
        bhs: &[u8; BHS_LENGTH],
        bytes: DataOutBytes,
    ) -> DataOutIntake {
        let Some(task_index) = task else {
            return DataOutIntake::Unexpected;
        };
        if self.fence_drains_task(index, task_index) {
            return DataOutIntake::Drain;
        }
        // A command whose LUN is gone fails one of these two, so a write that
        // collects pays nothing for it (ADR-0089).
        if !self.data_out_matches(task_index, bhs, bytes.len()) {
            return self.unless_discarding(task_index, DataOutIntake::Unexpected);
        }
        if !self.absorb_data_out(task_index, bytes) {
            return self.unless_discarding(task_index, DataOutIntake::Overflow);
        }
        DataOutIntake::Absorbed
    }

    /// The IoBuf the Immediate data of the command being delivered was
    /// received into, when it is one of the binding at `device`, which the
    /// command writes through. The bytes stay as [`ImmediateSegment::InPlace`]. An
    /// IoBuf of another binding, which a rebind left behind, stays where it
    /// is, and its bytes are copied as from a PDU buffer (ADR-0136).
    pub(super) fn take_early_iobuf(&mut self, device: DeviceSlot) -> Option<IoBuf> {
        let Some(ImmediateSegment::Medium { buffer, .. }) = &self.immediate else {
            return None;
        };
        let region = buffer.region();
        if !self.device(device)?.io.has_region(region) {
            return None;
        }
        let Some(ImmediateSegment::Medium { buffer, len }) = self.immediate.take() else {
            return None;
        };
        self.immediate = Some(ImmediateSegment::InPlace { len });
        Some(buffer)
    }

    /// Take an IoBuf for the Immediate data of the SCSI Command whose header
    /// is `header`, so that its bytes are received straight into it, when it
    /// is a write whose data can go there and is due now (ADR-0136). `dsl` is
    /// its DataSegmentLength, and `wire_len` adds the pad bytes and the
    /// Data-Digest, which go into the IoBuf behind the data. Every check its
    /// delivery makes is made again then, and a command that one refuses
    /// gives the IoBuf back unused. Otherwise its bytes go to a PDU buffer.
    pub(super) fn lend_for_immediate(
        &self,
        ring: &IORing,
        index: usize,
        header: &[u8],
        (dsl, wire_len): (usize, usize),
    ) -> Option<Buffer> {
        let bhs: &[u8; BHS_LENGTH] = header.get(..BHS_LENGTH)?.try_into().ok()?;
        if bhs_opcode(bhs) != PduOpcode::ScsiCommand as u8
            || !collects_as_a_write(bhs[CDB_OPCODE])
            || !scsi_command_write(bhs)
        {
            return None;
        }
        let connection = self.connections.get(index)?.as_ref()?;
        let edtl = scsi_command_expected_data_transfer_length(bhs) as usize;
        if dsl > connection.immediate_limit as usize
            || dsl > edtl
            || self.cmd_sn_place(index, bhs) != Place::Due
            || !self.room_for_early_iobuf()
        {
            return None;
        }
        let device = self.bound_device(&bhs_lun(bhs))?;
        let medium = self.device(device)?.io.checkout(ring).ok()?;
        if wire_len > medium.len() {
            medium.release(ring);
            return None;
        }
        Some(medium.into_buffer())
    }

    /// Whether the free task slots outnumber the IoBufs that receives of
    /// Immediate data hold, so that another one leaves a medium buffer for
    /// every command a free slot can admit (ADR-0136).
    fn room_for_early_iobuf(&self) -> bool {
        let early = self
            .connections
            .iter()
            .flatten()
            .filter(|connection| {
                connection
                    .receive
                    .as_ref()
                    .is_some_and(|receive| receive.role == BufferRole::Immediate)
            })
            .count();
        more_free_slots_than(&self.tasks, early)
    }

    /// The Immediate data of the SCSI Command `bhs` is in the IoBuf taken
    /// for it (ADR-0136). Deliver the command as for data in a PDU buffer.
    pub(super) fn finish_immediate_data(
        &mut self,
        ring: &IORing,
        index: usize,
        bhs: [u8; BHS_LENGTH],
        data: Buffer,
    ) {
        self.immediate = Some(ImmediateSegment::Medium {
            buffer: IoBuf::from_buffer(data),
            len: bhs_data_segment_length(&bhs),
        });
        self.take_numbered(ring, index, bhs, Vec::new());
        // Whatever this PDU started, the next PDU can be taken during it. A
        // failure here is retried when a transmit ends.
        let _ = self.resume_receive(ring, index);
    }

    /// Lend the IoBuf of the command a Data-Out continues to the receive of
    /// its bytes, with where in it they go, when they are the next bytes the
    /// command expects and the IoBuf has room for all `wire_len` of them: the
    /// `dsl` data bytes, the pad bytes and the Data-Digest (ADR-0136). The
    /// next Data-Out overwrites what follows the data, and nothing reads it
    /// past the command's last byte. Otherwise they go to a PDU buffer.
    pub(super) fn lend_for_data_out(
        &mut self,
        index: usize,
        header: &[u8],
        (dsl, wire_len): (usize, usize),
    ) -> Option<(Buffer, usize)> {
        let bhs: &[u8; BHS_LENGTH] = header.get(..BHS_LENGTH)?.try_into().ok()?;
        if bhs_opcode(bhs) != PduOpcode::ScsiDataOut as u8 {
            return None;
        }
        let task_index = self.data_out_task(index, bhs)?;
        if self.fence_drains_task(index, task_index) || !self.data_out_matches(task_index, bhs, dsl)
        {
            return None;
        }
        let LiveStage::Collecting(collect) = &mut self.command_mut(task_index)?.stage else {
            return None;
        };
        let filled = collect.filled;
        let fits = collect
            .medium
            .as_ref()
            .is_some_and(|medium| filled + wire_len <= medium.len());
        if !fits {
            return None;
        }
        let medium = collect.medium.take()?;
        Some((medium.into_buffer(), filled))
    }

    /// The bytes of the Data-Out `bhs` are in the IoBuf of its command
    /// (ADR-0136). Give it back to its command and go on as for bytes copied
    /// there from a PDU buffer.
    pub(super) fn finish_collect_data(
        &mut self,
        ring: &IORing,
        index: usize,
        bhs: [u8; BHS_LENGTH],
        data: Buffer,
    ) {
        let dsl = bhs_data_segment_length(&bhs);
        let task = self.data_out_task(index, &bhs);
        let bytes = if self.return_lent(ring, task, data) {
            DataOutBytes::InPlace(dsl)
        } else {
            DataOutBytes::Lost(dsl)
        };
        let intake = self.take_data_out(index, task, &bhs, bytes);
        self.on_data_out(ring, index, task, &bhs, dsl, intake);
        // Whatever this PDU started, the next PDU can be taken during it. A
        // failure here is retried when a transmit ends.
        let _ = self.resume_receive(ring, index);
    }

    /// Give an IoBuf a receive held back to the command that lent it, if the
    /// task at `task` is still that command collecting, or else to its
    /// region. Only this Connection's receive lends one, and the command
    /// belongs to this Connection, so a command that lacks its IoBuf lent it.
    pub(super) fn return_lent(&mut self, ring: &IORing, task: Option<usize>, data: Buffer) -> bool {
        let collect = task
            .and_then(|task_index| self.command_mut(task_index))
            .and_then(|command| match &mut command.stage {
                LiveStage::Collecting(collect) if collect.medium.is_none() => Some(collect),
                _ => None,
            });
        match collect {
            Some(collect) => {
                collect.medium = Some(IoBuf::from_buffer(data));
                true
            }
            None => {
                ring.give_back(data);
                false
            }
        }
    }

    /// `intake`, or [`DataOutIntake::Discard`] for a command whose LUN was
    /// destroyed, which [`Self::on_data_out`] checks again.
    #[cold]
    fn unless_discarding(&self, task_index: usize, intake: DataOutIntake) -> DataOutIntake {
        if self.discards_data_out(task_index) {
            DataOutIntake::Discard
        } else {
            intake
        }
    }

    pub(super) fn on_data_out(
        &mut self,
        ring: &IORing,
        index: usize,
        task: Option<usize>,
        bhs: &[u8; BHS_LENGTH],
        dsl: usize,
        intake: DataOutIntake,
    ) {
        let task_index = match (intake, task) {
            (DataOutIntake::Unexpected, _) | (_, None) => {
                if !self.is_data_out_of_aborted_task(index, bhs_itt(bhs)) {
                    self.fault_close(ring, index, self.data_out_fault(index, bhs, dsl));
                }
                return;
            }
            (DataOutIntake::Overflow, _) => {
                self.fault_close(
                    ring,
                    index,
                    CloseCause::Internal("Data-Out bytes had no place in the command's buffer"),
                );
                return;
            }
            (DataOutIntake::Drain, Some(task_index)) => {
                self.drain_data_out(ring, index, task_index, bhs, dsl);
                return;
            }
            (DataOutIntake::Discard, Some(task_index)) => {
                self.skip_data_out(ring, index, task_index, bhs, dsl);
                return;
            }
            (DataOutIntake::Absorbed, Some(task_index)) => task_index,
        };
        match self.collect_progress(task_index, bhs_final(bhs)) {
            CollectProgress::InBurst => {
                if self.resume_receive(ring, index).is_err() {
                    self.fault_close(ring, index, CloseCause::Internal(RECEIVE_NOT_SCHEDULED));
                }
            }
            // A failed digest ends the command with the Burst: the bytes
            // cannot be used, so no further Burst is solicited.
            CollectProgress::DigestFailed => self.finish_failed_collect(ring, task_index),
            CollectProgress::BurstIn => {
                self.solicit_next_burst(ring, index, task_index);
                if self.resume_receive(ring, index).is_err() {
                    self.fault_close(ring, index, CloseCause::Internal(RECEIVE_NOT_SCHEDULED));
                }
            }
            CollectProgress::AllIn => self.schedule_collected(ring, task_index),
        }
    }

    /// Where the command of the task at `task_index` stands after a Data-Out
    /// it absorbed, from one look at the task. Only the F bit, `ends_burst`,
    /// ends a Burst: one whose bytes are all in may still end with an empty
    /// Data-Out (RFC 7143 11.7.1, 11.7.7).
    fn collect_progress(&self, task_index: usize, ends_burst: bool) -> CollectProgress {
        if !ends_burst {
            return CollectProgress::InBurst;
        }
        let Some(LiveStage::Collecting(collect)) =
            self.command_ref(task_index).map(|command| &command.stage)
        else {
            return CollectProgress::InBurst;
        };
        if collect.digest_failed {
            CollectProgress::DigestFailed
        } else if collect.filled != collect.total {
            CollectProgress::BurstIn
        } else {
            CollectProgress::AllIn
        }
    }

    /// Queue the R2T for the Burst after the one the task at `task_index`
    /// has collected.
    fn solicit_next_burst(&mut self, ring: &IORing, index: usize, task_index: usize) {
        let max_burst = self.max_burst_length(index);
        let Some(command) = self.command_mut(task_index) else {
            return;
        };
        let itt = command.itt;
        let LiveStage::Collecting(collect) = &mut command.stage else {
            return;
        };
        // A Burst ends within the medium buffer, so it fits (ADR-0048).
        collect.burst_end = collect.total.min(collect.filled.saturating_add(max_burst)) as u32;
        collect.next_data_sn = 0;
        collect.r2t_sn = collect.r2t_sn.wrapping_add(1);
        self.queue(ring, index, Outgoing::R2t { task_index, itt });
    }

    /// A PDU's Data-Digest failed. Answer with a Reject and discard the PDU
    /// (RFC 7143 section 7.8). A failed Data-Out ends its task with CHECK
    /// CONDITION once the last Data-Out of its Burst has arrived (ADR-0097).
    pub(super) fn on_data_digest_error(
        &mut self,
        ring: &IORing,
        index: usize,
        bhs: [u8; BHS_LENGTH],
    ) {
        let data_out = bhs_opcode(&bhs) == PduOpcode::ScsiDataOut as u8;
        let mut ends = None;
        if data_out {
            let dsl = bhs_data_segment_length(&bhs);
            if self.is_data_out_of_aborted_task(index, bhs_itt(&bhs)) {
                if self.resume_receive(ring, index).is_err() {
                    self.fault_close(ring, index, CloseCause::Internal(RECEIVE_NOT_SCHEDULED));
                }
                return;
            }
            let Some(task_index) = self.data_out_task(index, &bhs) else {
                self.fault_close(ring, index, self.data_out_fault(index, &bhs, dsl));
                return;
            };
            // RFC 7143 11.5.1: the requested function completes by dropping the
            // Connection, which is all ErrorRecoveryLevel 0 offers here.
            if self.fence_drains_task(index, task_index) {
                self.fault_close(
                    ring,
                    index,
                    CloseCause::FencedDataOut { itt: bhs_itt(&bhs) },
                );
                return;
            }
            if self.discards_data_out(task_index) {
                let Some(ended) = self.advance_discard(task_index, &bhs, dsl) else {
                    self.fault_close(ring, index, self.data_out_fault(index, &bhs, dsl));
                    return;
                };
                ends = ended.then_some((task_index, true));
            } else if self.data_out_matches(task_index, &bhs, dsl) {
                self.discard_data_out(task_index, dsl);
                ends = bhs_final(&bhs).then_some((task_index, false));
            } else {
                self.fault_close(ring, index, self.data_out_fault(index, &bhs, dsl));
                return;
            }
        }
        let reject = Outgoing::Reject {
            reason: REJECT_REASON_DATA_DIGEST,
            header: bhs,
        };
        self.queue(ring, index, reject);
        // The status queues behind the Reject.
        match ends {
            Some((task_index, true)) => self.end_discarded(ring, task_index),
            Some((task_index, false)) => self.finish_failed_collect(ring, task_index),
            None => {}
        }
        if self.resume_receive(ring, index).is_err() {
            self.fault_close(ring, index, CloseCause::Internal(RECEIVE_NOT_SCHEDULED));
        }
    }

    fn discard_data_out(&mut self, task_index: usize, dsl: usize) {
        if let Some(LiveStage::Collecting(collect)) = self
            .command_mut(task_index)
            .map(|command| &mut command.stage)
        {
            collect.filled += dsl;
            collect.next_data_sn = collect.next_data_sn.wrapping_add(1);
            collect.digest_failed = true;
        }
    }

    /// A command whose LUN was destroyed while it collected Data-Out: the rest
    /// of its sequence is read but not kept (ADR-0089).
    pub(super) fn discards_data_out(&self, task_index: usize) -> bool {
        self.command_ref(task_index)
            .is_some_and(|command| matches!(command.stage, LiveStage::Discarding(_)))
    }

    /// Move a discarded sequence past this Data-Out. Returns whether it
    /// continues the sequence, and whether the F bit ends it.
    fn advance_discard(
        &mut self,
        task_index: usize,
        bhs: &[u8; BHS_LENGTH],
        dsl: usize,
    ) -> Option<bool> {
        let (end, _) = self.data_out_end(task_index, bhs, dsl)?;
        let Some(LiveStage::Discarding(discard)) = self
            .command_mut(task_index)
            .map(|command| &mut command.stage)
        else {
            return None;
        };
        discard.filled = end;
        discard.next_data_sn = discard.next_data_sn.wrapping_add(1);
        Some(bhs_final(bhs))
    }

    /// A Data-Out of a command whose LUN is gone. As a Response Fence drains
    /// one (RFC 7143 11.5.1), the F bit ends the sequence, even before all the
    /// data, and all the data without the F bit is not the end. Then the
    /// status may go (11.4).
    fn skip_data_out(
        &mut self,
        ring: &IORing,
        index: usize,
        task_index: usize,
        bhs: &[u8; BHS_LENGTH],
        dsl: usize,
    ) {
        match self.advance_discard(task_index, bhs, dsl) {
            Some(true) => self.end_discarded(ring, task_index),
            Some(false) => {
                if self.resume_receive(ring, index).is_err() {
                    self.fault_close(ring, index, CloseCause::Internal(RECEIVE_NOT_SCHEDULED));
                }
            }
            None => {
                if !self.is_data_out_of_aborted_task(index, bhs_itt(bhs)) {
                    self.fault_close(ring, index, self.data_out_fault(index, bhs, dsl));
                }
            }
        }
    }

    fn end_discarded(&mut self, ring: &IORing, task_index: usize) {
        let Some(command) = self.take_command(task_index) else {
            return;
        };
        let (index, admitted) = (command.connection.slot(), admitted_from(&command));
        let sense = match &command.stage {
            LiveStage::Discarding(discard) => discard.cutoff.sense(),
            _ => Cutoff::Destroyed.sense(),
        };
        self.release_stage(ring, command.stage);
        self.emit_check(ring, index, admitted, sense, false);
    }

    /// End a task whose Data-Out failed its digest, once all of its data is
    /// in. Its status queues behind the Reject (RFC 7143 7.8).
    pub(super) fn finish_failed_collect(&mut self, ring: &IORing, task_index: usize) {
        let Some(command) = self.take_command(task_index) else {
            return;
        };
        let (index, admitted) = (command.connection.slot(), admitted_from(&command));
        self.release_stage(ring, command.stage);
        let sense = SenseData::protocol_service_crc_error();
        self.emit_check(ring, index, admitted, sense, false);
    }

    pub(super) fn complete_good(&mut self, ring: &IORing, task_index: usize) {
        let Some(command) = self.take_command(task_index) else {
            self.free_idle_task(task_index);
            return;
        };
        let (index, admitted) = (command.connection.slot(), admitted_from(&command));
        let residual = stage_residual(&command.stage);
        self.release_stage(ring, command.stage);
        self.emit_response(ring, index, admitted, good_response(residual), false);
    }

    /// Whether this Data-Out continues the Burst the task's command is
    /// collecting. It may be empty (RFC 7143 11.7.7), and carries the F bit
    /// only where the Burst ends.
    pub(super) fn data_out_matches(
        &self,
        task_index: usize,
        bhs: &[u8; BHS_LENGTH],
        dsl: usize,
    ) -> bool {
        self.data_out_end(task_index, bhs, dsl)
            .is_some_and(|(_, at_end)| at_end || !bhs_final(bhs))
    }

    /// Why a Data-Out continues no Burst of its task: the first check of
    /// [`Self::data_out_task`], [`Self::data_out_end`] and
    /// [`Self::data_out_matches`] it fails, in their order.
    #[cold]
    #[inline(never)]
    pub(super) fn data_out_fault(
        &self,
        index: usize,
        bhs: &[u8; BHS_LENGTH],
        dsl: usize,
    ) -> CloseCause {
        let itt = bhs_itt(bhs);
        let ttt = scsi_data_out_ttt(bhs);
        let fault = |fault| CloseCause::DataOut { itt, fault };
        let command = self
            .data_out_task(index, bhs)
            .and_then(|task_index| self.command_ref(task_index));
        let Some(command) = command else {
            return fault(DataOutFault::NoTask { ttt });
        };
        let (want_ttt, next_data_sn, filled, burst_end, collecting) = match &command.stage {
            LiveStage::Collecting(collect) => (
                collect.ttt,
                collect.next_data_sn,
                collect.filled,
                collect.burst_end(),
                true,
            ),
            LiveStage::Discarding(discard) => (
                discard.ttt,
                discard.next_data_sn,
                discard.filled,
                discard.end,
                false,
            ),
            _ => return fault(DataOutFault::NoTask { ttt }),
        };
        if ttt != want_ttt {
            return fault(DataOutFault::Ttt {
                got: ttt,
                want: want_ttt,
            });
        }
        let data_sn = scsi_data_out_data_sn(bhs);
        if data_sn != next_data_sn {
            return fault(DataOutFault::DataSn {
                got: data_sn,
                want: next_data_sn,
            });
        }
        let offset = scsi_data_out_buffer_offset(bhs);
        if u32::try_from(filled).ok() != Some(offset) {
            return fault(DataOutFault::Offset {
                got: offset,
                want: filled,
            });
        }
        let end = filled.saturating_add(dsl);
        if end > burst_end {
            return fault(DataOutFault::PastBurst { end, burst_end });
        }
        if collecting && bhs_final(bhs) && end != burst_end {
            return fault(DataOutFault::FinalEarly { burst_end });
        }
        CloseCause::Internal("a Data-Out was refused for no cause found")
    }

    /// Where this Data-Out ends in the data, and whether its Burst ends there,
    /// when it continues the Burst the task's command is collecting.
    pub(super) fn data_out_end(
        &self,
        task_index: usize,
        bhs: &[u8; BHS_LENGTH],
        dsl: usize,
    ) -> Option<(usize, bool)> {
        let command = self.command_ref(task_index)?;
        let LiveStage::Collecting(collect) = &command.stage else {
            return self.discarded_data_out_end(task_index, bhs, dsl);
        };
        if bhs_itt(bhs) != command.itt || scsi_data_out_ttt(bhs) != collect.ttt {
            return None;
        }
        if scsi_data_out_data_sn(bhs) != collect.next_data_sn {
            return None;
        }
        if scsi_data_out_buffer_offset(bhs) != u32::try_from(collect.filled).ok()? {
            return None;
        }
        let end = collect.filled.checked_add(dsl)?;
        let burst_end = collect.burst_end();
        (end <= burst_end).then_some((end, end == burst_end))
    }

    /// [`Self::data_out_end`] for a sequence whose bytes are discarded
    /// because its LUN was destroyed (ADR-0089), until its F bit is in.
    #[cold]
    fn discarded_data_out_end(
        &self,
        task_index: usize,
        bhs: &[u8; BHS_LENGTH],
        dsl: usize,
    ) -> Option<(usize, bool)> {
        let command = self.command_ref(task_index)?;
        let LiveStage::Discarding(discard) = &command.stage else {
            return None;
        };
        if bhs_itt(bhs) != command.itt || scsi_data_out_ttt(bhs) != discard.ttt {
            return None;
        }
        if scsi_data_out_data_sn(bhs) != discard.next_data_sn {
            return None;
        }
        if scsi_data_out_buffer_offset(bhs) != u32::try_from(discard.filled).ok()? {
            return None;
        }
        let end = discard.filled.checked_add(dsl)?;
        (end <= discard.end).then_some((end, end == discard.end))
    }

    pub(super) fn absorb_data_out(&mut self, task_index: usize, bytes: DataOutBytes) -> bool {
        let Some(command) = self.command_mut(task_index) else {
            return false;
        };
        let LiveStage::Collecting(collect) = &mut command.stage else {
            return false;
        };
        let start = collect.filled;
        let Some(end) = start.checked_add(bytes.len()) else {
            return false;
        };
        let Some(medium) = collect.medium.as_mut() else {
            return false;
        };
        let dest = medium.as_mut_slice();
        if end > dest.len() {
            return false;
        }
        match bytes {
            DataOutBytes::Segment(payload) => {
                copy_note(payload.len());
                dest[start..end].copy_from_slice(payload);
            }
            DataOutBytes::InPlace(_) => {}
            DataOutBytes::Lost(_) => return false,
        }
        collect.filled = end;
        collect.next_data_sn = collect.next_data_sn.wrapping_add(1);
        true
    }

    /// Close the Connection at `index` for `cause`, and log the cause at its
    /// level. Only the close that starts the Connection's end logs
    /// (ADR-0143). A session-ending fault closes every Connection of the
    /// Session (ADR-0146).
    #[cold]
    #[inline(never)]
    pub(super) fn fault_close(&mut self, ring: &IORing, index: usize, cause: CloseCause) {
        let Some(connection) = self.connections.get(index).and_then(Option::as_ref) else {
            return;
        };
        if connection.closing {
            return;
        }
        let address = connection.address;
        let session = connection.session;
        let ends_session = cause.ends_session();
        self.log_close(index, address, &cause, ends_session);
        if ends_session {
            // No login joins the Session from here on (RFC 7143 6.3.1).
            self.begin_closure(session);
        }
        let (reply_tx, _reply_rx) = tokio::sync::oneshot::channel();
        let _ = self.close_connection(ring, address, reply_tx);
        if ends_session {
            self.close_rest_of_session(ring, session, address);
        }
    }

    /// Answer a PDU whose opcode the Session does not serve with a Reject that
    /// carries its header, and warn. Its data segment has been read and
    /// dropped, and the Connection goes on (ADR-0151). It carries no CmdSN to
    /// take (RFC 7143 7.3).
    #[cold]
    #[inline(never)]
    fn reject_unserved(&mut self, ring: &IORing, index: usize, bhs: [u8; BHS_LENGTH]) {
        let Some(unserved) = UnservedOpcode::of(bhs_opcode(&bhs), SessionKind::Normal) else {
            self.fault_close(
                ring,
                index,
                CloseCause::Internal("a PDU without a CmdSN reached dispatch"),
            );
            return;
        };
        let reason = unserved.reject_reason();
        self.reject_and_warn(ring, index, bhs, reason, format_args!("{unserved}"));
    }

    /// Answer an immediate SCSI Command that came while another of its
    /// Connection is in flight, the one RFC 7143 4.2.2.1 makes a target take.
    /// The initiator may send it again, and the Connection goes on (ADR-0094).
    #[cold]
    #[inline(never)]
    fn reject_second_immediate(&mut self, ring: &IORing, index: usize, bhs: [u8; BHS_LENGTH]) {
        let itt = bhs_itt(&bhs);
        self.reject_and_warn(
            ring,
            index,
            bhs,
            REJECT_REASON_TOO_MANY_IMMEDIATE_COMMANDS,
            format_args!("immediate SCSI Command ITT 0x{itt:x} while another is in flight"),
        );
    }

    /// Queue a Reject that carries the header `bhs`, and warn with its
    /// `cause`.
    fn reject_and_warn(
        &mut self,
        ring: &IORing,
        index: usize,
        bhs: [u8; BHS_LENGTH],
        reason: u8,
        cause: std::fmt::Arguments<'_>,
    ) {
        #[cfg(test)]
        REJECT_LINES.with_borrow_mut(|lines| lines.push(cause.to_string()));
        self.warn_line(index, format_args!("pdu rejected: {cause}"));
        let reject = Outgoing::Reject {
            reason,
            header: bhs,
        };
        self.queue(ring, index, reject);
    }

    /// Close every Connection of `session` but `faulted`, whose session-ending
    /// fault ends the Session (RFC 7143 7.7). Each logs that fault as its
    /// cause.
    #[cold]
    #[inline(never)]
    fn close_rest_of_session(&mut self, ring: &IORing, session: usize, faulted: ConnectionAddress) {
        let members = self
            .sessions
            .get(session)
            .and_then(Option::as_ref)
            .map(|session| session.connections.clone())
            .unwrap_or_default();
        let cause = CloseCause::SessionEnded { cid: faulted.cid };
        for member in members {
            let Some(connection) = self.connections.get(member).and_then(Option::as_ref) else {
                continue;
            };
            if connection.closing || connection.address == faulted {
                continue;
            }
            let address = connection.address;
            self.log_close(member, address, &cause, false);
            let (reply_tx, _reply_rx) = tokio::sync::oneshot::channel();
            let _ = self.close_connection(ring, address, reply_tx);
        }
    }

    /// Log why the Connection at `index` closes, in the shape of a login
    /// warning (ADR-0143). `ends_session` says that the cause ends the
    /// Session too.
    fn log_close(
        &self,
        index: usize,
        address: ConnectionAddress,
        cause: &CloseCause,
        ends_session: bool,
    ) {
        let level = cause.level().log_level();
        let ending = if ends_session {
            "ending the session: "
        } else {
            ""
        };
        #[cfg(test)]
        CLOSE_LINES
            .with_borrow_mut(|lines| lines.push((cause.level(), format!("{ending}{cause}"))));
        let Some(level) = level else {
            return;
        };
        let initiator = self
            .session_of(index)
            .map_or("", |session| session.initiator_name.as_str());
        let (peer, portal) = self.socket_addresses(index);
        let peer = peer.map_or_else(|| "?".to_owned(), |peer| peer.to_string());
        let portal = portal.map_or_else(|| "?".to_owned(), |portal| portal.to_string());
        log::log!(
            level,
            "target {}: connection closed: {ending}{cause}, initiator {} tsih {} cid {} from {peer} on portal {portal}",
            self.target_name(index),
            Echoed(initiator),
            address.tsih,
            address.cid,
        );
    }

    /// Warn about a command on a Missing LUN, once per Session and LUN. A
    /// command with no task attribute is one, or is refused for its
    /// attribute. REPORT LUNS answers for the whole Target, wherever it is
    /// addressed (ADR-0143).
    #[cold]
    #[inline(never)]
    fn note_missing_lun_command(&mut self, index: usize, bhs: &[u8; BHS_LENGTH]) {
        let lun = bhs_lun(bhs);
        if bhs[CDB_OPCODE] != OPCODE_REPORT_LUNS
            && matches!(self.presence_of(&lun).0, LunPresence::Missing)
        {
            self.note_missing_lun(index, lun);
        }
    }

    /// Warn that the Session of the Connection at `index` addressed the
    /// Missing LUN `lun`, unless it has before (ADR-0143).
    #[cold]
    #[inline(never)]
    pub(super) fn note_missing_lun(&mut self, index: usize, lun: [u8; 8]) {
        let Some(connection) = self.connections.get(index).and_then(Option::as_ref) else {
            return;
        };
        let session = connection.session;
        let note = self.missing_luns.note(session, lun);
        if matches!(note, MissingLunNote::Repeated | MissingLunNote::Beyond) {
            return;
        }
        let initiator = self
            .session_of(index)
            .map_or("", |session| session.initiator_name.as_str());
        let initiator = Echoed(initiator);
        let named = match lun_from_iscsi(&lun) {
            Some(number) => format!("LUN {number}"),
            None => format!("LUN field 0x{:016x}", u64::from_be_bytes(lun)),
        };
        let (peer, portal) = self.socket_addresses(index);
        let peer = peer.map_or_else(|| "?".to_owned(), |peer| peer.to_string());
        let portal = portal.map_or_else(|| "?".to_owned(), |portal| portal.to_string());
        let later = if note == MissingLunNote::Last {
            "; later Missing LUNs of this Session go unlogged"
        } else {
            ""
        };
        log::warn!(
            "target {}: initiator {initiator} addressed missing {named} from {peer} on portal {portal}{later}",
            self.target_name(index)
        );
    }

    pub(super) fn presence_of(&self, lun: &[u8; 8]) -> (LunPresence, u64) {
        let Some(number) = lun_from_iscsi(lun) else {
            return (LunPresence::Missing, 0);
        };
        let Some(slot) = self.luns.get(number as usize).and_then(Option::as_ref) else {
            return (LunPresence::Missing, number);
        };
        if slot.is_administrative() {
            return (
                LunPresence::Administrative {
                    peripheral: self.lun0_peripheral_type,
                },
                number,
            );
        }
        let removable = slot.removable();
        let Some(binding) = slot.binding() else {
            return (LunPresence::Unbound { removable }, number);
        };
        let Some(entry) = self.device(binding) else {
            return (LunPresence::Unbound { removable }, number);
        };
        let device = entry.io.device();
        let block_size = device.logical_block_size().get();
        // The capacity this Target serves, which a rescan sets (ADR-0131).
        let capacity_bytes = entry.io.capacity_bytes();
        let thin = device.provisioning() == Provisioning::Thin;
        let buffer_bytes = entry
            .io
            .buffer_block_size()
            .saturating_mul(entry.io.buffer_size_blocks());
        let mut state = self.live_state(slot, lun);
        // Every Target that binds the device shares the flag (ADR-0109).
        if entry.lost.is_set() {
            state.medium = Medium::Lost;
        }
        (
            LunPresence::Bound {
                block_size,
                capacity_bytes,
                buffer_bytes,
                thin,
                state,
                removable,
                write_protected: entry.read_only,
                unmap_granularity_blocks: entry.unmap_granularity_blocks,
                physical_block_exponent: entry.physical_block_exponent,
                rotation_rate: entry.rotation_rate,
            },
            number,
        )
    }

    /// A command on `lun` was refused with MEDIUM NOT PRESENT. When its
    /// Block Device is lost, the LU says so on its I_T_L Nexuses, once
    /// (ADR-0109).
    #[cold]
    #[inline(never)]
    pub(super) fn notice_refused_loss(&mut self, lun: &[u8; 8]) {
        let Some(number) = lun_from_iscsi(lun).map(LunNumber::new) else {
            return;
        };
        let lost = self
            .luns
            .get(number.get() as usize)
            .and_then(Option::as_ref)
            .and_then(Lun::binding)
            .and_then(|binding| self.device(binding))
            .is_some_and(|entry| entry.lost.is_set());
        if lost {
            self.notice_loss(number);
        }
    }

    /// The LU `number` learns that its Block Device is lost: it says so on
    /// every I_T_L Nexus, once (ADR-0109). No initiator caused it, so no
    /// Session is left out.
    #[cold]
    pub(super) fn notice_loss(&mut self, number: LunNumber) {
        let Some(state) = self
            .luns
            .get_mut(number.get() as usize)
            .and_then(Option::as_mut)
            .and_then(Lun::state_mut)
        else {
            return;
        };
        if state.medium == Medium::Lost {
            return;
        }
        state.medium = Medium::Lost;
        self.raise_on_lu(number, UnitAttention::MediumRemoved, None);
    }

    /// Whether the Block Device bound on `lun` turns out lost when its host
    /// storage is checked (ADR-0109).
    #[inline(never)]
    pub(super) fn probe_loss(&self, lun: &[u8; 8]) -> bool {
        lun_from_iscsi(lun).is_some_and(|number| self.probe_loss_of(LunNumber::new(number)))
    }

    fn probe_loss_of(&self, number: LunNumber) -> bool {
        self.luns
            .get(number.get() as usize)
            .and_then(Option::as_ref)
            .and_then(Lun::binding)
            .and_then(|binding| self.device(binding))
            .is_some_and(|entry| entry.io.device().probe_lost())
    }

    /// Background work on `lun` failed after its GOOD went out. Its deferred
    /// error stays MEDIUM ERROR, since data may not have reached the disk,
    /// but a disk that is gone is still reported as lost (ADR-0109).
    #[cold]
    pub(super) fn notice_probed_loss(&mut self, number: LunNumber) {
        if self.probe_loss_of(number) {
            self.notice_loss(number);
        }
    }

    /// The sense for a command on `lun` that ended in MEDIUM ERROR: MEDIUM NOT
    /// PRESENT when its Block Device turns out lost, which the LU then
    /// reports on its I_T_L Nexuses too (ADR-0109).
    #[inline(never)]
    pub(super) fn medium_error_sense(&mut self, lun: &[u8; 8]) -> SenseData {
        if !self.probe_loss(lun) {
            return SenseData::medium_error();
        }
        if let Some(number) = lun_from_iscsi(lun) {
            self.notice_loss(LunNumber::new(number));
        }
        SenseData::medium_not_present()
    }

    /// The state of an LU as commands see it. What was stored is corrected by
    /// the commands running now: a flush or a format that was aborted leaves
    /// no trace but the missing command, so no abort path has to report it.
    pub(super) fn live_state(&self, slot: &Lun, lun: &[u8; 8]) -> LuState {
        let mut state = slot.state().unwrap_or_default();
        if state.power == Power::Stopped && self.stop_is_flushing(lun) {
            state.power = Power::Stopping;
        }
        if state.format.running().is_some() && !self.format_is_running(lun) {
            state.format = match state.format {
                FormatState::Draining => FormatState::Idle,
                _ => FormatState::Corrupt,
            };
        }
        state
    }

    /// A format runs from its parameter list header to its flush. One with
    /// `IMMED=1` is its queued or sending GOOD until that is on the socket
    /// (ADR-0099).
    fn format_is_running(&self, lun: &[u8; 8]) -> bool {
        let answered = |after: &AfterSend, admitted: &Admitted| {
            matches!(after, AfterSend::Format(_)) && admitted.lun == *lun
        };
        let answering = self.connections.iter().flatten().any(|connection| {
            connection
                .sending
                .as_ref()
                .is_some_and(|run| answered(&run.after, &run.admitted))
                || connection.outgoing.iter().any(|outgoing| {
                    matches!(outgoing, Outgoing::Status { admitted, after, .. }
                        if answered(after, admitted))
                })
        });
        answering
            || self.commands.iter().flatten().any(|command| {
                command.lun == *lun
                    && matches!(
                        command.stage,
                        LiveStage::Medium(
                            MediumKind::FormatDraining { .. }
                                | MediumKind::Unmap { format: true, .. }
                                | MediumKind::WriteSame { format: true, .. }
                                | MediumKind::Flush {
                                    after: AfterFlush::RespondToFormat,
                                    ..
                                }
                        )
                    )
            })
    }

    fn stop_is_flushing(&self, lun: &[u8; 8]) -> bool {
        self.commands.iter().flatten().any(|command| {
            command.lun == *lun
                && matches!(
                    command.stage,
                    LiveStage::Medium(MediumKind::Flush {
                        after: AfterFlush::RespondToStop,
                        ..
                    })
                )
        })
    }

    pub(super) fn lu_state_mut(&mut self, lun: &[u8; 8]) -> Option<&mut LuState> {
        let number = lun_from_iscsi(lun)?;
        self.luns.get_mut(number as usize)?.as_mut()?.state_mut()
    }

    pub(super) fn read_total(&self, task_index: usize) -> Option<usize> {
        let command = self.command_ref(task_index)?;
        match &command.stage {
            LiveStage::Medium(MediumKind::Read { total, .. }) => Some(*total),
            _ => None,
        }
    }

    pub(super) fn write_device(&self, task_index: usize) -> Option<DeviceSlot> {
        let command = self.command_ref(task_index)?;
        match &command.stage {
            LiveStage::Medium(
                MediumKind::Write { device, .. }
                | MediumKind::Flush { device, .. }
                | MediumKind::WriteVerify { device, .. },
            ) => Some(*device),
            _ => None,
        }
    }

    pub(super) fn release_stage(&mut self, ring: &IORing, stage: LiveStage) {
        match stage {
            LiveStage::Collecting(collect) => collect.release(ring),
            LiveStage::Discarding(_) => {}
            LiveStage::Medium(MediumKind::WriteVerify {
                written, readback, ..
            }) => {
                if let Some(written) = written {
                    ring.give_back(written);
                }
                release_readback(ring, readback);
            }
            LiveStage::Medium(
                MediumKind::WriteSame { block, .. }
                | MediumKind::FormatDraining { zeros: block, .. }
                | MediumKind::Sequence { data: block, .. }
                | MediumKind::VerifyCompare { data: block, .. },
            ) => {
                release_readback(ring, block);
            }
            LiveStage::Medium(MediumKind::Waiting(work)) => work.release(ring),
            LiveStage::Medium(_) => {}
        }
    }

    pub(super) fn install(
        &mut self,
        owner: impl Into<Owner>,
        admitted: &Admitted,
        stage: LiveStage,
    ) {
        self.install_existing(
            owner,
            admitted.task_index,
            admitted.itt,
            admitted.lun,
            admitted.edtl,
            stage,
        );
    }

    pub(super) fn install_existing(
        &mut self,
        owner: impl Into<Owner>,
        task_index: usize,
        itt: u32,
        lun: [u8; 8],
        edtl: u32,
        stage: LiveStage,
    ) {
        let Some(place) = self.commands.get_mut(task_index) else {
            debug_assert!(false, "a command needs a task slot");
            return;
        };
        let new = place.is_none();
        let owner = owner.into();
        *place = Some(LiveCommand {
            task_index,
            connection: owner,
            itt,
            lun,
            edtl,
            stage,
        });
        if new
            && let Some(connection) = self
                .connections
                .get_mut(owner.slot())
                .and_then(Option::as_mut)
        {
            connection.live_commands += 1;
        }
    }

    /// End a command that will have no status (`end_without_status`). A
    /// Background operation has no Connection to tell, and gave its place in
    /// the window back with its status.
    pub(super) fn drop_command(&mut self, ring: &IORing, command: LiveCommand) {
        let admitted = admitted_from(&command);
        let Some(index) = command.connection.connection() else {
            self.release_stage(ring, command.stage);
            self.free_idle_task(admitted.task_index);
            self.forget_background(admitted.task_index);
            return;
        };
        self.end_without_status(ring, index, admitted, command.stage);
    }

    /// End the command `admitted` of the Connection at `index`, at `stage`,
    /// with no status: give back what it holds, its task slot, its R2T if
    /// that still waits in the Transmit queue, and its place in the Command
    /// window. The flush of an `IMMED=1` stop or SYNCHRONIZE CACHE already
    /// gave that place up with its status.
    pub(super) fn end_without_status(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        stage: LiveStage,
    ) {
        let in_flight = !is_silent_flush(&stage);
        if matches!(stage, LiveStage::Collecting(_) | LiveStage::Discarding(_)) {
            self.forget_queued_r2t(index, &admitted);
        }
        self.release_stage(ring, stage);
        self.free_idle_task(admitted.task_index);
        if in_flight {
            self.end_in_flight(index, admitted.itt);
        }
    }

    /// Take the R2T of `admitted` out of the Transmit queue, so that a later
    /// command in the same slot with the same tag never gets it.
    #[cold]
    fn forget_queued_r2t(&mut self, index: usize, admitted: &Admitted) {
        if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
            connection.outgoing.retain(|outgoing| {
                !matches!(
                    outgoing,
                    Outgoing::R2t { task_index, itt }
                        if *task_index == admitted.task_index && *itt == admitted.itt
                )
            });
        }
    }

    pub(super) fn task_identity(&self, task_index: usize) -> (u64, Option<ConnectionAddress>) {
        let Some(task) = self.tasks.get(task_index) else {
            return (0, None);
        };
        (task.lun.get(), task.address)
    }

    pub(super) fn free_idle_task(&mut self, task_index: usize) {
        let idle = self
            .tasks
            .get(task_index)
            .is_some_and(|task| task.inflight.is_none());
        if idle {
            self.tasks.free(task_index);
        }
    }

    pub(super) fn connection_of_task(&self, task_index: usize) -> Option<usize> {
        let address = self.tasks.get(task_index)?.address?;
        self.connection_index(address)
    }

    /// The command of the task at `task_index`.
    #[inline]
    pub(super) fn command_ref(&self, task_index: usize) -> Option<&LiveCommand> {
        self.commands.get(task_index)?.as_ref()
    }

    #[inline]
    pub(super) fn command_mut(&mut self, task_index: usize) -> Option<&mut LiveCommand> {
        self.commands.get_mut(task_index)?.as_mut()
    }

    pub(super) fn take_command(&mut self, task_index: usize) -> Option<LiveCommand> {
        let command = self.commands.get_mut(task_index)?.take()?;
        if let Some(connection) = self
            .connections
            .get_mut(command.connection.slot())
            .and_then(Option::as_mut)
        {
            connection.live_commands = connection.live_commands.saturating_sub(1);
        }
        Some(command)
    }

    /// The slots of the commands of the Connection at `index`, lowest first.
    /// Only a Connection with commands pays for the scan.
    pub(super) fn commands_of(&self, index: usize) -> impl Iterator<Item = usize> + use<'_> {
        let any = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .is_some_and(|connection| connection.live_commands > 0);
        let commands = if any { &self.commands[..] } else { &[] };
        commands
            .iter()
            .enumerate()
            .filter(move |(_, command)| {
                command
                    .as_ref()
                    .is_some_and(|command| command.connection.is(index))
            })
            .map(|(task_index, _)| task_index)
    }

    pub(super) fn address(&self, index: usize) -> Option<ConnectionAddress> {
        self.connections
            .get(index)?
            .as_ref()
            .map(|connection| connection.address)
    }

    pub(super) fn target_name(&self, index: usize) -> &str {
        self.connections
            .get(index)
            .and_then(Option::as_ref)
            .map_or("", |connection| &connection.target_port.target_name)
    }

    /// The Target port of the Session of the Connection at `index`.
    pub(super) fn target_port(&self, index: usize) -> &TargetPort {
        static NONE: std::sync::LazyLock<TargetPort> = std::sync::LazyLock::new(|| TargetPort {
            target_name: Box::default(),
            tpgt: DEFAULT_TARGET_PORTAL_GROUP_TAG,
        });
        self.connections
            .get(index)
            .and_then(Option::as_ref)
            .map_or_else(|| &*NONE, |connection| &connection.target_port)
    }

    /// The Session of the Connection at `index`.
    #[inline]
    pub(super) fn session_of(&self, index: usize) -> Option<&TargetSession> {
        let connection = self.connections.get(index)?.as_ref()?;
        self.sessions.get(connection.session)?.as_ref()
    }

    #[inline]
    pub(super) fn session_of_mut(&mut self, index: usize) -> Option<&mut TargetSession> {
        let connection = self.connections.get(index)?.as_ref()?;
        self.sessions.get_mut(connection.session)?.as_mut()
    }

    /// The ExpCmdSN of the Session of the Connection at `index`.
    #[inline]
    pub(super) fn exp_cmd_sn(&self, index: usize) -> u32 {
        self.session_of(index)
            .map(|session| session.exp_cmd_sn)
            .unwrap_or(0)
    }

    /// A non-immediate PDU of the Session took the CmdSN that was expected.
    #[inline]
    pub(super) fn bump_exp_cmd_sn(&mut self, index: usize) {
        let Some(connection) = self.connections.get(index).and_then(Option::as_ref) else {
            return;
        };
        let session_index = connection.session;
        let Some(session) = self
            .sessions
            .get_mut(session_index)
            .and_then(Option::as_mut)
        else {
            return;
        };
        session.exp_cmd_sn = session.exp_cmd_sn.wrapping_add(1);
        if !session.ahead.is_empty() || !session.function_waits.is_empty() {
            self.settle_cmd_sn(session_index);
        }
    }

    /// A command of the Session is in flight from its admission until its
    /// status, or the end that aborts it, is on the socket. This one is not
    /// immediate, or its status failed to start, and it counts as one that is
    /// not until it ends in this same turn.
    #[inline]
    pub(super) fn begin_in_flight(&mut self, index: usize) {
        if let Some(session) = self.session_of_mut(index) {
            session.in_flight = session.in_flight.saturating_add(1);
        }
    }

    /// An immediate SCSI Command of this Connection is in flight, unless
    /// another is: a target takes one at a time (RFC 7143 4.2.2.1). It has no
    /// place in the Command window, because MaxCmdSN may not go back for a
    /// command that moved no ExpCmdSN (ADR-0094).
    #[cold]
    pub(super) fn begin_immediate(&mut self, index: usize, itt: u32) -> bool {
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            return false;
        };
        if connection.immediate_command.is_some() {
            return false;
        }
        connection.immediate_command = Some(itt);
        true
    }

    /// The command `itt` of this Connection is no longer in flight. Its tag
    /// is free from its first Data-In on, so a later command can carry the
    /// tag of an immediate one still in flight. Whichever of the two ends
    /// first then counts as the immediate one, and the sum stays right.
    #[inline]
    pub(super) fn end_in_flight(&mut self, index: usize, itt: u32) {
        let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) else {
            return;
        };
        if connection.immediate_command == Some(itt) {
            connection.immediate_command = None;
            return;
        }
        let session = self
            .sessions
            .get_mut(connection.session)
            .and_then(Option::as_mut);
        if let Some(session) = session {
            debug_assert!(session.in_flight > 0, "a command left the window twice");
            session.in_flight = session.in_flight.saturating_sub(1);
        }
    }

    /// Every command of `session` in flight, immediate or not.
    pub(super) fn commands_in_flight(&self, session: &TargetSession) -> u32 {
        session
            .connections
            .iter()
            .filter_map(|&member| self.connections.get(member)?.as_ref())
            .filter(|connection| connection.immediate_command.is_some())
            .fold(session.in_flight, |count, _| count.saturating_add(1))
    }

    /// The Session's non-immediate commands in flight fill its Command
    /// window, on any of its Connections, so the next one must wait
    /// (ADR-0094).
    pub(super) fn window_closed(&self, index: usize) -> bool {
        self.session_of(index)
            .is_some_and(|session| session.in_flight >= session.window)
    }

    /// MaxCmdSN for any PDU, as the Session's window stands now (RFC 7143
    /// 4.2.2.1). A status leaves the window before it is encoded, so it
    /// carries its own place back.
    pub(super) fn max_cmd_sn(&self, index: usize) -> u32 {
        match self.session_of(index) {
            Some(session) => {
                window_max_cmd_sn(session.exp_cmd_sn, session.window, session.in_flight)
            }
            None => closed_window(0),
        }
    }

    /// Check the in-flight count of every Session against what the command
    /// table, the Transmit queues and the send runs hold.
    #[cfg(test)]
    pub(super) fn check_in_flight(&self) {
        for (session_index, session) in self.sessions.iter().enumerate() {
            let Some(session) = session else {
                continue;
            };
            let mut counted = 0;
            for &member in &session.connections {
                let Some(connection) = self.connections.get(member).and_then(Option::as_ref) else {
                    continue;
                };
                if connection.session != session_index {
                    continue;
                }
                counted += self
                    .commands
                    .iter()
                    .flatten()
                    .filter(|command| {
                        command.connection.is(member) && !is_silent_flush(&command.stage)
                    })
                    .count();
                counted += connection
                    .outgoing
                    .iter()
                    .filter(|outgoing| matches!(outgoing, Outgoing::Status { .. }))
                    .count();
                counted += usize::from(
                    connection
                        .sending
                        .as_ref()
                        .is_some_and(|run| !run.current_is_status),
                );
            }
            assert_eq!(
                self.commands_in_flight(session) as usize,
                counted,
                "Session {} in flight",
                session.tsih
            );
        }
    }

    /// This Connection's StatSN and its Session's ExpCmdSN.
    pub(super) fn sn_pair(&self, index: usize) -> (u32, u32) {
        let stat_sn = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .map_or(0, |connection| connection.stat_sn);
        (stat_sn, self.exp_cmd_sn(index))
    }

    pub(super) fn header_digest(&self, index: usize) -> Digest {
        self.connections
            .get(index)
            .and_then(Option::as_ref)
            .map(|connection| connection.header_digest)
            .unwrap_or(Digest::None)
    }

    pub(super) fn data_digest(&self, index: usize) -> Digest {
        self.connections
            .get(index)
            .and_then(Option::as_ref)
            .map(|connection| connection.data_digest)
            .unwrap_or(Digest::None)
    }

    pub(super) fn segment_fits(&self, index: usize, len: usize) -> bool {
        let Some(connection) = self.connections.get(index).and_then(Option::as_ref) else {
            return false;
        };
        len <= connection.max_recv_data_segment_length
            && data_segment_read_len(len, connection.data_digest)
                <= data_buffer_len(
                    connection.max_recv_data_segment_length,
                    connection.data_digest,
                )
    }

    pub(super) fn bound_device(&self, lun: &[u8; 8]) -> Option<DeviceSlot> {
        let number = lun_from_iscsi(lun)?;
        self.luns.get(number as usize)?.as_ref()?.binding()
    }

    /// The Block Device bound at `slot`, if it is still bound.
    pub(super) fn device(&self, slot: DeviceSlot) -> Option<&BufferedIoEntry> {
        self.buffered_ios.get(slot.index())?.as_ref()
    }

    pub(super) fn buffer_shape(&self, slot: DeviceSlot) -> Option<(usize, usize)> {
        let entry = self.device(slot)?;
        Some((entry.io.buffer_block_size(), entry.io.buffer_size_blocks()))
    }
}

/// The MaxCmdSN of a closed window (RFC 7143 4.2.2.1). ExpCmdSN moves when a
/// command is admitted, so MaxCmdSN equal to it would invite the next command.
pub(super) fn closed_window(exp_cmd_sn: u32) -> u32 {
    exp_cmd_sn.wrapping_sub(1)
}

/// MaxCmdSN of a Command window of `window` commands with `in_flight` of them
/// taken: ExpCmdSN - 1 + (window - in flight). With the window full it is the
/// closed window.
pub(super) fn window_max_cmd_sn(exp_cmd_sn: u32, window: u32, in_flight: u32) -> u32 {
    closed_window(exp_cmd_sn).wrapping_add(window.saturating_sub(in_flight))
}

/// The flush of a command whose status already went out (`IMMED=1`).
pub(super) fn is_silent_flush(stage: &LiveStage) -> bool {
    matches!(
        stage,
        LiveStage::Medium(MediumKind::Flush {
            after: AfterFlush::Silent(_),
            ..
        })
    )
}

pub(super) fn admitted_from(command: &LiveCommand) -> Admitted {
    Admitted {
        task_index: command.task_index,
        itt: command.itt,
        lun: command.lun,
        edtl: command.edtl,
    }
}

pub(super) fn stage_residual(stage: &LiveStage) -> Residual {
    match stage {
        LiveStage::Collecting(collect) => collect.residual,
        LiveStage::Discarding(_) => Residual::Exact,
        LiveStage::Medium(
            MediumKind::Read { residual, .. }
            | MediumKind::Write { residual, .. }
            | MediumKind::Flush { residual, .. }
            | MediumKind::Unmap { residual, .. }
            | MediumKind::FormatDraining { residual, .. }
            | MediumKind::WriteSame { residual, .. }
            | MediumKind::Sequence { residual, .. }
            | MediumKind::VerifyCompare { residual, .. }
            | MediumKind::WriteVerify { residual, .. },
        ) => *residual,
        LiveStage::Medium(MediumKind::Waiting(work)) => work.residual(),
        LiveStage::Medium(MediumKind::Copy(job)) => job.residual(),
        // Its Data-In, built once the look ends, sets its own residual.
        LiveStage::Medium(MediumKind::LbaStatus(_)) => Residual::Exact,
    }
}

/// Whether a PDU of this opcode carries a CmdSN (RFC 7143 4.2.2.1).
fn carries_cmd_sn(opcode: u8) -> bool {
    opcode == PduOpcode::ScsiCommand as u8
        || opcode == PduOpcode::NopOut as u8
        || opcode == PduOpcode::ScsiTaskManagement as u8
        || opcode == PduOpcode::LogoutRequest as u8
        || opcode == PduOpcode::TextRequest as u8
}

pub(super) fn copy_bhs(bytes: &[u8]) -> Option<[u8; BHS_LENGTH]> {
    bytes.get(..BHS_LENGTH)?.try_into().ok()
}

/// The data segment a PDU's header announces, without its padding or digest,
/// or `None` when the received data is shorter.
pub(super) fn data_segment_of<'data>(
    bhs: &[u8; BHS_LENGTH],
    data: Option<&'data Buffer>,
) -> Option<&'data [u8]> {
    let dsl = bhs_data_segment_length(bhs);
    if dsl == 0 {
        return Some(&[]);
    }
    data?.as_slice().get(..dsl)
}

/// Why the SCSI Command `bhs` closes the Connection, when its plan is
/// [`Plan::Close`].
#[cold]
#[inline(never)]
pub(super) fn command_close_cause(bhs: &[u8; BHS_LENGTH]) -> CloseCause {
    match command_fault(bhs) {
        Some(fault) => CloseCause::ScsiCommand {
            itt: bhs_itt(bhs),
            fault,
        },
        None => CloseCause::Internal("a SCSI Command was closed for no cause found"),
    }
}

/// Whether more of `tasks` are free than `count`.
pub(super) fn more_free_slots_than(tasks: &TaskSlots, count: usize) -> bool {
    tasks.slot_count() - tasks.occupied_count() > count
}

/// Whether a CDB of this operation code plans as a write of guest data,
/// [`Plan::Write`]: WRITE (6/10/12/16) and WRITE AND VERIFY (10/12/16). Only
/// these take an IoBuf for their Immediate data when their header is taken
/// (ADR-0136).
pub(super) fn collects_as_a_write(opcode: u8) -> bool {
    matches!(opcode, 0x0A | 0x2A | 0xAA | 0x8A | 0x2E | 0xAE | 0x8E)
}

/// Where the bytes of a Data-Out are when
/// [`TargetThreadState::take_data_out`] takes them.
#[derive(Clone, Copy, Debug)]
pub(super) enum DataOutBytes<'data> {
    /// In a Connection PDU buffer, to be copied into the IoBuf.
    Segment(&'data [u8]),
    /// This many, received into the IoBuf where they belong (ADR-0136).
    InPlace(usize),
    /// This many, received into an IoBuf that its command no longer holds.
    Lost(usize),
}

impl DataOutBytes<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Segment(payload) => payload.len(),
            Self::InPlace(len) | Self::Lost(len) => *len,
        }
    }
}

/// What [`TargetThreadState::take_data_out`] did with a Data-Out's bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DataOutIntake {
    /// In the collecting command's medium buffer.
    Absorbed,
    /// Part of a sequence a Response Fence waits for, so not kept.
    Drain,
    /// Not the Data-Out the running command expects.
    Unexpected,
    /// It matched but did not fit the medium buffer.
    Overflow,
    /// For a command whose LUN was destroyed, so not kept (ADR-0089).
    Discard,
}

/// Where a collecting command stands after a Data-Out it absorbed.
#[derive(Clone, Copy)]
enum CollectProgress {
    /// Its Burst still waits for the F bit.
    InBurst,
    /// Its Burst has ended, and a Data-Out of it failed its digest.
    DigestFailed,
    /// Its Burst has ended, and another is still to be solicited.
    BurstIn,
    /// All its data is in.
    AllIn,
}

pub(super) struct ScsiDone {
    pub task_index: usize,
    pub progress: OpProgress,
    pub aborted: bool,
    pub failed: bool,
    pub buffers: Buffers,
}

/// Notes one payload-byte copy. Empty outside unit tests, so call sites can
/// be deleted without leaving a production helper behind.
#[cfg(test)]
pub(super) fn copy_note(bytes: usize) {
    if bytes == 0 {
        return;
    }
    PAYLOAD_COPIES.with(|copies| copies.set(copies.get().saturating_add(1)));
}

#[cfg(not(test))]
#[inline]
pub(super) fn copy_note(_bytes: usize) {}

#[cfg(test)]
thread_local! {
    static PAYLOAD_COPIES: Cell<u64> = const { Cell::new(0) };
}

#[cfg(test)]
pub(super) fn payload_copies() -> u64 {
    PAYLOAD_COPIES.with(Cell::get)
}
