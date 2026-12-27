//! PERSISTENT RESERVE IN and OUT on the Registrations and the Persistent
//! reservation of a LUN, which belong to its Initiator ports rather than to
//! their Sessions (ADR-0117, ADR-0118).

use super::*;

use riscsi_scsi::{
    PrinServiceAction, ProutAction, Restriction, STATUS_RESERVATION_CONFLICT, parse_preempt_list,
    parse_reservation_list, report_capabilities_data,
};

use crate::target::ffp::data_in_response;
use crate::target::registrations::ProutOutcome;

impl TargetThreadState {
    /// PERSISTENT RESERVE IN on the LUN the command names.
    #[inline(never)]
    pub(super) fn persistent_reserve_in(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        service_action: PrinServiceAction,
        allocation_length: u16,
    ) {
        let Some(lun) = lun_from_iscsi(&admitted.lun).map(LunNumber::new) else {
            let sense = SenseData::logical_unit_not_supported();
            self.emit_check(ring, index, admitted, sense, true);
            return;
        };
        let data = match service_action {
            PrinServiceAction::ReadKeys => self.registrations.read_keys(lun),
            PrinServiceAction::ReadReservation => self.registrations.read_reservation(lun),
            PrinServiceAction::ReportCapabilities => report_capabilities_data().to_vec(),
            PrinServiceAction::ReadFullStatus => self.registrations.read_full_status(lun),
        };
        let response = data_in_response(data, u32::from(allocation_length), admitted.edtl);
        self.emit_response(ring, index, admitted, response, true);
    }

    /// A PERSISTENT RESERVE OUT with its collected parameter list, from the
    /// Initiator port of the command's Session. A release that SPC-3 tells
    /// the registrants of raises RESERVATIONS RELEASED on their Sessions, a
    /// CLEAR raises RESERVATIONS PREEMPTED on those of the others, and a
    /// PREEMPT raises REGISTRATIONS PREEMPTED on those of the ports it
    /// removed. A PREEMPT AND ABORT then aborts the tasks of every port that
    /// held the key, and answers once they have ended (ADR-0118).
    #[inline(never)]
    pub(super) fn reserve_out(
        &mut self,
        ring: &IORing,
        index: usize,
        admitted: Admitted,
        list: &[u8],
        (action, residual): (ProutAction, Residual),
    ) {
        let session = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .and_then(|connection| self.sessions.get(connection.session))
            .and_then(Option::as_ref);
        let lun = lun_from_iscsi(&admitted.lun).map(LunNumber::new);
        let (Some(session), Some(lun)) = (session, lun) else {
            self.emit_check(ring, index, admitted, SenseData::medium_error(), false);
            return;
        };
        let nexus = session.nexus();
        let mut keyed = None;
        let outcome = match action {
            ProutAction::Register { ignore_existing } => parse_register_list(list).map(|list| {
                self.registrations
                    .register(lun, nexus, list, ignore_existing, &self.target_ports)
            }),
            ProutAction::Reserve(kind) => parse_reservation_list(list)
                .map(|key| self.registrations.reserve(lun, nexus, key, kind)),
            ProutAction::Release(kind) => parse_reservation_list(list)
                .map(|key| self.registrations.release(lun, nexus, key, kind)),
            ProutAction::Clear => parse_reservation_list(list)
                .map(|key| self.registrations.clear_lun(lun, nexus, key)),
            ProutAction::Preempt { kind, abort } => parse_preempt_list(list).map(|list| {
                if abort {
                    keyed = Some(
                        self.registrations
                            .nexuses_keyed(lun, list.service_action_key),
                    );
                }
                self.registrations.preempt(lun, nexus, list, kind)
            }),
        };
        match outcome {
            Ok(ProutOutcome::Good { released }) => {
                self.raise_on_nexuses(lun, &released, UnitAttention::ReservationsReleased);
                self.emit_response(ring, index, admitted, good_response(residual), false);
            }
            Ok(ProutOutcome::Cleared { preempted }) => {
                self.raise_on_nexuses(lun, &preempted, UnitAttention::ReservationsPreempted);
                self.emit_response(ring, index, admitted, good_response(residual), false);
            }
            Ok(ProutOutcome::Preempted {
                preempted,
                released,
            }) => {
                let notice = UnitAttention::RegistrationsPreempted {
                    aborted_tasks: false,
                };
                self.raise_on_nexuses(lun, &preempted, notice);
                self.raise_on_nexuses(lun, &released, UnitAttention::ReservationsReleased);
                if let Some(keyed) = keyed {
                    let sessions = self.sessions_of_nexuses(&keyed);
                    let held = (admitted, good_response(residual));
                    self.preempt_and_abort(ring, index, held, lun, &sessions);
                } else {
                    self.emit_response(ring, index, admitted, good_response(residual), false);
                }
            }
            Ok(ProutOutcome::Conflict) => {
                let response = Respond {
                    status: STATUS_RESERVATION_CONFLICT,
                    ..good_response(residual)
                };
                self.emit_response(ring, index, admitted, response, false);
            }
            Ok(ProutOutcome::Refused(sense)) | Err(sense) => {
                self.emit_check(ring, index, admitted, sense, false);
            }
        }
    }

    /// A PERSISTENT RESERVE OUT PREEMPT AND ABORT waits while its Connection
    /// holds the fence of another function, since a Connection holds one
    /// (ADR-0075), and then runs against the Registrations of that moment
    /// (ADR-0118).
    pub(super) fn preempt_waits(&self, index: usize, purpose: &Collected) -> bool {
        matches!(
            purpose,
            Collected::ParameterList(ParameterListKind::ReserveOut(ProutAction::Preempt {
                abort: true,
                ..
            }))
        ) && self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .is_some_and(|connection| connection.fence.is_some())
    }

    /// How the Persistent reservation of `lun` bears on the commands of the
    /// Session of Connection `index` (ADR-0118). Only called once the LU is
    /// known to hold one.
    #[inline(never)]
    pub(super) fn restriction_of(&self, index: usize, lun: LunNumber) -> Option<Restriction> {
        let session = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .and_then(|connection| self.sessions.get(connection.session))
            .and_then(Option::as_ref)?;
        self.registrations.restriction(lun, session.nexus())
    }
}
