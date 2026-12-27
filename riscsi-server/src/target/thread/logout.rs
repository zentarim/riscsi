//! Logout Request on a Normal Session Connection (RFC 7143 11.14, 11.15), and
//! the closing of TARGET COLD RESET, which follows it (ADR-0095).

use riscsi_iscsi::{LogoutResponse, Pdu, decode_pdu, encode_pdu};

use super::*;

/// Reason code 0: close the session.
const REASON_CLOSE_SESSION: u8 = 0;
/// Reason code 1: close the connection.
const REASON_CLOSE_CONNECTION: u8 = 1;
/// Reason code 2: remove the connection for recovery.
const REASON_RECOVERY: u8 = 2;

/// Logout Response 0: connection or session closed successfully.
const CLOSED: ClosingResponse = ClosingResponse::Logout(0);
/// Logout Response 1: CID not found.
const RESPONSE_CID_NOT_FOUND: u8 = 1;
/// Logout Response 2: connection recovery is not supported.
const RESPONSE_RECOVERY_UNSUPPORTED: u8 = 2;

/// Where a Logout stands on the Connection that received it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum LogoutStage {
    /// This Connection's tasks still have a Ring operation running, or a
    /// Connection the Logout closes has not yet gone.
    Draining,
    /// Nothing is left to end, and the response waits for the socket.
    Ready,
    /// The response is on the wire. A Logout that closes this Connection
    /// closes it behind the response.
    Sent,
}

/// The response that ends a Logout, or a TARGET COLD RESET.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum ClosingResponse {
    /// A Logout Response with this code.
    Logout(u8),
    /// A Task Management Function Response with this code.
    TaskManagement(u8),
}

/// A Logout, or a TARGET COLD RESET, which closes Connections the way a
/// Logout does and answers with its own response (ADR-0095).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) struct PendingLogout {
    pub(super) itt: u32,
    pub(super) stage: LogoutStage,
    /// The Logout closes the Connection that received it.
    pub(super) closes_self: bool,
    /// Other Connections the Logout closes: of its Session, or of every
    /// Session of the Target for TARGET COLD RESET. They close as any
    /// Connection does, with no response of their own (RFC 7143 11.14).
    pub(super) others: Vec<ConnectionAddress>,
    pub(super) response: ClosingResponse,
}

/// What a Logout Request asks of its Session.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum LogoutVerdict {
    /// End this Connection's active tasks, answer 0 and close it.
    Close,
    /// Close every Connection of the Session, answer 0 on this one, and close
    /// it last.
    CloseSession,
    /// Close the Session's Connection with this CID, and answer 0 on this one,
    /// which stays.
    CloseOther(u16),
    /// Answer with this response and leave the Connections and their tasks
    /// alone.
    Respond(u8),
    /// A reserved reason code.
    Fault,
}

/// `cids` are the CIDs of the Session's Connections (RFC 7143 11.14.3).
pub(super) fn logout_verdict(reason: u8, cid: u16, own_cid: u16, cids: &[u16]) -> LogoutVerdict {
    match reason {
        REASON_CLOSE_SESSION => LogoutVerdict::CloseSession,
        REASON_CLOSE_CONNECTION if cid == own_cid => LogoutVerdict::Close,
        REASON_CLOSE_CONNECTION if cids.contains(&cid) => LogoutVerdict::CloseOther(cid),
        REASON_CLOSE_CONNECTION => LogoutVerdict::Respond(RESPONSE_CID_NOT_FOUND),
        // ErrorRecoveryLevel is 0 (RFC 7143 11.15.1).
        REASON_RECOVERY => LogoutVerdict::Respond(RESPONSE_RECOVERY_UNSUPPORTED),
        _ => LogoutVerdict::Fault,
    }
}

/// What a Logout Request asks, in words for its log line.
pub(super) fn logout_asked(reason: u8, cid: u16) -> String {
    match reason {
        REASON_CLOSE_SESSION => "close the session".to_owned(),
        REASON_CLOSE_CONNECTION => format!("close connection {cid}"),
        REASON_RECOVERY => format!("remove connection {cid} for recovery"),
        _ => format!("reserved reason {reason}"),
    }
}

impl TargetThreadState {
    pub(super) fn on_logout(&mut self, ring: &IORing, index: usize, bhs: &[u8; BHS_LENGTH]) {
        let request = match decode_pdu(bhs) {
            Ok(Pdu::LogoutRequest(request)) => request,
            Ok(_) => {
                let cause = CloseCause::Internal("a Logout Request decoded as another PDU");
                self.fault_close(ring, index, cause);
                return;
            }
            Err(error) => {
                let cause = CloseCause::LogoutUndecodable(error.to_string());
                self.fault_close(ring, index, cause);
                return;
            }
        };
        // Accepted while a command runs, like a Task Management Function.
        if !request.immediate {
            self.bump_exp_cmd_sn(index);
        }
        let Some(address) = self.address(index) else {
            return;
        };
        self.log_logout(index, address, request.reason, request.cid);
        let members = self.session_members(index);
        let cids: Vec<u16> = members.iter().map(|member| member.cid).collect();
        match logout_verdict(request.reason, request.cid, address.cid, &cids) {
            LogoutVerdict::Fault => self.fault_close(
                ring,
                index,
                CloseCause::LogoutReservedReason(request.reason),
            ),
            // The answer waits for the socket like any other, and closes
            // nothing.
            LogoutVerdict::Respond(response) => {
                if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
                    connection.logout = Some(PendingLogout {
                        itt: request.itt,
                        stage: LogoutStage::Ready,
                        closes_self: false,
                        others: Vec::new(),
                        response: ClosingResponse::Logout(response),
                    });
                }
                self.advance_logout(ring, index);
            }
            LogoutVerdict::Close => {
                self.begin_logout(ring, index, address, request.itt, Vec::new(), CLOSED);
            }
            LogoutVerdict::CloseSession => {
                // No login joins the Session from here on (RFC 7143 6.3.1).
                if let Some(session) = self.connections[index]
                    .as_ref()
                    .map(|connection| connection.session)
                {
                    self.begin_closure(session);
                }
                let others = members
                    .into_iter()
                    .filter(|member| *member != address)
                    .collect();
                self.begin_logout(ring, index, address, request.itt, others, CLOSED);
            }
            LogoutVerdict::CloseOther(cid) => {
                let other = ConnectionAddress {
                    tsih: address.tsih,
                    cid,
                };
                self.close_for_logout(ring, index, request.itt, vec![other], false, CLOSED);
            }
        }
    }

    /// Every Logout Request is logged at info, as its login is.
    #[cold]
    #[inline(never)]
    fn log_logout(&self, index: usize, address: ConnectionAddress, reason: u8, cid: u16) {
        let initiator = self
            .session_of(index)
            .map_or("", |session| session.initiator_name.as_str());
        let initiator = Echoed(initiator);
        log::info!(
            "logout from {}: initiator {initiator} tsih {} cid {}: {}",
            self.target_name(index),
            address.tsih,
            address.cid,
            logout_asked(reason, cid),
        );
    }

    /// The addresses of the Connections of this Connection's Session.
    fn session_members(&self, index: usize) -> Vec<ConnectionAddress> {
        self.session_of(index)
            .map(|session| {
                session
                    .connections
                    .iter()
                    .filter_map(|&member| self.address(member))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// End this Connection's active tasks the way Connection close does
    /// (ADR-0069), and close `others`. The response goes only after their Ring
    /// operations have ended and `others` have gone, and no status follows it
    /// (RFC 7143 11.14).
    pub(super) fn begin_logout(
        &mut self,
        ring: &IORing,
        index: usize,
        address: ConnectionAddress,
        itt: u32,
        others: Vec<ConnectionAddress>,
        response: ClosingResponse,
    ) {
        // No Task Management Function Response can follow this one's tasks.
        self.drop_fence(index);
        // What this Connection sent and the Target has not delivered goes
        // with it (RFC 7143 7.11).
        self.drop_ahead_of(index);
        // Every command of this Connection that has not started its status
        // ends here, so no status can come out of one. A send run on the
        // socket has started, and cutting it would leave a PDU half sent: it
        // goes out whole ahead of the response, which waits for the socket.
        // The flush of an `IMMED=1` stop or SYNCHRONIZE CACHE already has its
        // status, and runs on.
        self.drop_commands_of(ring, index);
        self.drop_queued_statuses(ring, index);
        // The Logout waits for these, and for the flush of an `IMMED=1` stop
        // or SYNCHRONIZE CACHE.
        self.abort_matching(ring, |task| task.address == Some(address) && !task.answered);
        self.close_for_logout(ring, index, itt, others, true, response);
    }

    /// Record the Logout on this Connection, then close `others`. Each that
    /// has gone, and this Connection's last task with a Ring operation, moves
    /// the Logout on (`refresh_logout`).
    fn close_for_logout(
        &mut self,
        ring: &IORing,
        index: usize,
        itt: u32,
        others: Vec<ConnectionAddress>,
        closes_self: bool,
        response: ClosingResponse,
    ) {
        if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
            connection.logout = Some(PendingLogout {
                itt,
                stage: LogoutStage::Draining,
                closes_self,
                others: others.clone(),
                response,
            });
        }
        for other in others {
            let closing = self.connection_index(other).is_some_and(|slot| {
                self.connections[slot]
                    .as_ref()
                    .is_some_and(|connection| connection.closing)
            });
            if !closing {
                let (closed, _) = tokio::sync::oneshot::channel();
                let _ = self.close_connection(ring, other, closed);
            }
        }
        self.refresh_logout(index);
        self.advance_logout(ring, index);
    }

    /// A draining Logout on this Connection is Ready once its own tasks have
    /// no Ring operation left, if it closes this Connection, and every other
    /// Connection it closes has gone. Returns whether it became Ready.
    fn refresh_logout(&mut self, index: usize) -> bool {
        let Some(address) = self.address(index) else {
            return false;
        };
        let Some(pending) = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .and_then(|connection| connection.logout.as_ref())
            .filter(|pending| pending.stage == LogoutStage::Draining)
        else {
            return false;
        };
        // A send run that ends a stop or a format with `IMMED=1` starts what
        // follows it when its status is on the socket, and the Logout waits
        // for that too.
        let own_running = pending.closes_self
            && (self
                .tasks
                .tasks()
                .any(|task| task.address == Some(address) && task.inflight.is_some())
                || self
                    .send_run_ref(index)
                    .is_some_and(|run| run.after.keeps_task()));
        let others_left = pending
            .others
            .iter()
            .any(|other| self.connection_index(*other).is_some());
        if own_running || others_left {
            return false;
        }
        if let Some(pending) = self
            .connections
            .get_mut(index)
            .and_then(Option::as_mut)
            .and_then(|connection| connection.logout.as_mut())
        {
            pending.stage = LogoutStage::Ready;
        }
        true
    }

    /// A Connection has gone, which a Logout on another Connection may wait
    /// for. That Connection's own turn sends the response.
    pub(super) fn logouts_after_close(&mut self) {
        for index in 0..self.connections.len() {
            if self.refresh_logout(index) {
                self.kick(index);
            }
        }
    }

    /// A Logout is in progress on this Connection.
    pub(super) fn is_logging_out(&self, index: usize) -> bool {
        self.connections
            .get(index)
            .and_then(Option::as_ref)
            .is_some_and(|connection| connection.logout.is_some())
    }

    /// A task of this Connection has ended. When it was the last one with a Ring
    /// operation, the response can go.
    pub(super) fn finish_logout_drain(&mut self, ring: &IORing, index: usize) {
        self.refresh_logout(index);
        self.advance_logout(ring, index);
    }

    /// Send the response once the socket is free, and close behind it.
    pub(super) fn advance_logout(&mut self, ring: &IORing, index: usize) {
        let Some(pending) = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .and_then(|connection| connection.logout.as_ref())
            .map(|pending| {
                (
                    pending.itt,
                    pending.stage,
                    pending.closes_self,
                    pending.response,
                )
            })
        else {
            return;
        };
        let (itt, stage, closes_self, response) = pending;
        if !self.side_transmit_free(index) {
            return;
        }
        let all_sent = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .is_some_and(ConnectionSlot::all_sent);
        match stage {
            LogoutStage::Draining => {}
            // The response is in the Send batch, and has yet to go out.
            LogoutStage::Sent if !all_sent => {}
            LogoutStage::Ready => {
                if let Some(pending) = self
                    .connections
                    .get_mut(index)
                    .and_then(Option::as_mut)
                    .and_then(|connection| connection.logout.as_mut())
                {
                    pending.stage = LogoutStage::Sent;
                }
                match response {
                    ClosingResponse::Logout(response) => {
                        self.send_logout_response(ring, index, itt, response);
                    }
                    ClosingResponse::TaskManagement(response) => {
                        let (stat_sn, exp_cmd_sn) = self.sn_pair(index);
                        let max_cmd_sn = self.max_cmd_sn(index);
                        let bhs = encode_task_management_response(
                            itt, response, stat_sn, exp_cmd_sn, max_cmd_sn,
                        );
                        self.send_side_pdu(ring, index, &bhs, &[], true);
                    }
                }
            }
            LogoutStage::Sent if closes_self => {
                // The normal end of a Logout, not a fault.
                self.fault_close(ring, index, CloseCause::LoggedOut);
            }
            LogoutStage::Sent => {
                // Only another Connection closed. This one carries on.
                if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
                    connection.logout = None;
                }
            }
        }
    }

    fn send_logout_response(&mut self, ring: &IORing, index: usize, itt: u32, response: u8) {
        let (stat_sn, exp_cmd_sn) = self.sn_pair(index);
        let wire = encode_pdu(&Pdu::LogoutResponse(LogoutResponse {
            response,
            itt,
            stat_sn,
            exp_cmd_sn,
            max_cmd_sn: self.max_cmd_sn(index),
            time2wait: 0,
            time2retain: 0,
        }));
        let bhs = wire
            .ok()
            .and_then(|wire| <[u8; BHS_LENGTH]>::try_from(wire.as_slice()).ok());
        let Some(bhs) = bhs else {
            self.fault_close(
                ring,
                index,
                CloseCause::Internal("a Logout Response failed to encode"),
            );
            return;
        };
        self.send_side_pdu(ring, index, &bhs, &[], true);
    }
}
