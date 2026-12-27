//! A non-leading login joins a live Session (ADR-0090).
//!
//! Main hands over the Connection and its final Login Responses, and the Target
//! thread settles the login in one step: it checks the Session, takes a slot,
//! sends the responses with the Session's Command window, and starts reading.
//! Nothing can run in between, so the window those responses carry is the
//! Session's at that moment. A refusal goes out in their place.
//!
//! A login whose CID is live reinstates that Connection. The old one closes
//! first, and the login completes in the step that frees its slot.

use std::io::Write;
use std::net::TcpStream;

use riscsi_iscsi::{
    LoginResponse, STATUS_CLASS_INITIATOR_ERROR, STATUS_CLASS_TARGET_ERROR,
    STATUS_DETAIL_AUTH_FAILED, STATUS_DETAIL_OUT_OF_RESOURCES,
    STATUS_DETAIL_SESSION_DOES_NOT_EXIST, STATUS_DETAIL_TOO_MANY_CONNECTIONS,
};

use super::*;
use crate::target::CommandWindow;

/// A reinstatement waiting for the old Connection with its CID to close.
pub(super) struct PendingJoin {
    /// The slot of the old Connection, whose task must end first.
    old_index: usize,
    incoming: IncomingConnection,
    responses: Vec<LoginResponse>,
    reply: CommandReply<()>,
}

impl TargetThreadState {
    /// The index of `tsih` in the Session table, if it is a live Session of
    /// this initiator and ISID through the Target port `tpgt`. A Session
    /// through another Target port is another I_T nexus, which a Connection
    /// cannot join (RFC 7143 Appendix C, ADR-0138). A Session in Session
    /// closure is no longer one (ADR-0047, ADR-0090).
    pub(super) fn live_session(
        &self,
        tsih: u16,
        initiator_name: &str,
        isid: [u8; 6],
        tpgt: u16,
    ) -> Option<usize> {
        self.sessions.iter().position(|slot| {
            slot.as_ref().is_some_and(|session| {
                session.tsih == tsih
                    && !session.ending
                    && session.isid == isid
                    && session.tpgt == tpgt
                    && session.initiator_name == initiator_name
            })
        })
    }

    /// The Command window of the Session at `session`, less the
    /// non-immediate commands it has in flight on any of its Connections.
    pub(super) fn session_window(&self, session: usize) -> CommandWindow {
        let Some(session) = self.sessions.get(session).and_then(Option::as_ref) else {
            return CommandWindow {
                exp_cmd_sn: 0,
                max_cmd_sn: 0,
            };
        };
        let exp_cmd_sn = session.exp_cmd_sn;
        CommandWindow {
            exp_cmd_sn,
            max_cmd_sn: window_max_cmd_sn(exp_cmd_sn, session.window, session.in_flight),
        }
    }

    /// Take the non-leading login of `incoming`, and answer `reply` once it is
    /// settled. A live CID reinstates that Connection (RFC 7143 6.3.4): the
    /// old one closes as any Connection closes, its tasks ending with it, and
    /// the login completes once its slot is free. The Session stays through
    /// the swap. Any other login completes now.
    pub(super) fn begin_join(
        &mut self,
        ring: &IORing,
        incoming: IncomingConnection,
        responses: Vec<LoginResponse>,
        reply: CommandReply<()>,
    ) {
        let old = incoming.address();
        let Some(index) = self.connection_index(old) else {
            let result = self.join_session(ring, incoming, &responses);
            let _ = reply.send(result.map_err(TargetError::from));
            return;
        };
        // The CID is live on TSIH `old.tsih`, but the Session must also be
        // this initiator's and ISID's, or the old Connection stays.
        let Some(session) = self.live_session(
            incoming.tsih,
            &incoming.initiator_name,
            incoming.isid,
            incoming.tpgt,
        ) else {
            let result = self.join_session(ring, incoming, &responses);
            let _ = reply.send(result.map_err(TargetError::from));
            return;
        };
        if let Some(session) = self.sessions[session].as_mut() {
            session.reinstating += 1;
        }
        let closing = self.connections[index]
            .as_ref()
            .is_some_and(|connection| connection.closing);
        // Queued first: a close with nothing in flight frees the slot at once.
        self.pending_joins.push(PendingJoin {
            old_index: index,
            incoming,
            responses,
            reply,
        });
        if !closing {
            let (closed, _) = tokio::sync::oneshot::channel();
            let _ = self.close_connection(ring, old, closed);
        }
    }

    /// Complete each reinstatement whose old Connection has gone. The inbox
    /// calls this, and gives each new Connection its task right after.
    ///
    /// The old Connection's task must have ended too: the new one has the
    /// same address and may take the same slot, and a task still settling
    /// its aborted transfers there would take the new one's for its own.
    pub(super) fn resume_joins(&mut self, ring: &IORing) {
        let mut at = 0;
        while at < self.pending_joins.len() {
            let join = &self.pending_joins[at];
            let address = join.incoming.address();
            let old_index = join.old_index;
            let slot_free = self.connections.get(old_index).is_some_and(Option::is_none);
            if self.connection_index(address).is_some()
                || (slot_free && self.connection_task_running(old_index))
            {
                at += 1;
                continue;
            }
            let join = self.pending_joins.swap_remove(at);
            self.end_reinstatement(address.tsih);
            let result = self.join_session(ring, join.incoming, &join.responses);
            self.forget_empty_session(address.tsih);
            let _ = join.reply.send(result.map_err(TargetError::from));
        }
    }

    /// A Connection has gone, which a reinstatement may wait for.
    pub(super) fn wake_for_joins(&self, ring: &IORing) {
        if self.logins_waiting() {
            let _ = ring.wake().signal();
        }
    }

    /// A login waits for a Connection to close, or for its task to end.
    pub(super) fn logins_waiting(&self) -> bool {
        !self.pending_joins.is_empty() || !self.pending_opens.is_empty()
    }

    /// Start the Session closure of the Session at `session`, for a Session
    /// reinstatement, a Logout that closes the Session or TARGET COLD RESET.
    /// From here on no login finds it, the Connection reinstatements that wait
    /// on it are refused, and a Session that only they kept goes. Returns
    /// whether this call started the closure.
    #[cold]
    pub(super) fn begin_closure(&mut self, session: usize) -> bool {
        let Some(closing) = self.sessions.get_mut(session).and_then(Option::as_mut) else {
            return false;
        };
        if std::mem::replace(&mut closing.ending, true) {
            return false;
        }
        let tsih = closing.tsih;
        self.refuse_joins_of(tsih);
        // Only a waiting Connection reinstatement kept a Session with no
        // Connection, and that login has just been refused.
        self.forget_empty_session(tsih);
        true
    }

    /// The Session `tsih` is ending, so the Connection reinstatements that
    /// wait on it find no Session (`0x02/0x0a`). The Connections they were
    /// closing close on.
    fn refuse_joins_of(&mut self, tsih: u16) {
        let (refused, kept) = std::mem::take(&mut self.pending_joins)
            .into_iter()
            .partition(|join| join.incoming.tsih == tsih);
        self.pending_joins = kept;
        for join in refused {
            self.end_reinstatement(tsih);
            let address = join.incoming.address();
            if let Some(template) = join.responses.last() {
                refuse_login(
                    &join.incoming.stream,
                    template,
                    STATUS_CLASS_INITIATOR_ERROR,
                    STATUS_DETAIL_SESSION_DOES_NOT_EXIST,
                );
            }
            let refusal = format!("{address}: no such Session");
            let _ = join.reply.send(Err(TargetError::from(refusal)));
        }
    }

    pub(super) fn connection_task_running(&mut self, index: usize) -> bool {
        let Some(handle) = self
            .connection_tasks
            .get_mut(index)
            .and_then(Option::as_mut)
        else {
            return false;
        };
        let mut context = Context::from_waker(Waker::noop());
        if Pin::new(handle).poll(&mut context).is_pending() {
            return true;
        }
        self.connection_tasks[index] = None;
        false
    }

    /// The Target closes, so no reinstatement completes.
    pub(super) fn refuse_pending_joins(&mut self) {
        for join in std::mem::take(&mut self.pending_joins) {
            self.end_reinstatement(join.incoming.tsih);
            let _ = join.reply.send(Err(TargetError::Closing));
        }
    }

    fn end_reinstatement(&mut self, tsih: u16) {
        if let Some(session) = self
            .sessions
            .iter_mut()
            .flatten()
            .find(|session| session.tsih == tsih)
        {
            session.reinstating = session.reinstating.saturating_sub(1);
        }
    }

    /// Free the Session `tsih` if it has no Connection and no reinstatement
    /// waits for one, as the last Connection's close would have.
    pub(super) fn forget_empty_session(&mut self, tsih: u16) {
        let mut forgotten = false;
        for slot in &mut self.sessions {
            if slot.as_ref().is_some_and(|session| {
                session.tsih == tsih && session.connections.is_empty() && session.reinstating == 0
            }) {
                *slot = None;
                self.deferred_errors.forget_session(tsih);
                self.copy_results.forget_session(tsih);
                forgotten = true;
            }
        }
        if forgotten {
            self.forget_writeback_session(tsih);
            self.forget_background_session(tsih);
        }
    }

    /// Complete the non-leading login of `incoming`. On success its final
    /// `responses` have gone out and the Connection reads its first PDU. On a
    /// refusal, a Login Response with the refusal's status has gone out in
    /// their place, and the Connection closes.
    pub(super) fn join_session(
        &mut self,
        ring: &IORing,
        incoming: IncomingConnection,
        responses: &[LoginResponse],
    ) -> Result<(), String> {
        let Some(template) = responses.last() else {
            return Err("no final Login Response to send".into());
        };
        let address = incoming.address();
        let Some(session) = self.live_session(
            incoming.tsih,
            &incoming.initiator_name,
            incoming.isid,
            incoming.tpgt,
        ) else {
            refuse_login(
                &incoming.stream,
                template,
                STATUS_CLASS_INITIATOR_ERROR,
                STATUS_DETAIL_SESSION_DOES_NOT_EXIST,
            );
            return Err(format!("{address}: no such Session"));
        };
        let (members, max_connections, chap_name) = {
            let session = self.sessions[session].as_ref().expect("live session");
            (
                session.connections.clone(),
                session.max_connections,
                session.chap_name.clone(),
            )
        };
        // Every Connection of a Session authenticates as the same, and never
        // mixes None with CHAP (RFC 7143 9.2, ADR-0130).
        if incoming.chap_name != chap_name {
            refuse_login(
                &incoming.stream,
                template,
                STATUS_CLASS_INITIATOR_ERROR,
                STATUS_DETAIL_AUTH_FAILED,
            );
            return Err(format!(
                "{address}: authenticated otherwise than its Session"
            ));
        }
        // Another reinstatement of this CID got there first.
        if members
            .iter()
            .any(|&member| self.address(member) == Some(address))
        {
            refuse_login(
                &incoming.stream,
                template,
                STATUS_CLASS_INITIATOR_ERROR,
                STATUS_DETAIL_TOO_MANY_CONNECTIONS,
            );
            return Err(format!("{address}: CID already live"));
        }
        if members.len() >= usize::from(max_connections) {
            refuse_login(
                &incoming.stream,
                template,
                STATUS_CLASS_INITIATOR_ERROR,
                STATUS_DETAIL_TOO_MANY_CONNECTIONS,
            );
            return Err(format!(
                "{address}: Session has its {max_connections} Connections"
            ));
        }
        let Some(index) = self.free_connection_slot() else {
            refuse_login(
                &incoming.stream,
                template,
                STATUS_CLASS_TARGET_ERROR,
                STATUS_DETAIL_OUT_OF_RESOURCES,
            );
            return Err(format!("{address}: connection slots full"));
        };
        let regions = match self.register_connection_regions(ring, &incoming) {
            Ok(regions) => regions,
            Err(error) => {
                refuse_login(
                    &incoming.stream,
                    template,
                    STATUS_CLASS_TARGET_ERROR,
                    STATUS_DETAIL_OUT_OF_RESOURCES,
                );
                return Err(format!("{address}: {error}"));
            }
        };
        let window = self.session_window(session);
        let mut stat_sn = incoming.stat_sn;
        let stamped: Vec<LoginResponse> = responses
            .iter()
            .map(|response| {
                let mut response = response.clone();
                response.stat_sn = stat_sn;
                response.exp_cmd_sn = window.exp_cmd_sn;
                response.max_cmd_sn = window.max_cmd_sn;
                stat_sn = stat_sn.wrapping_add(1);
                response
            })
            .collect();
        if let Err(error) = send_login_responses(&incoming.stream, &stamped) {
            unregister_connection_regions(ring, regions);
            return Err(format!("{address}: final Login Response: {error}"));
        }
        self.sessions[session]
            .as_mut()
            .expect("live session")
            .connections
            .push(index);
        self.place_connection(ring, index, session, incoming, regions, stat_sn)
    }
}

/// Send a Login Response that refuses the login, in place of `template`.
pub(super) fn refuse_login(stream: &OwnedFd, template: &LoginResponse, class: u8, detail: u8) {
    let refusal = LoginResponse {
        transit: false,
        continue_login: false,
        next_stage: template.current_stage,
        stat_sn: 0,
        exp_cmd_sn: 0,
        max_cmd_sn: 0,
        status_class: class,
        status_detail: detail,
        data_segment: Vec::new(),
        ..template.clone()
    };
    if let Err(error) = send_login_responses(stream, &[refusal]) {
        log::debug!("login refusal: {error}");
    }
}

/// Write `responses` on the Connection's socket before the Target reads it.
/// The socket is fresh and the responses are small, so they fit its send
/// buffer; one that does not fails the login rather than wait.
pub(super) fn send_login_responses(
    stream: &OwnedFd,
    responses: &[LoginResponse],
) -> io::Result<()> {
    let mut wire = Vec::new();
    for response in responses {
        let pdu = riscsi_iscsi::Pdu::LoginResponse(response.clone());
        let bytes = riscsi_iscsi::encode_pdu(&pdu)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        wire.extend_from_slice(&bytes);
    }
    let mut socket = TcpStream::from(stream.try_clone()?);
    socket.write_all(&wire)
}
