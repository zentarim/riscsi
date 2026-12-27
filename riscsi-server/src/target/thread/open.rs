//! A leading login opens a Session (ADR-0040), and ends the Session it
//! reinstates (ADR-0047).
//!
//! Main hands over the Connection and its final Login Responses, and the Target
//! thread settles the login as it settles a non-leading one (`join`): it takes
//! a slot and a Session, sends the responses, and starts reading. A refusal
//! goes out in their place.
//!
//! A login whose InitiatorName and ISID are those of a live Session through
//! the same Target port reinstates it (RFC 7143 6.3.5). Through another Target
//! port it is another I_T nexus, and opens a Session of its own (RFC 7143
//! 4.4.3, ADR-0138). The old Session's Connections close first, as any
//! Connection closes and with no word to the initiator, and the login
//! completes once they and their tasks have gone.

use riscsi_iscsi::{LoginResponse, STATUS_CLASS_TARGET_ERROR, STATUS_DETAIL_OUT_OF_RESOURCES};

use super::join::{refuse_login, send_login_responses};
use super::*;

/// A leading login that has not been settled yet.
pub(super) struct PendingOpen {
    incoming: IncomingConnection,
    responses: Vec<LoginResponse>,
    reply: CommandReply<()>,
    /// The slots of the Connections this login is closing, whose tasks must
    /// end before it takes a slot (`resume_joins` has the reason).
    old_slots: Vec<usize>,
}

impl TargetThreadState {
    /// Take the leading login of `incoming`, and answer `reply` once it is
    /// settled. With no Session of its InitiatorName and ISID that is now.
    /// Otherwise it reinstates that Session, and is settled once the old one
    /// has ended.
    pub(super) fn begin_open(
        &mut self,
        ring: &IORing,
        incoming: IncomingConnection,
        responses: Vec<LoginResponse>,
        reply: CommandReply<()>,
    ) {
        self.pending_opens.push(PendingOpen {
            incoming,
            responses,
            reply,
            old_slots: Vec::new(),
        });
        self.resume_opens(ring);
    }

    /// Settle each waiting leading login that nothing holds back, in arrival
    /// order. The inbox calls this, and gives each new Connection its task
    /// right after.
    ///
    /// A login waits behind an earlier one of its InitiatorName and ISID, and
    /// then reinstates the Session that one opened: the latest login wins.
    pub(super) fn resume_opens(&mut self, ring: &IORing) {
        let mut at = 0;
        while at < self.pending_opens.len() {
            if self.open_is_held(ring, at) {
                at += 1;
                continue;
            }
            let open = self.pending_opens.remove(at);
            let result = self.open_session(ring, open.incoming, &open.responses);
            let _ = open.reply.send(result.map_err(TargetError::from));
        }
    }

    /// The waiting login at `at` cannot be settled yet. This starts the end
    /// of the Session it reinstates, if that has not started.
    fn open_is_held(&mut self, ring: &IORing, at: usize) -> bool {
        let open = &self.pending_opens[at];
        let same_nexus = |other: &PendingOpen| {
            other.incoming.isid == open.incoming.isid
                && other.incoming.tpgt == open.incoming.tpgt
                && other.incoming.initiator_name == open.incoming.initiator_name
        };
        if self.pending_opens[..at].iter().any(same_nexus) {
            return true;
        }
        let old = self.sessions.iter().position(|slot| {
            slot.as_ref().is_some_and(|session| {
                session.isid == open.incoming.isid
                    && session.tpgt == open.incoming.tpgt
                    && session.initiator_name == open.incoming.initiator_name
            })
        });
        if let Some(old) = old {
            let closing = self.end_session(ring, old);
            let old_slots = &mut self.pending_opens[at].old_slots;
            for slot in closing {
                if !old_slots.contains(&slot) {
                    old_slots.push(slot);
                }
            }
            // A Session with nothing in flight has gone by now.
            if self.sessions[old].is_some() {
                return true;
            }
        }
        let old_slots = std::mem::take(&mut self.pending_opens[at].old_slots);
        let held = old_slots.iter().any(|&index| {
            self.connections.get(index).is_some_and(Option::is_none)
                && self.connection_task_running(index)
        });
        self.pending_opens[at].old_slots = old_slots;
        held
    }

    /// End the Session at `session` for a Session reinstatement: the implicit
    /// Logout of RFC 7143 6.3.5. Its tasks end as Connection close ends them,
    /// with no status, and no login finds it from here on. Returns the slots
    /// of its Connections, whose tasks the login waits for. A Session whose
    /// closure a Logout or TARGET COLD RESET has started closes their way,
    /// and the login waits for its Connections all the same.
    fn end_session(&mut self, ring: &IORing, session: usize) -> Vec<usize> {
        let Some(old) = self.sessions[session].as_ref() else {
            return Vec::new();
        };
        let members = old.connections.clone();
        if !self.begin_closure(session) {
            return members;
        }
        for &member in &members {
            let Some(connection) = self.connections.get(member).and_then(Option::as_ref) else {
                continue;
            };
            if connection.closing {
                continue;
            }
            let address = connection.address;
            let (closed, _) = tokio::sync::oneshot::channel();
            let _ = self.close_connection(ring, address, closed);
        }
        members
    }

    /// The Target closes, so no waiting leading login completes.
    pub(super) fn refuse_pending_opens(&mut self) {
        for open in std::mem::take(&mut self.pending_opens) {
            let _ = open.reply.send(Err(TargetError::Closing));
        }
    }

    /// Complete the leading login of `incoming`. On success its Session is
    /// open, its final `responses` have gone out, and the Connection reads
    /// its first PDU. On a refusal, a Login Response with the refusal's
    /// status has gone out in their place, and the Connection closes.
    pub(super) fn open_session(
        &mut self,
        ring: &IORing,
        incoming: IncomingConnection,
        responses: &[LoginResponse],
    ) -> Result<(), String> {
        let Some(template) = responses.last() else {
            return Err("no final Login Response to send".into());
        };
        let address = incoming.address();
        let (index, session, regions) = match self.prepare_session(ring, &incoming) {
            Ok(prepared) => prepared,
            Err(error) => {
                // No Session came of this login, so its TSIH names none.
                let template = LoginResponse {
                    tsih: 0,
                    ..template.clone()
                };
                refuse_login(
                    &incoming.stream,
                    &template,
                    STATUS_CLASS_TARGET_ERROR,
                    STATUS_DETAIL_OUT_OF_RESOURCES,
                );
                return Err(format!("{address}: {error}"));
            }
        };
        // The login's CmdSN starts the Session's numbering (RFC 7143
        // 11.12.8), and no command has taken a place in its window yet.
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
            self.sessions[session] = None;
            return Err(format!("{address}: final Login Response: {error}"));
        }
        self.place_connection(ring, index, session, incoming, regions, stat_sn)
    }
}
