//! Text Request on a Normal Session Connection: SendTargets and keys that can
//! still be declared in Full Feature Phase (RFC 7143 11.10, 11.11, Appendix C).
//!
//! Like a Task Management Function, a Text Request is accepted while a command
//! runs (ADR-0074). Its answer is a side PDU, so it never needs a command's
//! transmit, and the Transmit queue keeps it behind a status that is on the
//! wire.

use std::net::{IpAddr, Ipv4Addr, TcpStream};
use std::os::fd::AsFd;

use riscsi_iscsi::{
    CompleteRequest, Echoed, Pdu, Received, TextKeys, TextNegotiation, TextPart, TextRequestHeader,
    TextResponse, encode_pdu,
};

use super::*;
use crate::discovery::Arrival;
use crate::portal::interface::bound_interface;
use crate::text_keys::{self, Context, Listing, TextRefusal, TextWarning};

const FLAG_FINAL: u8 = 0x80;
const FLAG_CONTINUE: u8 = 0x40;

/// What the BHS of a Text Request says.
struct TextHeader {
    sequence: TextRequestHeader,
    lun: [u8; 8],
    immediate: bool,
}

impl TextHeader {
    fn of(bhs: &[u8; BHS_LENGTH]) -> Option<Self> {
        Some(Self {
            sequence: TextRequestHeader {
                itt: bhs_itt(bhs),
                ttt: u32::from_be_bytes(bhs[20..24].try_into().ok()?),
                final_bit: bhs[1] & FLAG_FINAL != 0,
                continue_bit: bhs[1] & FLAG_CONTINUE != 0,
            },
            lun: bhs_lun(bhs),
            immediate: bhs_immediate(bhs),
        })
    }
}

/// One Text Response to send.
pub(super) struct TextReply {
    itt: u32,
    lun: [u8; 8],
    final_bit: bool,
    /// The response goes on in the next part.
    continue_bit: bool,
    ttt: u32,
    data: Vec<u8>,
}

impl TextReply {
    fn of(header: &TextHeader, part: TextPart) -> Self {
        Self {
            itt: header.sequence.itt,
            lun: header.lun,
            final_bit: part.final_bit,
            continue_bit: part.continue_bit,
            ttt: part.ttt,
            data: part.data,
        }
    }
}

impl TargetThreadState {
    pub(super) fn on_text_request(
        &mut self,
        ring: &IORing,
        index: usize,
        bhs: &[u8; BHS_LENGTH],
        payload: &[u8],
    ) {
        // The data segment can finish arriving after a status has started. The
        // answer then waits in the Transmit queue.
        let Some(header) = TextHeader::of(bhs) else {
            self.fault_close(
                ring,
                index,
                CloseCause::Internal("a Text Request header was unreadable"),
            );
            return;
        };
        // The sequence leaves the Connection while the request is answered,
        // and goes back after.
        let Some(mut negotiation) = self
            .connections
            .get_mut(index)
            .and_then(Option::as_mut)
            .map(|connection| std::mem::take(&mut connection.text))
        else {
            self.fault_close(
                ring,
                index,
                CloseCause::Internal("a Text Request came on no Connection"),
            );
            return;
        };
        let reply = self.advance_text(index, &mut negotiation, &header, payload);
        if let Some(connection) = self.connections.get_mut(index).and_then(Option::as_mut) {
            connection.text = negotiation;
        }
        let reply = match reply {
            Ok(reply) => reply,
            Err(refusal) => {
                self.warn_text(index, &[TextWarning::Rejected(&refusal)]);
                // RFC 7143 7.3: the CmdSN of a rejected non-immediate command
                // is not received. ExpCmdSN stays, and the initiator plugs the
                // gap by sending a request with that CmdSN again. The Reject
                // itself takes a StatSN and carries the usual ExpCmdSN (RFC
                // 7143 11.17.3).
                let reject = Outgoing::Reject {
                    reason: refusal.reject_reason(),
                    header: *bhs,
                };
                self.queue(ring, index, reject);
                return;
            }
        };
        if !header.immediate {
            self.bump_exp_cmd_sn(index);
        }
        self.queue(ring, index, Outgoing::Text(reply));
    }

    /// Move the sequence along (`TextNegotiation::receive`). An error refuses
    /// the request with a Reject.
    fn advance_text(
        &mut self,
        index: usize,
        negotiation: &mut TextNegotiation,
        header: &TextHeader,
        payload: &[u8],
    ) -> Result<TextReply, TextRefusal> {
        let sequence = &header.sequence;
        if sequence.ttt == RESERVED_TTT {
            // An ITT is unique among outstanding tasks (RFC 7143 3.2.2.1).
            let address = self.address(index);
            if address
                .is_some_and(|address| find_task(&self.tasks, address, sequence.itt).is_some())
            {
                return Err(TextRefusal::TaskItt(sequence.itt));
            }
        }
        let limit = self.pdu_chunk_limit(index).unwrap_or(0);
        match negotiation
            .receive(sequence, payload, limit)
            .map_err(TextRefusal::Sequence)?
        {
            Received::Part(part) => Ok(TextReply::of(header, part)),
            Received::Complete(request) => match self.answer_text(index, header, &request) {
                Ok(answer) => {
                    // The answer may have changed the limit.
                    let limit = self.pdu_chunk_limit(index).unwrap_or(0);
                    let part = negotiation
                        .answer(request, sequence, answer, limit)
                        .map_err(TextRefusal::Sequence)?;
                    Ok(TextReply::of(header, part))
                }
                Err(refusal) => {
                    negotiation.refuse(request);
                    Err(refusal)
                }
            },
        }
    }

    /// The request text is complete: answer its keys. A key declared twice
    /// voids the request, and nothing it declared takes effect (RFC 7143 6.4,
    /// 7.12).
    fn answer_text(
        &mut self,
        index: usize,
        header: &TextHeader,
        request: &CompleteRequest,
    ) -> Result<Vec<u8>, TextRefusal> {
        let itt = header.sequence.itt;
        let keys = TextKeys::parse(request.text()).map_err(|error| TextRefusal::Unparsable {
            itt,
            error: error.to_string(),
        })?;
        if let Some(key) = text_keys::repeated_key(&keys) {
            return Err(TextRefusal::Repeated(key.to_owned()));
        }
        let arrival = self.arrival(index);
        let target_name = self.target_name(index);
        let own_limit = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .map_or(0, |connection| connection.max_recv_data_segment_length);
        let answer = text_keys::answer(
            &keys,
            &Context {
                listing: Listing::OwnTarget(target_name),
                portals: &self.portals,
                arrival,
                own_limit,
            },
        );
        if !answer.key_answers.is_empty() {
            let warnings: Vec<TextWarning<'_>> = answer
                .key_answers
                .iter()
                .map(TextWarning::KeyAnswer)
                .collect();
            self.warn_text(index, &warnings);
        }
        // MaxRecvDataSegmentLength applies from here on, to this answer too,
        // and to the rest of a Data-In that is on the socket: each of its PDUs
        // is cut when it is built.
        if let (Some(limit), Some(connection)) = (
            answer.send_limit,
            self.connections.get_mut(index).and_then(Option::as_mut),
        ) {
            connection.send_limit = limit;
        }
        Ok(answer.text)
    }

    /// Warn about what a Text Request of the Connection at `index` left: each
    /// key answered `Reject` or `NotUnderstood`, or a key declared twice, in
    /// the shape of a close warning (ADR-0143).
    #[cold]
    #[inline(never)]
    fn warn_text(&self, index: usize, warnings: &[TextWarning<'_>]) {
        for warning in warnings {
            self.warn_line(index, warning);
        }
    }

    /// Warn about `what` on the Connection at `index`, in the shape of a
    /// close line (ADR-0143).
    pub(super) fn warn_line(&self, index: usize, what: impl std::fmt::Display) {
        let Some(connection) = self.connections.get(index).and_then(Option::as_ref) else {
            return;
        };
        let address = connection.address;
        let initiator = self
            .session_of(index)
            .map_or("", |session| session.initiator_name.as_str());
        let (peer, portal) = self.socket_addresses(index);
        let peer = peer.map_or_else(|| "?".to_owned(), |peer| peer.to_string());
        let portal = portal.map_or_else(|| "?".to_owned(), |portal| portal.to_string());
        log::warn!(
            "target {}: {what}, initiator {} tsih {} cid {} from {peer} on portal {portal}",
            self.target_name(index),
            Echoed(initiator),
            address.tsih,
            address.cid,
        );
    }

    pub(super) fn send_text_response(&mut self, ring: &IORing, index: usize, reply: TextReply) {
        let (stat_sn, exp_cmd_sn) = self.sn_pair(index);
        let wire = encode_pdu(&Pdu::TextResponse(TextResponse {
            final_bit: reply.final_bit,
            continue_bit: reply.continue_bit,
            lun: reply.lun,
            itt: reply.itt,
            ttt: reply.ttt,
            stat_sn,
            exp_cmd_sn,
            max_cmd_sn: self.max_cmd_sn(index),
            data_segment: reply.data,
        }));
        let bhs = wire
            .as_ref()
            .ok()
            .and_then(|wire| <[u8; BHS_LENGTH]>::try_from(wire.get(..BHS_LENGTH)?).ok());
        let (Some(bhs), Ok(wire)) = (bhs, wire) else {
            self.fault_close(
                ring,
                index,
                CloseCause::Internal("a Text Response failed to encode"),
            );
            return;
        };
        let dsl = bhs_data_segment_length(&bhs);
        self.send_side_pdu(ring, index, &bhs, &wire[BHS_LENGTH..BHS_LENGTH + dsl], true);
    }

    /// ABORT TASK of the open Negotiation sequence (RFC 7143 11.5.1). The
    /// functions that abort a set of tasks leave it alone: the keys riscsi
    /// answers have Session or Connection scope, so no sequence belongs to an
    /// LU.
    pub(super) fn abort_text_exchange(&mut self, index: usize, itt: u32) -> bool {
        self.connections
            .get_mut(index)
            .and_then(Option::as_mut)
            .is_some_and(|connection| connection.text.abort(itt))
    }

    /// Where the Connection reached the server: its local address, shown for
    /// a wildcard portal, and its interface (ADR-0129). The socket is gone
    /// only when the Connection is closing.
    fn arrival(&self, index: usize) -> Arrival {
        let fd = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .and_then(|connection| connection.fd.as_ref());
        let local_ip = fd
            .and_then(|fd| fd.try_clone().ok())
            .map(TcpStream::from)
            .and_then(|stream| stream.local_addr().ok())
            .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |address| address.ip());
        let interface = fd.and_then(|fd| bound_interface(fd.as_fd()));
        Arrival {
            local_ip,
            interface,
        }
    }
}
