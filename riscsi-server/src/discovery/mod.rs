//! Discovery Session Full Feature Phase on the Main runtime (ADR-0001 / ADR-0046).

use std::net::IpAddr;
use std::os::fd::AsFd;
use std::sync::Arc;

use riscsi_iscsi::{
    BHS_LENGTH, CompleteRequest, Echoed, LoginParameters, LogoutRequest, LogoutResponse, Pdu,
    PduOpcode, REJECT_REASON_DATA_DIGEST, REJECT_REASON_PROTOCOL_ERROR, Received, SessionKind,
    TextKeys, TextNegotiation, TextPart, TextRequest, TextRequestHeader, TextResponse,
    UnservedOpcode, bhs_cmd_sn, bhs_immediate, bhs_opcode, decode_pdu, encode_pdu, encode_reject,
};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

use crate::pdu_io::{FfpRead, FrameError, PduDigests, read_ffp_frame, write_wire};
use crate::portal::interface::bound_interface;
use crate::portal::{InterfaceName, LoginOrigin};
use crate::runtime::{ControlState, GroupPortal, NetworkPortal, PortalKey};
use crate::text_keys::{self, Context, Listing, TextRefusal, TextWarning};

mod close;
mod sessions;

use close::DiscoveryClose;

/// The one Logout reason a Discovery Session takes (RFC 7143 4.3, 11.14.1).
const LOGOUT_CLOSE_SESSION: u8 = 0;

pub use sessions::{
    DiscoveryKey, DiscoverySessions, Opened, RejoinRefusal, Rejoined, SessionCmdSn, SessionLink,
};

/// Handoff from a Discovery Login completion into Full Feature Phase.
pub struct DiscoveryHandoff {
    pub stream: TcpStream,
    pub initiator_name: String,
    pub isid: [u8; 6],
    pub tsih: u16,
    pub cid: u16,
    pub stat_sn: u32,
    pub parameters: LoginParameters,
    /// The Session's entry in the table of Discovery Sessions, which holds
    /// its ExpCmdSN.
    pub link: SessionLink,
    /// Where the login came from, for the line its close logs (ADR-0143).
    pub origin: LoginOrigin,
}

#[cfg(test)]
thread_local! {
    /// The level and cause of each close a Discovery Session logged on this
    /// thread.
    pub(crate) static CLOSE_LINES: std::cell::RefCell<Vec<(crate::connection_close::CloseLevel, String)>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// Each warning a Text Request left on this thread.
    pub(crate) static TEXT_WARNINGS: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// The cause of each Reject of a PDU whose opcode is not served on this
    /// thread.
    pub(crate) static UNSERVED_LINES: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Runs Full Feature Phase until Logout, TCP close, cancel, or a login that
/// reinstates the Session (ADR-0047) or this Connection (ADR-0090).
pub async fn discovery_session_task(handoff: DiscoveryHandoff, runtime: Arc<Mutex<ControlState>>) {
    let DiscoveryHandoff {
        stream,
        initiator_name,
        isid,
        tsih,
        cid,
        stat_sn,
        parameters,
        mut link,
        origin,
    } = handoff;
    log::debug!(
        "discovery session: initiator {initiator_name} isid {isid:02x?} tsih {tsih} cid {cid}"
    );
    let mrdsl = usize::try_from(parameters.max_recv_data_segment_length).unwrap_or(0);
    if mrdsl == 0 {
        // The socket closes before the link tells a reinstating login so.
        drop(stream);
        return;
    }

    let digests = PduDigests {
        header: parameters.header_digest,
        data: parameters.data_digest,
    };
    let mut session = DiscoveryFfp {
        stream,
        initiator_name,
        connection: (tsih, cid),
        origin,
        digests,
        runtime,
        stat_sn,
        exp_cmd_sn: link.exp_cmd_sn().get(),
        session_cmd_sn: link.exp_cmd_sn(),
        own_limit: mrdsl,
        send_limit: usize::try_from(parameters.initiator_max_recv_data_segment_length)
            .unwrap_or(mrdsl),
        text: TextNegotiation::default(),
    };
    tokio::select! {
        biased;

        () = link.end_requested() => {
            log::debug!("discovery session tsih {tsih} cid {cid} reinstated");
        }
        cause = session.run() => {
            log_close(&cause, &session.initiator_name, (tsih, cid), origin);
        }
    }
    drop(session);
    drop(link);
}

/// Log why the Connection of a Discovery Session closed, at the level of its
/// cause, in the shape of a Normal Session's line (ADR-0143).
fn log_close(
    cause: &DiscoveryClose,
    initiator: &str,
    (tsih, cid): (u16, u16),
    origin: LoginOrigin,
) {
    #[cfg(test)]
    CLOSE_LINES.with_borrow_mut(|lines| lines.push((cause.level(), cause.to_string())));
    let Some(level) = cause.level().log_level() else {
        return;
    };
    log::log!(
        level,
        "discovery session closed: {cause}, initiator {} tsih {tsih} cid {cid} {origin}",
        Echoed(initiator),
    );
}

struct DiscoveryFfp {
    stream: TcpStream,
    /// SendTargets lists only the Targets whose Initiator ACL authorizes it.
    initiator_name: String,
    /// The TSIH of the Session and the CID of this Connection, which a log
    /// line names.
    connection: (u16, u16),
    origin: LoginOrigin,
    digests: PduDigests,
    runtime: Arc<Mutex<ControlState>>,
    stat_sn: u32,
    exp_cmd_sn: u32,
    /// The Session's copy of `exp_cmd_sn`, for a Connection that reinstates
    /// this one.
    session_cmd_sn: SessionCmdSn,
    /// The MaxRecvDataSegmentLength the Login declared for this side.
    own_limit: usize,
    /// The largest data segment this side sends: the Login value, or one a
    /// Text Request declared since (RFC 7143 13.12).
    send_limit: usize,
    /// The open Negotiation sequence, if any.
    text: TextNegotiation,
}

impl DiscoveryFfp {
    /// Warn about what a Text Request left: each key answered `Reject` or
    /// `NotUnderstood`, or the Reject of the request, in the shape of a close
    /// warning (ADR-0143).
    #[cold]
    fn warn_text(&self, warnings: &[TextWarning<'_>]) {
        let (tsih, cid) = self.connection;
        for warning in warnings {
            #[cfg(test)]
            TEXT_WARNINGS.with_borrow_mut(|lines| lines.push(warning.to_string()));
            log::warn!(
                "discovery session {warning}, initiator {} tsih {tsih} cid {cid} {}",
                Echoed(&self.initiator_name),
                self.origin,
            );
        }
    }

    /// A Discovery Session takes only a Text Request and a Logout that closes
    /// the Session, and rejects every other PDU (RFC 7143 4.3, ADR-0046). It
    /// runs until the Connection closes, and says why.
    async fn run(&mut self) -> DiscoveryClose {
        loop {
            if let Err(cause) = self.take_one().await {
                return cause;
            }
        }
    }

    /// Read one PDU and answer it.
    async fn take_one(&mut self) -> Result<(), DiscoveryClose> {
        let wire = match read_ffp_frame(&mut self.stream, self.own_limit, self.digests).await {
            Ok(None) => return Err(DiscoveryClose::PeerClosed),
            Ok(Some(FfpRead::BadDataDigest(bhs))) => return self.reject_data_digest(&bhs).await,
            Ok(Some(FfpRead::Pdu(wire))) => wire,
            Err(FrameError::Header(fault)) => return Err(DiscoveryClose::Header(fault)),
            Err(FrameError::Io(error)) => return Err(DiscoveryClose::Receive(error)),
        };
        let bhs: [u8; BHS_LENGTH] = wire[..BHS_LENGTH]
            .try_into()
            .expect("a frame starts with its BHS");
        if !self.in_window(&bhs) {
            // RFC 7143 4.2.2.1: a command outside the window is silently
            // ignored.
            return Ok(());
        }
        match decode_taken(&wire)? {
            Some(Pdu::TextRequest(request)) => self.handle_text(request, &bhs).await,
            Some(Pdu::LogoutRequest(request)) if request.reason == LOGOUT_CLOSE_SESSION => {
                self.handle_logout(request).await?;
                Err(DiscoveryClose::LoggedOut)
            }
            _ => match UnservedOpcode::of(bhs_opcode(&bhs), SessionKind::Discovery) {
                Some(unserved) => {
                    self.warn_unserved(unserved);
                    self.reject(unserved.reject_reason(), &bhs).await
                }
                None => self.reject(REJECT_REASON_PROTOCOL_ERROR, &bhs).await,
            },
        }
    }

    /// Warn about the Reject of a PDU whose opcode a Discovery Session does
    /// not serve (ADR-0151).
    fn warn_unserved(&self, unserved: UnservedOpcode) {
        let (tsih, cid) = self.connection;
        #[cfg(test)]
        UNSERVED_LINES.with_borrow_mut(|lines| lines.push(unserved.to_string()));
        log::warn!(
            "discovery session pdu rejected: {unserved}, initiator {} tsih {tsih} cid {cid} {}",
            Echoed(&self.initiator_name),
            self.origin,
        );
    }

    /// Whether a PDU is due: it carries no CmdSN, it is immediate, or its
    /// CmdSN is ExpCmdSN, the one place in a window that MaxCmdSN closes
    /// there.
    fn in_window(&self, bhs: &[u8; BHS_LENGTH]) -> bool {
        !carries_cmd_sn(bhs_opcode(bhs)) || bhs_immediate(bhs) || bhs_cmd_sn(bhs) == self.exp_cmd_sn
    }

    /// Answer a Data-Digest failure and discard the PDU (RFC 7143 section 7.8).
    async fn reject_data_digest(
        &mut self,
        bad_bhs: &[u8; BHS_LENGTH],
    ) -> Result<(), DiscoveryClose> {
        self.reject(REJECT_REASON_DATA_DIGEST, bad_bhs).await
    }

    /// Send a Reject that carries `bad_bhs` and discard that PDU. Its CmdSN is
    /// not taken (RFC 7143 7.3).
    async fn reject(
        &mut self,
        reason: u8,
        bad_bhs: &[u8; BHS_LENGTH],
    ) -> Result<(), DiscoveryClose> {
        let mut wire = encode_reject(
            reason,
            self.stat_sn,
            self.exp_cmd_sn,
            self.exp_cmd_sn,
            BHS_LENGTH,
        )
        .to_vec();
        wire.extend_from_slice(bad_bhs);
        self.stat_sn = self.stat_sn.wrapping_add(1);
        self.send_wire(&wire).await
    }

    async fn send_pdu(&mut self, pdu: &Pdu) -> Result<(), DiscoveryClose> {
        let wire =
            encode_pdu(pdu).map_err(|_| DiscoveryClose::Internal("a response did not encode"))?;
        self.send_wire(&wire).await
    }

    async fn send_wire(&mut self, wire: &[u8]) -> Result<(), DiscoveryClose> {
        write_wire(&mut self.stream, wire, self.digests)
            .await
            .map_err(DiscoveryClose::Send)
    }

    /// Take a Text Request into the Negotiation sequence, as a Normal Session
    /// does (`target::thread::text`), and answer it or reject it.
    async fn handle_text(
        &mut self,
        request: TextRequest,
        bhs: &[u8; BHS_LENGTH],
    ) -> Result<(), DiscoveryClose> {
        let header = TextRequestHeader {
            itt: request.itt,
            ttt: request.ttt,
            final_bit: request.final_bit,
            continue_bit: request.continue_bit,
        };
        let part = match self
            .text
            .receive(&header, &request.data_segment, self.send_limit)
        {
            Err(refusal) => return self.refuse_text(&TextRefusal::Sequence(refusal), bhs).await,
            Ok(Received::Part(part)) => part,
            Ok(Received::Complete(complete)) => match self.answer_text(&header, &complete).await? {
                Ok(answer) => match self.text.answer(complete, &header, answer, self.send_limit) {
                    Ok(part) => part,
                    Err(refusal) => {
                        return self.refuse_text(&TextRefusal::Sequence(refusal), bhs).await;
                    }
                },
                Err(refusal) => {
                    self.text.refuse(complete);
                    return self.refuse_text(&refusal, bhs).await;
                }
            },
        };
        self.take_cmd_sn(request.immediate);
        self.send_text_part(&header, request.lun, part).await
    }

    /// Answer the keys of a complete request, which must ask for
    /// `SendTargets`, or say why it is refused.
    async fn answer_text(
        &mut self,
        header: &TextRequestHeader,
        request: &CompleteRequest,
    ) -> Result<Result<Vec<u8>, TextRefusal>, DiscoveryClose> {
        let itt = header.itt;
        let keys = match TextKeys::parse(request.text()) {
            Ok(keys) => keys,
            Err(error) => {
                let error = error.to_string();
                return Ok(Err(TextRefusal::Unparsable { itt, error }));
            }
        };
        if !text_keys::asks_for_send_targets(&keys) {
            // A Discovery Session takes no other Text Request (RFC 7143 4.3).
            return Ok(Err(TextRefusal::WithoutSendTargets(itt)));
        }
        // A key declared twice voids the request, and nothing it declared
        // takes effect (RFC 7143 6.4, 7.12).
        if let Some(key) = text_keys::repeated_key(&keys) {
            return Ok(Err(TextRefusal::Repeated(key.to_owned())));
        }
        let arrival = Arrival {
            local_ip: self
                .stream
                .local_addr()
                .map_err(DiscoveryClose::Socket)?
                .ip(),
            interface: bound_interface(self.stream.as_fd()),
        };
        let targets = {
            let guard = self.runtime.lock().await;
            guard.discovery_snapshot(&self.initiator_name)
        };
        let answer = text_keys::answer(
            &keys,
            &Context {
                listing: Listing::Catalog(&targets),
                portals: &[],
                arrival,
                own_limit: self.own_limit,
            },
        );
        if !answer.key_answers.is_empty() {
            let warnings: Vec<TextWarning<'_>> = answer
                .key_answers
                .iter()
                .map(TextWarning::KeyAnswer)
                .collect();
            self.warn_text(&warnings);
        }
        // A declared limit applies from this answer on.
        if let Some(limit) = answer.send_limit {
            self.send_limit = limit;
        }
        Ok(Ok(answer.text))
    }

    /// Reject a Text Request and warn why. Its CmdSN is not taken (RFC 7143
    /// 7.3).
    async fn refuse_text(
        &mut self,
        refusal: &TextRefusal,
        bhs: &[u8; BHS_LENGTH],
    ) -> Result<(), DiscoveryClose> {
        self.warn_text(&[TextWarning::Rejected(refusal)]);
        self.reject(refusal.reject_reason(), bhs).await
    }

    async fn handle_logout(&mut self, request: LogoutRequest) -> Result<(), DiscoveryClose> {
        log::info!("logout from discovery: initiator {}", self.initiator_name);
        self.take_cmd_sn(request.immediate);
        let pdu = Pdu::LogoutResponse(LogoutResponse {
            response: 0,
            itt: request.itt,
            stat_sn: self.stat_sn,
            exp_cmd_sn: self.exp_cmd_sn,
            max_cmd_sn: self.exp_cmd_sn,
            time2wait: 0,
            time2retain: 0,
        });
        self.stat_sn = self.stat_sn.wrapping_add(1);
        self.send_pdu(&pdu).await
    }

    async fn send_text_part(
        &mut self,
        header: &TextRequestHeader,
        lun: [u8; 8],
        part: TextPart,
    ) -> Result<(), DiscoveryClose> {
        let pdu = Pdu::TextResponse(TextResponse {
            final_bit: part.final_bit,
            continue_bit: part.continue_bit,
            lun,
            itt: header.itt,
            ttt: part.ttt,
            stat_sn: self.stat_sn,
            exp_cmd_sn: self.exp_cmd_sn,
            max_cmd_sn: self.exp_cmd_sn,
            data_segment: part.data,
        });
        self.stat_sn = self.stat_sn.wrapping_add(1);
        self.send_pdu(&pdu).await
    }

    fn take_cmd_sn(&mut self, immediate: bool) {
        if !immediate {
            self.exp_cmd_sn = self.exp_cmd_sn.wrapping_add(1);
            self.session_cmd_sn.set(self.exp_cmd_sn);
        }
    }
}

/// Decode the PDUs a Discovery Session may take, Text and Logout Requests,
/// and leave every other one undecoded, as `None`, to be rejected.
fn decode_taken(wire: &[u8]) -> Result<Option<Pdu>, DiscoveryClose> {
    let opcode = bhs_opcode(wire);
    let pdu = if opcode == PduOpcode::TextRequest as u8 {
        "Text Request"
    } else if opcode == PduOpcode::LogoutRequest as u8 {
        "Logout Request"
    } else {
        return Ok(None);
    };
    decode_pdu(wire).map(Some).map_err(|error| {
        let error = error.to_string();
        DiscoveryClose::Undecodable { pdu, error }
    })
}

/// Whether a PDU of this opcode carries a CmdSN (RFC 7143 4.2.2.1).
fn carries_cmd_sn(opcode: u8) -> bool {
    opcode == PduOpcode::ScsiCommand as u8
        || opcode == PduOpcode::NopOut as u8
        || opcode == PduOpcode::ScsiTaskManagement as u8
        || opcode == PduOpcode::LogoutRequest as u8
        || opcode == PduOpcode::TextRequest as u8
}

/// Where a Connection reached the server: its local IP, and the Portal
/// interface of the portal that accepted it (ADR-0046, ADR-0129).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Arrival {
    pub local_ip: IpAddr,
    pub interface: Option<InterfaceName>,
}

/// One SendTargets target record: the name, then one address per Running portal
/// that reaches the Target, with the tag of its Portal Group (RFC 7143
/// Appendix C, ADR-0046, ADR-0138). A portal bound to an interface is listed
/// only on a Connection that arrived on that interface (ADR-0129). A Target
/// with no address left gets no record: a name with no address tells the
/// initiator to use the address it sent SendTargets to. A Normal Session
/// answers with the same record.
pub(crate) fn push_target_record(
    response: &mut TextKeys,
    name: &str,
    portals: &[GroupPortal],
    arrival: &Arrival,
) {
    let mut reachable = portals
        .iter()
        .filter(|reach| reachable_from(&reach.portal, arrival))
        .peekable();
    if reachable.peek().is_none() {
        return;
    }
    response.push("TargetName", name);
    for reach in reachable {
        response.push(
            "TargetAddress",
            format_target_address(&reach.portal.key, reach.tag, arrival.local_ip),
        );
    }
}

/// Whether a Connection that arrived as `arrival` can reach `portal`.
fn reachable_from(portal: &NetworkPortal, arrival: &Arrival) -> bool {
    portal.interface.is_none() || portal.interface == arrival.interface
}

fn format_target_address(portal: &PortalKey, tag: u16, local_ip: IpAddr) -> String {
    let host = if portal.address.is_unspecified() {
        local_ip
    } else {
        portal.address
    };
    format!("{}:{},{tag}", format_ip_host(host), portal.port)
}

fn format_ip_host(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

#[cfg(test)]
mod tests;
