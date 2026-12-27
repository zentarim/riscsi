//! What a Session in Full Feature Phase answers to the keys of a Text Request
//! (RFC 7143 6.2, 13.3, 13.12, Appendix C). Normal and Discovery Sessions
//! answer alike but for what `SendTargets` lists. Each Session holds the
//! Negotiation sequence of its Connection as a `TextNegotiation`:
//! `target::thread::text` and `discovery`.

use riscsi_iscsi::{
    Echoed, KeyAnswer, KeyAnswerCause, REJECT_REASON_INVALID_PDU_FIELD,
    REJECT_REASON_PROTOCOL_ERROR, SequenceRefusal, TextKey, TextKeys,
    parse_max_recv_data_segment_length,
};

use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;

use crate::discovery::{Arrival, push_target_record};
use crate::runtime::GroupPortal;

const SEND_TARGETS: &str = "SendTargets";
const MAX_RECV_DATA_SEGMENT_LENGTH: &str = "MaxRecvDataSegmentLength";

/// How a Session in Full Feature Phase treats one key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyClass {
    SendTargets,
    /// `Use: ALL`, so it can change in Full Feature Phase.
    MaxRecvDataSegmentLength,
    /// `Use: ALL`, sent by the initiator, and nothing here depends on it.
    Ignored,
    /// Leading Only, Initialize Only, sent by the target only, or a security
    /// key. It cannot be negotiated now.
    Refused,
    /// An obsolete marker key, which must not be NotUnderstood (RFC 7143
    /// 13.25).
    Obsolete,
    Unknown,
}

pub(crate) fn classify(key: &str) -> KeyClass {
    match key {
        SEND_TARGETS => KeyClass::SendTargets,
        MAX_RECV_DATA_SEGMENT_LENGTH => KeyClass::MaxRecvDataSegmentLength,
        // The initiator's own alias is a declaration the target may drop.
        "InitiatorAlias" => KeyClass::Ignored,
        // Initialize Only (13.1, 13.5, 13.9), Leading Only (13.2, 13.10 to
        // 13.21, 13.23, 13.26), and target to initiator only (13.6, 13.8).
        "HeaderDigest"
        | "DataDigest"
        | "MaxConnections"
        | "TargetName"
        | "InitiatorName"
        | "TargetAlias"
        | "TargetAddress"
        | "TargetPortalGroupTag"
        | "InitialR2T"
        | "ImmediateData"
        | "MaxBurstLength"
        | "FirstBurstLength"
        | "DefaultTime2Wait"
        | "DefaultTime2Retain"
        | "MaxOutstandingR2T"
        | "DataPDUInOrder"
        | "DataSequenceInOrder"
        | "ErrorRecoveryLevel"
        | "SessionType"
        | "TaskReporting"
        | "iSCSIProtocolLevel"
        | "X#NodeArchitecture" => KeyClass::Refused,
        "IFMarker" | "OFMarker" | "IFMarkInt" | "OFMarkInt" => KeyClass::Obsolete,
        // Login Phase security keys (RFC 7143 12).
        _ if is_security_key(key) => KeyClass::Refused,
        _ => KeyClass::Unknown,
    }
}

fn is_security_key(key: &str) -> bool {
    key == "AuthMethod"
        || key == "TargetAuth"
        || ["CHAP_", "SRP_", "KRB_"]
            .iter()
            .any(|prefix| key.starts_with(prefix))
}

/// The Targets `SendTargets` may list on this Session (Appendix C).
#[derive(Clone, Copy, Debug)]
pub(crate) enum Listing<'a> {
    /// A Normal Session lists its own Target only.
    OwnTarget(&'a str),
    /// A Discovery Session lists these Targets: those whose Initiator ACL
    /// authorizes its InitiatorName (ADR-0046).
    Catalog(&'a [ListedTarget]),
}

/// A Target a Discovery Session may list, and the Running portals that reach
/// it with the tags of their Portal Groups (ADR-0138).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ListedTarget {
    pub name: String,
    pub portals: Arc<[GroupPortal]>,
}

/// What the answer depends on besides the keys.
pub(crate) struct Context<'a> {
    pub listing: Listing<'a>,
    /// The portals that reach the Session's own Target, for a Normal
    /// Session. A Discovery Session takes each Target's from its listing.
    pub portals: &'a [GroupPortal],
    /// Where this Connection reached the server: its local address stands for
    /// a wildcard portal, and its interface picks the bound portals listed.
    pub arrival: Arrival,
    /// The data segment size this Connection declared it receives, which
    /// the answer declares again.
    pub own_limit: usize,
}

/// The response text, the send limit a valid MaxRecvDataSegmentLength sets,
/// and the keys answered `Reject` or `NotUnderstood`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Answer {
    pub text: Vec<u8>,
    /// The initiator's declared limit: the most this side sends in one
    /// data segment from now on (RFC 7143 13.12).
    pub send_limit: Option<usize>,
    /// Each key answered `Reject` or `NotUnderstood`, in request order, for
    /// the Session to log (ADR-0143).
    pub key_answers: Vec<KeyAnswer>,
}

/// The response text being built, and the keys it answers `Reject` or
/// `NotUnderstood`.
struct Response {
    keys: TextKeys,
    key_answers: Vec<KeyAnswer>,
}

impl Response {
    fn answer(&mut self, pair: &TextKey, cause: KeyAnswerCause) {
        self.keys.push(pair.key.as_str(), cause.wire_value());
        self.key_answers.push(KeyAnswer {
            key: pair.key.clone(),
            value: pair.value.clone(),
            cause,
        });
    }
}

/// The first key riscsi knows that `keys` declares a second time. Each side
/// declares a key once per Negotiation sequence, and the target answers a
/// repeat with a Reject PDU, reason Protocol Error, and no Text Response (RFC
/// 7143 6.4). A key riscsi answers `NotUnderstood` may allow a repeat by its
/// own definition, so it is not checked, as in a login. A request split by the
/// C bit is checked whole.
pub(crate) fn repeated_key(keys: &TextKeys) -> Option<&str> {
    let mut seen = HashSet::new();
    keys.pairs()
        .iter()
        .map(|pair| pair.key.as_str())
        .filter(|key| classify(key) != KeyClass::Unknown)
        .find(|key| !seen.insert(*key))
}

/// Why a Text Request gets a Reject instead of an answer. It displays as the
/// cause of a log line (ADR-0143).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TextRefusal {
    /// The request has no place in the Negotiation sequence.
    Sequence(SequenceRefusal),
    /// A new request whose ITT names a task of the Session (RFC 7143
    /// 3.2.2.1).
    TaskItt(u32),
    /// The request text does not parse as keys.
    Unparsable { itt: u32, error: String },
    /// A Discovery Session takes no Text Request without `SendTargets` (RFC
    /// 7143 4.3).
    WithoutSendTargets(u32),
    /// A key declared twice voids the request, and nothing it declared takes
    /// effect (RFC 7143 6.4, 7.12).
    Repeated(String),
}

impl TextRefusal {
    /// The reason the Reject carries (RFC 7143 11.17.1).
    pub(crate) const fn reject_reason(&self) -> u8 {
        match self {
            Self::Sequence(_) | Self::TaskItt(_) | Self::Unparsable { .. } => {
                REJECT_REASON_INVALID_PDU_FIELD
            }
            Self::WithoutSendTargets(_) | Self::Repeated(_) => REJECT_REASON_PROTOCOL_ERROR,
        }
    }
}

impl fmt::Display for TextRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sequence(refusal) => write!(formatter, "{refusal}"),
            Self::TaskItt(itt) => write!(formatter, "ITT 0x{itt:x}, which names a task"),
            Self::Unparsable { itt, error } => write!(
                formatter,
                "ITT 0x{itt:x} with text that does not parse: {error}"
            ),
            Self::WithoutSendTargets(itt) => write!(formatter, "ITT 0x{itt:x} without SendTargets"),
            Self::Repeated(key) => write!(formatter, "key {} declared twice", Echoed(key)),
        }
    }
}

/// The warning a Text Request leaves: a key answered `Reject` or
/// `NotUnderstood`, or a Reject of the request. It displays as the outcome
/// of a log line, after the Session's name (ADR-0143).
#[derive(Clone, Copy, Debug)]
pub(crate) enum TextWarning<'a> {
    KeyAnswer(&'a KeyAnswer),
    Rejected(&'a TextRefusal),
}

impl fmt::Display for TextWarning<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyAnswer(answer) => write!(formatter, "text key {answer}"),
            Self::Rejected(refusal) => write!(formatter, "text request rejected: {refusal}"),
        }
    }
}

/// The answer to `keys`, which declare no key twice (`repeated_key`).
pub(crate) fn answer(keys: &TextKeys, context: &Context<'_>) -> Answer {
    // Appendix C: a SendTargets request holds exactly one key, and its answer
    // holds no key but TargetName and TargetAddress. Any other mix is refused.
    let alone = keys.pairs().len() == 1;
    let mut response = Response {
        keys: TextKeys::new(),
        key_answers: Vec::new(),
    };
    let mut send_limit = None;
    for pair in keys.pairs() {
        match classify(&pair.key) {
            KeyClass::SendTargets if alone => {
                send_targets(&mut response, pair, context);
            }
            KeyClass::SendTargets => response.answer(pair, KeyAnswerCause::NotAlone),
            KeyClass::MaxRecvDataSegmentLength => {
                match parse_max_recv_data_segment_length(&pair.value) {
                    Some(limit) => send_limit = Some(limit as usize),
                    None => response.answer(pair, KeyAnswerCause::NotAdmissible),
                }
            }
            KeyClass::Ignored => {}
            KeyClass::Refused => response.answer(pair, KeyAnswerCause::NotNegotiable),
            KeyClass::Obsolete => response.answer(pair, KeyAnswerCause::Obsolete),
            KeyClass::Unknown => response.answer(pair, KeyAnswerCause::NotUnderstood),
        }
    }
    if send_limit.is_some() {
        // Declare the limit this side enforces, as Login does, so the answer
        // is not an empty Text Response (RFC 7143 6.2).
        response
            .keys
            .push(MAX_RECV_DATA_SEGMENT_LENGTH, context.own_limit.to_string());
    }
    Answer {
        text: response.keys.serialize(),
        send_limit,
        key_answers: response.key_answers,
    }
}

/// Whether the request holds a `SendTargets` key: a Discovery Session takes no
/// other Text Request (RFC 7143 4.3).
pub(crate) fn asks_for_send_targets(keys: &TextKeys) -> bool {
    keys.pairs().iter().any(|pair| pair.key == SEND_TARGETS)
}

/// On a Normal Session, `SendTargets=` and this Target's own name give this
/// Target, and `All` must not be supported. On a Discovery Session, `All`
/// gives every listed Target, and a name gives that Target if it is listed.
/// `SendTargets=` names the Session's Target, and a Discovery Session has
/// none. A name not listed gets no record (Appendix C).
fn send_targets(response: &mut Response, pair: &TextKey, context: &Context<'_>) {
    let value = pair.value.as_str();
    let listed: Vec<(&str, &[GroupPortal])> = match context.listing {
        Listing::OwnTarget(_) if value == "All" => {
            response.answer(pair, KeyAnswerCause::NotAdmissible);
            return;
        }
        Listing::OwnTarget(own) if value.is_empty() || value == own => {
            vec![(own, context.portals)]
        }
        Listing::OwnTarget(_) => Vec::new(),
        Listing::Catalog(targets) => targets
            .iter()
            .filter(|target| value == "All" || target.name == value)
            .map(|target| (target.name.as_str(), &*target.portals))
            .collect(),
    };
    for (name, portals) in listed {
        push_target_record(&mut response.keys, name, portals, &context.arrival);
    }
}

#[cfg(test)]
mod tests;
