//! iSCSI Login Phase state machine (RFC 7143 Security / Operational Negotiation).
//!
//! The machine is a pure step: it does not perform I/O or take a Control turn.
//! The Login task injects a [`LoginConfigSnapshot`] when asked, stamps TSIH and
//! sequence numbers on responses, and maps a terminal outcome to a Login
//! completion.

use std::collections::BTreeSet;

use crate::chap::{ChapAlgorithm, ChapChallenge, ChapCredential, MAX_BINARY_LEN, responses_match};
use crate::error::Error;
use crate::keys::{
    BURST_LENGTH_RANGE, CONNECTION_AND_R2T_COUNT_RANGE, DATA_PDU_IN_ORDER, DATA_SEQUENCE_IN_ORDER,
    DEFAULT_TARGET_PORTAL_GROUP_TAG, DEFAULT_TIME2_RETAIN, DEFAULT_TIME2_WAIT, Digest,
    ERROR_RECOVERY_LEVEL, ERROR_RECOVERY_LEVEL_RANGE, INITIAL_R2T, ISCSI_PROTOCOL_LEVEL,
    LOGIN_MAX_RECV_DATA_SEGMENT_LENGTH, LoginBool, LoginParameters, MAX_BURST_LENGTH,
    MAX_CONNECTIONS, MAX_ISCSI_PROTOCOL_LEVEL, MAX_NODE_ARCHITECTURE_LENGTH, MAX_OUTSTANDING_R2T,
    MAX_TIME2_SECONDS, SUPPORTED_DIGESTS, TASK_REPORTING, parse_max_recv_data_segment_length,
};
use crate::pdu::{
    ISCSI_VERSION, LoginRequest, LoginResponse, LoginStage, Pdu, STATUS_CLASS_INITIATOR_ERROR,
    STATUS_CLASS_SUCCESS,
};
use crate::session::SessionKind;
use crate::text::{
    KeyAnswer, KeyAnswerCause, REJECT, TextKey, TextKeys, decode_binary, encode_hex,
    parse_numerical, parse_numerical_in, split_preference_list,
};

mod refusal;

pub use refusal::LoginRefusal;

/// The login keys of CHAP (RFC 7143 12.1.3).
const CHAP_KEYS: [&str; 5] = ["CHAP_A", "CHAP_I", "CHAP_C", "CHAP_N", "CHAP_R"];

/// The login keys of KRB5 and SRP (RFC 7143 12.1.1, 12.1.2), methods riscsi
/// never selects.
const UNSELECTED_METHOD_KEYS: [&str; 10] = [
    "KRB_AP_REQ",
    "KRB_AP_REP",
    "SRP_U",
    "TargetAuth",
    "SRP_GROUP",
    "SRP_s",
    "SRP_A",
    "SRP_B",
    "SRP_M",
    "SRP_HM",
];

/// Login Phase stage on the machine (not Full Feature Phase).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoginPhase {
    SecurityNegotiation,
    LoginOperationalNegotiation,
}

/// Config observed by the Login task on a Control turn and injected into `step`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoginConfigSnapshot {
    /// Target-side advertised MaxRecvDataSegmentLength (bytes).
    pub advertised_mrdsl: u32,
    /// Whether the Normal `TargetName` is a running Target. Ignored for Discovery.
    pub target_exists: bool,
    /// Whether the Normal Target's Initiator ACL authorizes the login's
    /// InitiatorName (ADR-0006). Ignored for Discovery.
    pub initiator_authorized: bool,
    /// Whether the request's TSIH is a live Session of this initiator and
    /// ISID: a Normal Session on that Target, or a Discovery Session at the
    /// login's TargetAddress. False when the request's TSIH is 0.
    pub session_exists: bool,
    /// The largest MaxConnections the Target accepts for a new Session.
    pub max_connections: u16,
    /// The largest MaxBurstLength login answers: the Target's
    /// `max_burst_length`, or [`MAX_BURST_LENGTH`] for Discovery.
    pub max_burst_length: u32,
    /// Whether login answers an offer of ImmediateData=Yes with Yes: the
    /// Target's `immediate_data`, or true for Discovery (ADR-0103).
    pub immediate_data: bool,
    /// The Initiator credential of the login's InitiatorName on a Normal
    /// login's Target, or its Discovery credential. A login that has one must
    /// authenticate with CHAP (ADR-0130).
    pub initiator_credential: Option<ChapCredential>,
    /// The Target credential, or the Discovery Target credential, which
    /// answers target authentication.
    pub target_credential: Option<ChapCredential>,
    /// The TargetPortalGroupTag that login declares: the tag of the Portal
    /// Group of the Target that the login's Network Portal is in, or the
    /// default for Discovery (RFC 7143 13.9).
    pub portal_group_tag: u16,
}

/// Successful Login Phase identity (TSIH still 0 on responses).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoginSuccess {
    pub kind: SessionKind,
    pub initiator_name: String,
    pub isid: [u8; 6],
    pub target_name: Option<String>,
    pub cid: u16,
    pub cmd_sn: u32,
    /// This login created its Session. A non-leading login joins a live one,
    /// and only its connection-only parameters were negotiated.
    pub leading: bool,
    pub parameters: LoginParameters,
    /// The CHAP name the login authenticated, or `None` for
    /// `AuthMethod=None`. Every Connection of a Session has the same
    /// (ADR-0130).
    pub chap_name: Option<String>,
}

/// Outcome of one [`LoginStateMachine::step`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LoginStep {
    /// Send these Login Responses, then read another Login Request.
    Continue(Vec<LoginResponse>),
    /// Take a Control-turn snapshot and retry `step` with the same request.
    NeedConfig,
    /// Last success response(s); Login task stamps TSIH and sequence numbers.
    Complete {
        responses: Vec<LoginResponse>,
        success: LoginSuccess,
    },
    /// Send this error Login Response, then Failed. `refusal` says why.
    Fail {
        response: LoginResponse,
        refusal: LoginRefusal,
    },
}

/// One chunk of a Login Response data segment (C bit; no TTT).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoginChunk {
    pub data: Vec<u8>,
    pub continue_login: bool,
}

/// Remaining bytes of a Login Response being split across PDUs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoginPayloadSplit {
    payload: Vec<u8>,
    offset: usize,
    finished: bool,
}

impl LoginPayloadSplit {
    /// Starts a split of `payload` into at most `mrdsl`-byte chunks.
    #[must_use]
    pub fn begin(payload: Vec<u8>) -> Self {
        Self {
            payload,
            offset: 0,
            finished: false,
        }
    }

    #[must_use]
    pub const fn is_finished(&self) -> bool {
        self.finished
    }

    /// Takes the next chunk of at most `mrdsl` bytes. Returns `None` if finished or `mrdsl` is 0.
    pub fn take_chunk(&mut self, mrdsl: usize) -> Option<LoginChunk> {
        if self.finished || mrdsl == 0 {
            return None;
        }
        let remaining = self.payload.len() - self.offset;
        let len = remaining.min(mrdsl);
        let data = self.payload[self.offset..self.offset + len].to_vec();
        self.offset += len;
        let last = self.offset >= self.payload.len();
        if last {
            self.finished = true;
        }
        Some(LoginChunk {
            data,
            continue_login: !last,
        })
    }
}

/// The authentication method a login selected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AuthMethod {
    None,
    Chap,
}

impl AuthMethod {
    const fn wire_name(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Chap => "CHAP",
        }
    }
}

/// How far a CHAP exchange has come (RFC 7143 12.1.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ChapStep {
    /// No CHAP exchange: the method is not CHAP, or not selected yet.
    Idle,
    /// AuthMethod=CHAP went out; the initiator's `CHAP_A` comes next.
    AwaitAlgorithm,
    /// The challenge went out; the initiator's `CHAP_N` and `CHAP_R` come
    /// next.
    AwaitResponse(ChapAlgorithm),
    /// The initiator authenticated.
    Done,
}

/// Login state machine driven by inbound Login Request PDUs.
#[derive(Debug)]
pub struct LoginStateMachine {
    phase: LoginPhase,
    /// The challenge this login sends if it selects CHAP.
    challenge: ChapChallenge,
    auth_method: Option<AuthMethod>,
    chap: ChapStep,
    /// The CHAP name the initiator authenticated.
    chap_name: Option<String>,
    parameters: LoginParameters,
    initiator_name: Option<String>,
    target_name: Option<String>,
    session_kind: SessionKind,
    isid: Option<[u8; 6]>,
    tsih: Option<u16>,
    cid: Option<u16>,
    continue_buf: Vec<u8>,
    /// A complete request waiting for its snapshot, and its keys.
    pending: Option<(LoginRequest, TextKeys)>,
    auth_done: bool,
    saw_complete_pdu: bool,
    /// The login keys the initiator has declared or negotiated in this Login
    /// Phase (RFC 7143 6.3).
    declared: BTreeSet<String>,
    /// TargetPortalGroupTag went out in an earlier response of this Login
    /// Phase (RFC 7143 6.3, 13.9).
    portal_group_tag_declared: bool,
    /// The keys a Target offer may carry that this Login Phase has seen,
    /// from the initiator or in an offer.
    seen: OfferKeys,
    /// Target offers whose answer has not come yet (ADR-0126).
    offered: OfferKeys,
    /// The keys the responses of the last step answer `Reject` or
    /// `NotUnderstood`, for the Login task to log (ADR-0143).
    answered: Vec<KeyAnswer>,
}

/// The login keys a Target offer may carry (ADR-0126).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct OfferKeys {
    time2_wait: bool,
    time2_retain: bool,
    immediate_data: bool,
}

impl OfferKeys {
    const fn any(self) -> bool {
        self.time2_wait || self.time2_retain || self.immediate_data
    }

    /// Notes `key` as seen, if it is one of these.
    fn see(&mut self, key: &str) {
        match key {
            "DefaultTime2Wait" => self.time2_wait = true,
            "DefaultTime2Retain" => self.time2_retain = true,
            "ImmediateData" => self.immediate_data = true,
            _ => {}
        }
    }
}

impl LoginStateMachine {
    /// A login that sends `challenge` if it selects CHAP. The Login task draws
    /// it at random, so the machine stays a pure step.
    #[must_use]
    pub fn new(challenge: ChapChallenge) -> Self {
        Self {
            phase: LoginPhase::SecurityNegotiation,
            challenge,
            auth_method: None,
            chap: ChapStep::Idle,
            chap_name: None,
            parameters: LoginParameters {
                max_recv_data_segment_length: LOGIN_MAX_RECV_DATA_SEGMENT_LENGTH,
                ..LoginParameters::default()
            },
            initiator_name: None,
            target_name: None,
            session_kind: SessionKind::Normal,
            isid: None,
            tsih: None,
            cid: None,
            continue_buf: Vec::new(),
            pending: None,
            auth_done: false,
            saw_complete_pdu: false,
            declared: BTreeSet::new(),
            portal_group_tag_declared: false,
            seen: OfferKeys::default(),
            offered: OfferKeys::default(),
            answered: Vec::new(),
        }
    }

    #[must_use]
    pub const fn phase(&self) -> LoginPhase {
        self.phase
    }

    #[must_use]
    pub const fn parameters(&self) -> &LoginParameters {
        &self.parameters
    }

    #[must_use]
    pub const fn session_kind(&self) -> SessionKind {
        self.session_kind
    }

    #[must_use]
    pub fn target_name(&self) -> Option<&str> {
        self.target_name.as_deref()
    }

    #[must_use]
    pub fn initiator_name(&self) -> Option<&str> {
        self.initiator_name.as_deref()
    }

    #[must_use]
    pub const fn isid(&self) -> Option<[u8; 6]> {
        self.isid
    }

    /// TSIH of this Login Phase; 0 for a new session.
    #[must_use]
    pub fn tsih(&self) -> u16 {
        self.tsih.unwrap_or(0)
    }

    /// Processes one login PDU. `snapshot` is required after [`LoginStep::NeedConfig`].
    pub fn step(
        &mut self,
        request: &Pdu,
        snapshot: Option<&LoginConfigSnapshot>,
    ) -> Result<LoginStep, Error> {
        self.answered.clear();
        let step = self.step_request(request, snapshot);
        // A refusal or a close sends no answered key.
        if !matches!(
            step,
            Ok(LoginStep::Continue(_) | LoginStep::Complete { .. })
        ) {
            self.answered.clear();
        }
        step
    }

    /// The keys the responses of the last [`step`](Self::step) answer
    /// `Reject` or `NotUnderstood`, in the order they were sent, each with
    /// the value the initiator sent.
    pub fn take_key_answers(&mut self) -> Vec<KeyAnswer> {
        std::mem::take(&mut self.answered)
    }

    fn step_request(
        &mut self,
        request: &Pdu,
        snapshot: Option<&LoginConfigSnapshot>,
    ) -> Result<LoginStep, Error> {
        if let Some((pending, keys)) = self.pending.take() {
            return self.process_complete(&pending, keys, snapshot);
        }
        let Pdu::LoginRequest(request) = request else {
            return Err(Error::InvalidPdu(
                "expected Login Request during Login Phase",
            ));
        };
        if request.transit && request.continue_login {
            return Err(Error::InvalidPdu("login T and C bits must not both be set"));
        }
        if request.current_stage == LoginStage::FullFeaturePhase {
            return Err(Error::InvalidPdu(
                "CSG Full Feature Phase is not a Login Phase stage",
            ));
        }
        if request.version_min > ISCSI_VERSION {
            return Ok(self.refuse(
                request,
                LoginRefusal::VersionUnsupported {
                    min: request.version_min,
                },
            ));
        }
        match self.tsih {
            None => self.tsih = Some(request.tsih),
            Some(tsih) if tsih != request.tsih => {
                return Err(Error::InvalidPdu("TSIH changed during login"));
            }
            Some(_) => {}
        }
        match self.isid {
            None => self.isid = Some(request.isid),
            Some(isid) if isid != request.isid => {
                return Err(Error::InvalidPdu("ISID changed during login"));
            }
            Some(_) => {}
        }
        match self.cid {
            None => self.cid = Some(request.cid),
            Some(cid) if cid != request.cid => {
                return Err(Error::InvalidPdu("CID changed during login"));
            }
            Some(_) => {}
        }

        if request.continue_login {
            self.continue_buf.extend_from_slice(&request.data_segment);
            return Ok(LoginStep::Continue(vec![self.ack_response(request)]));
        }

        let mut data = std::mem::take(&mut self.continue_buf);
        data.extend_from_slice(&request.data_segment);
        let mut complete = request.clone();
        complete.data_segment = data;
        complete.continue_login = false;
        let keys = if complete.data_segment.is_empty() {
            TextKeys::new()
        } else {
            TextKeys::parse(&complete.data_segment)?
        };
        // The names come first, so that a refusal of the keys can name the
        // login (ADR-0143).
        if let Err(refusal) = self
            .apply_identity(&keys, &complete)
            .and_then(|()| self.declare_once(&keys))
            .and_then(|()| check_stages(&keys, complete.current_stage))
        {
            return Ok(self.refuse(&complete, refusal));
        }
        self.process_complete(&complete, keys, snapshot)
    }

    /// Notes each login key of `keys`, and fails the login with an initiator
    /// error if one was declared or negotiated before in this Login Phase
    /// (RFC 7143 6.3). A key riscsi answers NotUnderstood may allow a repeat
    /// by its own definition, so it is not checked.
    fn declare_once(&mut self, keys: &TextKeys) -> Result<(), LoginRefusal> {
        for pair in keys.pairs() {
            if is_login_key(&pair.key) && !self.declared.insert(pair.key.clone()) {
                return Err(LoginRefusal::KeyRedeclared {
                    key: pair.key.clone(),
                });
            }
        }
        Ok(())
    }

    fn process_complete(
        &mut self,
        request: &LoginRequest,
        keys: TextKeys,
        snapshot: Option<&LoginConfigSnapshot>,
    ) -> Result<LoginStep, Error> {
        if self.needs_snapshot() && snapshot.is_none() {
            self.pending = Some((request.clone(), keys));
            return Ok(LoginStep::NeedConfig);
        }

        if self.session_kind == SessionKind::Normal
            && self.target_name.is_some()
            && snapshot.is_some_and(|snap| !snap.target_exists)
        {
            return Ok(self.refuse(request, LoginRefusal::TargetNotFound));
        }

        // The Initiator ACL comes before the TSIH, so a login the Target does
        // not authorize learns nothing of its Sessions (ADR-0006).
        if self.session_kind == SessionKind::Normal
            && self.target_name.is_some()
            && snapshot.is_some_and(|snap| !snap.initiator_authorized)
        {
            return Ok(self.refuse(request, LoginRefusal::NotAuthorized));
        }

        // A non-zero TSIH joins a live Session (RFC 7143 6.3.1). Whether the
        // Session has room, and whether the CID is live, is settled before
        // the final response: on the Target thread for a Normal Session, on
        // Main for a Discovery Session.
        if self.tsih() != 0 && !snapshot.is_some_and(|snap| snap.session_exists) {
            return Ok(self.refuse(request, LoginRefusal::NoSuchSession { tsih: self.tsih() }));
        }

        // A login with an Initiator credential cannot leave the Security
        // Negotiation stage before CHAP authenticates it (ADR-0130).
        if request.current_stage == LoginStage::LoginOperationalNegotiation
            && !self.auth_done
            && initiator_credential(snapshot).is_some()
        {
            return Ok(self.refuse(request, LoginRefusal::OperationalBeforeChap));
        }

        if let Some(snap) = snapshot {
            let advertised = snap.advertised_mrdsl;
            self.parameters.max_recv_data_segment_length = self
                .parameters
                .initiator_max_recv_data_segment_length
                .min(advertised);
        }

        match request.current_stage {
            LoginStage::SecurityNegotiation => self.step_security(request, &keys, snapshot),
            LoginStage::LoginOperationalNegotiation => {
                self.phase = LoginPhase::LoginOperationalNegotiation;
                self.step_operational(request, &keys, snapshot)
            }
            LoginStage::FullFeaturePhase => Err(Error::InvalidPdu(
                "CSG Full Feature Phase is not a Login Phase stage",
            )),
        }
    }

    fn apply_identity(
        &mut self,
        keys: &TextKeys,
        request: &LoginRequest,
    ) -> Result<(), LoginRefusal> {
        let first_complete = !self.saw_complete_pdu;
        if first_complete {
            self.saw_complete_pdu = true;
            let Some(name) = keys.lookup("InitiatorName") else {
                return Err(LoginRefusal::MissingKey {
                    key: "InitiatorName",
                });
            };
            if name.is_empty() {
                return Err(LoginRefusal::MissingKey {
                    key: "InitiatorName",
                });
            }
            self.initiator_name = Some(name.to_owned());
        }

        if let Some(value) = keys.lookup("SessionType") {
            self.session_kind = match value {
                "Normal" => SessionKind::Normal,
                "Discovery" => SessionKind::Discovery,
                _ => {
                    return Err(LoginRefusal::SessionTypeUnknown {
                        value: value.to_owned(),
                    });
                }
            };
        }

        // A TargetName sent again fails the login, which names the first.
        if let Some(name) = keys.lookup("TargetName")
            && self.session_kind != SessionKind::Discovery
            && self.target_name.is_none()
        {
            self.target_name = Some(name.to_owned());
        }

        // A login on a Session other than a Discovery one MUST carry
        // TargetName in its first request, and SessionType is Leading Only
        // (RFC 7143 6.3, 13.21). A non-leading login without a TargetName
        // therefore addresses a Discovery Session.
        if first_complete && request.tsih != 0 && self.target_name.is_none() {
            self.session_kind = SessionKind::Discovery;
        }

        if request.current_stage == LoginStage::LoginOperationalNegotiation {
            self.phase = LoginPhase::LoginOperationalNegotiation;
        }

        Ok(())
    }

    fn needs_snapshot(&self) -> bool {
        match self.session_kind {
            SessionKind::Normal => self.target_name.is_some(),
            SessionKind::Discovery => true,
        }
    }

    fn step_security(
        &mut self,
        request: &LoginRequest,
        keys: &TextKeys,
        snapshot: Option<&LoginConfigSnapshot>,
    ) -> Result<LoginStep, Error> {
        let mut response_keys = TextKeys::new();
        if let Err(refusal) = self.authenticate(keys, &mut response_keys, snapshot)? {
            return Ok(self.refuse(request, refusal));
        }

        if let Err(refusal) = self.apply_operational_keys(keys, &mut response_keys, snapshot) {
            return Ok(self.refuse(request, refusal));
        }
        self.declare_portal_group_tag(&mut response_keys, snapshot);

        if request.transit {
            if request.next_stage == LoginStage::FullFeaturePhase {
                return Ok(LoginStep::Continue(self.build_responses(
                    request,
                    false,
                    LoginStage::SecurityNegotiation,
                    LoginStage::SecurityNegotiation,
                    response_keys,
                )));
            }
            if request.next_stage == LoginStage::LoginOperationalNegotiation && self.auth_done {
                self.phase = LoginPhase::LoginOperationalNegotiation;
                return Ok(LoginStep::Continue(self.build_responses(
                    request,
                    true,
                    LoginStage::SecurityNegotiation,
                    LoginStage::LoginOperationalNegotiation,
                    response_keys,
                )));
            }
        }

        Ok(LoginStep::Continue(self.build_responses(
            request,
            false,
            LoginStage::SecurityNegotiation,
            LoginStage::SecurityNegotiation,
            response_keys,
        )))
    }

    /// Negotiates AuthMethod and runs the CHAP exchange (RFC 7143 12.1.3).
    /// `Ok(Err(refusal))` fails the login with that refusal, and `Err`
    /// closes the Connection without a response (RFC 7143 9.2.1).
    fn authenticate(
        &mut self,
        keys: &TextKeys,
        response: &mut TextKeys,
        snapshot: Option<&LoginConfigSnapshot>,
    ) -> Result<Result<(), LoginRefusal>, Error> {
        let credential = initiator_credential(snapshot);
        let selected_now = match keys.lookup("AuthMethod") {
            Some(offered) => {
                // CHAP when the Initiator has a credential, None otherwise.
                let wanted = if credential.is_some() {
                    AuthMethod::Chap
                } else {
                    AuthMethod::None
                };
                if !split_preference_list(offered).contains(&wanted.wire_name())
                    || self.auth_method.is_some_and(|method| method != wanted)
                {
                    return Ok(Err(LoginRefusal::AuthMethodRefused {
                        wanted: wanted.wire_name(),
                    }));
                }
                response.push("AuthMethod", wanted.wire_name());
                let first = self.auth_method.is_none();
                self.auth_method = Some(wanted);
                match wanted {
                    AuthMethod::None => self.auth_done = true,
                    AuthMethod::Chap if first => self.chap = ChapStep::AwaitAlgorithm,
                    AuthMethod::Chap => {}
                }
                first
            }
            None if self.auth_method.is_none() => {
                // An initiator that does not offer AuthMethod keeps None,
                // which a login with an Initiator credential may not.
                if credential.is_some() {
                    return Ok(Err(LoginRefusal::AuthMethodMissing));
                }
                response.push("AuthMethod", AuthMethod::None.wire_name());
                self.auth_method = Some(AuthMethod::None);
                self.auth_done = true;
                false
            }
            None => false,
        };

        let carries_chap = CHAP_KEYS.iter().any(|key| keys.lookup(key).is_some());
        match self.chap {
            ChapStep::AwaitAlgorithm => match keys.lookup("CHAP_A") {
                Some(offered) => {
                    let Some(algorithm) = ChapAlgorithm::select(offered) else {
                        return Ok(Err(LoginRefusal::ChapAlgorithmUnsupported {
                            offered: offered.to_owned(),
                        }));
                    };
                    response.push("CHAP_A", algorithm.code().to_string());
                    response.push("CHAP_I", self.challenge.identifier.to_string());
                    response.push("CHAP_C", encode_hex(&self.challenge.challenge));
                    self.chap = ChapStep::AwaitResponse(algorithm);
                    Ok(Ok(()))
                }
                // The request that selects CHAP may leave `CHAP_A` to the next.
                None if selected_now && !carries_chap => Ok(Ok(())),
                None => Ok(Err(LoginRefusal::MissingKey { key: "CHAP_A" })),
            },
            ChapStep::AwaitResponse(algorithm) => {
                let Some(credential) = credential else {
                    return Ok(Err(LoginRefusal::ChapWithoutCredential));
                };
                let target = snapshot.and_then(|snap| snap.target_credential.as_ref());
                match self.check_chap_response(keys, response, algorithm, credential, target)? {
                    Ok(()) => {
                        self.chap = ChapStep::Done;
                        self.chap_name = Some(credential.name().to_owned());
                        self.auth_done = true;
                        Ok(Ok(()))
                    }
                    Err(refusal) => Ok(Err(refusal)),
                }
            }
            // CHAP keys outside the exchange do not follow its steps.
            ChapStep::Idle | ChapStep::Done if carries_chap => {
                Ok(Err(LoginRefusal::ChapKeysOutsideExchange))
            }
            ChapStep::Idle | ChapStep::Done => Ok(Ok(())),
        }
    }

    /// Checks the initiator's `CHAP_N` and `CHAP_R` against `credential`,
    /// and answers its `CHAP_I` and `CHAP_C` with `target`, when it asks for
    /// target authentication (RFC 7143 9.2.1, 12.1.3).
    fn check_chap_response(
        &self,
        keys: &TextKeys,
        response: &mut TextKeys,
        algorithm: ChapAlgorithm,
        credential: &ChapCredential,
        target: Option<&ChapCredential>,
    ) -> Result<Result<(), LoginRefusal>, Error> {
        // A missing CHAP_R is Missing Parameter, never Authentication
        // Failure, so a reflection cannot omit it (RFC 7143 9.2).
        let Some(name) = keys.lookup("CHAP_N") else {
            return Ok(Err(LoginRefusal::MissingKey { key: "CHAP_N" }));
        };
        let Some(encoded) = keys.lookup("CHAP_R") else {
            return Ok(Err(LoginRefusal::MissingKey { key: "CHAP_R" }));
        };
        let Some(received) = decode_binary(encoded).filter(|bytes| bytes.len() <= MAX_BINARY_LEN)
        else {
            return Ok(Err(LoginRefusal::ChapValueMalformed { key: "CHAP_R" }));
        };
        let ChapChallenge {
            identifier,
            challenge,
        } = self.challenge;
        let mutual = match (keys.lookup("CHAP_I"), keys.lookup("CHAP_C")) {
            (None, None) => None,
            (Some(identifier), Some(challenge)) => {
                let identifier = parse_numerical(identifier).and_then(|id| u8::try_from(id).ok());
                let challenge = decode_binary(challenge)
                    .filter(|bytes| !bytes.is_empty() && bytes.len() <= MAX_BINARY_LEN);
                let Some(identifier) = identifier else {
                    return Ok(Err(LoginRefusal::ChapValueMalformed { key: "CHAP_I" }));
                };
                let Some(challenge) = challenge else {
                    return Ok(Err(LoginRefusal::ChapValueMalformed { key: "CHAP_C" }));
                };
                Some((identifier, challenge))
            }
            (Some(_), None) => return Ok(Err(LoginRefusal::MissingKey { key: "CHAP_C" })),
            (None, Some(_)) => return Ok(Err(LoginRefusal::MissingKey { key: "CHAP_I" })),
        };
        // An initiator may not send back the Target's own challenge, nor the
        // response the Target secret gives it (RFC 7143 9.2.1).
        if mutual
            .as_ref()
            .is_some_and(|(_, theirs)| theirs.as_slice() == challenge.as_slice())
        {
            return Err(Error::AuthenticationFailed);
        }
        if let Some(target) = target {
            let reflected = algorithm.response(identifier, target.secret().as_bytes(), &challenge);
            if responses_match(&reflected, &received) {
                return Err(Error::AuthenticationFailed);
            }
        }
        let expected = algorithm.response(identifier, credential.secret().as_bytes(), &challenge);
        let response_matches = responses_match(&expected, &received);
        if name != credential.name() {
            return Ok(Err(LoginRefusal::ChapNameUnknown {
                name: name.to_owned(),
            }));
        }
        if !response_matches {
            return Ok(Err(LoginRefusal::ChapResponseWrong));
        }
        if let Some((their_identifier, their_challenge)) = mutual {
            let Some(target) = target else {
                return Ok(Err(LoginRefusal::ChapTargetWithoutCredential));
            };
            let answer = algorithm.response(
                their_identifier,
                target.secret().as_bytes(),
                &their_challenge,
            );
            response.push("CHAP_N", target.name());
            response.push("CHAP_R", encode_hex(&answer));
        }
        Ok(Ok(()))
    }

    fn step_operational(
        &mut self,
        request: &LoginRequest,
        keys: &TextKeys,
        snapshot: Option<&LoginConfigSnapshot>,
    ) -> Result<LoginStep, Error> {
        let mut response_keys = TextKeys::new();
        if let Err(refusal) = self.apply_operational_keys(keys, &mut response_keys, snapshot) {
            return Ok(self.refuse(request, refusal));
        }
        self.declare_portal_group_tag(&mut response_keys, snapshot);

        let ready = self.identity_ready_for_complete();
        if request.transit
            && request.next_stage == LoginStage::FullFeaturePhase
            && ready
            && self.auth_done_or_skipped(request)
        {
            // Offering a key again would negotiate it twice (RFC 7143 6.3).
            if self.offered.time2_wait || self.offered.time2_retain {
                let key = if self.offered.time2_wait {
                    "DefaultTime2Wait"
                } else {
                    "DefaultTime2Retain"
                };
                return Ok(self.refuse(request, LoginRefusal::OfferUnanswered { key }));
            }
            // A Target offer needs another Login Request, so the response
            // holds the T bit at 0 (RFC 7143 6.3).
            if self.offer_missing_keys(&mut response_keys, snapshot) {
                return Ok(LoginStep::Continue(self.build_responses(
                    request,
                    false,
                    LoginStage::LoginOperationalNegotiation,
                    LoginStage::LoginOperationalNegotiation,
                    response_keys,
                )));
            }
            self.declare_max_recv_data_segment_length(&mut response_keys);
            let success = self.success(request)?;
            return Ok(LoginStep::Complete {
                responses: self.build_responses(
                    request,
                    true,
                    LoginStage::LoginOperationalNegotiation,
                    LoginStage::FullFeaturePhase,
                    response_keys,
                ),
                success,
            });
        }

        if request.transit
            && request.next_stage == LoginStage::FullFeaturePhase
            && !ready
            && self.session_kind == SessionKind::Normal
            && self.target_name.is_none()
        {
            return Ok(self.refuse(request, LoginRefusal::MissingKey { key: "TargetName" }));
        }

        Ok(LoginStep::Continue(self.build_responses(
            request,
            false,
            LoginStage::LoginOperationalNegotiation,
            LoginStage::LoginOperationalNegotiation,
            response_keys,
        )))
    }

    /// Adds a Target offer of each key a leading login has left out, and
    /// returns whether it made one (RFC 7143 6.2, ADR-0126). riscsi frees a
    /// Session with its last Connection, so it cannot keep the
    /// DefaultTime2Retain default of 20, and a Target whose `immediate_data`
    /// is false cannot keep the ImmediateData default of Yes.
    fn offer_missing_keys(
        &mut self,
        response: &mut TextKeys,
        snapshot: Option<&LoginConfigSnapshot>,
    ) -> bool {
        if self.tsih() != 0 {
            return false;
        }
        let offer = OfferKeys {
            time2_wait: !self.seen.time2_wait,
            time2_retain: !self.seen.time2_retain,
            immediate_data: !self.seen.immediate_data
                && self.session_kind == SessionKind::Normal
                && snapshot.is_some_and(|snap| !snap.immediate_data),
        };
        if offer.time2_wait {
            self.parameters.default_time2_wait = DEFAULT_TIME2_WAIT;
            response.push("DefaultTime2Wait", DEFAULT_TIME2_WAIT.to_string());
        }
        if offer.time2_retain {
            self.parameters.default_time2_retain = DEFAULT_TIME2_RETAIN;
            response.push("DefaultTime2Retain", DEFAULT_TIME2_RETAIN.to_string());
        }
        // The result function is And, so No settles the key and its answer
        // is optional (RFC 7143 6.2.2).
        if offer.immediate_data {
            self.parameters.immediate_data = LoginBool::No;
            response.push("ImmediateData", LoginBool::No.as_str());
        }
        self.seen = OfferKeys {
            time2_wait: true,
            time2_retain: true,
            immediate_data: true,
        };
        self.offered = offer;
        offer.any()
    }

    /// Adds TargetPortalGroupTag, the snapshot's, to `response` unless an
    /// earlier response of this Login Phase carried it, since a Target
    /// declares it once (RFC 7143 6.3, 13.9).
    fn declare_portal_group_tag(
        &mut self,
        response: &mut TextKeys,
        snapshot: Option<&LoginConfigSnapshot>,
    ) {
        if !self.portal_group_tag_declared {
            self.portal_group_tag_declared = true;
            let tag = snapshot.map_or(DEFAULT_TARGET_PORTAL_GROUP_TAG, |snapshot| {
                snapshot.portal_group_tag
            });
            response.push("TargetPortalGroupTag", tag.to_string());
        }
    }

    /// Adds the MaxRecvDataSegmentLength the Target receives to the final
    /// response of a login whose initiator declared none, unless it is the
    /// default of 8192 that the initiator assumes (RFC 7143 13.12, ADR-0042).
    /// No request follows the final response, so the Target cannot come to
    /// declare the key twice (6.3).
    fn declare_max_recv_data_segment_length(&self, response: &mut TextKeys) {
        let own = self.parameters.max_recv_data_segment_length;
        if !self.declared.contains("MaxRecvDataSegmentLength")
            && own != LOGIN_MAX_RECV_DATA_SEGMENT_LENGTH
        {
            response.push("MaxRecvDataSegmentLength", own.to_string());
        }
    }

    /// Whether `key` answers a Target offer that is still waiting for it.
    fn answers_offer(&self, key: &str) -> bool {
        match key {
            "DefaultTime2Wait" => self.offered.time2_wait,
            "DefaultTime2Retain" => self.offered.time2_retain,
            "ImmediateData" => self.offered.immediate_data,
            _ => false,
        }
    }

    /// Takes the initiator's answer to a Target offer. An answer that is not
    /// admissible, or leaves a value riscsi cannot keep, fails the login
    /// (RFC 7143 6.2.2, 7.12).
    fn take_offer_answer(&mut self, key: &str, value: &str) -> Result<(), LoginRefusal> {
        match key {
            // The result function is Maximum. Reject keeps the default of 2,
            // the value riscsi offered.
            "DefaultTime2Wait" => {
                self.offered.time2_wait = false;
                if value != REJECT {
                    self.parameters.default_time2_wait = parse_time2(value)
                        .filter(|seconds| *seconds >= DEFAULT_TIME2_WAIT)
                        .ok_or_else(|| not_admissible(key, value))?;
                }
            }
            // The result function is Minimum, so 0 is the only admissible
            // answer. Reject would keep the default of 20.
            "DefaultTime2Retain" => {
                self.offered.time2_retain = false;
                if parse_time2(value) != Some(DEFAULT_TIME2_RETAIN) {
                    return Err(not_admissible(key, value));
                }
            }
            // The result function is And, so No is the only admissible
            // answer.
            "ImmediateData" => {
                self.offered.immediate_data = false;
                if LoginBool::parse(value) != Some(LoginBool::No) {
                    return Err(not_admissible(key, value));
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn auth_done_or_skipped(&self, request: &LoginRequest) -> bool {
        self.auth_done || request.current_stage == LoginStage::LoginOperationalNegotiation
    }

    fn identity_ready_for_complete(&self) -> bool {
        self.initiator_name.is_some()
            && match self.session_kind {
                SessionKind::Normal => self.target_name.is_some(),
                SessionKind::Discovery => true,
            }
    }

    /// Answers `pair` with the value `cause` gives, and records it.
    fn answer(&mut self, response: &mut TextKeys, pair: &TextKey, cause: KeyAnswerCause) {
        response.push(pair.key.as_str(), cause.wire_value());
        self.answered.push(KeyAnswer {
            key: pair.key.clone(),
            value: pair.value.clone(),
            cause,
        });
    }

    fn apply_operational_keys(
        &mut self,
        keys: &TextKeys,
        response: &mut TextKeys,
        snapshot: Option<&LoginConfigSnapshot>,
    ) -> Result<(), LoginRefusal> {
        let leading = self.tsih() == 0;
        let burst_limit = snapshot.map_or(MAX_BURST_LENGTH, |snap| snap.max_burst_length);
        for pair in keys.pairs() {
            if !leading && is_leading_only(&pair.key) {
                return Err(LoginRefusal::LeadingOnlyKey {
                    key: pair.key.clone(),
                });
            }
            // An answer takes no answer of its own.
            if self.answers_offer(&pair.key) {
                self.take_offer_answer(&pair.key, &pair.value)?;
                continue;
            }
            self.seen.see(&pair.key);
            match pair.key.as_str() {
                // InitiatorAlias is Declarative and takes no answer (RFC 7143
                // 13.7).
                "InitiatorName" | "TargetName" | "SessionType" | "AuthMethod"
                | "InitiatorAlias" => {}
                // Security keys come only in the Security stage, which
                // answers them (`check_stages`).
                key if CHAP_KEYS.contains(&key) => {}
                // Defined by RFC 7143, so never NotUnderstood (6.2), but sent
                // outside an exchange riscsi never starts.
                key if UNSELECTED_METHOD_KEYS.contains(&key) => {
                    return Err(LoginRefusal::UnselectedMethodKey {
                        key: pair.key.clone(),
                    });
                }
                // Obsolete, and never NotUnderstood (RFC 7143 13.25).
                "IFMarker" | "OFMarker" | "IFMarkInt" | "OFMarkInt" => {
                    self.answer(response, pair, KeyAnswerCause::Obsolete);
                }
                "MaxOutstandingR2T" => match parse_count(&pair.value) {
                    Some(_) => {
                        response.push("MaxOutstandingR2T", MAX_OUTSTANDING_R2T.to_string());
                    }
                    None => self.answer(response, pair, KeyAnswerCause::NotAdmissible),
                },
                "HeaderDigest" => match select_digest(&pair.value) {
                    Some(selected) => {
                        self.parameters.header_digest = selected;
                        response.push("HeaderDigest", selected.wire_name());
                    }
                    None => self.answer(response, pair, KeyAnswerCause::NotAdmissible),
                },
                "DataDigest" => match select_digest(&pair.value) {
                    Some(selected) => {
                        self.parameters.data_digest = selected;
                        response.push("DataDigest", selected.wire_name());
                    }
                    None => self.answer(response, pair, KeyAnswerCause::NotAdmissible),
                },
                // The result function is Minimum, and riscsi's value is 0, so
                // any admissible offer is answered with 0. A Reject keeps the
                // default of 0 (RFC 7143 13.20).
                "ErrorRecoveryLevel" => match parse_error_recovery_level(&pair.value) {
                    Some(_) => {
                        self.parameters.error_recovery_level = ERROR_RECOVERY_LEVEL;
                        response.push("ErrorRecoveryLevel", ERROR_RECOVERY_LEVEL.to_string());
                    }
                    None => self.answer(response, pair, KeyAnswerCause::NotAdmissible),
                },
                "MaxConnections" => match parse_count(&pair.value) {
                    Some(offered) => {
                        let limit = snapshot.map_or(MAX_CONNECTIONS, |snap| snap.max_connections);
                        let selected = offered.min(limit.max(1));
                        self.parameters.max_connections = selected;
                        response.push("MaxConnections", selected.to_string());
                    }
                    None => self.answer(response, pair, KeyAnswerCause::NotAdmissible),
                },
                "DefaultTime2Wait" => match parse_time2(&pair.value) {
                    Some(offered) => {
                        let selected = offered.max(DEFAULT_TIME2_WAIT);
                        self.parameters.default_time2_wait = selected;
                        response.push("DefaultTime2Wait", selected.to_string());
                    }
                    None => self.answer(response, pair, KeyAnswerCause::NotAdmissible),
                },
                // The result function is Minimum, and riscsi's value is 0, so
                // any admissible offer is answered with 0. A Reject would
                // leave the default of 20, which riscsi cannot keep, so an
                // inadmissible offer fails the login (RFC 7143 6.2.2, 7.12).
                "DefaultTime2Retain" => match parse_time2(&pair.value) {
                    Some(_) => {
                        self.parameters.default_time2_retain = DEFAULT_TIME2_RETAIN;
                        response.push("DefaultTime2Retain", DEFAULT_TIME2_RETAIN.to_string());
                    }
                    None => return Err(not_admissible(&pair.key, &pair.value)),
                },
                "InitialR2T" => {
                    self.parameters.initial_r2t = LoginBool::from_bool(INITIAL_R2T);
                    response.push("InitialR2T", self.parameters.initial_r2t.as_str());
                }
                // The result function is And (RFC 7143 13.11), with the
                // Target's `immediate_data` as riscsi's value (ADR-0103). A
                // Reject leaves the default of Yes, which a Normal login to a
                // Target whose `immediate_data` is false cannot keep, so an
                // inadmissible offer fails that login (6.2.2, 7.12).
                "ImmediateData" => {
                    let allowed = snapshot.is_none_or(|snap| snap.immediate_data);
                    match LoginBool::parse(&pair.value) {
                        Some(offered) => {
                            let selected =
                                LoginBool::from_bool(offered == LoginBool::Yes && allowed);
                            self.parameters.immediate_data = selected;
                            response.push("ImmediateData", selected.as_str());
                        }
                        None if !allowed && self.session_kind == SessionKind::Normal => {
                            return Err(not_admissible(&pair.key, &pair.value));
                        }
                        None => self.answer(response, pair, KeyAnswerCause::NotAdmissible),
                    }
                }
                // FirstBurstLength MUST NOT exceed MaxBurstLength (RFC 7143
                // 13.14), which may come later in the same request.
                "FirstBurstLength" => match parse_burst_length(&pair.value) {
                    Some(offered) => {
                        let max_burst = agreed_max_burst_length(keys, burst_limit)
                            .unwrap_or(self.parameters.max_burst_length);
                        let selected = offered.min(max_burst);
                        self.parameters.first_burst_length = selected;
                        response.push("FirstBurstLength", selected.to_string());
                    }
                    None => self.answer(response, pair, KeyAnswerCause::NotAdmissible),
                },
                "MaxBurstLength" => match agreed_max_burst_length(keys, burst_limit) {
                    Some(selected) => {
                        self.parameters.max_burst_length = selected;
                        response.push("MaxBurstLength", selected.to_string());
                    }
                    None => self.answer(response, pair, KeyAnswerCause::NotAdmissible),
                },
                // A declaration the Target does not accept fails the
                // negotiation, which ends the Login (RFC 7143 7.12, 13.12).
                "MaxRecvDataSegmentLength" => {
                    let Some(value) = parse_max_recv_data_segment_length(&pair.value) else {
                        return Err(not_admissible(&pair.key, &pair.value));
                    };
                    self.parameters.initiator_max_recv_data_segment_length = value;
                    let advertised = snapshot
                        .map(|snap| snap.advertised_mrdsl)
                        .unwrap_or(LOGIN_MAX_RECV_DATA_SEGMENT_LENGTH);
                    self.parameters.max_recv_data_segment_length = value.min(advertised);
                    response.push(
                        "MaxRecvDataSegmentLength",
                        self.parameters.max_recv_data_segment_length.to_string(),
                    );
                }
                "DataPDUInOrder" => {
                    self.parameters.data_pdu_in_order = LoginBool::from_bool(DATA_PDU_IN_ORDER);
                    response.push("DataPDUInOrder", self.parameters.data_pdu_in_order.as_str());
                }
                "DataSequenceInOrder" => {
                    self.parameters.data_sequence_in_order =
                        LoginBool::from_bool(DATA_SEQUENCE_IN_ORDER);
                    response.push(
                        "DataSequenceInOrder",
                        self.parameters.data_sequence_in_order.as_str(),
                    );
                }
                // The first value riscsi supports in the list (6.2.1).
                // FastAbort would need the semantics of 4.2.3.4.
                "TaskReporting" => match split_preference_list(&pair.value)
                    .into_iter()
                    .find(|value| TASK_REPORTING.contains(value))
                {
                    Some(value) => response.push("TaskReporting", value),
                    None => self.answer(response, pair, KeyAnswerCause::NotAdmissible),
                },
                // The result function is Minimum (RFC 7144 7.1.1).
                "iSCSIProtocolLevel" => match parse_protocol_level(&pair.value) {
                    Some(offered) => {
                        let selected = offered.min(ISCSI_PROTOCOL_LEVEL);
                        self.parameters.iscsi_protocol_level = selected;
                        response.push("iSCSIProtocolLevel", selected.to_string());
                    }
                    None => self.answer(response, pair, KeyAnswerCause::NotAdmissible),
                },
                // Declarative, so it takes no answer, and its value is
                // dropped (RFC 7143 13.26).
                "X#NodeArchitecture" => {
                    if pair.value.len() > MAX_NODE_ARCHITECTURE_LENGTH {
                        return Err(not_admissible(&pair.key, &pair.value));
                    }
                }
                _ => self.answer(response, pair, KeyAnswerCause::NotUnderstood),
            }
        }
        // A MaxBurstLength agreed in a later request than FirstBurstLength
        // lowers it too, and Immediate data past the lower value is refused
        // (ADR-0103).
        self.parameters.first_burst_length = self
            .parameters
            .first_burst_length
            .min(self.parameters.max_burst_length);
        Ok(())
    }

    fn success(&self, request: &LoginRequest) -> Result<LoginSuccess, Error> {
        let initiator_name = self
            .initiator_name
            .clone()
            .ok_or(Error::LoginFailed("missing InitiatorName"))?;
        let isid = self.isid.ok_or(Error::LoginFailed("missing ISID"))?;
        let cid = self.cid.unwrap_or(request.cid);
        let target_name = match self.session_kind {
            SessionKind::Normal => Some(
                self.target_name
                    .clone()
                    .ok_or(Error::LoginFailed("missing TargetName"))?,
            ),
            SessionKind::Discovery => None,
        };
        Ok(LoginSuccess {
            kind: self.session_kind,
            initiator_name,
            isid,
            target_name,
            cid,
            cmd_sn: request.cmd_sn,
            leading: self.tsih() == 0,
            parameters: self.parameters.clone(),
            chap_name: self.chap_name.clone(),
        })
    }

    fn send_mrdsl(&self) -> usize {
        usize::try_from(
            self.parameters
                .initiator_max_recv_data_segment_length
                .max(1),
        )
        .unwrap_or(1)
    }

    fn build_responses(
        &self,
        request: &LoginRequest,
        transit: bool,
        current: LoginStage,
        next: LoginStage,
        text: TextKeys,
    ) -> Vec<LoginResponse> {
        let payload = text.serialize();
        let mut split = LoginPayloadSplit::begin(payload);
        let mrdsl = self.send_mrdsl();
        let mut out = Vec::new();
        while let Some(chunk) = split.take_chunk(mrdsl) {
            let last = !chunk.continue_login;
            out.push(LoginResponse {
                transit: transit && last,
                continue_login: chunk.continue_login,
                current_stage: current,
                next_stage: if transit && last { next } else { current },
                version_max: ISCSI_VERSION,
                version_active: ISCSI_VERSION,
                isid: request.isid,
                tsih: request.tsih,
                itt: request.itt,
                stat_sn: 0,
                exp_cmd_sn: 0,
                max_cmd_sn: 0,
                status_class: STATUS_CLASS_SUCCESS,
                status_detail: 0,
                data_segment: chunk.data,
            });
        }
        out
    }

    fn ack_response(&self, request: &LoginRequest) -> LoginResponse {
        LoginResponse {
            transit: false,
            continue_login: false,
            current_stage: request.current_stage,
            next_stage: request.current_stage,
            version_max: ISCSI_VERSION,
            version_active: ISCSI_VERSION,
            isid: request.isid,
            tsih: request.tsih,
            itt: request.itt,
            stat_sn: 0,
            exp_cmd_sn: 0,
            max_cmd_sn: 0,
            status_class: STATUS_CLASS_SUCCESS,
            status_detail: 0,
            data_segment: Vec::new(),
        }
    }

    /// Refuses the login with `refusal` and the status detail it gives.
    fn refuse(&self, request: &LoginRequest, refusal: LoginRefusal) -> LoginStep {
        let response = LoginResponse {
            transit: false,
            continue_login: false,
            current_stage: request.current_stage,
            next_stage: request.current_stage,
            version_max: ISCSI_VERSION,
            version_active: ISCSI_VERSION,
            isid: request.isid,
            tsih: request.tsih,
            itt: request.itt,
            stat_sn: 0,
            exp_cmd_sn: 0,
            max_cmd_sn: 0,
            status_class: STATUS_CLASS_INITIATOR_ERROR,
            status_detail: refusal.status_detail(),
            data_segment: Vec::new(),
        };
        LoginStep::Fail { response, refusal }
    }
}

/// The Initiator credential of a login, from its snapshot.
fn initiator_credential(snapshot: Option<&LoginConfigSnapshot>) -> Option<&ChapCredential> {
    snapshot.and_then(|snap| snap.initiator_credential.as_ref())
}

/// The first offered digest riscsi supports, in the initiator's order.
fn select_digest(offered: &str) -> Option<Digest> {
    split_preference_list(offered).into_iter().find_map(|item| {
        SUPPORTED_DIGESTS
            .iter()
            .copied()
            .find(|digest| digest.wire_name() == item)
    })
}

/// Parses an `iSCSIProtocolLevel` offer, or `None` outside 0 to 31.
fn parse_protocol_level(offered: &str) -> Option<u8> {
    parse_numerical_in(offered, &(0..=MAX_ISCSI_PROTOCOL_LEVEL))
}

/// Parses a `MaxConnections` or `MaxOutstandingR2T` offer, or `None` outside
/// 1 to 65535.
fn parse_count(offered: &str) -> Option<u16> {
    parse_numerical_in(offered, &CONNECTION_AND_R2T_COUNT_RANGE)
}

/// Parses an `ErrorRecoveryLevel` offer, or `None` outside 0 to 2.
fn parse_error_recovery_level(offered: &str) -> Option<u8> {
    parse_numerical_in(offered, &ERROR_RECOVERY_LEVEL_RANGE)
}

/// A key login declares, negotiates or refuses, so any key but those it
/// answers NotUnderstood. The initiator sends each once per Login Phase
/// (RFC 7143 6.3).
fn is_login_key(key: &str) -> bool {
    CHAP_KEYS.contains(&key)
        || UNSELECTED_METHOD_KEYS.contains(&key)
        || is_operational_key(key)
        || matches!(
            key,
            "InitiatorName"
                | "TargetName"
                | "SessionType"
                | "AuthMethod"
                | "InitiatorAlias"
                | "TargetPortalGroupTag"
        )
}

/// The refusal of `value` for `key`, where a Reject would leave a default
/// riscsi cannot keep.
fn not_admissible(key: &str, value: &str) -> LoginRefusal {
    LoginRefusal::ValueNotAdmissible {
        key: key.to_owned(),
        value: value.to_owned(),
    }
}

/// Fails the login with an initiator error on a key the request's stage does
/// not allow, or one an initiator may not send (RFC 7143 6.3, 12, 13). A key
/// neither RFC 7143 nor RFC 7144 defines keeps its NotUnderstood answer,
/// since riscsi cannot tell which stage it belongs to.
fn check_stages(keys: &TextKeys, stage: LoginStage) -> Result<(), LoginRefusal> {
    let security = stage == LoginStage::SecurityNegotiation;
    for pair in keys.pairs() {
        match pair.key.as_str() {
            // Any-Stage keys an initiator sends (13.4, 13.5, 13.7, 13.21).
            "InitiatorName" | "TargetName" | "InitiatorAlias" | "SessionType" => {}
            // Only a target sends these (13.6, 13.8, 13.9), and SendTargets
            // is used in Full Feature Phase only (13.3).
            "TargetAlias" | "TargetAddress" | "TargetPortalGroupTag" | "SendTargets" => {
                return Err(LoginRefusal::KeyNotForInitiatorLogin {
                    key: pair.key.clone(),
                });
            }
            key if (is_security_key(key) && !security) || (is_operational_key(key) && security) => {
                return Err(LoginRefusal::KeyOutsideStage {
                    key: pair.key.clone(),
                    stage,
                });
            }
            _ => {}
        }
    }
    Ok(())
}

/// A key of the Security stage alone: AuthMethod and the keys of the
/// methods RFC 7143 12.1 defines.
fn is_security_key(key: &str) -> bool {
    CHAP_KEYS.contains(&key) || UNSELECTED_METHOD_KEYS.contains(&key) || key == "AuthMethod"
}

/// A key of the Operational stage alone: a key RFC 7143 section 13 or RFC
/// 7144 defines that is not Any-Stage, not Full Feature Phase Only, and not
/// one only a target sends.
fn is_operational_key(key: &str) -> bool {
    matches!(
        key,
        "IFMarker"
            | "OFMarker"
            | "IFMarkInt"
            | "OFMarkInt"
            | "MaxOutstandingR2T"
            | "HeaderDigest"
            | "DataDigest"
            | "ErrorRecoveryLevel"
            | "MaxConnections"
            | "DefaultTime2Wait"
            | "DefaultTime2Retain"
            | "InitialR2T"
            | "ImmediateData"
            | "FirstBurstLength"
            | "MaxBurstLength"
            | "MaxRecvDataSegmentLength"
            | "DataPDUInOrder"
            | "DataSequenceInOrder"
            | "TaskReporting"
            | "iSCSIProtocolLevel"
            | "X#NodeArchitecture"
    )
}

/// A key RFC 7143 section 13 marks Leading Only ("Use: LO"), or RFC 7144
/// `iSCSIProtocolLevel`. Such a key MUST only be sent on the Leading
/// Connection, so a non-leading login that carries one fails (ADR-0090).
fn is_leading_only(key: &str) -> bool {
    matches!(
        key,
        "MaxConnections"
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
            | "X#NodeArchitecture"
            | "iSCSIProtocolLevel"
    )
}

/// Parses a `FirstBurstLength` or `MaxBurstLength` offer, or `None` outside
/// 512 to 2^24 - 1.
fn parse_burst_length(offered: &str) -> Option<u32> {
    parse_numerical_in(offered, &BURST_LENGTH_RANGE)
}

/// The MaxBurstLength this request agrees on: the smaller of its offer and
/// `limit`, or `None` when it carries no admissible offer.
fn agreed_max_burst_length(keys: &TextKeys, limit: u32) -> Option<u32> {
    let offered = parse_burst_length(keys.lookup("MaxBurstLength")?)?;
    Some(offered.min(limit))
}

/// Parses a `DefaultTime2Wait` or `DefaultTime2Retain` offer, or `None` outside 0 to 3600.
fn parse_time2(offered: &str) -> Option<u16> {
    parse_numerical_in(offered, &(0..=MAX_TIME2_SECONDS))
}

#[cfg(test)]
mod tests;
