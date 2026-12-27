//! Network Portal accept helpers and Login task (ADR-0001 / ADR-0044).

use std::fmt;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::os::fd::AsFd;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use riscsi_iscsi::{
    DEFAULT_TARGET_PORTAL_GROUP_TAG, Echoed, Error, KeyAnswerCause,
    LOGIN_MAX_RECV_DATA_SEGMENT_LENGTH, LoginConfigSnapshot, LoginParameters, LoginRefusal,
    LoginResponse, LoginStateMachine, LoginStep, LoginSuccess, Pdu, STATUS_CLASS_INITIATOR_ERROR,
    STATUS_DETAIL_AUTH_FAILED, STATUS_DETAIL_SESSION_DOES_NOT_EXIST, STATUS_DETAIL_TGT_NOT_FOUND,
    STATUS_DETAIL_TOO_MANY_CONNECTIONS, SessionKind,
};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::timeout;

use crate::discovery::{
    DiscoveryKey, DiscoverySessions, Opened, RejoinRefusal, Rejoined, SessionLink,
};
use crate::pdu_io::{read_pdu_max, write_pdu};
use crate::runtime::{ControlState, PortalKey, RunningPortal, RunningPortalMap};
use crate::target::{CommandWindow, NopConfig, Target};

pub mod interface;
pub mod settings;
pub mod tcp;

pub use interface::InterfaceName;

/// Default Login timeout in seconds (ADR-0044).
pub const DEFAULT_LOGIN_TIMEOUT_SECS: u64 = 10;

/// Where a login came from: the initiator's address and the Network Portal
/// that accepted its Connection. Each warning about a login names it
/// (ADR-0143).
#[derive(Clone, Copy, Debug)]
pub struct LoginOrigin {
    pub peer: SocketAddr,
    pub portal: PortalKey,
}

impl fmt::Display for LoginOrigin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "from {} on portal {}", self.peer, self.portal)
    }
}

/// What a login asked for, as its warnings name it (ADR-0143).
#[derive(Clone, Copy, Debug)]
pub enum LoginAim<'a> {
    /// The TargetName of a Normal login, as the initiator sent it.
    Target(&'a str),
    /// A Discovery login.
    Discovery,
    /// A login that has named neither yet.
    Unnamed,
}

impl<'a> LoginAim<'a> {
    /// What `sm` has seen the login ask for.
    fn of(sm: &'a LoginStateMachine) -> Self {
        Self::from_seen(sm.target_name(), sm.session_kind())
    }

    fn from_seen(target: Option<&'a str>, kind: SessionKind) -> Self {
        match (target, kind) {
            (Some(name), _) => Self::Target(name),
            (None, SessionKind::Discovery) => Self::Discovery,
            (None, SessionKind::Normal) => Self::Unnamed,
        }
    }
}

impl fmt::Display for LoginAim<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Target(name) => write!(formatter, "{}", Echoed(name)),
            Self::Discovery => formatter.write_str("discovery"),
            Self::Unnamed => formatter.write_str("(none)"),
        }
    }
}

/// How far a login got, kept outside the Login Phase so that its timeout can
/// say so.
#[derive(Debug, Default)]
struct LoginProgress {
    /// A whole Login Request arrived. A connection that sends none, such as
    /// a TCP health check, is not worth a warning (ADR-0143).
    requested: bool,
    target: Option<String>,
    kind: Option<SessionKind>,
    initiator: Option<String>,
}

impl LoginProgress {
    /// Note what the login has declared once `sm` took one more request.
    fn note(&mut self, sm: &LoginStateMachine) {
        self.requested = true;
        if self.target.is_none() {
            self.target = sm.target_name().map(str::to_owned);
        }
        self.kind = Some(sm.session_kind());
        if self.initiator.is_none() {
            self.initiator = sm.initiator_name().map(str::to_owned);
        }
    }

    fn warn(&self, outcome: fmt::Arguments<'_>, origin: LoginOrigin) {
        let kind = self.kind.unwrap_or(SessionKind::Normal);
        warn_login(
            LoginAim::from_seen(self.target.as_deref(), kind),
            self.initiator.as_deref(),
            outcome,
            origin,
        );
    }
}

/// Warn about a login that `outcome` ended, naming what it asked for and
/// its InitiatorName, both escaped and capped as the initiator sent them
/// (ADR-0143).
pub fn warn_login(
    aim: LoginAim<'_>,
    initiator: Option<&str>,
    outcome: fmt::Arguments<'_>,
    origin: LoginOrigin,
) {
    log_login(log::Level::Warn, aim, initiator, outcome, origin);
}

/// As [`warn_login`], at `level`.
fn log_login(
    level: log::Level,
    aim: LoginAim<'_>,
    initiator: Option<&str>,
    outcome: fmt::Arguments<'_>,
    origin: LoginOrigin,
) {
    log::log!(
        level,
        "login to {aim} {outcome}, initiator {} {origin}",
        Echoed(initiator.unwrap_or("(none)"))
    );
}

/// As [`warn_login`], with what `sm` has seen of the login.
fn warn_sm(sm: &LoginStateMachine, outcome: fmt::Arguments<'_>, origin: LoginOrigin) {
    warn_login(LoginAim::of(sm), sm.initiator_name(), outcome, origin);
}

/// Outcome of a Login task for the Main multiplex (ADR-0044).
#[derive(Debug)]
pub enum LoginCompletion {
    /// Login failed or the socket is already closed.
    Failed,
    /// Successful Discovery login, leading or not. Main spawns a Discovery
    /// Session task for the Connection.
    Discovery {
        stream: TcpStream,
        initiator_name: String,
        isid: [u8; 6],
        tsih: u16,
        cid: u16,
        stat_sn: u32,
        parameters: LoginParameters,
        /// The Session's entry in the table of Discovery Sessions, which
        /// holds its ExpCmdSN.
        link: SessionLink,
        origin: LoginOrigin,
    },
    /// Successful non-leading login on a live Session. Main hands the
    /// Connection and its final Login Responses, not yet sent, to the Target,
    /// which settles the login and sends them (ADR-0090).
    Join {
        stream: TcpStream,
        target_name: String,
        initiator_name: String,
        isid: [u8; 6],
        /// The tag of the Portal Group the login came through.
        tpgt: u16,
        tsih: u16,
        cid: u16,
        stat_sn: u32,
        parameters: LoginParameters,
        responses: Vec<LoginResponse>,
        /// The CHAP name the login authenticated (ADR-0130).
        chap_name: Option<String>,
        /// Where the login came from, for the warning when the Target
        /// refuses the join.
        origin: LoginOrigin,
        /// The NOP-In settings of the portal that accepted the Connection
        /// (ADR-0148).
        nop: NopConfig,
    },
    /// Successful leading login of a Normal Session. Main hands the
    /// Connection and its final Login Responses, not yet sent, to the Target,
    /// which opens the Session and sends them (ADR-0040).
    Normal {
        stream: TcpStream,
        target_name: String,
        initiator_name: String,
        isid: [u8; 6],
        /// The tag of the Portal Group the login came through.
        tpgt: u16,
        tsih: u16,
        cid: u16,
        stat_sn: u32,
        exp_cmd_sn: u32,
        parameters: LoginParameters,
        responses: Vec<LoginResponse>,
        /// The CHAP name the login authenticated (ADR-0130).
        chap_name: Option<String>,
        /// The NOP-In settings of the portal that accepted the Connection
        /// (ADR-0148).
        nop: NopConfig,
    },
}

fn lock_running(
    portals: &RunningPortalMap,
) -> std::sync::MutexGuard<'_, std::collections::HashMap<PortalKey, RunningPortal>> {
    portals
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// True when the shared Running-portal map has no listeners.
pub fn running_portals_empty(portals: &RunningPortalMap) -> bool {
    lock_running(portals).is_empty()
}

/// Poll every running-portal listener until one accept completes.
///
/// An accepted connection gets `TCP_NODELAY` and the portal's TCP settings
/// (ADR-0147). If either fails, only that connection is closed; the
/// listener keeps accepting. It comes back with the portal's NOP-In
/// settings as they are now, which it keeps for its life (ADR-0148).
pub async fn accept_any_portal(
    portals: &RunningPortalMap,
) -> (
    PortalKey,
    std::io::Result<(TcpStream, SocketAddr, NopConfig)>,
) {
    poll_fn(|cx| {
        let Ok(mut guard) = portals.try_lock() else {
            // Control turn holds the map briefly; yield and retry.
            cx.waker().wake_by_ref();
            return Poll::Pending;
        };
        for (key, running) in guard.iter_mut() {
            match running.listener.poll_accept(cx) {
                Poll::Ready(Ok((stream, peer))) => {
                    if let Err(error) = stream.set_nodelay(true) {
                        log::warn!("portal {key} TCP_NODELAY for {peer}: {error}");
                        cx.waker().wake_by_ref();
                        continue;
                    }
                    if let Err(error) = running.settings.tcp.apply(stream.as_fd()) {
                        log::warn!("portal {key} TCP settings for {peer}: {error}");
                        cx.waker().wake_by_ref();
                        continue;
                    }
                    return Poll::Ready((*key, Ok((stream, peer, running.settings.nop))));
                }
                Poll::Ready(Err(error)) => return Poll::Ready((*key, Err(error))),
                Poll::Pending => {}
            }
        }
        Poll::Pending
    })
    .await
}

/// Login task: runs Login Phase and returns a Login completion. `nop` is
/// what the portal that accepted the connection had at accept (ADR-0148).
pub async fn login_task(
    stream: TcpStream,
    portal_key: PortalKey,
    nop: NopConfig,
    peer: SocketAddr,
    runtime: Arc<Mutex<ControlState>>,
) -> LoginCompletion {
    let (limit, discovery_sessions) = {
        let guard = runtime.lock().await;
        (
            Duration::from_secs(guard.login_timeout),
            guard.discovery_sessions(),
        )
    };
    let origin = LoginOrigin {
        peer,
        portal: portal_key,
    };
    let mut progress = LoginProgress::default();
    let login = login_phase(
        stream,
        origin,
        nop,
        runtime,
        discovery_sessions,
        &mut progress,
    );
    let completion = timeout(limit, login).await;
    completion.unwrap_or_else(|_| {
        if progress.requested {
            progress.warn(
                format_args!("timed out after {} s", limit.as_secs()),
                origin,
            );
        }
        LoginCompletion::Failed
    })
}

async fn login_phase(
    mut stream: TcpStream,
    origin: LoginOrigin,
    nop: NopConfig,
    runtime: Arc<Mutex<ControlState>>,
    discovery_sessions: DiscoverySessions,
    progress: &mut LoginProgress,
) -> LoginCompletion {
    let LoginOrigin {
        peer,
        portal: portal_key,
    } = origin;
    let local = match stream.local_addr() {
        Ok(local) => local,
        Err(error) => {
            log::debug!("login: no local address: {error}");
            return LoginCompletion::Failed;
        }
    };
    let discovery = DiscoveryPlace {
        sessions: discovery_sessions,
        local,
    };
    log::info!("login: portal {portal_key} peer {peer}");
    let challenge = match crate::random::chap_challenge() {
        Ok(challenge) => challenge,
        Err(error) => {
            log::warn!("login: no random CHAP challenge: {error}");
            return LoginCompletion::Failed;
        }
    };
    let mut sm = LoginStateMachine::new(challenge);
    let mut snapshot = None;
    // The joined Session's window, for the responses of a non-leading login.
    let mut session_window = None;
    let mut stat_sn = 0_u32;
    let mut recv_mrdsl = usize::try_from(LOGIN_MAX_RECV_DATA_SEGMENT_LENGTH).unwrap_or(8192);

    loop {
        let pdu = match read_pdu_max(&mut stream, recv_mrdsl).await {
            Ok(Some(pdu)) => pdu,
            Ok(None) => {
                if progress.requested {
                    progress.warn(format_args!("closed by the initiator"), origin);
                }
                return LoginCompletion::Failed;
            }
            Err(error) => {
                if progress.requested {
                    progress.warn(format_args!("closed: {error}"), origin);
                } else {
                    log::debug!("login read: {error}");
                }
                return LoginCompletion::Failed;
            }
        };

        let cmd_sn = match &pdu {
            Pdu::LoginRequest(request) => request.cmd_sn,
            _ => 0,
        };

        let step = match sm.step(&pdu, snapshot.as_ref()) {
            Ok(LoginStep::NeedConfig) => {
                let (taken, window) = take_snapshot(&runtime, &sm, &discovery, origin).await;
                snapshot = Some(taken);
                session_window = window;
                if let Some(snap) = &snapshot {
                    recv_mrdsl = usize::try_from(snap.advertised_mrdsl.max(1)).unwrap_or(1);
                }
                match sm.step(&pdu, snapshot.as_ref()) {
                    Ok(step) => step,
                    Err(error) => {
                        log_login_error(&sm, &error, origin);
                        return LoginCompletion::Failed;
                    }
                }
            }
            Ok(step) => step,
            Err(error) => {
                log_login_error(&sm, &error, origin);
                return LoginCompletion::Failed;
            }
        };
        progress.note(&sm);
        log_key_answers(&mut sm, origin);

        match step {
            LoginStep::NeedConfig => {
                log::debug!("login NeedConfig without snapshot");
                return LoginCompletion::Failed;
            }
            LoginStep::Continue(responses) => {
                let window = response_window(session_window, cmd_sn);
                let sent = send_responses(&mut stream, responses, &mut stat_sn, window).await;
                if let Err(error) = sent {
                    progress.warn(format_args!("closed: {error}"), origin);
                    return LoginCompletion::Failed;
                }
            }
            LoginStep::Fail { response, refusal } => {
                // The snapshot warned already about an unknown name or portal,
                // which it alone can tell apart, and about the Initiator ACL.
                if !matches!(
                    refusal,
                    LoginRefusal::TargetNotFound | LoginRefusal::NotAuthorized
                ) {
                    warn_sm(&sm, format_args!("refused: {refusal}"), origin);
                }
                let window = response_window(session_window, cmd_sn);
                let _ = send_responses(&mut stream, vec![response], &mut stat_sn, window).await;
                return LoginCompletion::Failed;
            }
            LoginStep::Complete { responses, success }
                if success.kind == SessionKind::Discovery && !success.leading =>
            {
                let joining = JoiningLogin {
                    tsih: sm.tsih(),
                    stat_sn,
                    window: response_window(session_window, cmd_sn),
                    origin,
                };
                return rejoin_discovery(stream, &discovery, responses, success, joining).await;
            }
            LoginStep::Complete { responses, success } if !success.leading => {
                let tpgt = portal_group_tag(snapshot.as_ref());
                let joined = (sm.tsih(), tpgt, origin);
                return join_completion(stream, responses, success, joined, (stat_sn, nop));
            }
            LoginStep::Complete { responses, success }
                if success.kind == SessionKind::Discovery =>
            {
                let opened = (stat_sn, origin);
                return open_discovery(stream, &discovery, responses, success, opened).await;
            }
            LoginStep::Complete { responses, success } => {
                let tpgt = portal_group_tag(snapshot.as_ref());
                let normal = (success, tpgt, origin);
                return finish_normal(stream, &runtime, responses, normal, (stat_sn, nop)).await;
            }
        }
    }
}

/// Each key the last step answered `Reject` or `NotUnderstood` warns, but an
/// obsolete marker key, which libiscsi and open-iscsi send in every login,
/// logs at debug (ADR-0143).
fn log_key_answers(sm: &mut LoginStateMachine, origin: LoginOrigin) {
    for answer in sm.take_key_answers() {
        let level = match answer.cause {
            KeyAnswerCause::Obsolete => log::Level::Debug,
            KeyAnswerCause::NotAdmissible
            | KeyAnswerCause::NotNegotiable
            | KeyAnswerCause::NotAlone
            | KeyAnswerCause::NotUnderstood => log::Level::Warn,
        };
        let outcome = format_args!("{answer}");
        log_login(
            level,
            LoginAim::of(sm),
            sm.initiator_name(),
            outcome,
            origin,
        );
    }
}

/// A login that ends without a response, for a request the state machine
/// cannot answer, warns as a Login close. CHAP's reflection checks end one so
/// too (RFC 7143 9.2.1) and say so (ADR-0143).
fn log_login_error(sm: &LoginStateMachine, error: &Error, origin: LoginOrigin) {
    if matches!(error, Error::AuthenticationFailed) {
        warn_sm(
            sm,
            format_args!("closed: a CHAP challenge or response was reflected"),
            origin,
        );
    } else {
        warn_sm(sm, format_args!("closed: {error}"), origin);
    }
}

/// The tag of the Portal Group a Normal login came through, as its snapshot
/// declared it.
fn portal_group_tag(snapshot: Option<&LoginConfigSnapshot>) -> u16 {
    snapshot.map_or(DEFAULT_TARGET_PORTAL_GROUP_TAG, |snapshot| {
        snapshot.portal_group_tag
    })
}

/// The snapshot for the login state machine, and the Command window of the
/// Session a non-leading login joins. `portal` is the Network Portal that
/// accepted the login's Connection.
async fn take_snapshot(
    runtime: &Arc<Mutex<ControlState>>,
    sm: &LoginStateMachine,
    discovery: &DiscoveryPlace,
    origin: LoginOrigin,
) -> (LoginConfigSnapshot, Option<CommandWindow>) {
    let portal = origin.portal;
    let guard = runtime.lock().await;
    let default_mrdsl = u32::try_from(guard.target_caps.max_recv_data_segment_length)
        .unwrap_or(LOGIN_MAX_RECV_DATA_SEGMENT_LENGTH);
    let absent = LoginConfigSnapshot {
        advertised_mrdsl: default_mrdsl,
        target_exists: false,
        initiator_authorized: false,
        session_exists: false,
        max_connections: riscsi_iscsi::MAX_CONNECTIONS,
        max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH,
        immediate_data: true,
        initiator_credential: None,
        target_credential: None,
        portal_group_tag: DEFAULT_TARGET_PORTAL_GROUP_TAG,
    };
    match sm.session_kind() {
        SessionKind::Discovery => {
            let window = discovery.live_session_window(sm);
            let credentials = &guard.discovery_credentials;
            let initiator_name = sm.initiator_name().unwrap_or_default();
            (
                LoginConfigSnapshot {
                    target_exists: true,
                    initiator_authorized: true,
                    session_exists: window.is_some(),
                    // A Discovery credential makes the login use CHAP
                    // (ADR-0130).
                    initiator_credential: credentials.initiator(initiator_name).cloned(),
                    target_credential: credentials.target().cloned(),
                    ..absent
                },
                window,
            )
        }
        SessionKind::Normal => {
            let Some(target) = sm.target_name().and_then(|name| guard.targets.get(name)) else {
                warn_sm(sm, format_args!("refused: no such target"), origin);
                return (absent, None);
            };
            // A Target is reached only through its own Portal Groups. A
            // portal outside them answers as for an unknown name, before the
            // ACL, so the login learns nothing of the Target (ADR-0138).
            let Some(portal_group_tag) = target.portal_groups().tag_of(&portal) else {
                let outcome = format_args!("refused: the portal is in none of its portal groups");
                warn_sm(sm, outcome, origin);
                return (absent, None);
            };
            let initiator_name = sm.initiator_name().unwrap_or_default();
            // Checked once: a login authorized here stays authorized even if
            // `target set` changes the ACL before its Session opens (ADR-0006).
            let initiator_authorized = target.initiator_acl().authorizes(initiator_name);
            if !initiator_authorized {
                warn_sm(
                    sm,
                    format_args!("refused: not in its Initiator ACL"),
                    origin,
                );
                return (
                    LoginConfigSnapshot {
                        target_exists: true,
                        ..absent
                    },
                    None,
                );
            }
            let window = live_session_window(target, sm, portal_group_tag).await;
            (
                LoginConfigSnapshot {
                    advertised_mrdsl: u32::try_from(target.advertised_mrdsl())
                        .unwrap_or(LOGIN_MAX_RECV_DATA_SEGMENT_LENGTH),
                    target_exists: true,
                    initiator_authorized,
                    session_exists: window.is_some(),
                    max_connections: target.max_connections(),
                    max_burst_length: target.max_burst_length(),
                    immediate_data: target.immediate_data(),
                    initiator_credential: target.credentials().initiator(initiator_name).cloned(),
                    target_credential: target.credentials().target().cloned(),
                    portal_group_tag,
                },
                window,
            )
        }
    }
}

/// Where a Discovery login is settled: the table of Discovery Sessions, and
/// the login's TargetAddress.
struct DiscoveryPlace {
    sessions: DiscoverySessions,
    /// The local address of the login's Connection.
    local: SocketAddr,
}

impl DiscoveryPlace {
    fn key(&self, initiator_name: &str, isid: [u8; 6]) -> DiscoveryKey {
        DiscoveryKey::new(initiator_name, isid, self.local)
    }

    /// The Command window of the Discovery Session a non-leading login
    /// names, if that Session is live.
    fn live_session_window(&self, sm: &LoginStateMachine) -> Option<CommandWindow> {
        let (tsih, Some(name), Some(isid)) = (sm.tsih(), sm.initiator_name(), sm.isid()) else {
            return None;
        };
        if tsih == 0 {
            return None;
        }
        self.sessions.window(&self.key(name, isid), tsih)
    }
}

/// What a non-leading login brings to the Session it joins.
struct JoiningLogin {
    tsih: u16,
    stat_sn: u32,
    /// The Session's window as the snapshot saw it, for a refusal.
    window: CommandWindow,
    origin: LoginOrigin,
}

async fn live_session_window(
    target: &Target,
    sm: &LoginStateMachine,
    tpgt: u16,
) -> Option<CommandWindow> {
    let (tsih, Some(name), Some(isid)) = (sm.tsih(), sm.initiator_name(), sm.isid()) else {
        return None;
    };
    if tsih == 0 {
        return None;
    }
    target
        .session_window(name.to_owned(), isid, tpgt, tsih)
        .await
        .ok()
        .flatten()
}

/// ExpCmdSN and MaxCmdSN for a Login Response the Login task sends. A leading
/// login's CmdSN starts the Session's numbering (RFC 7143 11.12.8). A
/// non-leading login gets the joined Session's window as the snapshot saw it:
/// echoing its CmdSN could open a window the Session has closed, while an
/// older window is only stale, since an initiator ignores a lower MaxCmdSN.
fn response_window(session_window: Option<CommandWindow>, cmd_sn: u32) -> CommandWindow {
    session_window.unwrap_or(CommandWindow {
        exp_cmd_sn: cmd_sn,
        max_cmd_sn: cmd_sn,
    })
}

/// A non-leading login succeeded, to the Session `tsih` through the Portal
/// Group `tpgt`. Its final responses go to the Target thread with the
/// Connection, unsent.
fn join_completion(
    stream: TcpStream,
    responses: Vec<LoginResponse>,
    success: LoginSuccess,
    (tsih, tpgt, origin): (u16, u16, LoginOrigin),
    (stat_sn, nop): (u32, NopConfig),
) -> LoginCompletion {
    let Some(target_name) = success.target_name else {
        return LoginCompletion::Failed;
    };
    LoginCompletion::Join {
        stream,
        target_name,
        initiator_name: success.initiator_name,
        isid: success.isid,
        tpgt,
        tsih,
        cid: success.cid,
        stat_sn,
        parameters: success.parameters,
        responses,
        chap_name: success.chap_name,
        origin,
        nop,
    }
}

/// A leading Normal login succeeded through the Portal Group `tpgt`. Its
/// final responses go to the Target thread with the Connection, unsent: the
/// Target sends them once it has opened the Session.
async fn finish_normal(
    mut stream: TcpStream,
    runtime: &Arc<Mutex<ControlState>>,
    mut responses: Vec<LoginResponse>,
    (success, tpgt, origin): (LoginSuccess, u16, LoginOrigin),
    (mut stat_sn, nop): (u32, NopConfig),
) -> LoginCompletion {
    let exp_cmd_sn = success.cmd_sn;
    let Some(target_name) = success.target_name else {
        return LoginCompletion::Failed;
    };
    let allocated = runtime
        .lock()
        .await
        .targets
        .get_mut(&target_name)
        .map(Target::allocate_tsih);
    let Some(tsih) = allocated else {
        // `target remove` took the Target since the snapshot.
        let initiator = Some(success.initiator_name.as_str());
        let outcome = format_args!("refused: no such target");
        warn_login(LoginAim::Target(&target_name), initiator, outcome, origin);
        if let Some(template) = responses.first() {
            let fail = target_not_found(template);
            let window = response_window(None, exp_cmd_sn);
            let _ = send_responses(&mut stream, vec![fail], &mut stat_sn, window).await;
        }
        return LoginCompletion::Failed;
    };
    if let Some(last) = responses.last_mut() {
        last.tsih = tsih;
    }
    LoginCompletion::Normal {
        stream,
        target_name,
        initiator_name: success.initiator_name,
        isid: success.isid,
        tpgt,
        tsih,
        cid: success.cid,
        stat_sn,
        exp_cmd_sn,
        parameters: success.parameters,
        responses,
        chap_name: success.chap_name,
        nop,
    }
}

/// A leading Discovery login succeeded. Its Session enters the table of
/// Discovery Sessions, and a live Session with its InitiatorName, ISID and
/// TargetAddress is reinstated (RFC 7143 7.4.2.1): that one ends, and its
/// Connection closes, before the final Login Response goes out (ADR-0047).
async fn open_discovery(
    mut stream: TcpStream,
    discovery: &DiscoveryPlace,
    mut responses: Vec<LoginResponse>,
    success: LoginSuccess,
    (mut stat_sn, origin): (u32, LoginOrigin),
) -> LoginCompletion {
    let exp_cmd_sn = success.cmd_sn;
    let key = discovery.key(&success.initiator_name, success.isid);
    let Opened {
        tsih,
        link,
        replaced,
    } = discovery
        .sessions
        .open(key, success.cid, exp_cmd_sn, success.chap_name);
    if let Some(reinstated) = replaced {
        reinstated.end().await;
    }
    if let Some(last) = responses.last_mut() {
        last.tsih = tsih;
    }
    let window = response_window(None, exp_cmd_sn);
    if send_responses(&mut stream, responses, &mut stat_sn, window)
        .await
        .is_err()
    {
        return LoginCompletion::Failed;
    }
    LoginCompletion::Discovery {
        stream,
        initiator_name: success.initiator_name,
        isid: success.isid,
        tsih,
        cid: success.cid,
        stat_sn,
        parameters: success.parameters,
        link,
        origin,
    }
}

/// A non-leading Discovery login succeeded (RFC 7143 6.3.1). A Discovery
/// Session has one Connection, so the login reinstates that Connection if it
/// names its CID, and is refused otherwise. The old Connection closes before
/// the final Login Response goes out, and the Session keeps its TSIH and its
/// ExpCmdSN (ADR-0090).
async fn rejoin_discovery(
    mut stream: TcpStream,
    discovery: &DiscoveryPlace,
    responses: Vec<LoginResponse>,
    success: LoginSuccess,
    joining: JoiningLogin,
) -> LoginCompletion {
    let JoiningLogin {
        tsih,
        mut stat_sn,
        window,
        origin,
    } = joining;
    let key = discovery.key(&success.initiator_name, success.isid);
    let rejoined = discovery.sessions.reinstate_connection(
        key,
        tsih,
        success.cid,
        success.chap_name.as_deref(),
    );
    let Rejoined { link, replaced } = match rejoined {
        Ok(rejoined) => rejoined,
        Err(refusal) => {
            let (detail, reason) = match refusal {
                RejoinRefusal::NoSession => {
                    (STATUS_DETAIL_SESSION_DOES_NOT_EXIST, "no such Session")
                }
                RejoinRefusal::TooManyConnections => {
                    (STATUS_DETAIL_TOO_MANY_CONNECTIONS, "too many Connections")
                }
                // Every Connection authenticates as its Session did (RFC 7143
                // 9.2, ADR-0130).
                RejoinRefusal::OtherChapName => (
                    STATUS_DETAIL_AUTH_FAILED,
                    "authenticated otherwise than its Session",
                ),
            };
            let initiator = Some(success.initiator_name.as_str());
            warn_login(
                LoginAim::Discovery,
                initiator,
                format_args!("refused: {reason}"),
                origin,
            );
            if let Some(template) = responses.first() {
                let fail = login_refusal(template, detail);
                let _ = send_responses(&mut stream, vec![fail], &mut stat_sn, window).await;
            }
            return LoginCompletion::Failed;
        }
    };
    replaced.end().await;
    // The old Connection is closed, so the window is the Session's last.
    let window = link.exp_cmd_sn().window();
    if send_responses(&mut stream, responses, &mut stat_sn, window)
        .await
        .is_err()
    {
        return LoginCompletion::Failed;
    }
    LoginCompletion::Discovery {
        stream,
        initiator_name: success.initiator_name,
        isid: success.isid,
        tsih,
        cid: success.cid,
        stat_sn,
        parameters: success.parameters,
        link,
        origin,
    }
}

fn target_not_found(template: &LoginResponse) -> LoginResponse {
    login_refusal(template, STATUS_DETAIL_TGT_NOT_FOUND)
}

/// An initiator-error Login Response to the request `template` answers.
fn login_refusal(template: &LoginResponse, status_detail: u8) -> LoginResponse {
    LoginResponse {
        transit: false,
        continue_login: false,
        current_stage: template.current_stage,
        next_stage: template.current_stage,
        version_max: template.version_max,
        version_active: template.version_active,
        isid: template.isid,
        tsih: template.tsih,
        itt: template.itt,
        stat_sn: 0,
        exp_cmd_sn: 0,
        max_cmd_sn: 0,
        status_class: STATUS_CLASS_INITIATOR_ERROR,
        status_detail,
        data_segment: Vec::new(),
    }
}

async fn send_responses(
    stream: &mut TcpStream,
    responses: Vec<LoginResponse>,
    stat_sn: &mut u32,
    window: CommandWindow,
) -> std::io::Result<()> {
    for mut response in responses {
        response.stat_sn = *stat_sn;
        response.exp_cmd_sn = window.exp_cmd_sn;
        response.max_cmd_sn = window.max_cmd_sn;
        write_pdu(stream, &Pdu::LoginResponse(response)).await?;
        *stat_sn = stat_sn.wrapping_add(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
