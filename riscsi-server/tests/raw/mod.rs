//! A minimal iSCSI client for digests libiscsi cannot negotiate (Data-Digest).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use riscsi_iscsi::{
    BHS_LENGTH, ISCSI_VERSION, LoginRequest, LoginResponse, LoginStage, Pdu, TextKeys,
    data_segment_padded_len, decode_pdu, digest_trailer, encode_pdu,
};

/// One iSCSI Connection with HeaderDigest and DataDigest both CRC32C.
pub struct DigestClient {
    stream: TcpStream,
}

/// The initiator end of an I_T Nexus: an InitiatorName and an ISID. A login
/// with TSIH 0 from one that has a live Session reinstates that Session
/// (RFC 7143 6.3.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitiatorPort {
    pub name: String,
    pub isid: [u8; 6],
}

impl InitiatorPort {
    /// A port no other caller in this process has: the usual name, and an
    /// ISID of its own.
    pub fn fresh() -> Self {
        static NEXT_QUALIFIER: AtomicU16 = AtomicU16::new(1);
        let qualifier = NEXT_QUALIFIER.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        Self {
            name: "iqn.2026-01.com.example:raw".into(),
            isid: [0x80, 0, 0, 0, qualifier[0], qualifier[1]],
        }
    }
}

/// The Time2 keys libiscsi and open-iscsi send in every leading login, and
/// that a leading login here sends unless its caller sends its own, so that
/// it gets no Target offer (ADR-0126).
pub const LEADING_TIME2: [(&str, &str); 2] =
    [("DefaultTime2Wait", "2"), ("DefaultTime2Retain", "0")];

/// Log in a new Session from a fresh initiator port, with both digests
/// required, and check the target selected them.
pub fn login(port: u16, session_keys: &[(&str, &str)]) -> DigestClient {
    let (client, response) = try_login(port, &InitiatorPort::fresh(), session_keys, 0, 0, 0);
    accepted(&response);
    client
}

/// Log in Connection `cid` of the Session `tsih` of `initiator`, or of a new
/// Session when `tsih` is 0, with both digests offered. The login carries
/// `cmd_sn`, and a leading login the keys of [`LEADING_TIME2`] its caller
/// leaves out. Its Login Response comes back whatever its status.
pub fn try_login(
    port: u16,
    initiator: &InitiatorPort,
    session_keys: &[(&str, &str)],
    tsih: u16,
    cid: u16,
    cmd_sn: u32,
) -> (DigestClient, LoginResponse) {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    try_login_at(address, initiator, session_keys, tsih, cid, cmd_sn)
}

/// As [`try_login`], at `address` instead of `127.0.0.1` and a port.
pub fn try_login_at(
    address: SocketAddr,
    initiator: &InitiatorPort,
    session_keys: &[(&str, &str)],
    tsih: u16,
    cid: u16,
    cmd_sn: u32,
) -> (DigestClient, LoginResponse) {
    let mut keys = vec![("InitiatorName", initiator.name.as_str())];
    keys.extend_from_slice(session_keys);
    if tsih == 0 {
        for time2 in LEADING_TIME2 {
            if !session_keys.iter().any(|(sent, _)| *sent == time2.0) {
                keys.push(time2);
            }
        }
    }
    keys.push(("HeaderDigest", "CRC32C"));
    keys.push(("DataDigest", "CRC32C"));
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    let response = exchange_login(&mut stream, initiator, &keys, (tsih, cid, cmd_sn), true);
    (DigestClient { stream }, response)
}

/// Begin a login of a new Session from `initiator` at `port` with exactly
/// `keys`, which must offer both digests as CRC32C, and return the first
/// Login Response whatever it is.
// Each test binary compiles `raw` on its own, and not all of them call this.
#[allow(dead_code)]
pub fn begin_login(
    port: u16,
    initiator: &InitiatorPort,
    keys: &[(&str, &str)],
) -> (DigestClient, LoginResponse) {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    let response = exchange_login(&mut stream, initiator, keys, (0, 0, 0), true);
    (DigestClient { stream }, response)
}

/// Send the first Login Request of a new Session from `initiator` at `port`
/// with `keys` and no transit, so that the login is left unfinished, and
/// return its Login Response.
// Each test binary compiles `raw` on its own, and not all of them call this.
#[allow(dead_code)]
pub fn unfinished_login(
    port: u16,
    initiator: &InitiatorPort,
    keys: &[(&str, &str)],
) -> (DigestClient, LoginResponse) {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    let response = exchange_login(&mut stream, initiator, keys, (0, 0, 0), false);
    (DigestClient { stream }, response)
}

/// Send one Login Request in Operational Negotiation, which asks to go to
/// Full Feature Phase when `transit` is set, and read its Login Response.
fn exchange_login(
    stream: &mut TcpStream,
    initiator: &InitiatorPort,
    keys: &[(&str, &str)],
    (tsih, cid, cmd_sn): (u16, u16, u32),
    transit: bool,
) -> LoginResponse {
    let request = login_request(initiator, keys, (tsih, cid, cmd_sn), transit);
    send_login_request(stream, &request).expect("login response")
}

/// A Login Request from `initiator` for Connection `cid` of Session `tsih`,
/// or of a new Session when `tsih` is 0, in Operational Negotiation with
/// exactly `keys`, which asks to go to Full Feature Phase when `transit` is
/// set. A test may change any field before sending it.
pub fn login_request(
    initiator: &InitiatorPort,
    keys: &[(&str, &str)],
    (tsih, cid, cmd_sn): (u16, u16, u32),
    transit: bool,
) -> LoginRequest {
    let mut text = TextKeys::new();
    for (key, value) in keys {
        text.push(*key, *value);
    }
    LoginRequest {
        transit,
        continue_login: false,
        current_stage: LoginStage::LoginOperationalNegotiation,
        next_stage: LoginStage::FullFeaturePhase,
        version_max: ISCSI_VERSION,
        version_min: ISCSI_VERSION,
        isid: initiator.isid,
        tsih,
        itt: 1,
        cid,
        cmd_sn,
        exp_stat_sn: 0,
        data_segment: text.serialize(),
    }
}

/// Connect to `port` and send `request`, as [`send_login_request`] does.
// Each test binary compiles `raw` on its own, and not all of them call this.
#[allow(dead_code)]
pub fn connect_and_login(port: u16, request: &LoginRequest) -> Option<LoginResponse> {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    send_login_request(&mut stream, request)
}

/// Send `request` and read its Login Response, or `None` when the Target
/// closes the Connection without one.
pub fn send_login_request(stream: &mut TcpStream, request: &LoginRequest) -> Option<LoginResponse> {
    let wire = encode_pdu(&Pdu::LoginRequest(request.clone())).expect("encode login");
    stream.write_all(&wire).expect("write login");

    let mut bhs = [0u8; BHS_LENGTH];
    match stream.read_exact(&mut bhs) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return None,
        Err(error) => panic!("login response: {error}"),
    }
    let dsl = data_segment_length(&bhs);
    let mut body = vec![0u8; data_segment_padded_len(dsl)];
    stream.read_exact(&mut body).expect("login data");
    let mut whole = bhs.to_vec();
    whole.extend_from_slice(&body[..dsl]);
    let Pdu::LoginResponse(response) = decode_pdu(&whole).expect("decode login") else {
        panic!("expected a Login Response");
    };
    Some(response)
}

/// Check that `response` accepted the login and selected both digests.
pub fn accepted(response: &LoginResponse) {
    assert_eq!(
        (response.status_class, response.status_detail),
        (0, 0),
        "login refused"
    );
    let answer = TextKeys::parse(&response.data_segment).expect("login keys");
    assert_eq!(answer.lookup("HeaderDigest"), Some("CRC32C"));
    assert_eq!(answer.lookup("DataDigest"), Some("CRC32C"));
}

fn data_segment_length(bhs: &[u8; BHS_LENGTH]) -> usize {
    (usize::from(bhs[5]) << 16) | (usize::from(bhs[6]) << 8) | usize::from(bhs[7])
}

/// A BHS and padded data segment as they go on the wire, with both digests.
/// `spoil` corrupts the Data-Digest.
fn wire(bhs: &[u8; BHS_LENGTH], data: &[u8], spoil: bool) -> Vec<u8> {
    let mut wire = bhs.to_vec();
    wire.extend_from_slice(&digest_trailer(bhs));
    if !data.is_empty() {
        let mut padded = data.to_vec();
        padded.resize(data_segment_padded_len(data.len()), 0);
        wire.extend_from_slice(&padded);
        let trailer = digest_trailer(&padded);
        wire.extend_from_slice(if spoil { &[0xFF; 4] } else { &trailer });
    }
    wire
}

impl DigestClient {
    /// Send the next Login Request of a login [`begin_login`] began, with
    /// `keys`, and read its Login Response.
    // Each test binary compiles `raw` on its own, and not all of them call this.
    #[allow(dead_code)]
    pub fn continue_login(
        &mut self,
        initiator: &InitiatorPort,
        keys: &[(&str, &str)],
    ) -> LoginResponse {
        exchange_login(&mut self.stream, initiator, keys, (0, 0, 0), true)
    }

    /// Send a BHS and padded data segment. `spoil` corrupts the Data-Digest.
    pub fn send_raw(&mut self, bhs: &[u8; BHS_LENGTH], data: &[u8], spoil: bool) {
        let wire = wire(bhs, data, spoil);
        self.stream.write_all(&wire).expect("write pdu");
    }

    /// Send the first `keep` bytes of the PDU [`Self::send_raw`] would send,
    /// and stop there, as an initiator does that stops partway through.
    // Each test binary compiles `raw` on its own, and not all of them call this.
    #[allow(dead_code)]
    pub fn send_cut(&mut self, bhs: &[u8; BHS_LENGTH], data: &[u8], keep: usize) {
        let wire = wire(bhs, data, false);
        self.stream
            .write_all(&wire[..keep])
            .expect("write part of a pdu");
    }

    /// Lock the socket's receive buffer at `bytes`, so that a Target that
    /// sends while nothing reads soon finds it full.
    // Each test binary compiles `raw` on its own, and not all of them call this.
    #[allow(dead_code)]
    pub fn set_receive_buffer(&mut self, bytes: i32) {
        // SAFETY: the descriptor is open for as long as `self.stream` lives, and
        // the pointer and length describe `bytes`, which outlives the call.
        let result = unsafe {
            libc::setsockopt(
                self.stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                std::ptr::from_ref(&bytes).cast(),
                size_of::<i32>() as libc::socklen_t,
            )
        };
        assert_eq!(result, 0, "SO_RCVBUF");
    }

    /// Send PDUs without data segments in one write, so that they reach the
    /// target together.
    // Each test binary compiles `raw` on its own, and not all of them call this.
    #[allow(dead_code)]
    pub fn send_headers_together(&mut self, headers: &[[u8; BHS_LENGTH]]) {
        let mut wire = Vec::new();
        for bhs in headers {
            wire.extend_from_slice(bhs);
            wire.extend_from_slice(&digest_trailer(bhs));
        }
        self.stream.write_all(&wire).expect("write pdus");
    }

    /// Send an encoded PDU (BHS plus padded data segment).
    // Each test binary compiles `raw` on its own, and not all of them call this.
    #[allow(dead_code)]
    pub fn send_pdu(&mut self, pdu: &Pdu) {
        let wire = encode_pdu(pdu).expect("encode pdu");
        let bhs: [u8; BHS_LENGTH] = wire[..BHS_LENGTH].try_into().expect("bhs");
        self.send_raw(&bhs, &wire[BHS_LENGTH..], false);
    }

    /// Read one PDU, checking both of its digests.
    pub fn read(&mut self) -> ([u8; BHS_LENGTH], Vec<u8>) {
        let mut bhs = [0u8; BHS_LENGTH];
        self.stream.read_exact(&mut bhs).expect("read bhs");
        let mut trailer = [0u8; 4];
        self.stream.read_exact(&mut trailer).expect("read trailer");
        assert_eq!(digest_trailer(&bhs), trailer, "Header-Digest");
        let dsl = data_segment_length(&bhs);
        if dsl == 0 {
            return (bhs, Vec::new());
        }
        let mut body = vec![0u8; data_segment_padded_len(dsl)];
        self.stream.read_exact(&mut body).expect("read data");
        self.stream.read_exact(&mut trailer).expect("read trailer");
        assert_eq!(digest_trailer(&body), trailer, "Data-Digest");
        body.truncate(dsl);
        (bhs, body)
    }

    /// Close with a TCP reset, as an initiator does that has data unread.
    // Each test binary compiles `raw` on its own, and not all of them call this.
    #[allow(dead_code)]
    pub fn reset(self) {
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: the descriptor is open for as long as `self.stream` lives, and
        // the pointer and length describe `linger`, which outlives the call.
        let result = unsafe {
            libc::setsockopt(
                self.stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                std::ptr::from_ref(&linger).cast(),
                size_of::<libc::linger>() as libc::socklen_t,
            )
        };
        assert_eq!(result, 0, "SO_LINGER");
    }

    /// The target has closed the Connection: the next read finds the end.
    // Each test binary compiles `raw` on its own, and not all of them call this.
    /// The initiator's end of the Connection, as the Target sees its peer.
    #[allow(dead_code)]
    pub fn local_addr(&self) -> SocketAddr {
        self.stream.local_addr().expect("local address")
    }

    #[allow(dead_code)]
    pub fn at_end(&mut self) -> bool {
        let mut byte = [0u8; 1];
        matches!(self.stream.read(&mut byte), Ok(0))
    }
}
