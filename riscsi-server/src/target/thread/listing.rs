//! The live Normal Sessions of the Target and their Connections, as
//! `session list` reports them (ADR-0141).
//!
//! The times and the FirstBurstLength live in [`ListingNotes`], which only a
//! login and the listing touch, so the Connection and Session tables that
//! every command indexes keep their size.

use std::net::{SocketAddr, TcpStream};
use std::time::{SystemTime, UNIX_EPOCH};

use super::*;
use crate::target::registrations::PortName;
use crate::target::{ConnectionStatus, SessionStatus};

/// What the listing reports and no command reads, one entry per slot of the
/// Session and Connection tables.
pub(super) struct ListingNotes {
    sessions: Vec<SessionNote>,
    /// Unix seconds when each Connection slot's Connection was installed.
    connected_at: Vec<u64>,
}

#[derive(Clone, Copy, Default)]
struct SessionNote {
    /// Unix seconds when its Leading Connection was installed, or 0 until
    /// then.
    logged_in_at: u64,
    /// The FirstBurstLength its leading login agreed, which the Session
    /// keeps only as its Immediate data limit.
    first_burst_length: u32,
}

impl ListingNotes {
    pub(super) fn new(slots: usize) -> Self {
        Self {
            sessions: vec![SessionNote::default(); slots],
            connected_at: vec![0; slots],
        }
    }

    /// Note a Session opened at `index` by a leading login that agreed
    /// `first_burst_length`.
    pub(super) fn open_session(&mut self, index: usize, first_burst_length: u32) {
        if let Some(note) = self.sessions.get_mut(index) {
            *note = SessionNote {
                logged_in_at: 0,
                first_burst_length,
            };
        }
    }

    /// Note a Connection installed now at `index`, in the Session at
    /// `session`, which logs in with its first Connection.
    pub(super) fn install_connection(&mut self, index: usize, session: usize) {
        let now = unix_now();
        if let Some(at) = self.connected_at.get_mut(index) {
            *at = now;
        }
        if let Some(note) = self.sessions.get_mut(session)
            && note.logged_in_at == 0
        {
            note.logged_in_at = now;
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

impl TargetThreadState {
    /// Every Session whose leading login has completed, sorted by TSIH, each
    /// with its Connections sorted by CID.
    pub(super) fn sessions_status(&self) -> Vec<SessionStatus> {
        let mut sessions: Vec<SessionStatus> = self
            .sessions
            .iter()
            .enumerate()
            .filter_map(|(index, session)| self.session_status(index, session.as_ref()?))
            .collect();
        sessions.sort_by_key(|session| session.tsih);
        sessions
    }

    fn session_status(&self, index: usize, session: &TargetSession) -> Option<SessionStatus> {
        let note = self.listing.sessions.get(index).copied()?;
        if note.logged_in_at == 0 {
            return None;
        }
        let mut connections: Vec<ConnectionStatus> = session
            .connections
            .iter()
            .filter_map(|&slot| self.connection_status(slot))
            .collect();
        connections.sort_by_key(|connection| connection.cid);
        let window = self.session_window(index);
        Some(SessionStatus {
            tsih: session.tsih,
            initiator_port: PortName {
                name: session.initiator_name.clone(),
                isid: session.isid,
            },
            tpgt: session.tpgt,
            chap_name: session.chap_name.clone(),
            ending: session.ending,
            max_connections: session.max_connections,
            max_burst_length: u32::try_from(session.max_burst_length).unwrap_or(u32::MAX),
            first_burst_length: note.first_burst_length,
            immediate_data: session.immediate_limit != 0,
            iscsi_protocol_level: session.iscsi_protocol_level,
            window,
            commands_in_flight: self.commands_in_flight(session),
            reinstating: session.reinstating,
            logged_in_at: note.logged_in_at,
            connections,
        })
    }

    /// The initiator's address and the local address of the Connection at
    /// `index`, read from its socket now. A Connection whose socket is gone
    /// has neither.
    pub(super) fn socket_addresses(
        &self,
        index: usize,
    ) -> (Option<SocketAddr>, Option<SocketAddr>) {
        let stream = self
            .connections
            .get(index)
            .and_then(Option::as_ref)
            .and_then(|connection| connection.fd.as_ref())
            .and_then(|fd| fd.try_clone().ok())
            .map(TcpStream::from);
        let address = |found: fn(&TcpStream) -> io::Result<SocketAddr>| {
            let found = found(stream.as_ref()?).ok()?;
            Some(SocketAddr::new(found.ip().to_canonical(), found.port()))
        };
        (
            address(TcpStream::peer_addr),
            address(TcpStream::local_addr),
        )
    }

    fn connection_status(&self, index: usize) -> Option<ConnectionStatus> {
        let connection = self.connections.get(index)?.as_ref()?;
        let (peer, portal) = self.socket_addresses(index);
        Some(ConnectionStatus {
            cid: connection.address.cid,
            peer,
            portal,
            header_digest: connection.header_digest,
            data_digest: connection.data_digest,
            max_recv_data_segment_length: connection.max_recv_data_segment_length,
            initiator_max_recv_data_segment_length: connection.send_limit,
            closing: connection.closing,
            stat_sn: connection.stat_sn,
            exp_stat_sn: connection.exp_stat_sn,
            commands: connection.live_commands as usize,
            connected_at: self.listing.connected_at.get(index).copied().unwrap_or(0),
        })
    }
}
