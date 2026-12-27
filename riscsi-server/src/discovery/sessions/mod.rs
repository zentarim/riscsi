//! The live Discovery Sessions, which Main tracks (ADR-0047).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};

use tokio::sync::oneshot;

use crate::target::CommandWindow;

/// The identity of an Unnamed Discovery Session (RFC 7143 7.4.2.1).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiscoveryKey {
    pub initiator_name: String,
    pub isid: [u8; 6],
    /// The TargetAddress: the Connection's local IP address and TCP port.
    pub address: SocketAddr,
}

impl DiscoveryKey {
    /// `local` is the Connection's local address. An IPv4 address a
    /// dual-stack listener reports as IPv4-mapped IPv6 is taken as IPv4.
    pub fn new(initiator_name: impl Into<String>, isid: [u8; 6], local: SocketAddr) -> Self {
        Self {
            initiator_name: initiator_name.into(),
            isid,
            address: SocketAddr::new(local.ip().to_canonical(), local.port()),
        }
    }
}

/// The ExpCmdSN of a Discovery Session. Its Connection advances it, and it
/// outlives a reinstated Connection. Clones share one value.
#[derive(Clone, Debug)]
pub struct SessionCmdSn(Arc<AtomicU32>);

impl SessionCmdSn {
    fn new(exp_cmd_sn: u32) -> Self {
        Self(Arc::new(AtomicU32::new(exp_cmd_sn)))
    }

    pub fn get(&self) -> u32 {
        self.0.load(Ordering::Relaxed)
    }

    pub fn set(&self, exp_cmd_sn: u32) {
        self.0.store(exp_cmd_sn, Ordering::Relaxed);
    }

    /// The Session's Command window: one command wide, as a Discovery
    /// Session runs one at a time.
    pub fn window(&self) -> CommandWindow {
        let exp_cmd_sn = self.get();
        CommandWindow {
            exp_cmd_sn,
            max_cmd_sn: exp_cmd_sn,
        }
    }
}

/// The table of live Discovery Sessions. Clones share one table. Its lock is
/// never held across an await.
#[derive(Clone, Debug)]
pub struct DiscoverySessions {
    table: Arc<StdMutex<Table>>,
}

#[derive(Debug)]
struct Table {
    sessions: HashMap<DiscoveryKey, Entry>,
    /// Next TSIH for a new Discovery Session (never 0).
    next_tsih: u16,
    next_id: u64,
}

#[derive(Debug)]
struct Entry {
    /// Tells the owner of this entry from an earlier one: a Session this one
    /// reinstated, or a Connection of this Session that was reinstated.
    id: u64,
    tsih: u16,
    /// The CID of the Session's one Connection.
    cid: u16,
    /// The CHAP name the leading login authenticated, or none for `None`.
    chap_name: Option<String>,
    exp_cmd_sn: SessionCmdSn,
    connection: ConnectionEnd,
}

/// Main's end of a Discovery Session's Connection.
#[derive(Debug)]
pub struct ConnectionEnd {
    end: oneshot::Sender<()>,
    ended: oneshot::Receiver<()>,
}

impl ConnectionEnd {
    /// Ends the Connection and waits until its socket is closed. The owner of
    /// the other end may hold its [`SessionLink`] in a Login task that is
    /// still sending, so no lock may be held across this.
    pub async fn end(self) {
        let _ = self.end.send(());
        let _ = self.ended.await;
    }
}

/// A new Discovery Session in the table.
#[derive(Debug)]
pub struct Opened {
    pub tsih: u16,
    pub link: SessionLink,
    /// The Session this one reinstates, still to be ended.
    pub replaced: Option<ConnectionEnd>,
}

/// A Connection that reinstates the one Connection of a live Session.
#[derive(Debug)]
pub struct Rejoined {
    pub link: SessionLink,
    /// The Connection this one reinstates, still to be ended.
    pub replaced: ConnectionEnd,
}

/// Why a non-leading login does not join a Discovery Session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejoinRefusal {
    /// No live Session has that InitiatorName, ISID, TargetAddress and TSIH.
    NoSession,
    /// The Session's one Connection has another CID.
    TooManyConnections,
    /// The login authenticated otherwise than the Session's leading login:
    /// with another CHAP name, or with `None` against CHAP (ADR-0130).
    OtherChapName,
}

/// The owner's end of a Discovery Session's table entry: the Login task
/// until the login has succeeded, then the Discovery Session task. Dropping
/// it removes the entry, unless a later owner has taken it over, and tells
/// whoever ended the Connection that it is closed. Drop the socket first.
#[derive(Debug)]
pub struct SessionLink {
    sessions: DiscoverySessions,
    key: DiscoveryKey,
    id: u64,
    exp_cmd_sn: SessionCmdSn,
    end: oneshot::Receiver<()>,
    _ended: oneshot::Sender<()>,
}

impl SessionLink {
    /// The Session's ExpCmdSN.
    pub fn exp_cmd_sn(&self) -> SessionCmdSn {
        self.exp_cmd_sn.clone()
    }

    /// Resolves when Main ends the Connection.
    pub async fn end_requested(&mut self) {
        let _ = (&mut self.end).await;
    }
}

impl Drop for SessionLink {
    fn drop(&mut self) {
        let mut table = self.sessions.lock();
        if table
            .sessions
            .get(&self.key)
            .is_some_and(|entry| entry.id == self.id)
        {
            table.sessions.remove(&self.key);
        }
    }
}

impl DiscoverySessions {
    pub fn new() -> Self {
        Self {
            table: Arc::new(StdMutex::new(Table {
                sessions: HashMap::new(),
                next_tsih: 1,
                next_id: 0,
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Table> {
        self.table
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Opens the Session of a leading login that is about to succeed, with
    /// Connection `cid`, authenticated as `chap_name`, or with `None`. A live
    /// Session under `key` is reinstated (RFC 7143 7.4.2.1): it leaves the
    /// table now, and the caller ends it before the final Login Response.
    pub fn open(
        &self,
        key: DiscoveryKey,
        cid: u16,
        exp_cmd_sn: u32,
        chap_name: Option<String>,
    ) -> Opened {
        let (end, end_requested) = oneshot::channel();
        let (ended, connection_ended) = oneshot::channel();
        let exp_cmd_sn = SessionCmdSn::new(exp_cmd_sn);
        let mut table = self.lock();
        let tsih = crate::target::allocate_tsih(&mut table.next_tsih);
        let id = table.take_id();
        let replaced = table.sessions.insert(
            key.clone(),
            Entry {
                id,
                tsih,
                cid,
                chap_name,
                exp_cmd_sn: exp_cmd_sn.clone(),
                connection: ConnectionEnd {
                    end,
                    ended: connection_ended,
                },
            },
        );
        Opened {
            tsih,
            link: SessionLink {
                sessions: self.clone(),
                key,
                id,
                exp_cmd_sn,
                end: end_requested,
                _ended: ended,
            },
            replaced: replaced.map(|entry| entry.connection),
        }
    }

    /// The Command window of the live Session `tsih` under `key`.
    pub fn window(&self, key: &DiscoveryKey, tsih: u16) -> Option<CommandWindow> {
        let table = self.lock();
        let entry = table.sessions.get(key).filter(|entry| entry.tsih == tsih)?;
        Some(entry.exp_cmd_sn.window())
    }

    /// Settles a non-leading login that is about to succeed (RFC 7143
    /// 6.3.1). A Discovery Session has one Connection (13.21), so the login
    /// reinstates the Connection `cid` or is refused. The Session's entry
    /// passes to the new Connection now, and the caller ends the old one
    /// before the final Login Response. The login must have authenticated as
    /// the Session did, as `chap_name` or with `None` (RFC 7143 9.2).
    pub fn reinstate_connection(
        &self,
        key: DiscoveryKey,
        tsih: u16,
        cid: u16,
        chap_name: Option<&str>,
    ) -> Result<Rejoined, RejoinRefusal> {
        let mut table = self.lock();
        let id = table.take_id();
        let entry = table
            .sessions
            .get_mut(&key)
            .filter(|entry| entry.tsih == tsih)
            .ok_or(RejoinRefusal::NoSession)?;
        if entry.chap_name.as_deref() != chap_name {
            return Err(RejoinRefusal::OtherChapName);
        }
        if entry.cid != cid {
            return Err(RejoinRefusal::TooManyConnections);
        }
        let (end, end_requested) = oneshot::channel();
        let (ended, connection_ended) = oneshot::channel();
        entry.id = id;
        let replaced = std::mem::replace(
            &mut entry.connection,
            ConnectionEnd {
                end,
                ended: connection_ended,
            },
        );
        let exp_cmd_sn = entry.exp_cmd_sn.clone();
        drop(table);
        Ok(Rejoined {
            link: SessionLink {
                sessions: self.clone(),
                key,
                id,
                exp_cmd_sn,
                end: end_requested,
                _ended: ended,
            },
            replaced,
        })
    }

    /// How many Discovery Sessions are live.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.lock().sessions.len()
    }
}

impl Table {
    fn take_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }
}

#[cfg(test)]
mod tests;
