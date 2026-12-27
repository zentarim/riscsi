//! The TCP settings of a Network Portal: TCP keepalive and the TCP user
//! timeout, set on each connection the portal accepts (ADR-0147).

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

/// Default idle time before the first keepalive probe, in seconds: the
/// kernel's own `tcp_keepalive_time`.
pub const DEFAULT_TCP_KEEPALIVE_IDLE_SECS: u32 = 7200;
/// Default time between keepalive probes, in seconds: the kernel's own
/// `tcp_keepalive_intvl`.
pub const DEFAULT_TCP_KEEPALIVE_INTERVAL_SECS: u32 = 75;
/// Default number of unanswered probes that end a connection: the kernel's
/// own `tcp_keepalive_probes`.
pub const DEFAULT_TCP_KEEPALIVE_COUNT: u32 = 9;
/// Default TCP user timeout: 0, not set.
pub const DEFAULT_TCP_USER_TIMEOUT_SECS: u32 = 0;

/// The largest `TCP_KEEPIDLE` and `TCP_KEEPINTVL` the kernel accepts.
pub const MAX_TCP_KEEPALIVE_SECS: u32 = 32767;
/// The largest `TCP_KEEPCNT` the kernel accepts.
pub const MAX_TCP_KEEPALIVE_COUNT: u32 = 127;
/// The largest user timeout in seconds whose milliseconds fit the `int` of
/// `TCP_USER_TIMEOUT`.
pub const MAX_TCP_USER_TIMEOUT_SECS: u32 = i32::MAX.unsigned_abs() / 1000;

/// The TCP settings of one Network Portal.
///
/// A `keepalive_idle` of 0 turns keepalive off; the interval and count are
/// then kept but not set. A `user_timeout` of 0 leaves `TCP_USER_TIMEOUT`
/// unset, so the host's `tcp_retries2` governs unacknowledged data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpSettings {
    pub keepalive_idle: u32,
    pub keepalive_interval: u32,
    pub keepalive_count: u32,
    pub user_timeout: u32,
}

impl Default for TcpSettings {
    fn default() -> Self {
        Self {
            keepalive_idle: DEFAULT_TCP_KEEPALIVE_IDLE_SECS,
            keepalive_interval: DEFAULT_TCP_KEEPALIVE_INTERVAL_SECS,
            keepalive_count: DEFAULT_TCP_KEEPALIVE_COUNT,
            user_timeout: DEFAULT_TCP_USER_TIMEOUT_SECS,
        }
    }
}

/// The TCP settings a `portal add` or `portal set` names. A field left out
/// keeps the value it patches.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
pub struct TcpSettingsPatch {
    pub tcp_keepalive_idle: Option<u64>,
    pub tcp_keepalive_interval: Option<u64>,
    pub tcp_keepalive_count: Option<u64>,
    pub tcp_user_timeout: Option<u64>,
}

impl TcpSettingsPatch {
    /// `base` with the fields this patch names, each checked against its
    /// range.
    pub fn applied_to(&self, base: TcpSettings) -> Result<TcpSettings, String> {
        Ok(TcpSettings {
            keepalive_idle: checked(
                "tcp_keepalive_idle",
                self.tcp_keepalive_idle,
                0,
                MAX_TCP_KEEPALIVE_SECS,
                base.keepalive_idle,
            )?,
            keepalive_interval: checked(
                "tcp_keepalive_interval",
                self.tcp_keepalive_interval,
                1,
                MAX_TCP_KEEPALIVE_SECS,
                base.keepalive_interval,
            )?,
            keepalive_count: checked(
                "tcp_keepalive_count",
                self.tcp_keepalive_count,
                1,
                MAX_TCP_KEEPALIVE_COUNT,
                base.keepalive_count,
            )?,
            user_timeout: checked(
                "tcp_user_timeout",
                self.tcp_user_timeout,
                0,
                MAX_TCP_USER_TIMEOUT_SECS,
                base.user_timeout,
            )?,
        })
    }
}

/// `value` when it lies in `min..=max`, `base` when it is absent.
fn checked(name: &str, value: Option<u64>, min: u32, max: u32, base: u32) -> Result<u32, String> {
    let Some(value) = value else {
        return Ok(base);
    };
    u32::try_from(value)
        .ok()
        .filter(|value| (min..=max).contains(value))
        .ok_or_else(|| format!("{name} must be {min} to {max}"))
}

impl TcpSettings {
    /// Set these settings on an accepted connection.
    pub fn apply(&self, socket: BorrowedFd<'_>) -> io::Result<()> {
        if self.keepalive_idle != 0 {
            set_option(
                socket,
                libc::SOL_SOCKET,
                libc::SO_KEEPALIVE,
                "SO_KEEPALIVE",
                1,
            )?;
            set_option(
                socket,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPIDLE,
                "TCP_KEEPIDLE",
                self.keepalive_idle,
            )?;
            set_option(
                socket,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPINTVL,
                "TCP_KEEPINTVL",
                self.keepalive_interval,
            )?;
            set_option(
                socket,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPCNT,
                "TCP_KEEPCNT",
                self.keepalive_count,
            )?;
        }
        if self.user_timeout != 0 {
            set_option(
                socket,
                libc::IPPROTO_TCP,
                libc::TCP_USER_TIMEOUT,
                "TCP_USER_TIMEOUT",
                self.user_timeout.saturating_mul(1000),
            )?;
        }
        Ok(())
    }
}

/// Set the `int` socket option `name` at `level` to `value`.
fn set_option(
    socket: BorrowedFd<'_>,
    level: libc::c_int,
    name: libc::c_int,
    label: &str,
    value: u32,
) -> io::Result<()> {
    let value = libc::c_int::try_from(value)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("{label}: too large")))?;
    let len = libc::socklen_t::try_from(size_of::<libc::c_int>()).expect("an int's size fits");
    // SAFETY: `socket` is a live descriptor for the borrow, and the option
    // value points at a `c_int` that outlives the call, whose size is `len`;
    // setsockopt only reads it.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&raw const value).cast(),
            len,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        let error = io::Error::last_os_error();
        Err(io::Error::new(error.kind(), format!("{label}: {error}")))
    }
}

/// The keepalive and user-timeout options a socket holds, read back with
/// getsockopt, for tests.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketTcpOptions {
    pub keepalive: bool,
    pub keepalive_idle: u32,
    pub keepalive_interval: u32,
    pub keepalive_count: u32,
    pub user_timeout_ms: u32,
}

#[cfg(test)]
impl SocketTcpOptions {
    /// The options of `socket`.
    pub fn read(socket: BorrowedFd<'_>) -> Self {
        Self {
            keepalive: get_option(socket, libc::SOL_SOCKET, libc::SO_KEEPALIVE) != 0,
            keepalive_idle: get_option(socket, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE),
            keepalive_interval: get_option(socket, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL),
            keepalive_count: get_option(socket, libc::IPPROTO_TCP, libc::TCP_KEEPCNT),
            user_timeout_ms: get_option(socket, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT),
        }
    }
}

#[cfg(test)]
fn get_option(socket: BorrowedFd<'_>, level: libc::c_int, name: libc::c_int) -> u32 {
    let mut value: libc::c_int = -1;
    let mut len = libc::socklen_t::try_from(size_of::<libc::c_int>()).expect("an int's size fits");
    // SAFETY: `socket` is a live descriptor for the borrow, and `value` and
    // `len` are live, writable locals; getsockopt writes at most `len` bytes
    // to `value` and the written length to `len`.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&raw mut value).cast(),
            &raw mut len,
        )
    };
    assert_eq!(
        result,
        0,
        "getsockopt {name}: {}",
        io::Error::last_os_error()
    );
    u32::try_from(value).expect("a non-negative option")
}

#[cfg(test)]
mod tests;
