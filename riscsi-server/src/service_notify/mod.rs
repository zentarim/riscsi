//! Readiness for a systemd `Type=notify` unit, as `sd_notify(3)` sends it.
//!
//! The service manager names a Unix datagram socket in `NOTIFY_SOCKET`: a path,
//! or an abstract name after `@`. Outside such a unit the variable is unset and
//! nothing is sent.

use std::ffi::OsStr;
use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

/// The state that tells the service manager the server is ready.
pub const READY: &str = "READY=1";

/// Sends `state` to the socket in `NOTIFY_SOCKET`. Returns false when the
/// variable is unset.
pub fn notify(state: &str) -> io::Result<bool> {
    notify_to(std::env::var_os("NOTIFY_SOCKET").as_deref(), state)
}

fn notify_to(socket: Option<&OsStr>, state: &str) -> io::Result<bool> {
    let Some(socket) = socket else {
        return Ok(false);
    };
    let address = notify_address(socket)?;
    let datagram = UnixDatagram::unbound()?;
    let sent = datagram.send_to_addr(state.as_bytes(), &address)?;
    if sent != state.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            format!("sent {sent} of {} bytes to NOTIFY_SOCKET", state.len()),
        ));
    }
    Ok(true)
}

fn notify_address(socket: &OsStr) -> io::Result<SocketAddr> {
    let bytes = socket.as_bytes();
    if let Some(name) = bytes.strip_prefix(b"@") {
        return SocketAddr::from_abstract_name(name);
    }
    if bytes.starts_with(b"/") {
        return SocketAddr::from_pathname(socket);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("NOTIFY_SOCKET {socket:?} is neither a path nor an abstract name"),
    ))
}

#[cfg(test)]
mod tests;
