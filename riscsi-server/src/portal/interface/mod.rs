//! The Portal interface: the network interface a Network Portal is bound to
//! (ADR-0129).

use std::fmt;
use std::os::fd::BorrowedFd;

use tokio::net::TcpSocket;

/// The longest interface name Linux holds: IFNAMSIZ, 16, less its NUL.
pub const MAX_INTERFACE_NAME_LEN: usize = 15;

/// The name of a network interface, as Linux would accept it for a new
/// device. SO_BINDTODEVICE cuts a longer name to 15 bytes, and an empty name
/// removes the binding, so neither may reach it (ADR-0129).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct InterfaceName(Box<str>);

impl InterfaceName {
    /// Check `text` against the rules of the kernel's `dev_valid_name`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let refuse = |why: &str| Err(format!("interface name {text:?} {why}"));
        if text.is_empty() {
            return refuse("is empty");
        }
        if text.len() > MAX_INTERFACE_NAME_LEN {
            return refuse(&format!("is longer than {MAX_INTERFACE_NAME_LEN} bytes"));
        }
        if text == "." || text == ".." {
            return refuse("is not a device name");
        }
        if text.bytes().any(refused_byte) {
            return refuse("holds a NUL, '/', ':' or whitespace");
        }
        Ok(Self(text.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for InterfaceName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A byte `dev_valid_name` refuses. The kernel's `isspace` also counts 0xA0,
/// and a NUL would end the name early.
fn refused_byte(byte: u8) -> bool {
    matches!(byte, 0 | b'/' | b':' | b' ' | 0x09..=0x0d | 0xa0)
}

/// The interface `socket` is bound to. An accepted Connection is bound to the
/// Portal interface of the portal that accepted it, and to none when that
/// portal names none. A failed query answers `None` too: the Connection is
/// then treated as unbound.
pub fn bound_interface(socket: BorrowedFd<'_>) -> Option<InterfaceName> {
    let duplicate = socket.try_clone_to_owned().ok()?;
    let socket = TcpSocket::from_std_stream(std::net::TcpStream::from(duplicate));
    let name = socket.device().ok()??;
    InterfaceName::parse(std::str::from_utf8(&name).ok()?).ok()
}

#[cfg(test)]
mod tests;
