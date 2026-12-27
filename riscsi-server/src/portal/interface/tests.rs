use std::os::fd::AsFd;
use std::time::Duration;

use tokio::net::{TcpSocket, TcpStream};
use tokio::time::timeout;

use super::*;

#[test]
fn parse_takes_a_device_name() {
    for text in ["lo", "eth0", "enp3s0f1.100", "br-lan", "a23456789012345"] {
        let name = InterfaceName::parse(text).expect(text);
        assert_eq!(name.as_str(), text);
        assert_eq!(name.to_string(), text);
    }
}

/// Linux would cut a longer name or drop an empty one, so both are refused.
#[test]
fn parse_refuses_what_dev_valid_name_refuses() {
    let refused = [
        "",
        "a234567890123456",
        ".",
        "..",
        "a/b",
        "a:0",
        "a b",
        "a\tb",
        "a\nb",
        "a\u{0b}b",
        "a\u{0c}b",
        "a\rb",
        "eth0\0x",
        // U+00E0 is C3 A0, and the kernel's isspace counts 0xA0.
        "\u{e0}",
    ];
    for text in refused {
        let error = InterfaceName::parse(text).expect_err(text);
        assert!(error.starts_with("interface name"), "{error}");
    }
}

#[test]
fn an_unbound_socket_has_no_interface() {
    let socket = TcpSocket::new_v4().expect("socket");
    assert_eq!(bound_interface(socket.as_fd()), None);
}

/// A Connection accepted by a listener bound to `lo` is bound to `lo` too.
/// No privilege is needed to bind a socket that is not yet bound to a device.
#[test]
fn an_accepted_socket_carries_the_listener_interface() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let socket = TcpSocket::new_v4().expect("socket");
        socket.bind_device(Some(b"lo")).expect("bind_device lo");
        socket
            .bind("127.0.0.1:0".parse().expect("address"))
            .expect("bind");
        let listener = socket.listen(8).expect("listen");
        assert_eq!(
            bound_interface(listener.as_fd()).map(|name| name.to_string()),
            Some("lo".to_owned())
        );
        let address = listener.local_addr().expect("local address");
        let wait = Duration::from_secs(5);
        let (connected, accepted) = timeout(wait, async {
            tokio::join!(TcpStream::connect(address), listener.accept())
        })
        .await
        .expect("connect and accept timed out");
        let _client = connected.expect("connect");
        let (stream, _peer) = accepted.expect("accept");
        assert_eq!(
            bound_interface(stream.as_fd()).map(|name| name.to_string()),
            Some("lo".to_owned())
        );
    });
}
