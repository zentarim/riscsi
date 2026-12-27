use super::*;
use std::time::Duration;

fn receive(datagram: &UnixDatagram) -> String {
    datagram
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buf = [0u8; 64];
    let len = datagram
        .recv(&mut buf)
        .expect("timed out waiting for the notify datagram");
    String::from_utf8(buf[..len].to_vec()).unwrap()
}

#[test]
fn unset_socket_sends_nothing() {
    assert!(!notify_to(None, READY).unwrap());
}

#[test]
fn path_socket_receives_ready() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("notify");
    let listener = UnixDatagram::bind(&path).unwrap();
    assert!(notify_to(Some(path.as_os_str()), READY).unwrap());
    assert_eq!(receive(&listener), READY);
}

#[test]
fn abstract_socket_receives_ready() {
    let name = format!("riscsi-notify-test-{}", std::process::id());
    let address = SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let listener = UnixDatagram::bind_addr(&address).unwrap();
    let socket = format!("@{name}");
    assert!(notify_to(Some(OsStr::from_bytes(socket.as_bytes())), READY).unwrap());
    assert_eq!(receive(&listener), READY);
}

#[test]
fn relative_or_vsock_socket_is_refused() {
    for socket in ["notify", "vsock:2:1234"] {
        let error = notify_to(Some(OsStr::new(socket)), READY).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{socket}");
    }
}

#[test]
fn missing_socket_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("absent");
    assert!(notify_to(Some(path.as_os_str()), READY).is_err());
}
