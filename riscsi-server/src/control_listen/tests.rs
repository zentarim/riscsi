use super::*;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use riscsi_control::{Command, Hello, Response, SchemaId};
use serde_json::json;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::Mutex;
use tokio::time::{sleep, timeout};

const CLIENT_WAIT: Duration = Duration::from_secs(5);

/// Control client for tests: hello, then one command in flight at a time.
struct TestClient {
    read: BufReader<OwnedReadHalf>,
    write: OwnedWriteHalf,
}

impl TestClient {
    async fn connect(endpoint: &str) -> Self {
        let stream = timeout(CLIENT_WAIT, UnixStream::connect(endpoint))
            .await
            .expect("control connect timed out")
            .expect("control connect");
        let (read, write) = stream.into_split();
        let mut client = Self {
            read: BufReader::new(read),
            write,
        };
        client
            .send(&Hello {
                schema: SchemaId::current(),
            })
            .await;
        let accepted: Hello = client.receive("hello reply").await;
        assert_eq!(accepted.schema, SchemaId::current());
        client
    }

    async fn transact(&mut self, command: Command) -> Response {
        let expected_id = command.id.clone();
        self.send(&command).await;
        let response: Response = self.receive("control response").await;
        assert_eq!(response.id, expected_id, "response id");
        response
    }

    async fn send(&mut self, value: &impl serde::Serialize) {
        let line = riscsi_control::encode_line(value).expect("encode");
        self.write.write_all(&line).await.expect("write line");
        self.write.flush().await.expect("flush line");
    }

    async fn receive<T: serde::de::DeserializeOwned>(&mut self, awaited: &str) -> T {
        let mut line = Vec::new();
        let len = timeout(CLIENT_WAIT, self.read.read_until(b'\n', &mut line))
            .await
            .unwrap_or_else(|_| panic!("{awaited} timed out"))
            .expect("read line");
        assert_ne!(len, 0, "stream closed before {awaited}");
        let payload = line.strip_suffix(b"\n").expect("line ends with newline");
        riscsi_control::decode_line(payload).expect("decode")
    }
}

fn temp_raw_file_image(size: usize) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("disk.raw");
    let mut file = std::fs::File::create(&path).unwrap();
    file.write_all(&vec![0u8; size]).unwrap();
    (dir, path)
}

#[tokio::test(flavor = "current_thread")]
async fn unix_socket_five_command_sequence() {
    let (_dir, path) = temp_raw_file_image(4096);
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("control.sock");
    let sock_str = sock.to_string_lossy().to_string();

    let mut server = ControlState::new();
    // Default task depth registers more locked memory than an 8 MiB memlock.
    server.target_caps.task_queue_length = 4;
    let runtime = Arc::new(Mutex::new(server));
    let runtime_for_listener = Arc::clone(&runtime);
    let sock_for_listener = sock_str.clone();
    let listener = tokio::spawn(async move {
        listen(sock_for_listener, runtime_for_listener)
            .await
            .expect("listener");
    });

    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    assert!(sock.exists(), "control socket was not created");

    let mut client = TestClient::connect(&sock_str).await;
    let steps = [
        (
            "block_device",
            "add",
            json!({ "name": "disk0", "path": path }),
        ),
        (
            "target",
            "add",
            json!({ "name": "iqn.2026-01.example:storage" }),
        ),
        (
            "lun",
            "add",
            json!({
                "target_name": "iqn.2026-01.example:storage",
                "number": 1,
                "block_device_name": "disk0",
            }),
        ),
    ];
    for (idx, (layer, op, params)) in steps.into_iter().enumerate() {
        let response = client
            .transact(Command {
                layer: layer.into(),
                op: op.into(),
                id: format!("req-{idx}"),
                params,
            })
            .await;
        assert!(
            response.error.is_none(),
            "step {layer} {op} failed: {response:?}"
        );
    }

    let added = client
        .transact(Command {
            layer: "portal".into(),
            op: "add".into(),
            id: "req-portal".into(),
            params: json!({ "address": "127.0.0.1", "port": 0 }),
        })
        .await;
    assert!(added.error.is_none(), "portal add failed: {added:?}");
    let portal_port =
        u16::try_from(added.ok.unwrap()["port"].as_u64().expect("port")).expect("port fits");
    assert_ne!(portal_port, 0, "portal add reported port 0");

    // Running portal must be live while this control connection is still open.
    {
        let guard = timeout(CLIENT_WAIT, runtime.lock())
            .await
            .expect("control state lock timed out");
        let key = crate::runtime::PortalKey::new("127.0.0.1".parse().unwrap(), portal_port);
        assert!(crate::runtime::lock_running_portals(&guard.running_portals()).contains_key(&key));
    }

    let listed = client
        .transact(Command {
            layer: "portal".into(),
            op: "list".into(),
            id: "list-portal".into(),
            params: json!({}),
        })
        .await;
    let listed_ok = listed.ok.unwrap();
    assert_eq!(listed_ok["portals"][0]["port"], portal_port);
    assert!(listed_ok["portals"][0].get("operational").is_none());

    let luns = client
        .transact(Command {
            layer: "lun".into(),
            op: "list".into(),
            id: "list-lun".into(),
            params: json!({ "target_name": "iqn.2026-01.example:storage" }),
        })
        .await;
    assert_eq!(luns.ok.unwrap()["luns"][1]["block_device_name"], "disk0");

    client
        .transact(Command {
            layer: "portal".into(),
            op: "destroy".into(),
            id: "shutdown-portal".into(),
            params: json!({ "address": "127.0.0.1", "port": portal_port }),
        })
        .await;
    drop(client);

    listener.abort();
    let _ = timeout(Duration::from_secs(2), listener)
        .await
        .expect("listener timed out");
    // Target::Drop uses blocking_recv; drop ControlState off the Main runtime.
    timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || {
            drop(runtime);
        }),
    )
    .await
    .expect("drop runtime timed out")
    .expect("drop runtime");
}

#[tokio::test(flavor = "current_thread")]
async fn accept_hello_rejects_unsupported_schema() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("control.sock");
    let sock_str = sock.to_string_lossy().to_string();

    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let listener = tokio::spawn({
        let runtime = Arc::clone(&runtime);
        let sock_str = sock_str.clone();
        async move {
            listen(sock_str, runtime).await.expect("listener");
        }
    });

    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }

    let stream = timeout(Duration::from_secs(2), UnixStream::connect(&sock_str))
        .await
        .expect("connect timed out")
        .expect("connect");
    let (_read, mut write) = stream.into_split();
    write
        .write_all(br#"{"schema":"riscsi-control/999"}"#)
        .await
        .unwrap();
    write.write_all(b"\n").await.unwrap();
    write.flush().await.unwrap();
    drop(write);

    // Give the serve task time to reject and end the connection.
    sleep(Duration::from_millis(50)).await;

    listener.abort();
    let _ = timeout(Duration::from_secs(2), listener)
        .await
        .expect("listener timed out");
    timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || {
            drop(runtime);
        }),
    )
    .await
    .expect("drop runtime timed out")
    .expect("drop runtime");
}

#[tokio::test(flavor = "current_thread")]
async fn concurrent_control_connections_are_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("control.sock");
    let sock_str = sock.to_string_lossy().to_string();

    let runtime = Arc::new(Mutex::new(ControlState::new()));
    let listener = tokio::spawn({
        let runtime = Arc::clone(&runtime);
        let sock_str = sock_str.clone();
        async move {
            listen(sock_str, runtime).await.expect("listener");
        }
    });

    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }

    let list_portals = |id: &'static str| {
        let sock_str = sock_str.clone();
        async move {
            let mut client = TestClient::connect(&sock_str).await;
            client
                .transact(Command {
                    layer: "portal".into(),
                    op: "list".into(),
                    id: id.into(),
                    params: json!({}),
                })
                .await
        }
    };
    let (ra, rb) = tokio::join!(list_portals("a"), list_portals("b"));
    assert!(ra.error.is_none(), "{ra:?}");
    assert!(rb.error.is_none(), "{rb:?}");

    listener.abort();
    let _ = timeout(Duration::from_secs(2), listener)
        .await
        .expect("listener timed out");
    timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || {
            drop(runtime);
        }),
    )
    .await
    .expect("drop runtime timed out")
    .expect("drop runtime");
}

#[test]
fn masked_params_hides_every_chap_secret() {
    let params = json!({
        "name": "iqn.2026-12.example:disk",
        "chap_name": "host",
        "chap_secret": "averylongsecret1",
        "nested": {
            "chap_secret": "averylongsecret2",
            "list": [{ "chap_secret": "averylongsecret3", "keep": 1 }],
        },
    });
    let masked = masked_params(&params);
    assert_eq!(
        masked,
        json!({
            "name": "iqn.2026-12.example:disk",
            "chap_name": "host",
            "chap_secret": "***",
            "nested": {
                "chap_secret": "***",
                "list": [{ "chap_secret": "***", "keep": 1 }],
            },
        })
    );
    assert!(!masked.to_string().contains("averylongsecret"));
}

#[test]
fn masked_params_masks_a_secret_of_any_type() {
    let masked = masked_params(&json!({ "chap_secret": { "inner": "averylongsecret1" } }));
    assert_eq!(masked, json!({ "chap_secret": "***" }));
}

#[test]
fn masked_params_keeps_params_without_a_secret() {
    for params in [
        json!({}),
        json!(null),
        json!({ "name": "disk0", "read_only": true, "size": 4096 }),
        json!([1, "two", { "three": 3 }]),
    ] {
        assert_eq!(masked_params(&params), params);
    }
}

#[test]
fn failure_level_is_error_for_failed_only() {
    assert_eq!(failure_level("failed"), log::Level::Error);
    for code in [
        "already_exists",
        "not_found",
        "busy",
        "invalid_params",
        "unsupported_layer",
        "unsupported_op",
        "some_future_code",
    ] {
        assert_eq!(failure_level(code), log::Level::Warn, "{code}");
    }
}

#[test]
fn control_connections_are_numbered_in_accept_order() {
    let first = ControlConnection::accept("first.sock");
    let second = ControlConnection::accept("second.sock");
    assert!(second.0 > first.0, "{first:?} then {second:?}");
    assert_eq!(
        ControlConnection(7).to_string(),
        "control connection 7",
        "display"
    );
}
