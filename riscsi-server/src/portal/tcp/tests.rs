use std::net::{TcpListener, TcpStream};
use std::os::fd::AsFd;

use super::*;

/// The accepted end of a loopback connection, with its client end.
fn accepted() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let client = TcpStream::connect(listener.local_addr().expect("local addr")).expect("connect");
    let (server, _) = listener.accept().expect("accept");
    (server, client)
}

#[test]
fn defaults_are_the_kernel_keepalive_values_and_no_user_timeout() {
    assert_eq!(
        TcpSettings::default(),
        TcpSettings {
            keepalive_idle: 7200,
            keepalive_interval: 75,
            keepalive_count: 9,
            user_timeout: 0,
        }
    );
}

#[test]
fn user_timeout_limit_fits_an_int_in_milliseconds() {
    assert_eq!(MAX_TCP_USER_TIMEOUT_SECS, 2_147_483);
    assert!(i32::try_from(u64::from(MAX_TCP_USER_TIMEOUT_SECS) * 1000).is_ok());
    assert!(i32::try_from(u64::from(MAX_TCP_USER_TIMEOUT_SECS + 1) * 1000).is_err());
}

#[test]
fn empty_patch_keeps_base() {
    let patch = TcpSettingsPatch::default();
    let base = TcpSettings {
        keepalive_idle: 1,
        keepalive_interval: 2,
        keepalive_count: 3,
        user_timeout: 4,
    };
    assert_eq!(patch.applied_to(base), Ok(base));
}

#[test]
fn patch_replaces_only_named_fields() {
    let patch = TcpSettingsPatch {
        tcp_keepalive_interval: Some(10),
        tcp_user_timeout: Some(30),
        ..TcpSettingsPatch::default()
    };
    assert_eq!(
        patch.applied_to(TcpSettings::default()),
        Ok(TcpSettings {
            keepalive_interval: 10,
            user_timeout: 30,
            ..TcpSettings::default()
        })
    );
}

#[test]
fn patch_accepts_range_ends() {
    let low = TcpSettingsPatch {
        tcp_keepalive_idle: Some(0),
        tcp_keepalive_interval: Some(1),
        tcp_keepalive_count: Some(1),
        tcp_user_timeout: Some(0),
    };
    assert!(low.applied_to(TcpSettings::default()).is_ok());
    let high = TcpSettingsPatch {
        tcp_keepalive_idle: Some(32767),
        tcp_keepalive_interval: Some(32767),
        tcp_keepalive_count: Some(127),
        tcp_user_timeout: Some(2_147_483),
    };
    assert!(high.applied_to(TcpSettings::default()).is_ok());
}

#[test]
fn patch_refuses_values_out_of_range() {
    let cases = [
        (
            TcpSettingsPatch {
                tcp_keepalive_idle: Some(32768),
                ..TcpSettingsPatch::default()
            },
            "tcp_keepalive_idle must be 0 to 32767",
        ),
        (
            TcpSettingsPatch {
                tcp_keepalive_interval: Some(0),
                ..TcpSettingsPatch::default()
            },
            "tcp_keepalive_interval must be 1 to 32767",
        ),
        (
            TcpSettingsPatch {
                tcp_keepalive_count: Some(128),
                ..TcpSettingsPatch::default()
            },
            "tcp_keepalive_count must be 1 to 127",
        ),
        (
            TcpSettingsPatch {
                tcp_user_timeout: Some(2_147_484),
                ..TcpSettingsPatch::default()
            },
            "tcp_user_timeout must be 0 to 2147483",
        ),
        (
            TcpSettingsPatch {
                tcp_keepalive_count: Some(u64::MAX),
                ..TcpSettingsPatch::default()
            },
            "tcp_keepalive_count must be 1 to 127",
        ),
    ];
    for (patch, message) in cases {
        assert_eq!(
            patch.applied_to(TcpSettings::default()),
            Err(message.to_owned())
        );
    }
}

#[test]
fn apply_sets_keepalive_and_user_timeout() {
    let (server, _client) = accepted();
    let settings = TcpSettings {
        keepalive_idle: 600,
        keepalive_interval: 20,
        keepalive_count: 4,
        user_timeout: 90,
    };
    settings.apply(server.as_fd()).expect("apply");
    assert_eq!(
        SocketTcpOptions::read(server.as_fd()),
        SocketTcpOptions {
            keepalive: true,
            keepalive_idle: 600,
            keepalive_interval: 20,
            keepalive_count: 4,
            user_timeout_ms: 90_000,
        }
    );
}

#[test]
fn apply_defaults_sets_kernel_values_explicitly() {
    let (server, _client) = accepted();
    TcpSettings::default().apply(server.as_fd()).expect("apply");
    let options = SocketTcpOptions::read(server.as_fd());
    assert!(options.keepalive);
    assert_eq!(
        (
            options.keepalive_idle,
            options.keepalive_interval,
            options.keepalive_count,
            options.user_timeout_ms
        ),
        (7200, 75, 9, 0)
    );
}

#[test]
fn idle_zero_leaves_keepalive_off() {
    let (server, _client) = accepted();
    let settings = TcpSettings {
        keepalive_idle: 0,
        keepalive_interval: 12345,
        keepalive_count: 4,
        user_timeout: 0,
    };
    settings.apply(server.as_fd()).expect("apply");
    let options = SocketTcpOptions::read(server.as_fd());
    assert!(!options.keepalive);
    assert_ne!(options.keepalive_interval, 12345, "interval set while off");
    assert_eq!(options.user_timeout_ms, 0);
}

#[test]
fn apply_on_a_non_socket_names_the_option() {
    let file = std::fs::File::open("/dev/null").expect("open /dev/null");
    let error = TcpSettings::default()
        .apply(file.as_fd())
        .expect_err("setsockopt on a file");
    assert!(
        error.to_string().starts_with("SO_KEEPALIVE: "),
        "error: {error}"
    );
}
