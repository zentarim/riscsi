use super::*;

fn patch(params: serde_json::Value) -> PortalSettingsPatch {
    serde_json::from_value(params).expect("patch")
}

#[test]
fn defaults_send_no_pings_and_wait_thirty_seconds() {
    let settings = PortalSettings::default();
    assert_eq!(settings.tcp, TcpSettings::default());
    assert_eq!(settings.nop.interval_secs(), 0);
    assert_eq!(settings.nop.response_timeout_secs(), 30);
}

#[test]
fn an_empty_patch_names_nothing() {
    assert!(patch(serde_json::json!({})).is_empty());
    assert!(!patch(serde_json::json!({ "nop_idle_interval": 0 })).is_empty());
    assert!(!patch(serde_json::json!({ "tcp_user_timeout": 0 })).is_empty());
}

#[test]
fn a_patch_changes_only_the_fields_it_names() {
    let base = patch(serde_json::json!({
        "nop_idle_interval": 5,
        "nop_response_timeout": 9,
        "tcp_keepalive_idle": 60,
    }))
    .applied_to(PortalSettings::default())
    .expect("first patch");
    let patched = patch(serde_json::json!({ "nop_idle_interval": 7 }))
        .applied_to(base)
        .expect("second patch");
    assert_eq!(patched.nop.interval_secs(), 7);
    assert_eq!(patched.nop.response_timeout_secs(), 9);
    assert_eq!(patched.tcp.keepalive_idle, 60);
}

#[test]
fn a_zero_response_timeout_is_refused() {
    let error = patch(serde_json::json!({ "nop_response_timeout": 0 }))
        .applied_to(PortalSettings::default())
        .expect_err("zero timeout");
    assert!(error.contains("nop_response_timeout"), "{error}");
}

#[test]
fn a_tcp_value_out_of_range_is_refused() {
    let error = patch(serde_json::json!({ "tcp_keepalive_count": 0 }))
        .applied_to(PortalSettings::default())
        .expect_err("zero count");
    assert!(error.contains("tcp_keepalive_count"), "{error}");
}
