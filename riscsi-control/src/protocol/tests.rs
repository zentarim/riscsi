use super::*;

#[test]
fn hello_round_trip() {
    let hello = Hello {
        schema: SchemaId::current(),
    };
    let json = serde_json::to_string(&hello).expect("serialize hello");
    let decoded: Hello = serde_json::from_str(&json).expect("deserialize hello");
    assert_eq!(decoded, hello);
    assert_eq!(decoded.schema.as_str(), CURRENT_SCHEMA_ID);
}

#[test]
fn sample_command_round_trip() {
    let command = Command {
        layer: "daemon".to_owned(),
        op: "show".to_owned(),
        id: "req-1".to_owned(),
        params: serde_json::json!({}),
    };
    let json = serde_json::to_string(&command).expect("serialize command");
    let decoded: Command = serde_json::from_str(&json).expect("deserialize command");
    assert_eq!(decoded, command);
}

#[test]
fn sample_success_response_round_trip() {
    let response = Response::success("req-1", serde_json::Value::Bool(true));
    let json = serde_json::to_string(&response).expect("serialize response");
    let decoded: Response = serde_json::from_str(&json).expect("deserialize response");
    assert_eq!(decoded, response);
    assert_eq!(decoded.ok, Some(serde_json::Value::Bool(true)));
    assert!(decoded.error.is_none());
}

#[test]
fn sample_error_response_round_trip() {
    let response = Response::failure(
        "req-1",
        ControlError {
            code: "not_found".to_owned(),
            message: "target does not exist".to_owned(),
        },
    );
    let json = serde_json::to_string(&response).expect("serialize response");
    let decoded: Response = serde_json::from_str(&json).expect("deserialize response");
    assert_eq!(decoded, response);
    assert!(decoded.ok.is_none());
    assert_eq!(
        decoded.error.as_ref().map(|error| error.code.as_str()),
        Some("not_found")
    );
}
