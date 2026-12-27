use super::*;

#[test]
fn each_refusal_names_what_failed() {
    let cases = [
        (TargetError::Closing, "target is closing"),
        (TargetError::LunExists(3), "LUN 3 already exists"),
        (TargetError::LunNotFound(3), "LUN 3 not found"),
        (
            TargetError::LunInUse {
                lun: 3,
                holder: "a format is running",
            },
            "LUN 3 is still referenced: a format is running",
        ),
        (
            TargetError::UnboundWithError("io: Input/output error".into()),
            "Block Device unbound after an error: io: Input/output error",
        ),
        (
            TargetError::Refused("connection slots full".into()),
            "connection slots full",
        ),
    ];
    for (error, message) in cases {
        assert_eq!(error.to_string(), message);
    }
}

#[test]
fn a_message_is_a_plain_refusal() {
    assert_eq!(
        TargetError::from("session slots full"),
        TargetError::Refused("session slots full".into())
    );
    assert_eq!(
        TargetError::from(String::from("TSIH 1 already present")),
        TargetError::Refused("TSIH 1 already present".into())
    );
}
