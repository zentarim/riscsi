use super::*;

#[test]
fn accepts_each_type() {
    for name in [
        "iqn.2026-11.com.example:host-a",
        "iqn.1994-05.com.redhat:5f3a1c",
        "iqn.2001-04.com.example",
        "eui.02004567a425678d",
        "naa.52004567ba64678d",
        "naa.62004567ba64678d0123456789abcdef",
    ] {
        assert_eq!(check_iscsi_name(name), Ok(()), "{name}");
    }
}

#[test]
fn refuses_uppercase_even_in_hex() {
    assert_eq!(
        check_iscsi_name("eui.02004567A425678D"),
        Err("has uppercase letters")
    );
    assert_eq!(
        check_iscsi_name("iqn.2026-11.com.Example"),
        Err("has uppercase letters")
    );
}

#[test]
fn refuses_other_characters() {
    for name in [
        "iqn.2026-11.com.example host",
        "iqn.2026-11.com.example\thost",
        "iqn.2026-11.com.example_host",
        "iqn.2026-11.com.example,host",
        "iqn.2026-11.com.ex\u{e4}mple",
    ] {
        assert_eq!(
            check_iscsi_name(name),
            Err("has a character other than a-z, 0-9, '.', '-' and ':'"),
            "{name:?}"
        );
    }
}

#[test]
fn refuses_a_missing_type() {
    for name in ["", "any", "none", "host-a", "iqn", "iqn2026-11.com.example"] {
        assert_eq!(
            check_iscsi_name(name),
            Err("does not start with iqn., eui. or naa."),
            "{name:?}"
        );
    }
}

#[test]
fn caps_the_length_at_223_bytes() {
    let prefix = "iqn.2026-11.com.example:";
    let longest = format!(
        "{prefix}{}",
        "a".repeat(MAX_ISCSI_NAME_LENGTH - prefix.len())
    );
    assert_eq!(check_iscsi_name(&longest), Ok(()));
    let longer = format!("{longest}a");
    assert_eq!(check_iscsi_name(&longer), Err("is longer than 223 bytes"));
}

#[test]
fn checks_the_iqn_date() {
    for name in [
        "iqn.",
        "iqn.2026",
        "iqn.2026-11",
        "iqn.2026-1.com.example",
        "iqn.26-11.com.example",
        "iqn.2026-11:com.example",
        "iqn.20a6-11.com.example",
    ] {
        assert_eq!(
            check_iscsi_name(name),
            Err("an iqn. name needs a yyyy-mm. date"),
            "{name:?}"
        );
    }
    for name in ["iqn.2026-00.com.example", "iqn.2026-13.com.example"] {
        assert_eq!(
            check_iscsi_name(name),
            Err("an iqn. name needs a month from 01 to 12"),
            "{name:?}"
        );
    }
    assert_eq!(
        check_iscsi_name("iqn.2026-11."),
        Err("an iqn. name needs a naming authority after its date")
    );
}

#[test]
fn checks_the_hex_digits() {
    for name in [
        "eui.02004567a425678",
        "eui.02004567a425678d0",
        "eui.02004567a425678g",
    ] {
        assert_eq!(
            check_iscsi_name(name),
            Err("an eui. name needs 16 hex digits"),
            "{name:?}"
        );
    }
    for name in ["naa.52004567ba64678", "naa.52004567ba64678d01", "naa."] {
        assert_eq!(
            check_iscsi_name(name),
            Err("a naa. name needs 16 or 32 hex digits"),
            "{name:?}"
        );
    }
}
