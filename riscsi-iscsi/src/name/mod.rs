//! iSCSI name check (RFC 7143 4.2.7, ADR-0006).
//!
//! A name is accepted only in the form the RFC lets targets compare byte for
//! byte: lowercase, at most 223 bytes, of one of the three types. Names here
//! are ASCII only, narrower than the RFC, which also allows lowercase
//! non-ASCII stringprep output in Normalization Form C.

/// The longest iSCSI name, in bytes (RFC 7143 4.2.7.1).
pub const MAX_ISCSI_NAME_LENGTH: usize = 223;

/// Checks `name` as an iSCSI name. The error says what is wrong with it.
pub fn check_iscsi_name(name: &str) -> Result<(), &'static str> {
    if name.len() > MAX_ISCSI_NAME_LENGTH {
        return Err("is longer than 223 bytes");
    }
    if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err("has uppercase letters");
    }
    if !name.bytes().all(is_name_byte) {
        return Err("has a character other than a-z, 0-9, '.', '-' and ':'");
    }
    if let Some(rest) = name.strip_prefix("iqn.") {
        check_iqn(rest)
    } else if let Some(digits) = name.strip_prefix("eui.") {
        check_hex(digits, &[16], "an eui. name needs 16 hex digits")
    } else if let Some(digits) = name.strip_prefix("naa.") {
        check_hex(digits, &[16, 32], "a naa. name needs 16 or 32 hex digits")
    } else {
        Err("does not start with iqn., eui. or naa.")
    }
}

const fn is_name_byte(byte: u8) -> bool {
    matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b':')
}

/// `yyyy-mm.` and a naming authority (RFC 7143 4.2.7.4).
fn check_iqn(rest: &str) -> Result<(), &'static str> {
    const BAD_DATE: &str = "an iqn. name needs a yyyy-mm. date";
    let bytes = rest.as_bytes();
    if bytes.len() < 8 || bytes[4] != b'-' || bytes[7] != b'.' {
        return Err(BAD_DATE);
    }
    let digits = bytes[..4].iter().chain(&bytes[5..7]);
    if !digits.into_iter().all(u8::is_ascii_digit) {
        return Err(BAD_DATE);
    }
    if !matches!(&bytes[5..7], [b'0', b'1'..=b'9'] | [b'1', b'0'..=b'2']) {
        return Err("an iqn. name needs a month from 01 to 12");
    }
    if bytes.len() == 8 {
        return Err("an iqn. name needs a naming authority after its date");
    }
    Ok(())
}

fn check_hex(digits: &str, lengths: &[usize], message: &'static str) -> Result<(), &'static str> {
    let hex = digits
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    if hex && lengths.contains(&digits.len()) {
        Ok(())
    } else {
        Err(message)
    }
}

#[cfg(test)]
mod tests;
