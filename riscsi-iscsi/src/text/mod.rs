//! iSCSI text key encoding for Login and Text PDU data segments.
//!
//! Keys are encoded as null-terminated `Key=Value` pairs. Values may be
//! comma-separated preference lists (for example `AuthMethod=None,CHAP`).
//! Targets respond to unknown keys or rejected values with `Key=NotUnderstood`
//! or `Key=Reject` respectively.

use std::fmt;
use std::ops::RangeInclusive;

use crate::error::Error;

mod sequence;

pub use sequence::{
    CompleteRequest, MAX_REQUEST_TEXT, Received, SequenceCause, SequenceRefusal, TextNegotiation,
    TextPart, TextRequestHeader,
};

/// Wire value indicating the target does not understand a key.
pub const NOT_UNDERSTOOD: &str = "NotUnderstood";

/// Wire value indicating the target rejects a key's proposed value.
pub const REJECT: &str = "Reject";

/// One `Key=Value` pair from a text data segment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TextKey {
    pub key: String,
    pub value: String,
}

/// Parsed or assembled text negotiation keys.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TextKeys {
    pairs: Vec<TextKey>,
}

impl TextKeys {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn pairs(&self) -> &[TextKey] {
        &self.pairs
    }

    pub fn push(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.pairs.push(TextKey {
            key: key.into(),
            value: value.into(),
        });
    }

    /// Returns the value for the first matching key, if present.
    #[must_use]
    pub fn lookup(&self, key: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|pair| pair.key == key)
            .map(|pair| pair.value.as_str())
    }

    /// Parses null-terminated `Key=Value` pairs from a login/text data segment.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| Error::InvalidPdu("text keys are not valid UTF-8"))?;
        let mut pairs = Vec::new();
        for segment in text.split('\0').filter(|segment| !segment.is_empty()) {
            let (key, value) = segment
                .split_once('=')
                .ok_or(Error::InvalidPdu("truncated or malformed text key"))?;
            if key.is_empty() {
                return Err(Error::InvalidPdu("empty text key name"));
            }
            pairs.push(TextKey {
                key: key.to_owned(),
                value: value.to_owned(),
            });
        }
        Ok(Self { pairs })
    }

    /// Serializes pairs as null-terminated `Key=Value` entries.
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for pair in &self.pairs {
            out.extend_from_slice(pair.key.as_bytes());
            out.push(b'=');
            out.extend_from_slice(pair.value.as_bytes());
            out.push(b'\0');
        }
        out
    }

    /// Appends `Key=NotUnderstood` to a response text segment.
    pub fn push_not_understood(&mut self, key: impl Into<String>) {
        self.push(key, NOT_UNDERSTOOD);
    }

    /// Appends `Key=Reject` to a response text segment.
    pub fn push_reject(&mut self, key: impl Into<String>) {
        self.push(key, REJECT);
    }
}

/// Formats `Key=NotUnderstood` for a response text segment.
#[must_use]
pub fn not_understood(key: &str) -> String {
    format!("{key}={NOT_UNDERSTOOD}")
}

/// Formats `Key=Reject` for a response text segment.
#[must_use]
pub fn reject(key: &str) -> String {
    format!("{key}={REJECT}")
}

/// Why a key was answered `Reject` or `NotUnderstood`, which a log line names
/// (ADR-0143).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyAnswerCause {
    /// `Reject`: the value is not one this side accepts, and the key keeps
    /// its default.
    NotAdmissible,
    /// `Reject`: an obsolete marker key (RFC 7143 13.25), which an
    /// initiator of RFC 3720 sends in every login.
    Obsolete,
    /// `Reject`: a key that cannot be negotiated in Full Feature Phase: one
    /// Leading Only, Initialize Only, sent by the target only, or a security
    /// key.
    NotNegotiable,
    /// `Reject`: `SendTargets` in a request that holds other keys too (RFC
    /// 7143 Appendix C).
    NotAlone,
    /// `NotUnderstood`: a key this side does not know.
    NotUnderstood,
}

impl KeyAnswerCause {
    /// The value that answers the key.
    #[must_use]
    pub const fn wire_value(self) -> &'static str {
        match self {
            Self::NotAdmissible | Self::Obsolete | Self::NotNegotiable | Self::NotAlone => REJECT,
            Self::NotUnderstood => NOT_UNDERSTOOD,
        }
    }
}

/// A key answered `Reject` or `NotUnderstood`, with the value the initiator
/// sent. It displays as the outcome of a log line, the key and value echoed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyAnswer {
    pub key: String,
    pub value: String,
    pub cause: KeyAnswerCause,
}

impl fmt::Display for KeyAnswer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (key, value) = (Echoed(&self.key), Echoed(&self.value));
        match self.cause {
            KeyAnswerCause::NotAdmissible => write!(
                formatter,
                "answered Reject: {key} value \"{value}\" not admissible"
            ),
            KeyAnswerCause::Obsolete => write!(
                formatter,
                "answered Reject: obsolete key {key} value \"{value}\""
            ),
            KeyAnswerCause::NotNegotiable => write!(
                formatter,
                "answered Reject: {key} value \"{value}\" not negotiable in Full Feature Phase"
            ),
            KeyAnswerCause::NotAlone => write!(
                formatter,
                "answered Reject: {key} value \"{value}\" sent with other keys"
            ),
            KeyAnswerCause::NotUnderstood => write!(
                formatter,
                "answered NotUnderstood: key \"{key}\" value \"{value}\""
            ),
        }
    }
}

/// The most bytes of one initiator string a log line echoes: RFC 7143's
/// default limit on one value (6.1). An iSCSI name is at most 223.
pub const ECHOED_MAX_BYTES: usize = 255;

/// Text an initiator sent, as a log line echoes it: escaped, so that a newline
/// or another control character cannot forge a line, and cut at
/// [`ECHOED_MAX_BYTES`] with a `...` marker.
#[derive(Clone, Copy, Debug)]
pub struct Echoed<'a>(pub &'a str);

impl fmt::Display for Echoed<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut end = self.0.len().min(ECHOED_MAX_BYTES);
        while !self.0.is_char_boundary(end) {
            end -= 1;
        }
        write!(formatter, "{}", self.0[..end].escape_debug())?;
        if end < self.0.len() {
            formatter.write_str("...")?;
        }
        Ok(())
    }
}

/// Splits a comma-separated negotiation preference list.
#[must_use]
pub fn split_preference_list(value: &str) -> Vec<&str> {
    value.split(',').collect()
}

/// The value of a numerical key: a decimal-constant or a hex-constant (RFC
/// 7143 6.1). `None` for any other text, or one past `u64`.
#[must_use]
pub fn parse_numerical(value: &str) -> Option<u64> {
    if let Some(digits) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        return u64::from_str_radix(digits, 16).ok();
    }
    // A decimal-constant is 0, or starts with a non-zero digit.
    let decimal = value == "0"
        || (value.bytes().all(|byte| byte.is_ascii_digit()) && !value.starts_with('0'));
    if value.is_empty() || !decimal {
        return None;
    }
    value.parse().ok()
}

/// A numerical-value (RFC 7143 6.1) within `range`. `None` for any other
/// text, or a value outside `range`, however large.
#[must_use]
pub fn parse_numerical_in<T>(value: &str, range: &RangeInclusive<T>) -> Option<T>
where
    T: TryFrom<u64> + PartialOrd,
{
    parse_numerical(value)
        .and_then(|number| T::try_from(number).ok())
        .filter(|number| range.contains(number))
}

/// The bytes of a binary value encoded as a hex-constant or a base64-constant
/// (RFC 7143 6.1). A decimal-constant has no implicit length, so it encodes
/// no binary value of a key that gives none. `None` for any other text.
#[must_use]
pub fn decode_binary(value: &str) -> Option<Vec<u8>> {
    if let Some(digits) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        return decode_hex(digits);
    }
    if let Some(encoded) = value
        .strip_prefix("0b")
        .or_else(|| value.strip_prefix("0B"))
    {
        return decode_base64(encoded);
    }
    None
}

/// A binary value as a hex-constant (RFC 7143 6.1).
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(2 + 2 * bytes.len());
    text.push_str("0x");
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

/// `n` hex digits are (n + 1) / 2 bytes, so an odd count has a leading zero
/// digit (RFC 7143 6.1).
fn decode_hex(digits: &str) -> Option<Vec<u8>> {
    if digits.is_empty() {
        return None;
    }
    let mut nibbles = Vec::with_capacity(digits.len() + 1);
    if !digits.len().is_multiple_of(2) {
        nibbles.push(0);
    }
    for digit in digits.chars() {
        nibbles.push(u8::try_from(digit.to_digit(16)?).ok()?);
    }
    Some(
        nibbles
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[high, low]| (high << 4) | low)
            .collect(),
    )
}

/// RFC 4648 base64 with its padding.
fn decode_base64(encoded: &str) -> Option<Vec<u8>> {
    let bytes = encoded.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let padding = bytes.iter().rev().take_while(|&&byte| byte == b'=').count();
    if padding > 2 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let (quads, _) = bytes.as_chunks::<4>();
    let last = quads.len() - 1;
    for (idx, quad) in quads.iter().enumerate() {
        let pad = if idx == last { padding } else { 0 };
        let mut group = 0_u32;
        for (position, &byte) in quad.iter().enumerate() {
            let sextet = if position >= 4 - pad {
                0
            } else {
                base64_sextet(byte)?
            };
            group = (group << 6) | u32::from(sextet);
        }
        let [_, first, second, third] = group.to_be_bytes();
        out.extend_from_slice(&[first, second, third][..3 - pad]);
    }
    Some(out)
}

fn base64_sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// One chunk of a Text Response data segment (RFC 7143 C/F/TTT continuation).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TextChunk {
    pub data: Vec<u8>,
    pub final_bit: bool,
    pub continue_bit: bool,
    pub ttt: u32,
}

/// Remaining bytes of a Text Response being split across PDUs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TextContinuation {
    payload: Vec<u8>,
    offset: usize,
    itt: u32,
    ttt: u32,
    finished: bool,
}

impl TextContinuation {
    /// Starts a transfer for `payload` associated with `itt` and a non-reserved `ttt`.
    #[must_use]
    pub fn begin(payload: Vec<u8>, itt: u32, ttt: u32) -> Self {
        Self {
            payload,
            offset: 0,
            itt,
            ttt,
            finished: false,
        }
    }

    #[must_use]
    pub const fn itt(&self) -> u32 {
        self.itt
    }

    #[must_use]
    pub const fn ttt(&self) -> u32 {
        self.ttt
    }

    #[must_use]
    pub const fn is_finished(&self) -> bool {
        self.finished
    }

    /// Takes the next chunk of at most `mrdsl` bytes. Returns `None` if finished or `mrdsl` is 0.
    pub fn take_chunk(&mut self, mrdsl: usize) -> Option<TextChunk> {
        if self.finished || mrdsl == 0 {
            return None;
        }
        let remaining = self.payload.len() - self.offset;
        let len = remaining.min(mrdsl);
        let data = self.payload[self.offset..self.offset + len].to_vec();
        self.offset += len;
        let last = self.offset >= self.payload.len();
        if last {
            self.finished = true;
        }
        Some(TextChunk {
            data,
            final_bit: last,
            continue_bit: !last,
            ttt: if last {
                crate::pdu::RESERVED_TTT
            } else {
                self.ttt
            },
        })
    }
}

#[cfg(test)]
mod tests;
