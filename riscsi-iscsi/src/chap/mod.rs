//! CHAP algorithms and responses (RFC 1994, RFC 7143 12.1.3).
//!
//! The digests are written here, not taken from a crate (ADR-0028).

mod credential;
mod md5;

pub use credential::{
    ChapCredential, ChapCredentials, ChapDirection, ChapScope, ChapSecret, MAX_CHAP_NAME_LEN,
    MAX_SECRET_LEN, MIN_SECRET_LEN, check_distinct,
};

use crate::text::split_preference_list;

/// A CHAP algorithm, by its `CHAP_A` number (RFC 1994, RFC 7143 12.1.3).
///
/// Each algorithm riscsi supports is one variant, listed in
/// [`ChapAlgorithm::SUPPORTED`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChapAlgorithm {
    /// CHAP with MD5, the algorithm every implementation must support.
    Md5,
}

impl ChapAlgorithm {
    /// The algorithms riscsi accepts.
    pub const SUPPORTED: &[Self] = &[Self::Md5];

    /// The `CHAP_A` number.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Md5 => 5,
        }
    }

    /// The first algorithm in `offered`, a `CHAP_A` list in the initiator's
    /// order of preference, that riscsi supports.
    #[must_use]
    pub fn select(offered: &str) -> Option<Self> {
        split_preference_list(offered).into_iter().find_map(|item| {
            Self::SUPPORTED
                .iter()
                .copied()
                .find(|algorithm| algorithm.code().to_string() == item)
        })
    }

    /// The response to `challenge` under `identifier` and `secret`: the
    /// digest of the identifier, the secret and the challenge (RFC 1994 4.1).
    #[must_use]
    pub fn response(self, identifier: u8, secret: &[u8], challenge: &[u8]) -> Vec<u8> {
        match self {
            Self::Md5 => {
                let mut digest = md5::Md5::new();
                digest.update(&[identifier]);
                digest.update(secret);
                digest.update(challenge);
                digest.finish().to_vec()
            }
        }
    }
}

/// The bytes of the challenge a Target sends.
pub const CHALLENGE_LEN: usize = 16;

/// The most bytes of a received `CHAP_C` or `CHAP_R` (RFC 7143 12.1.3).
pub const MAX_BINARY_LEN: usize = 1024;

/// The `CHAP_I` and `CHAP_C` a Target sends in one login, drawn at random by
/// the Login task.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChapChallenge {
    pub identifier: u8,
    pub challenge: [u8; CHALLENGE_LEN],
}

/// Whether `received` equals `expected`, in a time that depends on their
/// lengths only, so a response cannot be guessed byte by byte.
#[must_use]
pub fn responses_match(expected: &[u8], received: &[u8]) -> bool {
    if expected.len() != received.len() {
        return false;
    }
    let difference = expected
        .iter()
        .zip(received)
        .fold(0_u8, |acc, (left, right)| acc | (left ^ right));
    std::hint::black_box(difference) == 0
}

#[cfg(test)]
mod tests;
