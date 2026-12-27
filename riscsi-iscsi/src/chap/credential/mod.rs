//! CHAP credentials: Initiator credentials by InitiatorName, and one Target
//! credential, held by a Target or for Discovery (ADR-0130), and
//! the check that keeps the two directions' secrets apart across the daemon.

use std::collections::BTreeMap;
use std::fmt;

use crate::acl::InitiatorAcl;

/// The fewest bytes of a CHAP secret: the 96 bits below which RFC 7143 9.2.1
/// asks for IPsec.
pub const MIN_SECRET_LEN: usize = 12;
/// The most bytes of a CHAP secret.
pub const MAX_SECRET_LEN: usize = 255;
/// The most bytes of a CHAP name.
pub const MAX_CHAP_NAME_LEN: usize = 255;

/// A CHAP secret: 12 to 255 bytes of printable ASCII, without spaces. Its
/// `Debug` form never shows it.
#[derive(Clone, Eq, PartialEq)]
pub struct ChapSecret(String);

impl ChapSecret {
    pub fn new(secret: String) -> Result<Self, String> {
        if !(MIN_SECRET_LEN..=MAX_SECRET_LEN).contains(&secret.len()) {
            return Err(format!(
                "a CHAP secret must be {MIN_SECRET_LEN} to {MAX_SECRET_LEN} bytes"
            ));
        }
        if !secret.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err("a CHAP secret must be printable ASCII without spaces".into());
        }
        Ok(Self(secret))
    }

    /// The secret's octets, as CHAP digests them.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for ChapSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ChapSecret(..)")
    }
}

/// A CHAP name and its secret.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChapCredential {
    name: String,
    secret: ChapSecret,
}

impl ChapCredential {
    /// `name` is the `CHAP_N` value: 1 to 255 bytes without control
    /// characters.
    pub fn new(name: String, secret: ChapSecret) -> Result<Self, String> {
        if name.is_empty() || name.len() > MAX_CHAP_NAME_LEN {
            return Err(format!(
                "a CHAP name must be 1 to {MAX_CHAP_NAME_LEN} bytes"
            ));
        }
        if name.chars().any(char::is_control) {
            return Err("a CHAP name must not hold control characters".into());
        }
        Ok(Self { name, secret })
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub const fn secret(&self) -> &ChapSecret {
        &self.secret
    }
}

/// The CHAP credentials of one Target, or of Discovery.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ChapCredentials {
    initiators: BTreeMap<String, ChapCredential>,
    target: Option<ChapCredential>,
}

impl ChapCredentials {
    /// The Initiator credential of `initiator_name`. A login from it must
    /// authenticate with CHAP.
    #[must_use]
    pub fn initiator(&self, initiator_name: &str) -> Option<&ChapCredential> {
        self.initiators.get(initiator_name)
    }

    /// Each InitiatorName that has a credential, sorted, with it.
    pub fn initiators(&self) -> impl Iterator<Item = (&str, &ChapCredential)> {
        self.initiators
            .iter()
            .map(|(name, credential)| (name.as_str(), credential))
    }

    /// The credential the Target answers target authentication with.
    #[must_use]
    pub const fn target(&self) -> Option<&ChapCredential> {
        self.target.as_ref()
    }

    /// Give `initiator_name` `credential`. Returns whether it changed. The
    /// caller checks first that no Target credential in the daemon holds its
    /// secret ([`check_distinct`]), and a Target that its Initiator ACL
    /// admits the name ([`InitiatorAcl::admits_credential`]).
    pub fn set_initiator(&mut self, initiator_name: &str, credential: ChapCredential) -> bool {
        if self.initiators.get(initiator_name) == Some(&credential) {
            return false;
        }
        self.initiators
            .insert(initiator_name.to_owned(), credential);
        true
    }

    /// Remove the credential of `initiator_name`. Returns whether it had one.
    pub fn clear_initiator(&mut self, initiator_name: &str) -> bool {
        self.initiators.remove(initiator_name).is_some()
    }

    /// Set the Target credential. Returns whether it changed. The caller
    /// checks first that no Initiator credential in the daemon holds its
    /// secret ([`check_distinct`]).
    pub fn set_target(&mut self, credential: ChapCredential) -> bool {
        if self.target.as_ref() == Some(&credential) {
            return false;
        }
        self.target = Some(credential);
        true
    }

    /// Remove the Target credential. Returns whether there was one.
    pub fn clear_target(&mut self) -> bool {
        self.target.take().is_some()
    }

    /// Drop the credential of each InitiatorName `acl` no longer lists, and
    /// return those names.
    pub fn follow_acl(&mut self, acl: &InitiatorAcl) -> Vec<String> {
        let dropped: Vec<String> = self
            .initiators
            .keys()
            .filter(|name| !acl_lists(acl, name))
            .cloned()
            .collect();
        for name in &dropped {
            self.initiators.remove(name);
        }
        dropped
    }
}

/// Where a set of CHAP credentials is held.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChapScope<'a> {
    /// A Target, by its TargetName (ADR-0130).
    Target(&'a str),
    /// Discovery, for the whole daemon (ADR-0130).
    Discovery,
}

/// Which side a CHAP credential authenticates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChapDirection {
    /// An Initiator credential: the initiator authenticates to the Target.
    Initiator,
    /// A Target credential: the Target authenticates to the initiator.
    Target,
}

/// Check that no credential of the other direction in `sets`, every set of
/// the daemon, holds `secret`, which is about to be set for `direction`: RFC
/// 7143 9.2.1 forbids one secret for both. One direction may share a secret
/// across sets. The error names the credential that holds it, and never
/// quotes the secret.
pub fn check_distinct<'a>(
    sets: impl IntoIterator<Item = (ChapScope<'a>, &'a ChapCredentials)>,
    direction: ChapDirection,
    secret: &ChapSecret,
) -> Result<(), String> {
    for (scope, credentials) in sets {
        let holder = match direction {
            ChapDirection::Initiator => credentials
                .target
                .as_ref()
                .filter(|target| target.secret == *secret)
                .map(|_| target_holder(scope)),
            ChapDirection::Target => credentials
                .initiators
                .iter()
                .find(|(_, initiator)| initiator.secret == *secret)
                .map(|(initiator_name, _)| initiator_holder(scope, initiator_name)),
        };
        if let Some(holder) = holder {
            return Err(format!(
                "an Initiator secret and a Target secret must differ: {holder} holds it"
            ));
        }
    }
    Ok(())
}

fn target_holder(scope: ChapScope<'_>) -> String {
    match scope {
        ChapScope::Target(target_name) => format!("the Target credential of target {target_name}"),
        ChapScope::Discovery => "the Discovery Target credential".into(),
    }
}

fn initiator_holder(scope: ChapScope<'_>, initiator_name: &str) -> String {
    match scope {
        ChapScope::Target(target_name) => {
            format!("the Initiator credential of {initiator_name} on target {target_name}")
        }
        ChapScope::Discovery => format!("the Discovery credential of {initiator_name}"),
    }
}

fn acl_lists(acl: &InitiatorAcl, initiator_name: &str) -> bool {
    match acl {
        InitiatorAcl::Any => false,
        InitiatorAcl::Names(names) => names.contains(initiator_name),
    }
}

#[cfg(test)]
mod tests;
