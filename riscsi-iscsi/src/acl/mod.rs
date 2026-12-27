//! The Initiator ACL of a Target (ADR-0006): which InitiatorNames may log in
//! to it and see it in Discovery SendTargets.

use std::collections::BTreeSet;

use crate::name::check_iscsi_name;

/// `any`, or a set of iSCSI names. An empty set authorizes nobody.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum InitiatorAcl {
    #[default]
    Any,
    Names(BTreeSet<String>),
}

impl InitiatorAcl {
    /// A set of `names`. Each must be a valid iSCSI name, and none may repeat.
    pub fn from_names(names: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut set = BTreeSet::new();
        for name in names {
            if let Err(reason) = check_iscsi_name(&name) {
                return Err(format!("initiator name {name:?} {reason}"));
            }
            if set.contains(&name) {
                return Err(format!("initiator name {name:?} is listed twice"));
            }
            set.insert(name);
        }
        Ok(Self::Names(set))
    }

    /// Whether `initiator_name` may log in. Names compare byte for byte
    /// (RFC 7143 4.2.7.1).
    #[must_use]
    pub fn authorizes(&self, initiator_name: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Names(names) => names.contains(initiator_name),
        }
    }

    /// Whether `initiator_name` may hold an Initiator credential of this
    /// Target: an ACL of `any` holds none, and a set only its own names
    /// (ADR-0130).
    pub fn admits_credential(&self, initiator_name: &str) -> Result<(), String> {
        match self {
            Self::Any => {
                Err("an Initiator ACL of any holds no credentials: list the initiator first".into())
            }
            Self::Names(names) if !names.contains(initiator_name) => Err(format!(
                "initiator {initiator_name:?} is not in the Initiator ACL"
            )),
            Self::Names(_) => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests;
