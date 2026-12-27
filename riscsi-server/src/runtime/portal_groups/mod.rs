//! The Portal Groups of a Target: which Network Portals reach it, and the
//! Target Portal Group Tag each of them gives a Connection (RFC 7143 4.4,
//! ADR-0138).

use std::collections::HashSet;

use riscsi_iscsi::DEFAULT_TARGET_PORTAL_GROUP_TAG;

use super::{NetworkPortal, PortalKey};

/// The Portal Groups of a Target.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum PortalGroups {
    /// The Target names none, and has one Portal Group, with tag 1, that
    /// holds every Running portal, now and later.
    #[default]
    All,
    /// The Target names its Portal Groups, sorted by tag. Each portal is in
    /// one of them at most. An empty list reaches the Target through no
    /// portal.
    Named(Vec<PortalGroup>),
}

/// One Portal Group a Target names: its tag and its portals, sorted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalGroup {
    pub tag: u16,
    pub portals: Vec<PortalKey>,
}

/// A Running portal through which a Target is reached, and the tag of its
/// Portal Group there: what a SendTargets `TargetAddress` gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupPortal {
    pub portal: NetworkPortal,
    pub tag: u16,
}

impl PortalGroups {
    /// Portal Groups a Target names. A tag is 1 to 65535, since it is also
    /// the relative target port identifier of its Target port, where 0 is
    /// reserved (SPC-3 3.1.88, ADR-0117). Tags are unique within the Target,
    /// a group holds a portal at least, a portal on port 0 never matches a
    /// Running portal, and a portal is in one group at most (RFC 7143 4.4).
    pub fn named(groups: Vec<PortalGroup>) -> Result<Self, String> {
        let mut tags = HashSet::new();
        let mut portals = HashSet::new();
        let mut sorted = Vec::with_capacity(groups.len());
        for mut group in groups {
            if group.tag == 0 {
                return Err("portal group tag 0 is reserved: a tag is 1 to 65535".into());
            }
            if !tags.insert(group.tag) {
                return Err(format!("portal group tag {} is named twice", group.tag));
            }
            if group.portals.is_empty() {
                return Err(format!("portal group {} names no portal", group.tag));
            }
            for portal in &group.portals {
                if portal.port == 0 {
                    return Err(format!(
                        "portal group {}: portal {portal} has port 0",
                        group.tag
                    ));
                }
                if !portals.insert(*portal) {
                    return Err(format!(
                        "portal {portal} is named twice in the portal groups"
                    ));
                }
            }
            group
                .portals
                .sort_by_key(|portal| (portal.address, portal.port));
            sorted.push(group);
        }
        sorted.sort_by_key(|group| group.tag);
        Ok(Self::Named(sorted))
    }

    /// The tag of the Portal Group that `portal` is in, or None when it
    /// reaches the Target through no group.
    #[must_use]
    pub fn tag_of(&self, portal: &PortalKey) -> Option<u16> {
        match self {
            Self::All => Some(DEFAULT_TARGET_PORTAL_GROUP_TAG),
            Self::Named(groups) => groups
                .iter()
                .find(|group| group.portals.contains(portal))
                .map(|group| group.tag),
        }
    }

    /// The tag of each Portal Group, which is each Target port of the
    /// Target, whether or not a portal of it is running.
    #[must_use]
    pub fn tags(&self) -> Vec<u16> {
        match self {
            Self::All => vec![DEFAULT_TARGET_PORTAL_GROUP_TAG],
            Self::Named(groups) => groups.iter().map(|group| group.tag).collect(),
        }
    }

    /// Each of `running` that reaches the Target, with the tag of its group,
    /// by group and then in the order of `running`.
    #[must_use]
    pub fn reach(&self, running: &[NetworkPortal]) -> Vec<GroupPortal> {
        match self {
            Self::All => running
                .iter()
                .map(|portal| GroupPortal {
                    portal: portal.clone(),
                    tag: DEFAULT_TARGET_PORTAL_GROUP_TAG,
                })
                .collect(),
            Self::Named(groups) => groups
                .iter()
                .flat_map(|group| {
                    running
                        .iter()
                        .filter(|portal| group.portals.contains(&portal.key))
                        .map(|portal| GroupPortal {
                            portal: portal.clone(),
                            tag: group.tag,
                        })
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests;
