//! Why the login state machine refused a login: the cause a warning names,
//! and the status detail of the Login Response that carries it (ADR-0143).

use std::fmt;

use crate::pdu::{
    LoginStage, STATUS_DETAIL_AUTH_FAILED, STATUS_DETAIL_AUTHORIZATION_FAILED, STATUS_DETAIL_MISC,
    STATUS_DETAIL_MISSING_FIELDS, STATUS_DETAIL_SESSION_DOES_NOT_EXIST,
    STATUS_DETAIL_TGT_NOT_FOUND, STATUS_DETAIL_VERSION_MISMATCH,
};
use crate::text::Echoed;

/// Why a login was refused. Each cause gives the status detail of its
/// Login Response, all of Status-Class initiator error, so a refusal site
/// cannot name one cause and send another code. The `Display` form is the
/// cause a warning names.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LoginRefusal {
    /// A login key declared or negotiated before in this Login Phase (RFC
    /// 7143 6.3).
    KeyRedeclared { key: String },
    /// A key of the other stage of the Login Phase (RFC 7143 6.3, 12, 13).
    KeyOutsideStage { key: String, stage: LoginStage },
    /// A key only a target sends, or one used in Full Feature Phase only.
    KeyNotForInitiatorLogin { key: String },
    /// A Leading Only key on a login that joins a Session (RFC 7143 6.3).
    LeadingOnlyKey { key: String },
    /// A value riscsi cannot accept, where a Reject would leave a default it
    /// cannot keep (RFC 7143 6.2.2, 7.12).
    ValueNotAdmissible { key: String, value: String },
    /// A Target offer the initiator moved to Full Feature Phase without
    /// answering (RFC 7143 6.3).
    OfferUnanswered { key: &'static str },
    /// CHAP keys outside the CHAP exchange.
    ChapKeysOutsideExchange,
    /// A key of KRB5 or SRP, authentication methods riscsi never selects
    /// (RFC 7143 12.1.1, 12.1.2).
    UnselectedMethodKey { key: String },
    /// A CHAP value that does not decode, or is too long.
    ChapValueMalformed { key: &'static str },
    /// A key the login needs and lacks, or left empty.
    MissingKey { key: &'static str },
    /// A SessionType that is neither Normal nor Discovery.
    SessionTypeUnknown { value: String },
    /// A Normal login to a TargetName that names no Target the initiator
    /// may reach.
    TargetNotFound,
    /// An InitiatorName outside the Target's Initiator ACL (ADR-0006).
    NotAuthorized,
    /// A non-zero TSIH that names no live Session (RFC 7143 6.3.1).
    NoSuchSession { tsih: u16 },
    /// A VersionMin above the one version riscsi speaks.
    VersionUnsupported { min: u8 },
    /// The AuthMethod list lacks the method the Initiator's credential
    /// needs, or the login asked for another before.
    AuthMethodRefused { wanted: &'static str },
    /// No AuthMethod, for an initiator with a credential, which must use
    /// CHAP (ADR-0130).
    AuthMethodMissing,
    /// The Operational stage before CHAP authenticated the initiator.
    OperationalBeforeChap,
    /// No CHAP algorithm riscsi supports in the CHAP_A list.
    ChapAlgorithmUnsupported { offered: String },
    /// A CHAP response for an initiator with no credential.
    ChapWithoutCredential,
    /// A CHAP_N other than the Initiator credential's name.
    ChapNameUnknown { name: String },
    /// A CHAP_R the credential's secret does not give.
    ChapResponseWrong,
    /// A CHAP challenge to a Target that has no credential to answer it.
    ChapTargetWithoutCredential,
}

impl LoginRefusal {
    /// The status detail of the Login Response that refuses the login.
    #[must_use]
    pub fn status_detail(&self) -> u8 {
        match self {
            Self::KeyRedeclared { .. }
            | Self::KeyOutsideStage { .. }
            | Self::KeyNotForInitiatorLogin { .. }
            | Self::LeadingOnlyKey { .. }
            | Self::ValueNotAdmissible { .. }
            | Self::OfferUnanswered { .. }
            | Self::ChapKeysOutsideExchange
            | Self::UnselectedMethodKey { .. }
            | Self::ChapValueMalformed { .. } => STATUS_DETAIL_MISC,
            Self::MissingKey { .. } | Self::SessionTypeUnknown { .. } => {
                STATUS_DETAIL_MISSING_FIELDS
            }
            Self::TargetNotFound => STATUS_DETAIL_TGT_NOT_FOUND,
            Self::NotAuthorized => STATUS_DETAIL_AUTHORIZATION_FAILED,
            Self::NoSuchSession { .. } => STATUS_DETAIL_SESSION_DOES_NOT_EXIST,
            Self::VersionUnsupported { .. } => STATUS_DETAIL_VERSION_MISMATCH,
            Self::AuthMethodRefused { .. }
            | Self::AuthMethodMissing
            | Self::OperationalBeforeChap
            | Self::ChapAlgorithmUnsupported { .. }
            | Self::ChapWithoutCredential
            | Self::ChapNameUnknown { .. }
            | Self::ChapResponseWrong
            | Self::ChapTargetWithoutCredential => STATUS_DETAIL_AUTH_FAILED,
        }
    }
}

impl fmt::Display for LoginRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.status_detail() == STATUS_DETAIL_AUTH_FAILED {
            formatter.write_str("authentication failed: ")?;
        }
        match self {
            Self::KeyRedeclared { key } => write!(formatter, "key {} declared twice", Echoed(key)),
            Self::KeyOutsideStage { key, stage } => {
                let stage = match stage {
                    LoginStage::SecurityNegotiation => "the Security stage",
                    LoginStage::LoginOperationalNegotiation => "the Operational stage",
                    LoginStage::FullFeaturePhase => "Full Feature Phase",
                };
                write!(formatter, "key {} sent in {stage}", Echoed(key))
            }
            Self::KeyNotForInitiatorLogin { key } => write!(
                formatter,
                "key {} is not one an initiator sends in a login",
                Echoed(key)
            ),
            Self::LeadingOnlyKey { key } => write!(
                formatter,
                "leading only key {} on a login that joins a Session",
                Echoed(key)
            ),
            Self::ValueNotAdmissible { key, value } => write!(
                formatter,
                "{} value \"{}\" not admissible",
                Echoed(key),
                Echoed(value)
            ),
            Self::OfferUnanswered { key } => {
                write!(formatter, "the Target's offer of {key} left unanswered")
            }
            Self::ChapKeysOutsideExchange => {
                formatter.write_str("CHAP keys outside the CHAP exchange")
            }
            Self::UnselectedMethodKey { key } => write!(
                formatter,
                "key {} belongs to an authentication method riscsi does not select",
                Echoed(key)
            ),
            Self::ChapValueMalformed { key } => write!(formatter, "{key} value malformed"),
            Self::MissingKey { key } => write!(formatter, "{key} missing"),
            Self::SessionTypeUnknown { value } => {
                write!(formatter, "SessionType value \"{}\" unknown", Echoed(value))
            }
            Self::TargetNotFound => formatter.write_str("no such target"),
            Self::NotAuthorized => formatter.write_str("not in its Initiator ACL"),
            Self::NoSuchSession { tsih } => write!(formatter, "no Session with TSIH {tsih:#06x}"),
            Self::VersionUnsupported { min } => {
                write!(formatter, "version {min} unsupported")
            }
            Self::AuthMethodRefused { wanted } => {
                write!(formatter, "AuthMethod list lacks {wanted}")
            }
            Self::AuthMethodMissing => formatter.write_str("CHAP required, no AuthMethod sent"),
            Self::OperationalBeforeChap => {
                formatter.write_str("Operational stage before CHAP authenticated")
            }
            Self::ChapAlgorithmUnsupported { offered } => write!(
                formatter,
                "no supported algorithm in CHAP_A \"{}\"",
                Echoed(offered)
            ),
            Self::ChapWithoutCredential => {
                formatter.write_str("CHAP response without an Initiator credential")
            }
            Self::ChapNameUnknown { name } => {
                write!(formatter, "CHAP_N \"{}\" unknown", Echoed(name))
            }
            Self::ChapResponseWrong => formatter.write_str("CHAP_R does not match the secret"),
            Self::ChapTargetWithoutCredential => {
                formatter.write_str("CHAP challenge to a Target without a credential")
            }
        }
    }
}

#[cfg(test)]
mod tests;
