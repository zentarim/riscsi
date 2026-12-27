//! iSCSI protocol errors.

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid PDU: {0}")]
    InvalidPdu(&'static str),

    #[error("login failed: {0}")]
    LoginFailed(&'static str),

    #[error("authentication failed")]
    AuthenticationFailed,

    #[error("unsupported auth method: {0}")]
    UnsupportedAuthMethod(String),
}

#[cfg(test)]
mod tests;
