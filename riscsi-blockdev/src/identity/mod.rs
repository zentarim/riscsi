//! Named Block Device identity.

use crate::error::Error;

/// A control-plane Block Device name.
///
/// Identifies a first-class Block Device in config and LUN bindings. The
/// server opens the backend when the Block Device is added, before any LUN
/// binds it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BlockDeviceName(String);

impl BlockDeviceName {
    /// Construct a Block Device name after validation.
    pub fn new(name: impl Into<String>) -> Result<Self, Error> {
        let name = name.into();
        validate_name(&name)?;
        Ok(Self(name))
    }

    /// Borrow the name as UTF-8.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for BlockDeviceName {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

fn validate_name(name: &str) -> Result<(), Error> {
    if name.is_empty() {
        return Err(Error::InvalidName("name must not be empty".into()));
    }
    if name.chars().any(char::is_whitespace) {
        return Err(Error::InvalidName(
            "name must not contain whitespace".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
