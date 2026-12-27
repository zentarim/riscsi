//! The settings a Network Portal gives each connection it accepts: the TCP
//! settings of its socket (ADR-0147) and the NOP-In settings of the
//! Connection, which it keeps for its life (ADR-0148).

use super::tcp::{TcpSettings, TcpSettingsPatch};
use crate::target::NopConfig;

/// The settings of one Network Portal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PortalSettings {
    pub tcp: TcpSettings,
    pub nop: NopConfig,
}

/// The settings a `portal add` or `portal set` names. A field left out keeps
/// the value it patches.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
pub struct PortalSettingsPatch {
    #[serde(flatten)]
    pub tcp: TcpSettingsPatch,
    pub nop_idle_interval: Option<u64>,
    pub nop_response_timeout: Option<u64>,
}

impl PortalSettingsPatch {
    /// Whether the patch names no field.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// `base` with the fields this patch names, each checked against its
    /// range.
    pub fn applied_to(&self, base: PortalSettings) -> Result<PortalSettings, String> {
        let tcp = self.tcp.applied_to(base.tcp)?;
        let nop = NopConfig::from_secs(
            self.nop_idle_interval
                .unwrap_or_else(|| base.nop.interval_secs()),
            self.nop_response_timeout
                .unwrap_or_else(|| base.nop.response_timeout_secs()),
        )?;
        Ok(PortalSettings { tcp, nop })
    }
}

#[cfg(test)]
mod tests;
