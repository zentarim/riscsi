//! CLI argument parsing for `riscsi-server`.

use clap::Parser;

/// Default Unix control socket path.
pub const DEFAULT_CONTROL_SOCKET: &str = "/var/run/riscsi/control.sock";

/// `riscsi-server` command-line interface.
#[derive(Debug, Parser)]
#[command(name = "riscsi-server", about = "riscsi iSCSI target daemon")]
pub struct Args {
    /// Control endpoint to listen on. Repeat to bind multiple endpoints.
    /// Use `-` for stdin/stdout (testing). Defaults to `/var/run/riscsi/control.sock`
    /// when omitted.
    #[arg(
        long = "control-socket",
        action = clap::ArgAction::Append,
        default_value = DEFAULT_CONTROL_SOCKET
    )]
    pub control_sockets: Vec<String>,
}

/// Deduplicates identical socket values while preserving first-seen order.
pub fn dedupe_control_sockets(sockets: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(sockets.len());
    for socket in sockets {
        if seen.insert(socket.clone()) {
            out.push(socket);
        }
    }
    out
}

#[cfg(test)]
mod man;

#[cfg(test)]
mod tests;
