//! `riscsi-server` — iSCSI target daemon entry point.

#[cfg(test)]
mod alloc_count;

mod cli;
mod connection_close;
mod control_dispatch;
mod control_listen;
mod discovery;
mod pdu_io;
mod portal;
mod random;
mod runtime;
mod service_notify;
mod target;
mod text_keys;

use anyhow::Result;
use clap::Parser;

fn main() -> Result<()> {
    // Without RUST_LOG, warnings show too: they name the requests riscsi
    // refused.
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();

    let args = cli::Args::parse();
    let control_sockets = cli::dedupe_control_sockets(args.control_sockets);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(runtime::run(control_sockets));
    // A stdio control task blocks a thread in `read(0)`, and a plain drop would
    // wait for it until stdin closes.
    runtime.shutdown_background();
    result
}
