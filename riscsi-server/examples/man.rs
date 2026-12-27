//! Writes the `riscsi-server(8)` page to stdout:
//! `cargo run -p riscsi-server --example man -- TEMPLATE DATE VERSION`.

#[allow(dead_code)]
#[path = "../src/cli/mod.rs"]
mod cli;

#[path = "../src/cli/man/mod.rs"]
mod man;

use std::io::Write;

use anyhow::{Context, Result, bail};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [template, date, version] = args.as_slice() else {
        bail!("usage: man TEMPLATE DATE VERSION");
    };
    let text = std::fs::read_to_string(template).with_context(|| format!("read {template}"))?;
    let page = man::render(&text, date, version)?;
    std::io::stdout().write_all(page.as_bytes())?;
    Ok(())
}
