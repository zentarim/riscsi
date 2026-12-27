//! The `riscsi-server(8)` page: a hand-written roff template with the
//! SYNOPSIS and OPTIONS sections that `clap_mangen` renders from [`Args`].
//!
//! Only tests and `examples/man.rs` build this module, so `clap_mangen` stays
//! a dev-dependency and out of the server binary.

use anyhow::{Result, bail};
use clap::CommandFactory;
use clap_mangen::Man;

use crate::cli::Args;

const SYNOPSIS_MARKER: &str = "@SYNOPSIS@";
const OPTIONS_MARKER: &str = "@OPTIONS@";

/// The page from `template`, with `@DATE@` and `@VERSION@` replaced and each
/// marker line replaced by its generated section.
pub fn render(template: &str, date: &str, version: &str) -> Result<String> {
    for marker in [SYNOPSIS_MARKER, OPTIONS_MARKER] {
        let count = template.lines().filter(|line| *line == marker).count();
        if count != 1 {
            bail!("the template holds {count} {marker} lines, not 1");
        }
    }
    let man = Man::new(Args::command());
    let mut synopsis = Vec::new();
    man.render_synopsis_section(&mut synopsis)?;
    let mut options = Vec::new();
    man.render_options_section(&mut options)?;
    let synopsis = String::from_utf8(synopsis)?;
    let options = String::from_utf8(options)?;
    let mut page = String::with_capacity(template.len() + synopsis.len() + options.len());
    for line in template.lines() {
        match line {
            SYNOPSIS_MARKER => page.push_str(&synopsis),
            OPTIONS_MARKER => page.push_str(&options),
            _ => {
                page.push_str(line);
                page.push('\n');
            }
        }
    }
    Ok(page.replace("@DATE@", date).replace("@VERSION@", version))
}

#[cfg(test)]
mod tests;
