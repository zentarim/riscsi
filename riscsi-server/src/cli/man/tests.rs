use super::*;

const TEMPLATE: &str = include_str!("../../../../packaging/man/riscsi-server.8.in");

fn page() -> String {
    render(TEMPLATE, "2026-12-06", "0.1.0").expect("render")
}

fn roff_literal(text: &str) -> String {
    text.replace('-', "\\-")
}

#[test]
fn every_option_appears_with_its_help() {
    let page = page();
    let mut command = Args::command();
    command.build();
    let mut seen = 0;
    for arg in command.get_arguments() {
        let long = arg.get_long().expect("every option has a long flag");
        let flag = roff_literal(&format!("--{long}"));
        assert!(page.contains(&flag), "{flag} is missing from the page");
        let help = arg.get_help().expect("every option has help").to_string();
        let first_line = help.lines().next().expect("help has a line");
        let first_words: String = first_line
            .split_whitespace()
            .take(3)
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            page.contains(&roff_literal(&first_words)),
            "the help of --{long} is missing from the page"
        );
        seen += 1;
    }
    assert!(
        seen >= 2,
        "expected --control-socket and --help, saw {seen}"
    );
}

#[test]
fn synopsis_and_options_come_before_the_hand_written_sections() {
    let page = page();
    let synopsis = page.find(".SH SYNOPSIS").expect("SYNOPSIS");
    let description = page.find(".SH DESCRIPTION").expect("DESCRIPTION");
    let options = page.find(".SH OPTIONS").expect("OPTIONS");
    let signals = page.find(".SH SIGNALS").expect("SIGNALS");
    assert!(synopsis < description && description < options && options < signals);
}

#[test]
fn markers_date_and_version_are_replaced() {
    let page = page();
    for marker in ["@SYNOPSIS@", "@OPTIONS@", "@DATE@", "@VERSION@"] {
        assert!(!page.contains(marker), "{marker} is left in the page");
    }
    assert!(page.contains("\"2026-12-06\" \"riscsi 0.1.0\""));
}

#[test]
fn a_missing_marker_is_refused() {
    let error = render(".TH X 8\n@SYNOPSIS@\n", "d", "v").expect_err("no @OPTIONS@");
    assert_eq!(
        error.to_string(),
        "the template holds 0 @OPTIONS@ lines, not 1"
    );
}

#[test]
fn a_repeated_marker_is_refused() {
    let error = render("@SYNOPSIS@\n@SYNOPSIS@\n@OPTIONS@\n", "d", "v").expect_err("two");
    assert_eq!(
        error.to_string(),
        "the template holds 2 @SYNOPSIS@ lines, not 1"
    );
}
