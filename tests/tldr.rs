#![cfg(feature = "cli")]
//! `hallpass tldr` and the end of `hallpass --help`: the quick reference is
//! printed, every command line in it runs as written, and its VALUES match
//! what the program does.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const NOW: &str = "2026-11-20T09:00:00Z";

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .env_remove("HALLPASS_FORMAT")
        .env("HOME", dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .env("HALLPASS_UNSAFE_TEST_CLOCK", NOW)
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run hallpass")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn private(path: &Path, text: &str) {
    fs::write(path, text).expect("write");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("mode");
    // A pass written less than 250 ms ago is read again until it settles.
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(5);
    fs::File::options()
        .write(true)
        .open(path)
        .and_then(|f| f.set_modified(past))
        .expect("backdate");
}

/// The pass of the README's two-minute example.
fn readme_pass() -> String {
    let readme = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("README.md"))
        .expect("README");
    let block = readme
        .split("```toml\n")
        .nth(1)
        .and_then(|rest| rest.split("```").next())
        .expect("the README's toml block");
    block.to_owned()
}

fn tldr_text() -> String {
    let dir = tempfile::tempdir().expect("dir");
    let out = run(dir.path(), &["tldr"]);
    assert_eq!(out.status.code(), Some(0));
    stdout(&out)
}

/// The commands in the text: a line (after any `N. ` or prose) holding
/// `hallpass `, joined across `\` line ends, cut at a comment or an arrow.
fn commands(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        let Some(at) = trimmed.find("hallpass ") else {
            continue;
        };
        let mut command = trimmed[at..].to_owned();
        while let Some(head) = command.strip_suffix('\\') {
            command = format!("{head} {}", lines.next().expect("continuation").trim());
        }
        let command = command.split("  #").next().unwrap_or_default();
        let command = command.split(" \u{2192} ").next().unwrap_or_default();
        out.push(command.trim().to_owned());
    }
    out
}

/// The placeholders of the PATTERNS section filled with the example's values.
fn filled(command: &str) -> Vec<String> {
    command
        .split_whitespace()
        .skip(1)
        .map(|word| match word {
            "P" => "engagement.pass.toml",
            "COUNTER" => "calls",
            "TARGET" => "192.0.2.10:5060/udp",
            "RUN/UNIT" => "run-1/unit-1",
            other => other,
        })
        .map(str::to_owned)
        .collect()
}

#[test]
fn tldr_prints_the_text_and_json_carries_it() {
    let dir = tempfile::tempdir().expect("dir");
    let text = tldr_text();
    assert_eq!(text, include_str!("../src/tldr.txt"));
    assert!(text.starts_with("QUICK REFERENCE\n"));
    let out = run(dir.path(), &["--format", "json", "tldr"]);
    let json: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(json["kind"], "tldr");
    assert_eq!(json["text"], text);
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn help_ends_with_the_quick_reference_and_stays_short() {
    let dir = tempfile::tempdir().expect("dir");
    let out = run(dir.path(), &["--help"]);
    let help = stdout(&out);
    let tldr = tldr_text();
    assert!(help.contains(tldr.trim_end()), "{help}");
    // The steps, the topic names and the exit-code block are gone.
    assert!(!help.contains("\nSteps\n"), "{help}");
    assert!(!help.contains("Exit codes"), "{help}");
    assert!(!help.contains("pass-file, targets"), "{help}");
    assert!(help.contains("hallpass help topics"), "{help}");
    assert!(
        help.contains("  tldr "),
        "tldr is in the command list:\n{help}"
    );
    assert!(help.chars().count() < 5000, "{} characters", help.len());
    assert!(tldr.len() < 3200, "{} bytes", tldr.len());
}

#[test]
fn short_help_is_a_summary_and_long_help_has_the_guide() {
    let dir = tempfile::tempdir().expect("dir");
    let short = stdout(&run(dir.path(), &["-h"]));
    assert!(short.contains("Usage: hallpass"), "{short}");
    assert!(short.contains("  spend "), "{short}");
    assert!(
        short.ends_with("Quick reference: hallpass tldr. Everything: hallpass --help.\n"),
        "{short}"
    );
    assert!(!short.contains("QUICK REFERENCE"), "{short}");
    assert!(short.lines().count() < 32, "{short}");
    // `help` is the same page as `--help`.
    let long = stdout(&run(dir.path(), &["--help"]));
    assert_eq!(
        stdout(&run(dir.path(), &["help"])).trim_end(),
        long.trim_end()
    );

    let spend = stdout(&run(dir.path(), &["spend", "-h"]));
    assert!(spend.contains("Options:\n"), "{spend}");
    for part in ["\nExample\n", "\nSteps\n", "\nNext:", "\nMore:"] {
        assert!(!spend.contains(part), "{part:?} in -h:\n{spend}");
    }
    let spend_long = stdout(&run(dir.path(), &["spend", "--help"]));
    for part in ["\nExample\n", "\nSteps\n", "\nNext:", "\nMore:"] {
        assert!(spend_long.contains(part), "{part:?} missing:\n{spend_long}");
    }
}

#[test]
fn global_options_have_their_own_heading_after_the_command_options() {
    let dir = tempfile::tempdir().expect("dir");
    for args in [
        &["-h"][..],
        &["--help"],
        &["spend", "-h"],
        &["spend", "--help"],
        &["ledger", "adopt", "-h"],
        &["help", "pass", "diff"],
    ] {
        let page = stdout(&run(dir.path(), args));
        let heading = page.find("\nGlobal options:\n").expect(&page);
        let own = page.find("\nOptions:\n").expect(&page);
        assert!(own < heading, "{args:?}:\n{page}");
        let (before, after) = page.split_at(heading);
        assert!(!before.contains("--format"), "{args:?}:\n{page}");
        for flag in ["--format", "--json", "--verbose"] {
            assert!(after.contains(flag), "{args:?} {flag}:\n{page}");
        }
        assert!(!before.contains("--verbose"), "{args:?}:\n{page}");
    }
}

#[test]
fn every_command_in_the_quick_reference_runs_as_it_says() {
    let text = tldr_text();
    let commands = commands(&text);
    assert!(commands.len() >= 14, "{commands:?}");

    // init writes a template into a fresh directory; the rest use the README pass.
    let fresh = tempfile::tempdir().expect("dir");
    let dir = tempfile::tempdir().expect("dir");
    // One more call than the README's pass has, for the batch line below.
    private(
        &dir.path().join("engagement.pass.toml"),
        &readme_pass().replace("calls = 6", "calls = 7"),
    );
    private(&dir.path().join("new.toml"), &readme_pass());
    private(&dir.path().join("old.toml"), &readme_pass());
    // The batch line of the quick reference reads this file.
    std::fs::write(
        dir.path().join("units.jsonl"),
        "{\"charges\":[{\"counter\":\"calls\",\"n\":1}],\"to\":\"192.0.2.10:5060/udp\",\"caller_ref\":\"batch-1/unit-1\"}\n",
    )
    .expect("units");

    let mut recorded_refs = Vec::new();
    for command in &commands {
        let argv = filled(command);
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let is_init = argv.first() == Some(&"init");
        let at = if is_init { fresh.path() } else { dir.path() };
        let out = run(at, &argv);
        let code = out.status.code().expect("exit code");
        let shown = format!(
            "`{command}`\n{}{}",
            stdout(&out),
            String::from_utf8_lossy(&out.stderr)
        );
        // A guarded caller reference is new the first time and a duplicate after.
        let guarded = argv.contains(&"--require-new-ref");
        let reference = argv
            .iter()
            .position(|w| *w == "--caller-ref")
            .map(|i| argv[i + 1].to_owned());
        let expect = match (&reference, guarded) {
            (Some(r), true) if recorded_refs.contains(r) => 2,
            _ => 0,
        };
        assert_eq!(code, expect, "{shown}");
        if let (Some(r), true) = (reference, guarded) {
            if expect == 0 {
                assert!(stdout(&out).contains("RECORDED") || stdout(&out).contains("allowed"));
                recorded_refs.push(r);
            } else {
                assert!(
                    stdout(&out).contains("REFUSED") || stdout(&out).contains("refused"),
                    "{shown}"
                );
            }
        }
        if is_init {
            assert!(fresh.path().join("engagement.pass.toml").exists());
        }
    }
    assert_eq!(recorded_refs.len(), 1);
}

/// The text after a VALUES label.
fn value_line<'a>(text: &'a str, label: &str) -> &'a str {
    text.lines()
        .find_map(|l| l.trim_start().strip_prefix(label))
        .unwrap_or_else(|| panic!("no {label} line"))
        .trim()
}

#[test]
fn the_values_match_the_program() {
    let text = tldr_text();
    let dir = tempfile::tempdir().expect("dir");
    private(&dir.path().join("engagement.pass.toml"), &readme_pass());
    let pass = "engagement.pass.toml";

    // protocol: tcp | udp
    assert_eq!(value_line(&text, "protocol"), "tcp | udp");
    for proto in ["tcp", "udp"] {
        let to = format!("192.0.2.10:5060/{proto}");
        let out = run(dir.path(), &["permits", "--pass", pass, "--to", &to]);
        assert_ne!(out.status.code(), Some(1), "{proto}");
    }
    let out = run(
        dir.path(),
        &["permits", "--pass", pass, "--to", "192.0.2.10:5060/icmp"],
    );
    assert_eq!(out.status.code(), Some(1));

    // --to examples parse, as the text writes them.
    let to_line = value_line(&text, "--to");
    for example in ["192.0.2.10:443/tcp", "[2001:db8::1]:53/udp@ns.example.org"] {
        assert!(to_line.contains(example), "{to_line}");
        let out = run(dir.path(), &["permits", "--pass", pass, "--to", example]);
        assert_ne!(out.status.code(), Some(1), "{example}");
    }

    // exit: 0 ok, 1 error, 2 refused
    assert!(value_line(&text, "exit").starts_with("0 ok \u{b7} 1 error \u{b7} 2 refused"));
    let json = |args: &[&str]| {
        let mut all = vec!["--json"];
        all.extend_from_slice(args);
        let out = run(dir.path(), &all);
        let v: Value = serde_json::from_slice(&out.stdout).expect("json");
        (out.status.code().expect("code"), v)
    };
    // result: every value spend emits, each seen from the program. The
    // tldr line lists exactly those, before its "(JSON" note.
    let mut seen = BTreeSet::new();
    let (code, v) = json(&[
        "spend",
        "--pass",
        pass,
        "calls",
        "--dry-run",
        "--to",
        "192.0.2.10:5060/udp",
    ]);
    assert_eq!((code, v["result"].as_str()), (0, Some("would-allow")));
    seen.insert("would-allow".to_owned());
    let (code, v) = json(&[
        "spend",
        "--pass",
        pass,
        "calls",
        "--to",
        "192.0.2.11:5060/udp",
    ]);
    assert_eq!((code, v["result"].as_str()), (2, Some("refused")));
    seen.insert("refused".to_owned());
    let (code, v) = json(&["spend", "--pass", "missing.toml", "calls"]);
    assert_eq!((code, v["result"].as_str()), (1, Some("error")));
    seen.insert("error".to_owned());
    let (code, v) = json(&[
        "spend",
        "--pass",
        pass,
        "calls",
        "--to",
        "192.0.2.10:5060/udp",
    ]);
    assert_eq!((code, v["result"].as_str()), (0, Some("allowed")));
    assert!(v["seq"].as_u64().is_some_and(|s| s > 0), "{v}");
    seen.insert("allowed".to_owned());
    let listed: BTreeSet<String> = value_line(&text, "result")
        .split("(JSON")
        .next()
        .unwrap_or_default()
        .split('|')
        .map(|v| v.trim().to_owned())
        .collect();
    assert_eq!(listed, seen, "{text}");
}
