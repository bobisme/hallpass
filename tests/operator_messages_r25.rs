//! Operator-facing messages (bn-1mls): a counted cut-short line has its own
//! code (`torn-line-counted`), every numeric option names its unit and range
//! instead of a raw Rust parse error, and a non-ASCII host name shows each
//! character with its code point.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Output};
use std::time::{Duration, SystemTime};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const CLOCK: &str = "HALLPASS_UNSAFE_TEST_CLOCK";
const NOW: &str = "2026-11-20T09:00:00Z";

fn pass_text(id: &str, names: &str) -> String {
    format!(
        r#"format = 1
id = "{id}"
name = "Message check"

[approval]
owner = "Pat Owner, Example Corp"
reference = "email of 2026-11-18"
operator = "Sam Tester"
valid_from = 2026-11-20T08:00:00Z
valid_until = 2026-11-20T17:00:00Z
revoked = false

[[destination]]
label = "web"
address = "192.0.2.10"
protocol = "tcp"
ports = [443]
{names}
[ceilings]
calls = 50
"#
    )
}

/// A pass in a fresh directory with its own state directory.
struct Case {
    dir: tempfile::TempDir,
}

impl Case {
    fn new(id: &str, names: &str) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir(dir.path().join("home")).expect("home");
        let pass = dir.path().join("p.toml");
        fs::write(&pass, pass_text(id, names)).expect("write");
        fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("chmod");
        fs::File::options()
            .write(true)
            .open(&pass)
            .and_then(|f| f.set_modified(SystemTime::now() - Duration::from_secs(10)))
            .expect("backdate");
        Self { dir }
    }

    fn run(&self, args: &[&str]) -> Output {
        let home = self.dir.path().join("home");
        Command::new(BIN)
            .args(args)
            .current_dir(self.dir.path())
            .env("HOME", &home)
            .env("XDG_STATE_HOME", home.join("state"))
            .env(CLOCK, NOW)
            .output()
            .expect("run hallpass")
    }

    fn json(&self, args: &[&str]) -> Value {
        let mut all = vec!["--json"];
        all.extend_from_slice(args);
        let out = self.run(&all);
        serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stdout)))
    }

    fn spend(&self, times: usize) {
        for _ in 0..times {
            let out = self.run(&[
                "spend",
                "--pass",
                "p.toml",
                "calls",
                "--to",
                "192.0.2.10:443/tcp",
            ]);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    fn ledger(&self) -> std::path::PathBuf {
        self.dir.path().join("p.toml.ledger")
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn a_counted_cut_short_line_has_its_own_code() {
    let case = Case::new("msgs-counted-1", "");
    case.spend(3);
    let ledger = case.ledger();
    let len = fs::metadata(&ledger).expect("ledger").len();
    fs::OpenOptions::new()
        .write(true)
        .open(&ledger)
        .and_then(|f| f.set_len(len - 5))
        .expect("cut the last line short");

    let reply = case.json(&[
        "ledger",
        "repair",
        "--pass",
        "p.toml",
        "--drop-torn-tail",
        "--preview",
    ]);
    assert_eq!(reply["result"], "error", "{reply}");
    assert_eq!(reply["error"]["code"], "torn-line-counted", "{reply}");
    let message = reply["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("the witness recorded sequence 3"),
        "{message}"
    );
    assert!(message.contains("Nothing was changed"), "{message}");
    // The ledger was not cut: the bytes are still there.
    assert_eq!(fs::metadata(&ledger).expect("ledger").len(), len - 5);
}

#[test]
fn a_bad_duration_names_the_unit_and_range() {
    let case = Case::new("msgs-duration-1", "");
    let out = case.run(&[
        "permits",
        "--pass",
        "p.toml",
        "--to",
        "192.0.2.10:443/tcp",
        "--duration",
        "1h",
    ]);
    let text = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(
        text.contains(
            r#""1h" is not a whole number of seconds: write digits only, with no unit letters, a number from 0 to 4294967295"#
        ),
        "{text}"
    );
    assert!(!text.contains("invalid digit"), "{text}");
}

#[test]
fn a_duration_over_the_limit_says_so_with_the_range() {
    let case = Case::new("msgs-duration-2", "");
    let out = case.run(&[
        "spend",
        "--pass",
        "p.toml",
        "calls",
        "--to",
        "192.0.2.10:443/tcp",
        "--duration",
        "99999999999999999",
    ]);
    let text = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(
        text.contains(
            r#""99999999999999999" is over the limit: a whole number of seconds from 0 to 4294967295"#
        ),
        "{text}"
    );
    assert!(!text.contains("too large"), "{text}");
}

#[test]
fn every_numeric_option_names_its_unit_and_range() {
    let case = Case::new("msgs-numbers-1", "");
    let cases: [(&[&str], &str); 4] = [
        (
            &[
                "ledger",
                "show",
                "--pass",
                "p.toml",
                "--lock-timeout-ms",
                "1s",
            ],
            r#""1s" is not a whole number of milliseconds"#,
        ),
        (
            &["ledger", "show", "--pass", "p.toml", "--tail", "1x"],
            r#""1x" is not a whole number of entries"#,
        ),
        (
            &[
                "ledger",
                "show",
                "--pass",
                "p.toml",
                "--since",
                "99999999999999999999999",
            ],
            r#""99999999999999999999999" is over the limit: a whole number of sequence numbers from 0 to 18446744073709551615"#,
        ),
        (
            &[
                "ledger",
                "references",
                "--pass",
                "p.toml",
                "--adoption",
                "4.5",
                "--references",
                "r.json",
            ],
            r#""4.5" is not a whole number of sequence numbers"#,
        ),
    ];
    for (args, expected) in cases {
        let out = case.run(args);
        let text = stderr(&out);
        assert!(text.contains(expected), "{args:?}: {text}");
        assert!(!text.contains("invalid digit"), "{args:?}: {text}");
        assert!(!text.contains("number too large"), "{args:?}: {text}");
    }
}

#[test]
fn a_leading_zero_still_gets_its_own_advice() {
    let case = Case::new("msgs-zero-1", "");
    let out = case.run(&["ledger", "show", "--pass", "p.toml", "--tail", "018"]);
    let text = stderr(&out);
    assert!(text.contains("has a leading zero"), "{text}");
    assert!(text.contains("for example 18"), "{text}");
}

#[test]
fn a_non_ascii_name_shows_the_character_and_its_code_point() {
    let names = "names = [\"b\u{fc}cher.example.org\"]\n";
    let case = Case::new("msgs-name-1", names);
    let out = case.run(&["check", "--pass", "p.toml"]);
    let text = stderr(&out) + &String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("`b\u{fc}cher.example.org` has non-ASCII characters: \u{fc} (U+00FC);"),
        "{text}"
    );
    assert!(!text.contains("\\u{fc}"), "{text}");
}

#[test]
fn a_hidden_character_in_a_name_keeps_its_escape() {
    // A Cyrillic letter is shown; a zero-width space is still an escape.
    let names = "names = [\"\u{430}pp\u{200b}.example.org\"]\n";
    let case = Case::new("msgs-name-2", names);
    let out = case.run(&["check", "--pass", "p.toml"]);
    let text = stderr(&out) + &String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("\u{430} (U+0430)"), "{text}");
    assert!(text.contains("\\u{200b}"), "{text}");
    assert!(
        text.contains("a Unicode format character (U+200B)"),
        "{text}"
    );
    assert!(!text.contains('\u{200b}'), "{text}");
}
