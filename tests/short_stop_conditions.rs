//! Short messages keep their stop conditions and their dependencies
//! (bn-1ad9): "moved to another account on purpose: do not adopt" is in the
//! default ledger-missing error, doctor step and `adopt --preview` warnings;
//! a sentence that refers to another is shown with it or not at all; no
//! short message points "above" or "below"; the README sample is the real
//! output.

#![cfg(feature = "cli")]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::time::{Duration, SystemTime};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const NOW: &str = "2026-11-20T09:00:00Z";
const MOVED: &str = "do not adopt or spend here: that account now holds the count";

const PASS: &str = r#"format = 1
id = "example-2026-11"
name = "Example voice edge"

[approval]
owner = "Pat Owner, Example Corp"
reference = "email of 2026-11-18"
operator = "Sam Tester"
valid_from = 2026-11-20T08:00:00Z
valid_until = 2026-11-20T17:00:00Z
revoked = false

[[destination]]
label = "sip-edge"
address = "192.0.2.10"
protocol = "udp"
ports = [5060, "10000-10100"]

[ceilings]
calls = 6
"#;

struct Case {
    dir: tempfile::TempDir,
}

impl Case {
    /// `engagement.pass.toml` with one spend, then its ledger moved away.
    fn new(clock: &str) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir(dir.path().join("home")).expect("home");
        let case = Self { dir };
        let pass = case.dir.path().join("engagement.pass.toml");
        fs::write(&pass, PASS).expect("write");
        fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("chmod");
        fs::File::options()
            .write(true)
            .open(&pass)
            .expect("open")
            .set_modified(SystemTime::now() - Duration::from_secs(3600))
            .expect("backdate");
        let (rc, _, err) = case.run(
            &[
                "spend",
                "--pass",
                "engagement.pass.toml",
                "calls",
                "--to",
                "192.0.2.10:5060/udp",
            ],
            clock,
        );
        assert_eq!(rc, 0, "{err}");
        case
    }

    fn lose_ledger(&self) {
        fs::rename(
            self.dir.path().join("engagement.pass.toml.ledger"),
            self.dir.path().join("elsewhere.ledger"),
        )
        .expect("move ledger");
    }

    /// Exit code, stdout and stderr; `clock` is the test clock or "".
    fn run(&self, args: &[&str], clock: &str) -> (i32, String, String) {
        let mut cmd = Command::new(BIN);
        cmd.args(args)
            .current_dir(self.dir.path())
            .env("HOME", self.dir.path().join("home"))
            .env("XDG_STATE_HOME", self.dir.path().join("home"))
            .env_remove("HALLPASS_UNSAFE_TEST_CLOCK")
            .env_remove("HALLPASS_FORMAT");
        if !clock.is_empty() {
            cmd.env("HALLPASS_UNSAFE_TEST_CLOCK", clock);
        }
        let out = cmd.output().expect("run");
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }
}

/// The message lines of a command's default output, stderr then stdout.
fn text(case: &Case, args: &[&str], clock: &str) -> String {
    let (_, out, err) = case.run(args, clock);
    format!("{err}{out}")
}

/// Text outside the `hallpass: WARNING: test clock` line.
fn without_clock_warning(text: &str) -> String {
    text.lines()
        .filter(|l| !l.contains("test clock in use"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_spend_error_keeps_the_moved_account_condition() {
    let case = Case::new(NOW);
    case.lose_ledger();
    let msg = text(
        &case,
        &[
            "spend",
            "--pass",
            "engagement.pass.toml",
            "calls",
            "--to",
            "192.0.2.10:5060/udp",
        ],
        NOW,
    );
    assert!(msg.contains("ledger-missing"), "{msg}");
    assert!(msg.contains(MOVED), "{msg}");
    assert!(msg.contains("hallpass ledger adopt"), "{msg}");
    let body = without_clock_warning(&msg);
    assert!(body.len() <= 600, "{} chars: {body}", body.len());
}

#[test]
fn the_default_doctor_keeps_the_moved_account_condition() {
    let case = Case::new(NOW);
    case.lose_ledger();
    let msg = text(&case, &["doctor", "--pass", "engagement.pass.toml"], NOW);
    assert!(msg.contains("Next: hallpass ledger adopt"), "{msg}");
    assert!(msg.contains(MOVED), "{msg}");
    let body = without_clock_warning(&msg);
    assert!(body.len() <= 600, "{} chars: {body}", body.len());
    // The full text still says it once.
    let verbose = text(
        &case,
        &["--verbose", "doctor", "--pass", "engagement.pass.toml"],
        NOW,
    );
    assert_eq!(verbose.matches(MOVED).count(), 1, "{verbose}");
}

#[test]
fn the_adopt_preview_warns_about_a_move() {
    let case = Case::new(NOW);
    case.lose_ledger();
    let (rc, out, err) = case.run(
        &[
            "--json",
            "ledger",
            "adopt",
            "--pass",
            "engagement.pass.toml",
            "--preview",
        ],
        NOW,
    );
    assert_eq!(rc, 0, "{err}");
    let json: Value = serde_json::from_str(&out).expect("json");
    let warnings = json["warnings"].to_string();
    assert!(warnings.contains(MOVED), "{warnings}");
    let shown = text(
        &case,
        &[
            "ledger",
            "adopt",
            "--pass",
            "engagement.pass.toml",
            "--preview",
        ],
        NOW,
    );
    assert!(shown.contains(MOVED), "{shown}");
}

#[test]
fn a_dependent_sentence_goes_with_the_one_it_refers_to() {
    // The clock-mix error: "If it refuses ..." refers to the adoption step.
    let case = Case::new(NOW);
    let (rc, _, err) = case.run(
        &[
            "spend",
            "--pass",
            "engagement.pass.toml",
            "calls",
            "--to",
            "192.0.2.10:5060/udp",
        ],
        "",
    );
    assert_eq!(rc, 1, "{err}");
    assert!(err.contains("ledger-clock-mix"), "{err}");
    assert!(!err.contains("If it refuses"), "{err}");
    assert!(err.len() <= 600, "{} chars: {err}", err.len());
    // The full text keeps both.
    let (_, _, full) = case.run(
        &[
            "--verbose",
            "spend",
            "--pass",
            "engagement.pass.toml",
            "calls",
            "--to",
            "192.0.2.10:5060/udp",
        ],
        "",
    );
    assert!(
        full.contains("mv -n") && full.contains("If it refuses"),
        "{full}"
    );
}

#[test]
fn no_short_message_points_above_or_below() {
    let case = Case::new(NOW);
    // Elsewhere: this pass file is a copy in another directory.
    let copy = case.dir.path().join("copy");
    fs::create_dir(&copy).expect("copy dir");
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o700)).expect("chmod");
    fs::copy(
        case.dir.path().join("engagement.pass.toml"),
        copy.join("engagement.pass.toml"),
    )
    .expect("copy");
    fs::set_permissions(
        copy.join("engagement.pass.toml"),
        fs::Permissions::from_mode(0o600),
    )
    .expect("chmod");
    fs::File::options()
        .write(true)
        .open(copy.join("engagement.pass.toml"))
        .expect("open")
        .set_modified(SystemTime::now() - Duration::from_secs(3600))
        .expect("backdate");
    let mut outputs = Vec::new();
    for args in [
        vec!["doctor", "--pass", "copy/engagement.pass.toml"],
        vec!["status", "--pass", "copy/engagement.pass.toml"],
    ] {
        outputs.push(text(&case, &args, NOW));
    }
    case.lose_ledger();
    outputs.push(text(
        &case,
        &["doctor", "--pass", "engagement.pass.toml"],
        NOW,
    ));
    outputs.push(text(
        &case,
        &["status", "--pass", "engagement.pass.toml"],
        NOW,
    ));
    let elsewhere = &outputs[0];
    assert!(elsewhere.contains("ledger-elsewhere"), "{elsewhere}");
    for out in &outputs {
        for word in ["above", "below", "steps above"] {
            assert!(!out.contains(word), "{word:?} in {out}");
        }
    }
    assert!(elsewhere.contains("Do not adopt"), "{elsewhere}");
}

/// The README's ledger-missing sample is the real default output.
#[test]
fn the_readme_ledger_missing_sample_is_the_real_output() {
    let readme =
        fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/README.md")).expect("README");
    let start = readme
        .find(
            "$ hallpass status --pass engagement.pass.toml\nhallpass status: error: ledger-missing",
        )
        .expect("sample in README");
    let sample: Vec<&str> = readme[start..]
        .lines()
        .skip(1)
        .take_while(|l| !l.is_empty())
        .collect();
    let case = Case::new(NOW);
    case.lose_ledger();
    let (_, out, err) = case.run(&["status", "--pass", "engagement.pass.toml"], NOW);
    let real = without_clock_warning(&format!("{err}{out}"));
    let real: Vec<&str> = real.lines().collect();
    assert_eq!(sample, real, "README sample differs from the real output");
}
