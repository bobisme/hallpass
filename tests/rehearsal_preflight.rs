//! Reads that answer "would a spend work" agree with `spend` on a ledger
//! that mixes test-clock and real-clock lines (bn-3q0k).
//!
//! The debug binary honours `HALLPASS_UNSAFE_TEST_CLOCK`; a command run
//! without it here uses the real clock, as a release build would.
#![cfg(feature = "cli")]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::time::SystemTime;

use hallpass::time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};
use serde_json::Value;

const TARGET: &str = "192.0.2.40:443/tcp";

fn stamp(at: OffsetDateTime) -> String {
    at.replace_nanosecond(0)
        .expect("whole second")
        .format(&Rfc3339)
        .expect("RFC 3339")
}

struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        let env = Self {
            dir: tempfile::tempdir().expect("directory"),
        };
        let now = OffsetDateTime::now_utc();
        let text = format!(
            "format = 1\nid = \"mix-pass\"\nname = \"Mix pass\"\n\n[approval]\nowner = \"Pat Owner\"\nreference = \"email\"\noperator = \"Eve\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n[[destination]]\nlabel = \"web\"\naddress = \"192.0.2.40\"\nprotocol = \"tcp\"\nports = 443\n\n[ceilings]\nrequests = 5\n",
            stamp(now - Duration::hours(1)),
            stamp(now + Duration::days(2)),
        );
        let path = env.dir.path().join("p.toml");
        fs::write(&path, text).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("private");
        fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|f| f.set_modified(SystemTime::now() - std::time::Duration::from_secs(60)))
            .expect("date the pass back");
        env
    }

    fn run(&self, args: &[&str], clock: Option<&str>) -> (i32, Value, String) {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hallpass"));
        command
            .current_dir(self.dir.path())
            .env("HOME", self.dir.path())
            .env("XDG_STATE_HOME", self.dir.path().join("state"))
            .env_remove("HALLPASS_UNSAFE_TEST_CLOCK")
            .env_remove("HALLPASS_FORMAT")
            .args(["--format", "json"])
            .args(args);
        if let Some(clock) = clock {
            command.env("HALLPASS_UNSAFE_TEST_CLOCK", clock);
        }
        let out = command.output().expect("run hallpass");
        let text = String::from_utf8(out.stdout).expect("utf8");
        let value = serde_json::from_str(text.trim()).expect("one JSON object");
        (out.status.code().expect("exit code"), value, text)
    }

    fn spend(&self, clock: Option<&str>) -> (i32, Value, String) {
        self.run(
            &["spend", "--pass", "p.toml", "requests", "--to", TARGET],
            clock,
        )
    }
}

fn rehearsal_clock() -> String {
    stamp(OffsetDateTime::now_utc() - Duration::minutes(10))
}

fn code_of(v: &Value) -> &str {
    v["error"]["code"]
        .as_str()
        .or_else(|| v["code"].as_str())
        .unwrap_or_else(|| panic!("no error code in {v}"))
}

#[test]
fn a_rehearsal_ledger_on_the_real_clock_is_refused_by_every_preflight() {
    let env = Env::new();
    let clock = rehearsal_clock();
    assert_eq!(env.spend(Some(&clock)).0, 0, "the rehearsal spend");
    let (code, spend, _) = env.spend(None);
    assert_eq!(code, 1);
    assert_eq!(code_of(&spend), "ledger-clock-mix");
    for args in [
        vec![
            "spend",
            "--dry-run",
            "--pass",
            "p.toml",
            "requests",
            "--to",
            TARGET,
        ],
        vec!["permits", "--pass", "p.toml", "--to", TARGET],
        vec![
            "pass", "capacity", "--pass", "p.toml", "requests", "--to", TARGET,
        ],
    ] {
        let (code, v, text) = env.run(&args, None);
        assert_eq!(code, 1, "{args:?}: {text}");
        assert_eq!(code_of(&v), "ledger-clock-mix", "{args:?}: {text}");
        assert_ne!(v["result"], "allowed", "{args:?}");
        assert_ne!(v["result"], "capacity", "{args:?}");
    }
}

#[test]
fn a_live_ledger_under_the_test_clock_is_refused_by_every_preflight() {
    let env = Env::new();
    assert_eq!(env.spend(None).0, 0, "the live spend");
    let clock = rehearsal_clock();
    for args in [
        vec![
            "spend",
            "--dry-run",
            "--pass",
            "p.toml",
            "requests",
            "--to",
            TARGET,
        ],
        vec!["permits", "--pass", "p.toml", "--to", TARGET],
        vec![
            "pass", "capacity", "--pass", "p.toml", "requests", "--to", TARGET,
        ],
    ] {
        let (code, v, text) = env.run(&args, Some(&clock));
        assert_eq!(code, 1, "{args:?}: {text}");
        assert_eq!(code_of(&v), "ledger-clock-mix", "{args:?}: {text}");
    }
}

#[test]
fn status_warns_and_names_doctor_but_keeps_its_exit_code() {
    let env = Env::new();
    let clock = rehearsal_clock();
    assert_eq!(env.spend(Some(&clock)).0, 0);
    let (code, v, _) = env.run(&["status", "--pass", "p.toml"], None);
    assert_eq!(code, 0);
    let warnings = v["warnings"].as_array().expect("warnings");
    let warning = warnings
        .iter()
        .filter_map(Value::as_str)
        .find(|w| w.contains("ledger-clock-mix"))
        .unwrap_or_else(|| panic!("no clock-mix warning in {warnings:?}"));
    assert!(
        warning.contains("hallpass doctor --pass \"p.toml\""),
        "{warning}"
    );
    assert!(warning.len() <= 600, "{warning}");
}

#[test]
fn matching_clocks_stay_quiet_and_answer_as_before() {
    let env = Env::new();
    let clock = rehearsal_clock();
    assert_eq!(env.spend(Some(&clock)).0, 0);
    // Same kind of clock as the ledger: the reads work.
    let (code, v, _) = env.run(
        &["permits", "--pass", "p.toml", "--to", TARGET],
        Some(&clock),
    );
    assert_eq!(code, 0, "{v}");
    let (code, v, _) = env.run(
        &[
            "pass", "capacity", "--pass", "p.toml", "requests", "--to", TARGET,
        ],
        Some(&clock),
    );
    assert_eq!(code, 0, "{v}");
    let (_, v, _) = env.run(&["status", "--pass", "p.toml"], Some(&clock));
    assert!(
        !v["warnings"].to_string().contains("ledger-clock-mix"),
        "{v}"
    );
    // A fresh pass with no ledger is not a mix.
    let fresh = Env::new();
    let (code, _, _) = fresh.run(&["permits", "--pass", "p.toml", "--to", TARGET], None);
    assert_eq!(code, 0);
    let (_, v, _) = fresh.run(&["status", "--pass", "p.toml"], None);
    assert!(!v["warnings"].to_string().contains("ledger-clock-mix"));
}
