//! Polish round 33 (bn-2896): the error `recording` of a command that never
//! read its pass, one lock-wait notice that is a closure, one chmod advice for
//! a shared directory, the doctor ceiling wording, the copy-pasteable `Next:`
//! of adoption and repair previews, the rehearsal wording, a protocol typed in
//! capitals on the command line, and the receipts audit summary.
#![cfg(feature = "cli")]

use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use hallpass::{Hallpass, LockWait, StateDir};
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const CLOCK: &str = "HALLPASS_UNSAFE_TEST_CLOCK";
const NOW: &str = "2026-11-20T09:00:00Z";
const TARGET: &str = "192.0.2.10:5060/udp@app.example.org";

const PASS: &str = r#"format = 1
id = "polish-2026-11"
name = "Polish fixture"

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
names = ["app.example.org"]
ports = [5060]

[ceilings]
calls = 20
"#;

/// A directory with a pass in it, and the commands that run in it.
struct Case {
    dir: tempfile::TempDir,
}

impl Case {
    fn new() -> Self {
        let case = Self {
            dir: tempfile::tempdir().expect("tempdir"),
        };
        fs::create_dir(case.path("home")).expect("home");
        fs::create_dir(case.path("home/state")).expect("state");
        case.private("p.toml", PASS);
        case
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Write a private file, dated well in the past so that a pass read
    /// does not wait for it to settle.
    fn private(&self, name: &str, text: &str) {
        let path = self.path(name);
        fs::write(&path, text).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        File::options()
            .write(true)
            .open(&path)
            .and_then(|f| f.set_modified(SystemTime::now() - Duration::from_secs(3600)))
            .expect("backdate");
    }

    fn state(&self) -> StateDir {
        StateDir::new(self.path("home/state/hallpass"))
    }

    fn run(&self, args: &[&str]) -> Output {
        let home = self.path("home");
        Command::new(BIN)
            .current_dir(self.dir.path())
            .env("HOME", &home)
            .env("XDG_STATE_HOME", home.join("state"))
            .env(CLOCK, NOW)
            .env_remove("HALLPASS_FORMAT")
            .args(args)
            .output()
            .expect("run hallpass")
    }

    /// The JSON reply of a command run with `--format json`.
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = vec!["--format", "json"];
        all.extend_from_slice(args);
        let out = self.run(&all);
        let value =
            serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", text(&out)));
        (out.status.code().unwrap_or(-1), value)
    }

    fn spend(&self) {
        let out = self.run(&["spend", "--pass", "p.toml", "calls", "--to", TARGET]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    }
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The argument words of a `Next:` line, after the command name.
fn next_words(out: &str) -> Vec<String> {
    let line = out
        .lines()
        .find_map(|l| l.strip_prefix("Next: "))
        .unwrap_or_else(|| panic!("no Next: line in {out}"));
    line.split_whitespace().map(str::to_owned).collect()
}

fn is_root() -> bool {
    fs::metadata("/proc/self").is_ok_and(|m| std::os::unix::fs::MetadataExt::uid(&m) == 0)
}

#[test]
fn an_error_that_never_read_the_pass_is_not_recorded() {
    let case = Case::new();
    // A missing pass, for a command that reads and one that appends.
    for args in [
        &["status", "--pass", "missing.toml"][..],
        &["spend", "--pass", "missing.toml", "calls", "--to", TARGET][..],
        &["check", "--pass", "missing.toml"][..],
        &["ledger", "adopt", "--pass", "missing.toml", "--reason", "x"][..],
    ] {
        let (code, reply) = case.json(args);
        assert_eq!(code, 1, "{args:?}: {reply}");
        assert_eq!(reply["error"]["code"], "io", "{args:?}: {reply}");
        assert_eq!(
            reply["error"]["recording"], "not-recorded",
            "{args:?}: {reply}"
        );
    }
    // A bad flag: arguments are checked before anything is read.
    let (code, reply) = case.json(&["spend", "--bogus"]);
    assert_eq!(code, 1, "{reply}");
    assert_eq!(reply["error"]["recording"], "not-recorded", "{reply}");
}

#[test]
fn an_unreadable_pass_is_not_recorded_either() {
    if is_root() {
        return;
    }
    let case = Case::new();
    fs::set_permissions(case.path("p.toml"), fs::Permissions::from_mode(0o000)).expect("chmod");
    for args in [
        &["status", "--pass", "p.toml"][..],
        &["spend", "--pass", "p.toml", "calls", "--to", TARGET][..],
    ] {
        let (code, reply) = case.json(args);
        assert_eq!(code, 1, "{args:?}: {reply}");
        assert_eq!(reply["error"]["code"], "io", "{args:?}: {reply}");
        assert_eq!(
            reply["error"]["recording"], "not-recorded",
            "{args:?}: {reply}"
        );
    }
}

#[test]
fn on_lock_wait_takes_a_closure_that_captures_its_sink() {
    let case = Case::new();
    let sink = Arc::new(Mutex::new(Vec::<bool>::new()));
    let seen = Arc::clone(&sink);
    let now = hallpass::time::macros::datetime!(2026-11-20 09:00 UTC);
    let pass = Hallpass::open(case.path("p.toml"))
        .state_dir(case.state())
        .at(now)
        .lock_timeout(Duration::from_millis(2300))
        .on_lock_wait(move |wait: &LockWait| {
            seen.lock().expect("sink").push(wait.shared);
        });
    // A writer holds the ledger, so the read waits, is told, and gives up.
    case.spend();
    let held = File::options()
        .read(true)
        .open(case.path("p.toml.ledger"))
        .expect("ledger");
    held.lock().expect("hold the ledger lock");
    let result = pass.status();
    drop(held);
    assert!(result.is_err(), "the read waited for the held lock");
    let told = sink.lock().expect("sink").clone();
    assert_eq!(
        told,
        vec![true],
        "one notice, for the shared lock of the read"
    );
}

/// A pass file with a directory that the group or everyone can write.
fn shared_case(mode: u32) -> Case {
    let case = Case::new();
    let dir = case.path("engagement");
    fs::create_dir(&dir).expect("dir");
    fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).expect("chmod dir");
    let pass = dir.join("p.toml");
    fs::write(&pass, PASS).expect("pass");
    fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("chmod pass");
    File::options()
        .write(true)
        .open(&pass)
        .and_then(|f| f.set_modified(SystemTime::now() - Duration::from_secs(3600)))
        .expect("backdate");
    case
}

#[test]
fn check_doctor_and_spend_give_one_chmod_for_a_world_writable_directory() {
    let case = shared_case(0o777);
    // The pass is named as the command names it: the directory is relative.
    let dir_text = "engagement".to_owned();
    let check = case.run(&["check", "--pass", "engagement/p.toml"]);
    assert!(
        text(&check).contains(&format!("chmod go-w {dir_text}")),
        "{}",
        text(&check)
    );
    let (code, doctor) = case.json(&["doctor", "--pass", "engagement/p.toml"]);
    assert_eq!(code, 2, "{doctor}");
    assert_eq!(doctor["problem"], "shared-directory", "{doctor}");
    assert_eq!(
        doctor["next"],
        json!(["chmod", "go-w", dir_text]),
        "{doctor}"
    );
    let (code, spend) = case.json(&[
        "spend",
        "--pass",
        "engagement/p.toml",
        "calls",
        "--to",
        TARGET,
    ]);
    assert_eq!(code, 1, "{spend}");
    assert!(
        spend["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains(&format!("chmod go-w {dir_text}"))),
        "{spend}"
    );
}

#[test]
fn a_group_writable_directory_is_one_advice_in_check_and_doctor() {
    let case = shared_case(0o775);
    // The same `chmod go-w` from the same shared warning, in check and doctor.
    let dir_text = "engagement";
    let check = case.run(&["check", "--pass", "engagement/p.toml"]);
    assert!(
        text(&check).contains(&format!("chmod go-w {dir_text}")),
        "{}",
        text(&check)
    );
    // Advisory: doctor is healthy (spend still records), and lists the finding.
    let (code, doctor) = case.json(&["doctor", "--pass", "engagement/p.toml"]);
    assert_eq!(code, 0, "{doctor}");
    assert_eq!(doctor["result"], "healthy", "{doctor}");
    let findings = doctor["findings"].to_string();
    assert!(findings.contains("shared-directory"), "{doctor}");
    assert!(
        findings.contains(&format!("chmod go-w {dir_text}")),
        "{doctor}"
    );
    // A group-writable directory warns but does not refuse a spend.
    let out = case.run(&[
        "spend",
        "--pass",
        "engagement/p.toml",
        "calls",
        "--to",
        TARGET,
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
}

#[test]
fn doctor_names_each_counter_at_its_ceiling_once() {
    let case = Case::new();
    let pass = PASS.replace("calls = 20", "calls = 1\nprobes = 1\nbytes = 10");
    case.private("p.toml", &pass);
    let out = case.run(&[
        "spend", "--pass", "p.toml", "--to", TARGET, "--charge", "calls=1", "--charge", "probes=1",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let (_, doctor) = case.json(&["doctor", "--pass", "p.toml"]);
    let message = doctor["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("(calls, probes reached their ceilings)"),
        "{doctor}"
    );
    let out = case.run(&["doctor", "--pass", "p.toml"]);
    let shown = text(&out);
    assert!(
        shown.contains("(also 2 findings: ceiling-reached ×2)"),
        "{shown}"
    );
    assert!(
        !shown.contains("ceiling-reached, ceiling-reached"),
        "{shown}"
    );
}

#[test]
fn adopt_preview_prints_a_next_line_that_runs_as_written() {
    let case = Case::new();
    case.spend();
    fs::remove_file(case.path("p.toml.ledger")).expect("remove the ledger");
    let (code, preview) = case.json(&[
        "ledger",
        "adopt",
        "--pass",
        "p.toml",
        "--reason",
        "rebuild",
        "--preview",
    ]);
    assert_eq!(code, 0, "{preview}");
    let token = preview["token"].as_str().expect("token").to_owned();
    let out = case.run(&[
        "ledger",
        "adopt",
        "--pass",
        "p.toml",
        "--reason",
        "rebuild",
        "--preview",
    ]);
    let shown = text(&out);
    let words = next_words(&shown);
    assert_eq!(
        words,
        [
            "hallpass", "ledger", "adopt", "--pass", "p.toml", "--reason", "rebuild", "--token",
            &token
        ]
        .map(str::to_owned),
        "{shown}"
    );
    assert_eq!(
        preview["next"],
        json!(format!(
            "hallpass ledger adopt --pass p.toml --reason rebuild --token {token}"
        ))
    );
    // The line is the command: run it as written.
    let adopted = case.run(&[
        "ledger", "adopt", "--pass", "p.toml", "--reason", "rebuild", "--token", &token,
    ]);
    assert_eq!(adopted.status.code(), Some(0), "{}", text(&adopted));
}

#[test]
fn repair_preview_prints_a_next_line_that_runs_as_written() {
    let case = Case::new();
    case.spend();
    // A line cut short after the last entry: a torn tail.
    let ledger = case.path("p.toml.ledger");
    let mut bytes = fs::read(&ledger).expect("ledger");
    bytes.extend_from_slice(b"{\"seq\":2,\"cut");
    fs::write(&ledger, bytes).expect("torn");
    let out = case.run(&[
        "ledger",
        "repair",
        "--pass",
        "p.toml",
        "--preview",
        "--drop-torn-tail",
    ]);
    let shown = text(&out);
    assert_eq!(out.status.code(), Some(0), "{shown}");
    let words = next_words(&shown);
    assert_eq!(
        &words[..6],
        [
            "hallpass",
            "ledger",
            "repair",
            "--pass",
            "p.toml",
            "--drop-torn-tail"
        ],
        "{shown}"
    );
    assert_eq!(words[6], "--token", "{shown}");
    let repaired = case.run(&words[1..].iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(repaired.status.code(), Some(0), "{}", text(&repaired));
}

#[test]
fn rehearsal_names_its_result_in_plain_words() {
    let case = Case::new();
    case.private(
        "scenario.toml",
        "version = 1\n\n[[step]]\nid = \"one\"\nat = \"2026-11-20T09:00:00Z\"\ncharges = [{ counter = \"calls\", n = 1 }]\n",
    );
    let out = case.run(&["pass", "rehearse", "--pass", "p.toml", "scenario.toml"]);
    let shown = text(&out);
    assert_eq!(out.status.code(), Some(0), "{shown}");
    assert!(
        shown.starts_with("Simulation: every step fits for polish-2026-11"),
        "{shown}"
    );
    assert!(!shown.contains("Simulation simulated"), "{shown}");
}

#[test]
fn a_protocol_typed_in_capitals_is_the_same_target() {
    let case = Case::new();
    let (code, reply) = case.json(&[
        "spend",
        "--pass",
        "p.toml",
        "calls",
        "--to",
        "192.0.2.10:5060/UDP@app.example.org",
    ]);
    assert_eq!(code, 0, "{reply}");
    assert_eq!(
        reply["targets"][0]["target"], "192.0.2.10:5060/udp",
        "{reply}"
    );
    // A pass file's protocol stays exact: a capital there is refused.
    let case = Case::new();
    case.private(
        "p.toml",
        &PASS.replace("protocol = \"udp\"", "protocol = \"UDP\""),
    );
    let out = case.run(&["check", "--pass", "p.toml"]);
    assert_ne!(out.status.code(), Some(0), "{}", text(&out));
    assert!(text(&out).contains("`UDP`"), "{}", text(&out));
}

#[test]
fn receipts_audit_lists_confirmed_entries_only_with_verbose() {
    let case = Case::new();
    // A spend with a target records it, and the audit replays that target.
    for _ in 0..2 {
        let out = case.run(&["spend", "--pass", "p.toml", "calls", "--to", TARGET]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    }
    fs::create_dir(case.path("arch")).expect("archive");
    fs::set_permissions(case.path("arch"), fs::Permissions::from_mode(0o700)).expect("chmod");
    let archived = case.run(&["pass", "archive", "--pass", "p.toml", "--archive", "arch"]);
    assert_eq!(archived.status.code(), Some(0), "{}", text(&archived));
    let audit = ["audit", "receipts", "--pass", "p.toml", "--archive", "arch"];
    let summary = text(&case.run(&audit));
    assert!(
        summary.contains(
            "corroborated 2\n  2 corroborated entries; add --verbose to list each one.\n"
        ),
        "{summary}"
    );
    assert!(!summary.contains("#1 target"), "{summary}");
    let verbose = text(&case.run(&[&["--verbose"][..], &audit[..]].concat()));
    assert!(verbose.contains("  #1 target 1 "), "{verbose}");
    assert!(verbose.contains("  #2 target 1 "), "{verbose}");
    // JSON keeps the whole list either way.
    let (_, reply) = case.json(&audit);
    assert_eq!(
        reply["corroborated"]["details"].as_array().map(Vec::len),
        Some(2),
        "{reply}"
    );
}
