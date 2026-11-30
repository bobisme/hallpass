//! A witness lost from the state directory that recorded it (bn-15w3,
//! bn-3808).
//!
//! Until bn-3808 every write of the witness also wrote a copy,
//! `<pass id>.recorded`, so that a witness lost while the copy stayed (a
//! partly cleaned or restored state directory) was refused as
//! `witness-unavailable`. The witness and its notes are now one file,
//! `<pass id>.state`, replaced as a whole, so they cannot be lost apart: a
//! state directory without the state file shows nothing about the pass,
//! the same as one that never saw it. The ledger is then an arrival,
//! refused as `ledger-unwitnessed` until an adoption records it. As before
//! for a whole state directory removed, the adoption cannot know what the
//! lost witness recorded.

use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{Duration, SystemTime};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const NOW: &str = "2026-11-20T09:00:00Z";
const TO: &str = "192.0.2.10:5060/udp";
const ID: &str = "lost-2026-11";

const PASS: &str = r#"format = 1
id = "lost-2026-11"
name = "Lost witness"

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
ports = 5060

[ceilings]
calls = 3
"#;

struct Case {
    dir: tempfile::TempDir,
}

impl Case {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir(dir.path().join("home")).expect("mkdir");
        let pass = dir.path().join("p.toml");
        fs::write(&pass, PASS).expect("write pass");
        fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("chmod");
        File::options()
            .write(true)
            .open(&pass)
            .expect("open")
            .set_modified(SystemTime::now() - Duration::from_secs(60))
            .expect("backdate");
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn state(&self) -> PathBuf {
        self.path("home/state/hallpass")
    }

    fn witness(&self) -> PathBuf {
        self.state().join(format!("{ID}.state"))
    }

    fn ledger(&self) -> PathBuf {
        self.path("p.toml.ledger")
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(BIN)
            .args(args)
            .current_dir(self.dir.path())
            .env_remove("FORMAT")
            .env_remove("HALLPASS_FORMAT")
            .env("HOME", self.path("home"))
            .env("XDG_STATE_HOME", self.path("home/state"))
            .env("HALLPASS_UNSAFE_TEST_CLOCK", NOW)
            .output()
            .expect("run hallpass")
    }

    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = vec!["--format", "json"];
        all.extend_from_slice(args);
        let out = self.run(&all);
        let reply = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "not JSON ({e}): {} / {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        (out.status.code().expect("exit code"), reply)
    }

    fn spend(&self, extra: &[&str]) -> (i32, Value) {
        let mut args = vec!["spend", "--pass", "p.toml", "calls", "--to", TO];
        args.extend_from_slice(extra);
        self.json(&args)
    }

    fn spent(&self) -> u64 {
        let (rc, v) = self.json(&["status", "--pass", "p.toml"]);
        assert_eq!(rc, 0, "{v}");
        v["counters"][0]["spent"].as_u64().expect("spent")
    }

    /// Preview the adoption, check its case, and adopt with its token.
    fn adopt(&self, case: &str) -> Value {
        let (rc, preview) = self.json(&["ledger", "adopt", "--pass", "p.toml", "--preview"]);
        assert_eq!(rc, 0, "{preview}");
        assert_eq!(preview["case"], case, "{preview}");
        let token = preview["token"].as_str().expect("token").to_owned();
        let (rc, adopted) = self.json(&[
            "ledger",
            "adopt",
            "--pass",
            "p.toml",
            "--reason",
            "the witness was lost",
            "--token",
            &token,
        ]);
        assert_eq!(rc, 0, "{adopted}");
        assert_eq!(adopted["case"], case, "{adopted}");
        preview
    }
}

/// Whether the state file holds a witness (not only notes).
fn witnessed(case: &Case) -> bool {
    fs::read(case.witness())
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .is_some_and(|v| v.get("seq").is_some())
}

/// A lost state file makes the ledger an arrival.
fn assert_arrival(v: &Value) {
    assert_eq!(v["error"]["code"], "ledger-unwitnessed", "{v}");
    let message = v["error"]["message"].as_str().expect("error message");
    assert!(message.contains("hallpass ledger adopt"), "{message}");
}

/// Spend 3 of 3, lose the state file, put back the ledger as it was after
/// the first spend: nothing is recorded on it until it is adopted, and the
/// adoption takes it as the whole history.
#[test]
fn a_lost_state_file_and_an_older_ledger_are_refused_until_adopted() {
    let case = Case::new();
    let (rc, v) = case.spend(&[]);
    assert_eq!(rc, 0, "{v}");
    let old = fs::read(case.ledger()).expect("ledger");
    for _ in 0..2 {
        let (rc, v) = case.spend(&[]);
        assert_eq!(rc, 0, "{v}");
    }
    fs::remove_file(case.witness()).expect("lose the state file");
    fs::write(case.ledger(), &old).expect("put back an older ledger");
    for args in [&[][..], &["--caller-ref", "r9", "--require-new-ref"]] {
        let (rc, v) = case.spend(args);
        assert_eq!(rc, 1, "{v}");
        assert_arrival(&v);
    }
    assert_eq!(
        fs::read(case.ledger()).expect("ledger"),
        old,
        "nothing recorded"
    );
    assert!(!witnessed(&case), "no witness recorded");
    let (rc, v) = case.json(&["doctor", "--pass", "p.toml"]);
    assert_eq!(rc, 2, "{v}");
    assert_eq!(v["problem"], "ledger-unwitnessed", "{v}");
    let preview = case.adopt("no-witness");
    assert_eq!(preview["carried"], serde_json::json!({}), "{preview}");
    assert_eq!(case.spent(), 1);
}

/// The state file lost, the ledger intact: refused until adopted, and the
/// adoption keeps every line.
#[test]
fn a_lost_state_file_with_its_ledger_intact_is_adopted_without_loss() {
    let case = Case::new();
    for _ in 0..2 {
        let (rc, v) = case.spend(&["--caller-ref", "r1"]);
        assert_eq!(rc, 0, "{v}");
    }
    fs::remove_file(case.witness()).expect("lose the state file");
    let (rc, v) = case.spend(&[]);
    assert_eq!(rc, 1, "{v}");
    assert_arrival(&v);
    case.adopt("no-witness");
    assert_eq!(case.spent(), 2);
    let (rc, v) = case.spend(&["--caller-ref", "r2", "--require-new-ref"]);
    assert_eq!(rc, 0, "{v}");
    assert_eq!(v["result"], "allowed", "{v}");
    assert!(witnessed(&case));
}

/// The state file and the ledger both lost: nothing shows the pass was
/// spent here, so it starts as a fresh pass, as when the whole state
/// directory was removed.
#[test]
fn a_lost_state_file_and_ledger_are_a_fresh_pass() {
    let case = Case::new();
    for _ in 0..2 {
        let (rc, v) = case.spend(&[]);
        assert_eq!(rc, 0, "{v}");
    }
    fs::remove_file(case.witness()).expect("lose the state file");
    fs::remove_file(case.ledger()).expect("lose the ledger");
    let (rc, v) = case.spend(&[]);
    assert_eq!(rc, 0, "{v}");
    assert_eq!(case.spent(), 1);
}

/// A state directory that only checked the pass (`permits`, `status`) may
/// hold a state file with notes and `.lock`, but no witness: the ledger is
/// an arrival, and a plain spend records the witness after the adoption.
#[test]
fn a_state_directory_that_only_checked_the_pass_still_takes_an_arrival() {
    let case = Case::new();
    for _ in 0..2 {
        let (rc, v) = case.spend(&[]);
        assert_eq!(rc, 0, "{v}");
    }
    let state = case.path("home/state");
    fs::rename(&state, case.path("home/elsewhere")).expect("move the state aside");
    let (rc, v) = case.json(&["permits", "--pass", "p.toml", "--to", TO]);
    assert_eq!(
        (rc, &v["error"]["code"]),
        (1, &"ledger-unwitnessed".into()),
        "{v}"
    );
    let (rc, v) = case.json(&["status", "--pass", "p.toml"]);
    assert_eq!(rc, 0, "{v}");
    for args in [&["--caller-ref", "r1", "--require-new-ref"][..], &[]] {
        let (rc, v) = case.spend(args);
        assert_eq!(
            (rc, &v["error"]["code"]),
            (1, &"ledger-unwitnessed".into()),
            "{v}"
        );
    }
    assert!(!witnessed(&case));
    let (rc, v) = case.json(&[
        "ledger",
        "adopt",
        "--pass",
        "p.toml",
        "--reason",
        "another account",
    ]);
    assert_eq!((rc, &v["case"]), (0, &"no-witness".into()), "{v}");
    let (rc, v) = case.spend(&[]);
    assert_eq!(rc, 0, "{v}");
    assert_eq!(v["result"], "allowed", "{v}");
    assert!(witnessed(&case));
    assert_eq!(
        fs::metadata(case.witness())
            .expect("state")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(case.spent(), 3);
}
