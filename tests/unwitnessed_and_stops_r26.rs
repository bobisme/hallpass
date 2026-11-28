//! Round 26 (bn-1oh4): the short doctor keeps the "give it its own id" stop
//! condition for an id collision; spec.md lists `approval.reference` among
//! the loosenings; the `--references` placeholder is `REFERENCES.json`; and
//! the blank-tail repair and `ledger references` on a ledger with entries
//! but no witness say what to do, not `usage`.

#![cfg(feature = "cli")]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const CLOCK: &str = "HALLPASS_UNSAFE_TEST_CLOCK";
const NOW: &str = "2026-11-20T09:00:00Z";

fn pass_text(id: &str, owner: &str, address: &str) -> String {
    format!(
        r#"format = 1
id = "{id}"
name = "Example {id}"

[approval]
owner = "{owner}"
reference = "email of 2026-11-18"
operator = "Sam Tester"
valid_from = 2026-11-20T08:00:00Z
valid_until = 2026-11-20T17:00:00Z
revoked = false

[[destination]]
label = "sip-edge"
address = "{address}"
protocol = "udp"
ports = [5060]

[ceilings]
calls = 200
"#
    )
}

fn write_file(path: &Path, text: &str, mode: u32) {
    fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    fs::write(path, text).expect("write");
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("mode");
    fs::File::options()
        .write(true)
        .open(path)
        .and_then(|f| f.set_modified(SystemTime::now() - Duration::from_secs(10)))
        .expect("backdate");
}

struct Case {
    dir: tempfile::TempDir,
}

impl Case {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir(dir.path().join("home")).expect("home");
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn state(&self) -> PathBuf {
        self.path("state")
    }

    /// Run hallpass in `dir` with the given state directory.
    fn run_in(&self, dir: &Path, state: &Path, args: &[&str]) -> (i32, String) {
        let out = Command::new(BIN)
            .current_dir(dir)
            .env("HOME", self.path("home"))
            .env("XDG_STATE_HOME", state)
            .env(CLOCK, NOW)
            .args(args)
            .output()
            .expect("run");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code().unwrap_or(-1), text)
    }

    fn run(&self, args: &[&str]) -> (i32, String) {
        self.run_in(self.dir.path(), &self.state(), args)
    }

    fn json_in(&self, dir: &Path, state: &Path, args: &[&str]) -> (i32, Value) {
        let mut all = vec!["--json"];
        all.extend_from_slice(args);
        let out = Command::new(BIN)
            .current_dir(dir)
            .env("HOME", self.path("home"))
            .env("XDG_STATE_HOME", state)
            .env(CLOCK, NOW)
            .args(&all)
            .output()
            .expect("run");
        let v = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        (out.status.code().unwrap_or(-1), v)
    }
}

/// Two passes with the same id and different approvals: the second one is
/// sent to the first one's ledger. Without --verbose, doctor must still say
/// to give it its own id.
#[test]
fn a_reused_pass_id_keeps_the_give_it_its_own_id_stop_in_short_doctor() {
    let case = Case::new();
    write_file(
        &case.path("eng-a/p.toml"),
        &pass_text("r26-id", "Pat Owner, Example Corp", "192.0.2.10"),
        0o600,
    );
    write_file(
        &case.path("eng-b/p.toml"),
        &pass_text("r26-id", "Other Owner, Example Org", "198.51.100.7"),
        0o600,
    );
    let (rc, text) = case.run(&[
        "spend",
        "--pass",
        "eng-a/p.toml",
        "calls",
        "--to",
        "192.0.2.10:5060/udp",
    ]);
    assert_eq!(rc, 0, "{text}");
    let (rc, text) = case.run(&["doctor", "--pass", "eng-b/p.toml"]);
    assert_eq!(rc, 2, "{text}");
    assert!(
        text.contains("give it its own id"),
        "the stop condition is missing from the short form: {text}"
    );
    assert!(
        text.contains("Do not adopt"),
        "the adopt stop condition is missing: {text}"
    );
    // The test clock adds its own warning line, which a real run does not show.
    let shown: String = text
        .lines()
        .filter(|l| !l.contains("test clock"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        shown.len() <= 600,
        "the short form is {} bytes: {shown}",
        shown.len()
    );
}

/// spec.md must list `approval.reference` with the loosenings, as the code does.
#[test]
fn the_spec_lists_a_changed_approval_reference_as_a_loosening() {
    let spec = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/spec.md"))
        .expect("spec");
    let line = spec
        .lines()
        .find(|l| l.contains("`containment.loosenings` lists each non-endpoint change"))
        .expect("the loosenings paragraph");
    assert!(
        line.contains("`approval.reference`"),
        "approval.reference is not listed as a loosening: {line}"
    );
}

/// The `--references` placeholder is the JSON file's name everywhere.
#[test]
fn the_references_placeholder_is_a_json_file_name() {
    let case = Case::new();
    let (rc, help) = case.run(&["ledger", "references", "--help"]);
    assert_eq!(rc, 0, "{help}");
    assert!(help.contains("<REFERENCES.json>"), "{help}");
    assert!(!help.contains("<LIST>"), "{help}");
    for doc in [
        "docs/spec.md",
        "docs/PASS-FORMAT.md",
        "docs/EVIDENCE.md",
        "docs/INTEGRATING.md",
    ] {
        let text =
            fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(doc)).expect("doc");
        assert!(!text.contains("--references LIST"), "{doc} still says LIST");
    }
}

/// A copy of a ledger with entries and no witness: `repair --drop-blank-tail`
/// removes the blank tail (no line hallpass wrote changes), says to adopt
/// next, and the pass stays refused until it is adopted.
#[test]
#[allow(clippy::too_many_lines)]
fn a_blank_tail_on_an_unwitnessed_copy_is_repaired_and_adopt_is_the_next_step() {
    let case = Case::new();
    write_file(
        &case.path("p.toml"),
        &pass_text("r26-uw", "Pat Owner, Example Corp", "192.0.2.10"),
        0o600,
    );
    for i in 1..=3 {
        let caller = format!("r{i}");
        let (rc, text) = case.run(&[
            "spend",
            "--pass",
            "p.toml",
            "calls",
            "--to",
            "192.0.2.10:5060/udp",
            "--caller-ref",
            &caller,
        ]);
        assert_eq!(rc, 0, "{text}");
    }
    let copy = case.path("copy");
    fs::create_dir(&copy).expect("copy dir");
    let other_state = case.path("state2");
    fs::copy(case.path("p.toml"), copy.join("p.toml")).expect("pass copy");
    fs::copy(case.path("p.toml.ledger"), copy.join("p.toml.ledger")).expect("ledger copy");
    fs::set_permissions(copy.join("p.toml"), fs::Permissions::from_mode(0o600)).expect("mode");
    {
        use std::io::Write as _;
        fs::File::options()
            .append(true)
            .open(copy.join("p.toml.ledger"))
            .expect("open")
            .write_all(b"\n")
            .expect("append");
    }
    let before = fs::metadata(copy.join("p.toml.ledger"))
        .expect("meta")
        .len();
    let (rc, preview) = case.json_in(
        &copy,
        &other_state,
        &[
            "ledger",
            "repair",
            "--pass",
            "p.toml",
            "--drop-blank-tail",
            "--preview",
        ],
    );
    assert_eq!(rc, 0, "{preview}");
    assert!(preview["witness_seq"].is_null(), "{preview}");
    let token = preview["token"].as_str().expect("token").to_owned();
    let (rc, text) = {
        let out = Command::new(BIN)
            .current_dir(&copy)
            .env("HOME", case.path("home"))
            .env("XDG_STATE_HOME", &other_state)
            .env(CLOCK, NOW)
            .args([
                "ledger",
                "repair",
                "--pass",
                "p.toml",
                "--drop-blank-tail",
                "--token",
                &token,
            ])
            .output()
            .expect("run");
        (
            out.status.code().unwrap_or(-1),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };
    assert_eq!(rc, 0, "{text}");
    assert!(
        text.contains("hallpass ledger adopt"),
        "the next step is missing: {text}"
    );
    let after = fs::metadata(copy.join("p.toml.ledger"))
        .expect("meta")
        .len();
    assert_eq!(before - after, 1, "only the blank line goes");
    let (rc, spend) = case.run_in(
        &copy,
        &other_state,
        &[
            "spend",
            "--pass",
            "p.toml",
            "calls",
            "--to",
            "192.0.2.10:5060/udp",
        ],
    );
    assert_eq!(rc, 1, "{spend}");
    assert!(spend.contains("ledger-unwitnessed"), "{spend}");
}

/// `ledger references` on a ledger with entries but no witness refuses as
/// `ledger-unwitnessed`, not as a usage error.
#[test]
fn reconcile_references_on_an_unwitnessed_ledger_is_ledger_unwitnessed() {
    let case = Case::new();
    write_file(
        &case.path("p.toml"),
        &pass_text("r26-rc", "Pat Owner, Example Corp", "192.0.2.10"),
        0o600,
    );
    for i in 1..=2 {
        let caller = format!("r{i}");
        let (rc, text) = case.run(&[
            "spend",
            "--pass",
            "p.toml",
            "calls",
            "--to",
            "192.0.2.10:5060/udp",
            "--caller-ref",
            &caller,
        ]);
        assert_eq!(rc, 0, "{text}");
    }
    let copy = case.path("copy");
    fs::create_dir(&copy).expect("copy dir");
    fs::copy(case.path("p.toml"), copy.join("p.toml")).expect("pass copy");
    fs::copy(case.path("p.toml.ledger"), copy.join("p.toml.ledger")).expect("ledger copy");
    write_file(
        &copy.join("refs.json"),
        r#"{"version": 1, "pass_id": "r26-rc", "references": ["r1"]}"#,
        0o600,
    );
    let other_state = case.path("state2");
    let (rc, v) = case.json_in(
        &copy,
        &other_state,
        &[
            "ledger",
            "references",
            "--pass",
            "p.toml",
            "--adoption",
            "1",
            "--references",
            "refs.json",
            "--reason",
            "test",
        ],
    );
    assert_eq!(rc, 1, "{v}");
    assert_eq!(v["error"]["code"], "ledger-unwitnessed", "{v}");
}
