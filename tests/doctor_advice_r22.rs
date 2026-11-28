//! Round 22 (bn-aoj3): default doctor shows the advice when `Next:` names no
//! command; a sentence is not split at a path such as `.`; a CRLF-converted
//! ledger is named as such and repaired; ledger verify says why a ledger
//! is shorter; `ledger --counter` shows only that counter's charges.

use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{Duration, SystemTime};

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const CLOCK: &str = "HALLPASS_UNSAFE_TEST_CLOCK";
const NOW: &str = "2026-11-20T09:00:00Z";

const PASS: &str = r#"format = 1
id = "example-2026-11"
name = "Example voice edge"
require_target_v1 = true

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
ports = [5060]

[ceilings]
calls = 20
requests = 5
bytes = 500
"#;

struct Case {
    dir: tempfile::TempDir,
}

impl Case {
    fn new(pass: &str) -> Self {
        let case = Self {
            dir: tempfile::tempdir().expect("tempdir"),
        };
        fs::create_dir(case.path("home")).expect("home");
        let path = case.path("p.toml");
        fs::write(&path, pass).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        File::options()
            .write(true)
            .open(&path)
            .and_then(|f| f.set_modified(SystemTime::now() - Duration::from_secs(3600)))
            .expect("backdate");
        case
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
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
            .expect("run")
    }

    fn spend(&self, caller: &str) -> Output {
        self.run(&[
            "--json",
            "spend",
            "--pass",
            "p.toml",
            "calls",
            "--to",
            "192.0.2.10:5060/udp",
            "--caller-ref",
            caller,
            "--require-new-ref",
        ])
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn both(out: &Output) -> String {
    format!("{}{}", stdout(out), stderr(out))
}

/// Three spends, so that the ledger has entries to damage.
fn three_spends(case: &Case) {
    for n in ["a1", "a2", "a3"] {
        let out = case.spend(n);
        assert_eq!(out.status.code(), Some(0), "{}", both(&out));
    }
}

#[test]
fn doctor_shows_the_advice_when_next_names_no_command() {
    let case = Case::new(PASS);
    three_spends(&case);
    let text = fs::read_to_string(case.path("p.toml")).expect("pass");
    fs::write(
        case.path("p.toml"),
        text.replace("\"example-2026-11\"", "\"example-2026-12\""),
    )
    .expect("edit id");
    let out = case.run(&["doctor", "--pass", "p.toml"]);
    assert_eq!(out.status.code(), Some(2), "{}", both(&out));
    let shown = stdout(&out);
    assert!(
        shown.contains("Next: no command. Changing the id does not start a new count."),
        "{shown}"
    );
    assert!(shown.contains("otherwise restore id"), "{shown}");
    assert!(
        !shown.contains("Follow the advice in the message"),
        "{shown}"
    );
    assert!(shown.len() <= 600, "{} characters:\n{shown}", shown.len());
}

#[test]
fn a_symlinked_ledger_gets_the_concrete_fix_and_the_fix_works() {
    let case = Case::new(PASS);
    three_spends(&case);
    fs::rename(case.path("p.toml.ledger"), case.path("real.ledger")).expect("move");
    std::os::unix::fs::symlink("real.ledger", case.path("p.toml.ledger")).expect("link");

    let out = case.run(&["doctor", "--pass", "p.toml"]);
    assert_eq!(out.status.code(), Some(2), "{}", both(&out));
    let shown = stdout(&out);
    assert!(shown.contains("Next: rm p.toml.ledger"), "{shown}");
    assert!(
        shown.contains("`mv -n real.ledger p.toml.ledger`"),
        "{shown}"
    );
    assert!(!shown.contains("Use the path of the real file"), "{shown}");
    assert!(shown.len() <= 600, "{} characters:\n{shown}", shown.len());

    // The fix the text names: remove the link, then move the file into place.
    fs::remove_file(case.path("p.toml.ledger")).expect("rm link");
    fs::rename(case.path("real.ledger"), case.path("p.toml.ledger")).expect("mv -n");
    let out = case.run(&["doctor", "--pass", "p.toml"]);
    assert_eq!(out.status.code(), Some(0), "{}", both(&out));
    let out = case.spend("after-fix");
    assert_eq!(out.status.code(), Some(0), "{}", both(&out));
}

#[test]
fn a_crlf_converted_ledger_is_named_and_converting_back_repairs_it() {
    let case = Case::new(PASS);
    three_spends(&case);
    let lf = fs::read(case.path("p.toml.ledger")).expect("ledger");
    let mut crlf = Vec::new();
    for b in lf {
        if b == b'\n' {
            crlf.push(b'\r');
        }
        crlf.push(b);
    }
    fs::write(case.path("p.toml.ledger"), &crlf).expect("crlf");

    let out = case.run(&["doctor", "--pass", "p.toml"]);
    assert_eq!(out.status.code(), Some(2), "{}", both(&out));
    let shown = stdout(&out);
    assert!(
        shown.contains("the ledger has CRLF line ends, so its line endings were converted from LF"),
        "{shown}"
    );
    assert!(!shown.contains("does not follow line"), "{shown}");
    assert!(shown.contains("sed -i"), "{shown}");

    // The repair the text names: keep a copy, then remove the carriage returns.
    let back: Vec<u8> = crlf.iter().copied().filter(|b| *b != b'\r').collect();
    fs::write(case.path("p.toml.ledger"), back).expect("convert back");
    let out = case.run(&["doctor", "--pass", "p.toml"]);
    assert_eq!(out.status.code(), Some(0), "{}", both(&out));
}

#[test]
fn a_sentence_is_not_split_at_a_path_that_is_a_full_stop_or_has_one() {
    let case = Case::new(PASS);
    three_spends(&case);
    // The shared directory is the current one, shown as `.`.
    fs::set_permissions(case.dir.path(), fs::Permissions::from_mode(0o777)).expect("chmod dir");
    let out = case.spend("shared");
    let shown = both(&out);
    assert!(!shown.lines().any(|l| l.trim() == "- ."), "{shown}");
    assert!(!shown.lines().any(|l| l.trim_end() == "  - ."), "{shown}");
    assert!(shown.contains(". has mode 0777"), "{shown}");
    fs::set_permissions(case.dir.path(), fs::Permissions::from_mode(0o755)).expect("chmod dir");
}

#[test]
fn verify_checkpoint_says_why_a_ledger_is_shorter() {
    let case = Case::new(PASS);
    three_spends(&case);
    let checkpoint = case.run(&["ledger", "checkpoint", "--pass", "p.toml"]);
    assert_eq!(checkpoint.status.code(), Some(0), "{}", both(&checkpoint));
    fs::write(case.path("checkpoint.json"), &checkpoint.stdout).expect("checkpoint");
    // An older copy: the header and the first entry only.
    let full = fs::read_to_string(case.path("p.toml.ledger")).expect("ledger");
    let older: String = full.split_inclusive('\n').take(2).collect();
    fs::write(case.path("older.ledger"), older).expect("older");
    fs::set_permissions(case.path("older.ledger"), fs::Permissions::from_mode(0o600))
        .expect("chmod");
    let out = case.run(&[
        "ledger",
        "verify",
        "--pass",
        "older",
        "--checkpoint",
        "checkpoint.json",
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", both(&out));
    let shown = stdout(&out);
    assert!(
        shown.contains("mismatch. The ledger is shorter than the checkpoint"),
        "{shown}"
    );
    assert!(!shown.contains("relation shorter"), "{shown}");
    assert!(!shown.contains("(0 later entries)"), "{shown}");
}

#[test]
fn ledger_counter_shows_only_that_counters_charges() {
    let case = Case::new(PASS);
    let out = case.run(&[
        "spend",
        "--pass",
        "p.toml",
        "--charge",
        "requests=1",
        "--charge",
        "bytes=100",
        "--to",
        "192.0.2.10:5060/udp",
        "--caller-ref",
        "d1",
        "--require-new-ref",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", both(&out));

    let out = case.run(&["ledger", "show", "--pass", "p.toml", "--counter", "bytes"]);
    assert_eq!(out.status.code(), Some(0), "{}", both(&out));
    let shown = stdout(&out);
    let rows = shown.split("Totals:").next().unwrap_or_default();
    assert!(rows.contains("bytes"), "{shown}");
    assert!(!rows.contains("requests"), "{shown}");

    // Without --counter, both charges are rows.
    let out = case.run(&["ledger", "show", "--pass", "p.toml"]);
    let shown = stdout(&out);
    let rows = shown.split("Totals:").next().unwrap_or_default();
    assert!(
        rows.contains("requests") && rows.contains("bytes"),
        "{shown}"
    );
}
