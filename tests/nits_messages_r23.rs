//! Message fixes from evaluation 22 (bn-1fcv): a clock warning keeps the
//! fraction of a second it needs, a window that opens in under a second
//! says so, a directory's mode is called a directory, a pass that is not a
//! regular file gets advice for a pass (not for a ledger), doctor's JSON
//! `message` for a counted torn tail names the same two steps as its
//! `next_step`, and a copy with no witness states the two-budgets caveat
//! and the stop condition beside its `adopt` step.

use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const CLOCK: &str = "HALLPASS_UNSAFE_TEST_CLOCK";
const NOW: &str = "2026-11-20T09:00:00Z";
const TARGET: &str = "192.0.2.10:5060/udp";

const PASS: &str = r#"format = 1
id = "nits-2026-11"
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
ports = [5060]

[ceilings]
calls = 200
"#;

/// A directory holding a pass, backdated so that it is read at once.
struct Case {
    dir: tempfile::TempDir,
}

impl Case {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir(dir.path().join("home")).expect("home");
        let case = Self { dir };
        case.write_pass("p.toml");
        case
    }

    fn write_pass(&self, name: &str) {
        let pass = self.path(name);
        fs::write(&pass, PASS).expect("write");
        fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("chmod");
        Self::backdate(&pass);
    }

    fn backdate(path: &Path) {
        File::options()
            .write(true)
            .open(path)
            .and_then(|f| f.set_modified(SystemTime::now() - Duration::from_secs(10)))
            .expect("backdate");
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Run hallpass in the case directory with its own home and state
    /// directory (`state`, under the case's home), and the test clock set
    /// to `clock`. Returns the exit code and stdout plus stderr.
    fn run_in(&self, state: &str, clock: &str, args: &[&str]) -> (i32, String) {
        let home = self.path("home");
        let out = Command::new(BIN)
            .current_dir(self.dir.path())
            .env("HOME", &home)
            .env("XDG_STATE_HOME", home.join(state))
            .env(CLOCK, clock)
            .args(args)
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
    }

    fn run(&self, clock: &str, args: &[&str]) -> (i32, String) {
        self.run_in("state", clock, args)
    }

    /// The JSON on stdout of a command (warnings on stderr are not in it).
    fn json(&self, args: &[&str]) -> Value {
        let home = self.path("home");
        let out = Command::new(BIN)
            .current_dir(self.dir.path())
            .env("HOME", &home)
            .env("XDG_STATE_HOME", home.join("state"))
            .env(CLOCK, NOW)
            .args(args)
            .output()
            .expect("run");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"))
    }
}

#[test]
fn a_clock_warning_keeps_the_fraction_of_a_second() {
    let case = Case::new();
    // Record a line at 16:59:59, then ask for a decision a millisecond
    // before the window opens: the warning names the later time in full.
    let (code, text) = case.run(
        "2026-11-20T16:59:59Z",
        &["spend", "--pass", "p.toml", "calls", "--to", TARGET],
    );
    assert_eq!(code, 0, "{text}");
    let (_, text) = case.run(
        "2026-11-20T07:59:59.999Z",
        &["permits", "--pass", "p.toml", "--to", TARGET],
    );
    assert!(
        text.contains(
            "the decision clock (2026-11-20T07:59:59.999Z) precedes 2026-11-20T16:59:59Z"
        ),
        "{text}"
    );
    assert!(!text.contains("(2026-11-20T07:59:59Z)"), "{text}");
    // The window opens in under a second: it is not said to open in 1 s.
    assert!(text.contains("in less than 1 s"), "{text}");
    assert!(!text.contains("in 1 s"), "{text}");
}

#[test]
fn a_whole_second_clock_warning_keeps_plain_times() {
    let case = Case::new();
    let (code, text) = case.run(
        "2026-11-20T16:59:59Z",
        &["spend", "--pass", "p.toml", "calls", "--to", TARGET],
    );
    assert_eq!(code, 0, "{text}");
    let (_, text) = case.run(
        "2026-11-20T07:59:59Z",
        &["permits", "--pass", "p.toml", "--to", TARGET],
    );
    assert!(
        text.contains("the decision clock (2026-11-20T07:59:59Z) precedes 2026-11-20T16:59:59Z"),
        "{text}"
    );
}

#[test]
fn a_directory_with_a_wrong_mode_is_called_a_directory() {
    let case = Case::new();
    let archive = case.path("arch");
    fs::create_dir(&archive).expect("archive dir");
    fs::set_permissions(&archive, fs::Permissions::from_mode(0o755)).expect("chmod");
    let (code, text) = case.run(
        NOW,
        &["pass", "archive", "--pass", "p.toml", "--archive", "arch"],
    );
    assert_ne!(code, 0, "{text}");
    assert!(text.contains("the directory has mode 0755"), "{text}");
    assert!(!text.contains("the file has mode 0755"), "{text}");
}

#[test]
fn a_file_with_a_wrong_mode_is_still_called_a_file() {
    let case = Case::new();
    fs::set_permissions(case.path("p.toml"), fs::Permissions::from_mode(0o666)).expect("chmod");
    Case::backdate(&case.path("p.toml"));
    let (code, text) = case.run(NOW, &["permits", "--pass", "p.toml", "--to", TARGET]);
    assert_ne!(code, 0, "{text}");
    assert!(text.contains("the file has mode 0666"), "{text}");
    assert!(!text.contains("the directory has mode"), "{text}");
}

#[test]
fn a_pass_that_is_not_a_regular_file_gets_advice_for_a_pass() {
    use hallpass::Error;
    let pass = Error::NotRegular {
        path: PathBuf::from("dir/p.toml"),
    }
    .to_string();
    assert!(
        pass.contains("For a pass, give the path of the real pass file"),
        "{pass}"
    );
    assert!(!pass.contains("restore the ledger"), "{pass}");

    let ledger = Error::NotRegular {
        path: PathBuf::from("dir/p.toml.ledger"),
    }
    .to_string();
    assert!(
        ledger.contains("restore the ledger file from a backup"),
        "{ledger}"
    );
    assert!(
        !ledger.contains("give the path of the real pass file"),
        "{ledger}"
    );

    let rehearsal = Error::NotRegular {
        path: PathBuf::from("dir/p.toml.ledger.rehearsal"),
    }
    .to_string();
    assert!(
        rehearsal.contains("restore the ledger file from a backup"),
        "{rehearsal}"
    );
}

#[test]
fn a_fifo_pass_is_refused_with_pass_advice_on_the_command_line() {
    let case = Case::new();
    let fifo = case.path("fifo.toml");
    let made = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
    assert!(made.success());
    let (code, text) = case.run(NOW, &["--verbose", "check", "--pass", "fifo.toml"]);
    assert_ne!(code, 0, "{text}");
    assert!(text.contains("not-regular-file"), "{text}");
    assert!(
        text.contains("give the path of the real pass file"),
        "{text}"
    );
    assert!(!text.contains("restore the ledger file"), "{text}");
}

#[test]
fn a_counted_torn_tail_gives_the_same_steps_in_message_and_next_step() {
    let case = Case::new();
    for _ in 0..5 {
        let (code, text) = case.run(NOW, &["spend", "--pass", "p.toml", "calls", "--to", TARGET]);
        assert_eq!(code, 0, "{text}");
    }
    // Cut the last line short: the witness counted it, so no repair applies.
    let ledger = case.path("p.toml.ledger");
    let bytes = fs::read(&ledger).expect("ledger");
    fs::write(&ledger, &bytes[..bytes.len() - 20]).expect("cut");
    Case::backdate(&ledger);

    let report = case.json(&["--json", "doctor", "--pass", "p.toml"]);
    let message = report["message"].as_str().expect("message");
    let next = report["next_step"].as_str().expect("next_step");
    // The last resort keeps the complete lines (bn-r5m6): remove the
    // counted line with --counted, then adopt the ledger in place. The
    // message names the previews; doctor names the repair with its token,
    // and says the adoption in place comes next (bn-29vs).
    assert!(
        message.contains(
            "`hallpass ledger repair --pass p.toml --drop-torn-tail --counted --preview`"
        ),
        "{message}"
    );
    assert!(
        message.contains("`hallpass ledger adopt --pass p.toml --preview`"),
        "{message}"
    );
    let argv: Vec<&str> = report["next"]
        .as_array()
        .expect("next")
        .iter()
        .map(|w| w.as_str().expect("word"))
        .collect();
    assert_eq!(
        argv[..8],
        [
            "hallpass",
            "ledger",
            "repair",
            "--pass",
            "p.toml",
            "--drop-torn-tail",
            "--counted",
            "--token"
        ],
        "{report}"
    );
    assert!(
        next.contains("doctor then names the adoption in place"),
        "{next}"
    );
}

#[test]
fn a_copy_with_no_witness_states_the_two_budgets_caveat_and_the_stop() {
    let case = Case::new();
    for _ in 0..2 {
        let (code, text) = case.run(NOW, &["spend", "--pass", "p.toml", "calls", "--to", TARGET]);
        assert_eq!(code, 0, "{text}");
    }
    // Copy the pass and its ledger to a second state directory: no witness.
    let copy = case.path("copy");
    fs::create_dir(&copy).expect("copy dir");
    fs::copy(case.path("p.toml"), copy.join("p.toml")).expect("copy pass");
    fs::copy(case.path("p.toml.ledger"), copy.join("p.toml.ledger")).expect("copy ledger");
    fs::set_permissions(copy.join("p.toml"), fs::Permissions::from_mode(0o600)).expect("chmod");
    fs::set_permissions(
        copy.join("p.toml.ledger"),
        fs::Permissions::from_mode(0o600),
    )
    .expect("chmod");

    let (code, text) = case.run_in(
        "state2",
        NOW,
        &[
            "--verbose",
            "spend",
            "--pass",
            "copy/p.toml",
            "calls",
            "--to",
            TARGET,
            "--caller-ref",
            "run-9",
            "--require-new-ref",
        ],
    );
    // Refused before the guard is reached, as ledger-unwitnessed (bn-2t02).
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("ledger-unwitnessed"), "{text}");
    assert!(
        text.contains("two copies are two budgets for one approval."),
        "{text}"
    );
    assert!(
        text.contains(
            "If the ledger was moved to another account on purpose, do not adopt or spend here"
        ),
        "{text}"
    );
    let stop = text.find("do not adopt or spend here").expect("stop");
    let adopt = text
        .find("hallpass ledger adopt --pass copy/p.toml")
        .expect("adopt");
    assert!(adopt < stop, "the stop follows the adopt step: {text}");
}
