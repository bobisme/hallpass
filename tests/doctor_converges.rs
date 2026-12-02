//! Doctor's loop converges (bn-29vs): a follower that runs doctor's JSON
//! `next` argv, filling in only the reason placeholder `<TEXT>` (and the
//! REFERENCES.json file a reconciliation asks it to write), then runs
//! doctor again, reaches `healthy`, or stops where doctor says, with `next`
//! null, what only the operator can decide. It never runs the same argv
//! twice, and no count it can read goes down.
//!
//! Where doctor stops for a decision, the test then plays the operator for
//! each answer: it runs the command `next_step` names for that answer, and
//! follows doctor again.

#![cfg(feature = "cli")]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, SystemTime};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const NOW: &str = "2026-11-20T09:00:00Z";
const TO: &str = "192.0.2.10:5060/udp";
const ID: &str = "conv-2026-11";
const REFS: [&str; 3] = ["run-1", "run-2", "run-3"];
const REASON: &str = "<TEXT>";

/// The stop conditions an adoption that may fork the budget must keep.
const COPY_IN_USE: &str = "If a copy is still spent on elsewhere, do not adopt or spend here: two copies are two budgets for one approval.";
const MOVED_ON_PURPOSE: &str = "If the ledger was moved to another account on purpose, do not adopt or spend here: that account now holds the count.";

const PASS: &str = r#"format = 1
id = "conv-2026-11"
name = "Doctor convergence fixture"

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
calls = 100
"#;

struct Case {
    dir: tempfile::TempDir,
}

impl Case {
    /// `c/p.toml` with one spend per reference in [`REFS`].
    fn spent() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir(dir.path().join("home")).expect("home");
        fs::create_dir(dir.path().join("c")).expect("c");
        let case = Self { dir };
        case.write_pass("c/p.toml");
        for reference in REFS {
            let (rc, out) = case.json(&[
                "spend",
                "--pass",
                "c/p.toml",
                "calls",
                "--to",
                TO,
                "--caller-ref",
                reference,
            ]);
            assert_eq!(rc, 0, "{out}");
        }
        case
    }

    fn write_pass(&self, name: &str) {
        let pass = self.path(name);
        fs::write(&pass, PASS).expect("write pass");
        fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("chmod");
        fs::File::options()
            .write(true)
            .open(&pass)
            .expect("open")
            .set_modified(SystemTime::now() - Duration::from_secs(3600))
            .expect("backdate");
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn ledger(&self) -> PathBuf {
        self.path("c/p.toml.ledger")
    }

    fn state_dir(&self) -> PathBuf {
        self.path("home/state/hallpass")
    }

    fn witness(&self) -> PathBuf {
        self.state_dir().join(format!("{ID}.state"))
    }

    fn command(&self, program: &str, args: &[String]) -> Command {
        let mut command = Command::new(program);
        command
            .args(args)
            .current_dir(self.dir.path())
            .env_remove("HALLPASS_FORMAT")
            .env("HOME", self.path("home"))
            .env("XDG_STATE_HOME", self.path("home/state"))
            .env("HALLPASS_UNSAFE_TEST_CLOCK", NOW);
        command
    }

    /// Run hallpass with `--format json`: the exit code and the reply.
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = vec!["--format".to_owned(), "json".to_owned()];
        all.extend(args.iter().map(|a| (*a).to_owned()));
        let out = self.command(BIN, &all).output().expect("run hallpass");
        let reply = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "not JSON ({e}): {} / {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        (out.status.code().expect("exit code"), reply)
    }

    fn doctor(&self) -> Value {
        self.json(&["doctor", "--pass", "c/p.toml"]).1
    }

    /// The calls spent, when `status` can read the ledger.
    fn spent_now(&self) -> Option<u64> {
        let (rc, status) = self.json(&["status", "--pass", "c/p.toml"]);
        (rc == 0).then(|| status["counters"][0]["spent"].as_u64().expect("spent"))
    }
}

fn words(value: &Value) -> Vec<String> {
    value.as_array().map_or_else(Vec::new, |a| {
        a.iter()
            .map(|w| w.as_str().expect("word").to_owned())
            .collect()
    })
}

/// Where the follower stopped.
#[derive(Debug, PartialEq, Eq)]
enum End {
    Healthy,
    /// `next` is null: the operator decides. The problem code.
    Decide(String),
}

/// A follower of doctor's `next`, with every argv it ran.
struct Follower<'a> {
    case: &'a Case,
    ran: Vec<Vec<String>>,
}

impl<'a> Follower<'a> {
    const fn new(case: &'a Case) -> Self {
        Self {
            case,
            ran: Vec::new(),
        }
    }

    /// Run one argv, with the reason filled in. It must not have run
    /// before, it must succeed, and the count must not go down.
    fn run(&mut self, argv: &[String]) {
        let argv: Vec<String> = argv
            .iter()
            .map(|w| {
                if w == REASON {
                    "operator's reason".to_owned()
                } else {
                    w.clone()
                }
            })
            .collect();
        assert!(
            argv.iter().all(|w| !w.contains('<')),
            "a placeholder left in {argv:?}"
        );
        assert!(
            !self.ran.contains(&argv),
            "{argv:?} ran twice; steps: {:#?}",
            self.ran
        );
        if argv.iter().any(|w| w == "REFERENCES.json") {
            // The caller's part of a reconciliation: its run record.
            let list = serde_json::json!({"version": 1, "pass_id": ID, "references": REFS});
            fs::write(self.case.path("REFERENCES.json"), list.to_string()).expect("refs");
        }
        let before = self.case.spent_now();
        let ok = if argv[0] == "hallpass" {
            let strs: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
            let (rc, out) = self.case.json(&strs);
            assert_eq!(rc, 0, "{argv:?}: {out}; steps: {:#?}", self.ran);
            true
        } else {
            self.case
                .command(&argv[0], &argv[1..])
                .status()
                .expect("run")
                .success()
        };
        assert!(ok, "{argv:?} failed; steps: {:#?}", self.ran);
        if let (Some(before), Some(after)) = (before, self.case.spent_now()) {
            assert!(after >= before, "{argv:?} lowered the count");
        }
        self.ran.push(argv);
    }

    /// Follow doctor until healthy or a decision.
    fn follow(&mut self) -> (End, Value) {
        for _ in 0..10 {
            let reply = self.case.doctor();
            if reply["result"] == "healthy" {
                assert_eq!(reply["next"], Value::Null, "{reply}");
                return (End::Healthy, reply);
            }
            let problem = reply["problem"].as_str().expect("problem").to_owned();
            let next = words(&reply["next"]);
            if next.is_empty() {
                assert!(
                    reply["next_step"]
                        .as_str()
                        .is_some_and(|s| s.contains("You must decide")),
                    "a null next says what to decide: {reply}"
                );
                return (End::Decide(problem), reply);
            }
            self.run(&next);
        }
        panic!("doctor never ends; steps: {:#?}", self.ran);
    }

    /// The command between backquotes in `step` that starts with `prefix`,
    /// as an argv (the paths here need no quoting).
    fn named(step: &str, prefix: &str) -> Vec<String> {
        let command = step
            .split('`')
            .find(|part| part.starts_with(prefix))
            .unwrap_or_else(|| panic!("no `{prefix}` in {step}"));
        command.split_whitespace().map(str::to_owned).collect()
    }
}

fn step(reply: &Value) -> &str {
    reply["next_step"].as_str().expect("next_step")
}

/// What healthy must mean: the count is whole, and the next spend works.
fn assert_whole(case: &Case) {
    assert_eq!(case.spent_now(), Some(3));
    let (rc, out) = case.json(&["spend", "--pass", "c/p.toml", "calls", "--to", TO]);
    assert_eq!((rc, &out["result"]), (0, &Value::from("allowed")), "{out}");
}

fn first_lines(case: &Case, n: usize) {
    let text = fs::read_to_string(case.ledger()).expect("ledger");
    let kept: String = text.split_inclusive('\n').take(n).collect();
    fs::write(case.ledger(), kept).expect("cut");
}

#[test]
fn a_missing_ledger_stops_for_the_operator_with_every_stop_condition() {
    let case = Case::spent();
    fs::copy(case.ledger(), case.path("kept.ledger")).expect("keep");
    fs::remove_file(case.ledger()).expect("unlink");
    let mut follower = Follower::new(&case);
    let (end, reply) = follower.follow();
    assert_eq!(end, End::Decide("ledger-missing".to_owned()), "{reply}");
    assert!(follower.ran.is_empty(), "{:#?}", follower.ran);
    let step = step(&reply);
    for must in [
        COPY_IN_USE,
        MOVED_ON_PURPOSE,
        "First put the ledger back beside the pass",
    ] {
        assert!(step.contains(must), "{must}: {step}");
    }
    // The short text keeps the stop conditions too.
    let out = case
        .command(
            BIN,
            &[
                "doctor".to_owned(),
                "--pass".to_owned(),
                "c/p.toml".to_owned(),
            ],
        )
        .output()
        .expect("doctor");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Next: no command."), "{text}");
    assert!(text.contains("two budgets for one approval"), "{text}");

    // The operator has the ledger: put back, doctor is healthy at once.
    fs::copy(case.path("kept.ledger"), case.ledger()).expect("restore");
    let (end, reply) = Follower::new(&case).follow();
    assert_eq!(end, End::Healthy, "{reply}");
    assert_whole(&case);
}

#[test]
fn a_lost_ledger_the_operator_adopts_reaches_healthy() {
    let case = Case::spent();
    fs::remove_file(case.ledger()).expect("unlink");
    let mut follower = Follower::new(&case);
    let (_, reply) = follower.follow();
    // The operator is sure the ledger is lost and no copy is in use.
    follower.run(&Follower::named(step(&reply), "hallpass ledger adopt"));
    let (end, reply) = follower.follow();
    assert_eq!(end, End::Healthy, "{reply}; steps: {:#?}", follower.ran);
    assert_whole(&case);
}

#[test]
fn a_rolled_back_ledger_with_no_backup_reaches_healthy() {
    let case = Case::spent();
    first_lines(&case, 3);
    let reply = case.doctor();
    assert_eq!(reply["problem"], "ledger-changed", "{reply}");
    let next = words(&reply["next"]);
    assert!(
        !next.iter().any(|w| w == "backups"),
        "never ledger backups with only the ledger: {next:?}"
    );
    assert!(
        step(&reply).starts_with("Only if no backup copy"),
        "{reply}"
    );
    let mut follower = Follower::new(&case);
    let (end, reply) = follower.follow();
    assert_eq!(end, End::Healthy, "{reply}; steps: {:#?}", follower.ran);
    assert_eq!(follower.ran[0][..3], ["hallpass", "ledger", "adopt"]);
    assert_whole(&case);
}

#[test]
fn a_rolled_back_ledger_with_a_backup_is_restored_not_adopted() {
    let case = Case::spent();
    fs::copy(case.ledger(), case.path("backup.ledger")).expect("backup");
    first_lines(&case, 3);
    let reply = case.doctor();
    // The operator has a backup: the step names the comparison for it.
    let mut compare = Follower::named(step(&reply), "hallpass ledger backups");
    assert_eq!(compare.last().map(String::as_str), Some("BACKUP..."));
    compare.pop();
    compare.push("backup.ledger".to_owned());
    let strs: Vec<&str> = compare[1..].iter().map(String::as_str).collect();
    let (rc, out) = case.json(&strs);
    assert_eq!(rc, 0, "{out}");
    let restore = out["advice"]
        .as_array()
        .and_then(|a| a.iter().find(|a| a["type"] == "restore-backup"))
        .map(|a| words(&a["argv"]))
        .expect("restore advice");
    let mut follower = Follower::new(&case);
    follower.run(&restore);
    let (end, reply) = follower.follow();
    assert_eq!(end, End::Healthy, "{reply}");
    let (_, shown) = case.json(&["ledger", "show", "--pass", "c/p.toml"]);
    assert_eq!(
        shown["adoptions"],
        serde_json::json!([]),
        "restored, not adopted"
    );
    assert_whole(&case);
}

#[test]
fn a_torn_tail_reaches_healthy_in_one_repair() {
    let case = Case::spent();
    let mut ledger = fs::OpenOptions::new()
        .append(true)
        .open(case.ledger())
        .expect("open");
    std::io::Write::write_all(&mut ledger, b"{\"seq\":4,\"cut").expect("tear");
    let mut follower = Follower::new(&case);
    let (end, reply) = follower.follow();
    assert_eq!(end, End::Healthy, "{reply}");
    assert_eq!(follower.ran.len(), 1, "{:#?}", follower.ran);
    assert!(follower.ran[0].contains(&"--drop-torn-tail".to_owned()));
    assert_whole(&case);
}

#[test]
fn a_missing_line_end_reaches_healthy_in_one_repair() {
    let case = Case::spent();
    let text = fs::read_to_string(case.ledger()).expect("ledger");
    fs::write(case.ledger(), text.trim_end_matches('\n')).expect("cut");
    let mut follower = Follower::new(&case);
    let (end, reply) = follower.follow();
    assert_eq!(end, End::Healthy, "{reply}");
    assert_eq!(follower.ran.len(), 1, "{:#?}", follower.ran);
    assert!(follower.ran[0].contains(&"--restore-final-newline".to_owned()));
    assert_whole(&case);
}

#[test]
fn an_unwitnessed_ledger_stops_for_the_operator_then_adopts() {
    let case = Case::spent();
    fs::remove_file(case.witness()).expect("lose the witness");
    let mut follower = Follower::new(&case);
    let (end, reply) = follower.follow();
    assert_eq!(end, End::Decide("ledger-unwitnessed".to_owned()), "{reply}");
    let step = step(&reply);
    for must in [COPY_IN_USE, MOVED_ON_PURPOSE] {
        assert!(step.contains(must), "{must}: {step}");
    }
    // The operator is sure this is the whole history.
    follower.run(&Follower::named(step, "hallpass ledger adopt"));
    let (end, reply) = follower.follow();
    assert_eq!(end, End::Healthy, "{reply}; steps: {:#?}", follower.ran);
    assert_whole(&case);
}

#[test]
fn a_state_file_that_does_not_read_is_moved_aside_then_adopted() {
    let case = Case::spent();
    fs::write(case.witness(), "not a state file\n").expect("damage");
    let mut follower = Follower::new(&case);
    let (end, reply) = follower.follow();
    assert_eq!(end, End::Healthy, "{reply}; steps: {:#?}", follower.ran);
    assert_eq!(follower.ran[0][..2], ["mv", "-n"]);
    assert_eq!(follower.ran[1][..3], ["hallpass", "ledger", "adopt"]);
    assert_whole(&case);
}

#[test]
fn a_ledger_elsewhere_without_a_pass_beside_it_is_moved_back() {
    let case = Case::spent();
    fs::create_dir(case.path("d")).expect("d");
    fs::rename(case.ledger(), case.path("d/p.toml.ledger")).expect("move");
    case.write_pass("d/p.toml");
    let (rc, out) = case.json(&["spend", "--pass", "d/p.toml", "calls", "--to", TO]);
    assert_eq!(rc, 0, "{out}");
    fs::remove_file(case.path("d/p.toml")).expect("retire d");
    let reply = case.doctor();
    assert_eq!(reply["problem"], "ledger-elsewhere", "{reply}");
    let mut follower = Follower::new(&case);
    let (end, reply) = follower.follow();
    assert_eq!(end, End::Healthy, "{reply}; steps: {:#?}", follower.ran);
    assert_eq!(follower.ran.len(), 1);
    assert_eq!(case.spent_now(), Some(4));
}

#[test]
fn a_ledger_elsewhere_beside_another_pass_file_is_the_operators_choice() {
    let case = Case::spent();
    fs::create_dir(case.path("d")).expect("d");
    fs::rename(case.ledger(), case.path("d/p.toml.ledger")).expect("move");
    case.write_pass("d/p.toml");
    let (rc, out) = case.json(&["spend", "--pass", "d/p.toml", "calls", "--to", TO]);
    assert_eq!(rc, 0, "{out}");
    let mut follower = Follower::new(&case);
    let (end, reply) = follower.follow();
    assert_eq!(end, End::Decide("ledger-elsewhere".to_owned()), "{reply}");
    let step = step(&reply);
    assert!(step.contains("hallpass pass diff"), "{step}");
    assert!(step.contains("Do not adopt"), "{step}");
}

#[test]
fn a_held_ledger_lock_is_the_problem_in_json() {
    let case = Case::spent();
    let held = fs::File::open(case.ledger()).expect("open");
    held.lock().expect("lock");
    let reply = case.doctor();
    assert_eq!(reply["result"], "needs-action", "{reply}");
    assert_eq!(reply["problem"], "lock-held", "{reply}");
    assert_eq!(reply["next"], Value::Null, "{reply}");
    drop(held);
}

#[test]
fn doctor_and_pass_lint_say_test_clock() {
    let case = Case::spent();
    assert_eq!(case.doctor()["test_clock"], true);
    let (_, lint) = case.json(&["pass", "lint", "--pass", "c/p.toml"]);
    assert_eq!(lint["test_clock"], true, "{lint}");
}

#[test]
fn doctor_names_temporary_files_of_dead_writers_only() {
    let case = Case::spent();
    let mut child = Command::new("true").spawn().expect("spawn");
    let dead = child.id();
    child.wait().expect("wait");
    let alive = std::process::id();
    let dead_file = case.state_dir().join(format!(".{ID}.state.{dead}.0.tmp"));
    let live_file = case.state_dir().join(format!(".{ID}.state.{alive}.0.tmp"));
    let other_id = case.state_dir().join(format!(".other.state.{dead}.0.tmp"));
    for f in [&dead_file, &live_file, &other_id] {
        fs::write(f, "{}").expect("temp");
    }
    let reply = case.doctor();
    assert_eq!(reply["result"], "healthy", "{reply}");
    let found = reply["findings"]
        .as_array()
        .and_then(|f| f.iter().find(|f| f["code"] == "leftover-temp-files"))
        .unwrap_or_else(|| panic!("no finding: {reply}"));
    let message = found["message"].as_str().expect("message");
    assert!(message.contains(&format!(".{dead}.0.tmp")), "{message}");
    assert!(!message.contains(&format!(".{alive}.0.tmp")), "{message}");
    assert!(!message.contains(".other.state."), "{message}");
    // Doctor removes nothing.
    assert!(dead_file.exists() && live_file.exists());
}
