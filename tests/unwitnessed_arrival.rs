#![cfg(feature = "cli")]
//! A ledger with entries that arrives without its witness (bn-2t02).
//!
//! An old backup of a ledger copied to another state directory used to take
//! a witness on its first plain spend, with only a warning. After that a
//! guarded spend accepted a reference already debited on the original: two
//! budgets for one approval, and no trace of the arrival. Now every spend,
//! the preflights and doctor refuse such a ledger as `ledger-unwitnessed`
//! until `adopt` records its arrival as an adoption line. A ledger with no
//! entries yet still starts a witness on its first spend, and a witness
//! lost from its own state directory is still `witness-unavailable`.

use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const NOW: &str = "2026-11-20T09:00:00Z";
const TO: &str = "192.0.2.10:443/tcp";
const ID: &str = "arrival-2026-11";
const LIMIT: usize = 800;

const PASS: &str = r#"format = 1
id = "arrival-2026-11"
name = "Arrival"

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
ports = 443

[ceilings]
calls = 100
"#;

/// A pass in `dir`, used from the state directory `state`.
struct Site {
    dir: PathBuf,
    state: PathBuf,
}

impl Site {
    fn new(root: &Path, name: &str) -> Self {
        let site = Self {
            dir: root.join(name),
            state: root.join(format!("{name}-state")),
        };
        fs::create_dir(&site.dir).expect("site directory");
        let pass = site.pass();
        fs::write(&pass, PASS).expect("write pass");
        fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("chmod");
        File::options()
            .write(true)
            .open(&pass)
            .expect("open")
            .set_modified(SystemTime::now() - Duration::from_secs(60))
            .expect("backdate");
        site
    }

    fn pass(&self) -> PathBuf {
        self.dir.join("p.toml")
    }

    fn ledger(&self) -> PathBuf {
        self.dir.join("p.toml.ledger")
    }

    fn witness(&self) -> PathBuf {
        self.state.join(format!("hallpass/{ID}.state"))
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(BIN)
            .args(args)
            .current_dir(&self.dir)
            .env_remove("FORMAT")
            .env_remove("HALLPASS_FORMAT")
            .env("HOME", &self.dir)
            .env("XDG_STATE_HOME", &self.state)
            .env("HALLPASS_UNSAFE_TEST_CLOCK", NOW)
            .output()
            .expect("run hallpass")
    }

    fn text(&self, args: &[&str]) -> (i32, String, String) {
        let out = self.run(args);
        (
            out.status.code().expect("exit code"),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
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

    fn guarded(&self, reference: &str) -> (i32, Value) {
        self.spend(&["--caller-ref", reference, "--require-new-ref"])
    }
}

fn assert_unwitnessed(reply: &Value, what: &str) {
    assert_eq!(
        reply["error"]["code"], "ledger-unwitnessed",
        "{what}: {reply}"
    );
    assert_eq!(
        reply["error"]["recording"], "not-recorded",
        "{what}: {reply}"
    );
}

/// The evaluation's scenario 12: an old backup (r/1 to r/3) of a ledger that
/// went on to r/5, used from a new state directory.
fn copy_of_an_old_backup(root: &Path) -> Site {
    let a = Site::new(root, "a");
    for i in 1..=3 {
        assert_eq!(a.guarded(&format!("r/{i}")).0, 0);
    }
    let backup = fs::read(a.ledger()).expect("backup");
    for i in 4..=5 {
        assert_eq!(a.guarded(&format!("r/{i}")).0, 0);
    }
    let b = Site::new(root, "b");
    fs::write(b.ledger(), backup).expect("copy the backup");
    fs::set_permissions(b.ledger(), fs::Permissions::from_mode(0o600)).expect("chmod");
    b
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_copied_old_backup_is_refused_until_it_is_adopted() {
    let root = tempfile::tempdir().expect("tempdir");
    let b = copy_of_an_old_backup(root.path());
    let before = fs::read(b.ledger()).expect("ledger");

    // Guarded, plain, a dry run, a ceiling refusal: all refused alike, and
    // none records a line or a witness.
    for (what, args) in [
        (
            "guarded r/5",
            &["--caller-ref", "r/5", "--require-new-ref"][..],
        ),
        ("plain", &[]),
        (
            "guarded r/5 after a plain spend",
            &["--caller-ref", "r/5", "--require-new-ref"],
        ),
        ("dry run", &["--dry-run"]),
        ("over the ceiling", &["--n", "1000"]),
    ] {
        let (rc, reply) = b.spend(args);
        assert_eq!(rc, 1, "{what}: {reply}");
        assert_unwitnessed(&reply, what);
        assert_eq!(fs::read(b.ledger()).expect("ledger"), before, "{what}");
        assert!(!witnessed(&b.witness()), "{what} recorded a witness");
    }

    // The preflights agree with spend.
    for args in [
        &["permits", "--pass", "p.toml", "--to", TO][..],
        &["pass", "capacity", "--pass", "p.toml", "calls"],
    ] {
        let (rc, reply) = b.json(args);
        assert_eq!(rc, 1, "{args:?}: {reply}");
        assert_unwitnessed(&reply, args[0]);
        // A command that only reads never names adopt.
        let message = reply["error"]["message"].as_str().expect("message");
        assert!(!message.contains("hallpass ledger adopt"), "{message}");
        assert!(message.contains("hallpass doctor"), "{message}");
    }

    // status answers, and says that spends are refused.
    let (rc, reply) = b.json(&["status", "--pass", "p.toml"]);
    assert_eq!(rc, 0, "{reply}");
    assert_eq!(reply["ledger"]["witness"], "missing", "{reply}");
    let warning = reply["warnings"][0].as_str().expect("warning");
    assert!(warning.contains("ledger-unwitnessed"), "{warning}");
    let (_, stdout, _) = b.text(&["status", "--pass", "p.toml"]);
    assert!(
        stdout.contains("NO WITNESS here, so spends are refused"),
        "{stdout}"
    );

    // doctor blocks and stops for the operator: only they know whether a
    // copy is still spent elsewhere (bn-29vs). The step names the adoption.
    let (rc, reply) = b.json(&["doctor", "--pass", "p.toml"]);
    assert_eq!(rc, 2, "{reply}");
    assert_eq!(reply["result"], "blocked", "{reply}");
    assert_eq!(reply["problem"], "ledger-unwitnessed", "{reply}");
    assert_eq!(reply["next"], Value::Null, "{reply}");
    let step = reply["next_step"].as_str().expect("step");
    assert!(step.starts_with("You must decide"), "{step}");
    assert!(
        step.contains("`hallpass ledger adopt --pass p.toml --reason <TEXT> --token v1:"),
        "{step}"
    );
    assert!(step.contains("two budgets"), "{step}");
    assert!(
        step.contains("moved to another account on purpose"),
        "{step}"
    );
    assert!(!witnessed(&b.witness()), "doctor recorded a witness");

    // The adoption records the arrival as a line; then spends go on.
    let (rc, preview) = b.json(&["ledger", "adopt", "--pass", "p.toml", "--preview"]);
    assert_eq!(rc, 0, "{preview}");
    assert_eq!(preview["case"], "no-witness", "{preview}");
    assert_eq!(preview["carried"], json!({}), "{preview}");
    let token = preview["token"].as_str().expect("token").to_owned();
    let (rc, adopted) = b.json(&[
        "ledger",
        "adopt",
        "--pass",
        "p.toml",
        "--reason",
        "checked out on the CI runner",
        "--token",
        &token,
    ]);
    assert_eq!(rc, 0, "{adopted}");
    assert_eq!(adopted["seq"], 4, "{adopted}");
    let (rc, ledger) = b.json(&["ledger", "show", "--pass", "p.toml"]);
    assert_eq!(rc, 0, "{ledger}");
    let adoptions = ledger["adoptions"].as_array().expect("adoptions");
    assert_eq!(adoptions.len(), 1, "{ledger}");
    assert_eq!(adoptions[0]["seq"], 4);
    assert_eq!(adoptions[0]["reason"], "checked out on the CI runner");
    assert_eq!(adoptions[0]["carried"], json!({}));
    assert_eq!(ledger["witness"], "matches", "{ledger}");
    let (_, stdout, _) = b.text(&[
        "ledger",
        "receipt",
        "--pass",
        "p.toml",
        "--caller-ref",
        "r/1",
    ]);
    assert!(stdout.contains("Adoptions 1."), "{stdout}");

    let (rc, reply) = b.guarded("r/6");
    assert_eq!((rc, &reply["seq"]), (0, &json!(5)), "{reply}");
    let (rc, reply) = b.json(&["doctor", "--pass", "p.toml"]);
    assert_eq!((rc, &reply["result"]), (0, &json!("healthy")), "{reply}");
}

#[test]
fn the_default_texts_are_short_and_keep_the_stop_conditions() {
    let root = tempfile::tempdir().expect("tempdir");
    let b = copy_of_an_old_backup(root.path());
    for args in [
        &["spend", "--pass", "p.toml", "calls", "--to", TO][..],
        &[
            "spend",
            "--pass",
            "p.toml",
            "calls",
            "--to",
            TO,
            "--dry-run",
        ],
        &["permits", "--pass", "p.toml", "--to", TO],
        &["pass", "capacity", "--pass", "p.toml", "calls"],
        &["doctor", "--pass", "p.toml"],
        &["ledger", "adopt", "--pass", "p.toml", "--preview"],
    ] {
        let (_, stdout, stderr) = b.text(args);
        let all = format!("{stdout}{stderr}");
        let all = all
            .lines()
            .filter(|l| !l.starts_with("hallpass: WARNING: test clock"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(all.len() <= LIMIT, "{args:?}: {} chars:\n{all}", all.len());
        assert!(all.contains("two budgets"), "{args:?}: {all}");
        if args[0] != "permits" && args[0] != "capacity" {
            assert!(
                all.contains("moved to another account on purpose, do not adopt or spend here"),
                "{args:?}: {all}"
            );
        }
    }
    // The full message, in JSON, is short too.
    let (_, reply) = b.spend(&[]);
    let message = reply["error"]["message"].as_str().expect("message");
    assert!(
        message.len() <= LIMIT + 60,
        "{} chars: {message}",
        message.len()
    );
}

#[test]
fn an_adoption_preview_prints_at_most_three_warning_sentences() {
    // A lost ledger: the preview warns about lost references, carried
    // totals and a ledger moved away on purpose.
    let root = tempfile::tempdir().expect("tempdir");
    let a = Site::new(root.path(), "a");
    for i in 1..=2 {
        assert_eq!(a.guarded(&format!("r/{i}")).0, 0);
    }
    fs::remove_file(a.ledger()).expect("lose the ledger");
    let (rc, stdout, stderr) = a.text(&["ledger", "adopt", "--pass", "p.toml", "--preview"]);
    assert_eq!(rc, 0, "{stdout}{stderr}");
    assert!(
        stdout.starts_with("ADOPTION PREVIEW: ledger-missing"),
        "{stdout}"
    );
    let warnings: Vec<&str> = stderr
        .lines()
        .filter(|l| l.starts_with("hallpass: warning: "))
        .collect();
    assert!(
        (1..=3).contains(&warnings.len()),
        "{} warning lines:\n{stderr}",
        warnings.len()
    );
    assert!(
        stderr.contains("If the ledger was moved to another account on purpose, do not adopt"),
        "the stop condition is kept: {stderr}"
    );
    assert!(stderr.contains("More: add --verbose"), "{stderr}");
    assert!(
        !stderr.contains("  - "),
        "no continuation bullets: {stderr}"
    );

    // --verbose and JSON keep every word.
    let (_, _, verbose) = a.text(&[
        "--verbose",
        "ledger",
        "adopt",
        "--pass",
        "p.toml",
        "--preview",
    ]);
    assert!(verbose.len() > stderr.len(), "{verbose}");
    assert!(
        verbose.contains("Compare them with your run records"),
        "{verbose}"
    );
    let (_, reply) = a.json(&["ledger", "adopt", "--pass", "p.toml", "--preview"]);
    let all = reply["warnings"].as_array().expect("warnings");
    assert!(
        all.iter()
            .any(|w| w.as_str().is_some_and(|w| w.contains("ledger references"))),
        "{reply}"
    );
}

#[test]
fn a_ledger_with_no_entries_still_starts_a_witness() {
    let root = tempfile::tempdir().expect("tempdir");
    // No ledger at all.
    let fresh = Site::new(root.path(), "fresh");
    let (rc, reply) = fresh.guarded("r/1");
    assert_eq!(rc, 0, "{reply}");
    assert_eq!(reply["warnings"], json!([]), "{reply}");
    assert!(fresh.witness().is_file());

    // Only the header, and no witness (a first spend that wrote no entry).
    let header = Site::new(root.path(), "header");
    fs::write(
        header.ledger(),
        format!("{{\"hallpass_ledger\":1,\"pass_id\":\"{ID}\"}}\n"),
    )
    .expect("header");
    fs::set_permissions(header.ledger(), fs::Permissions::from_mode(0o600)).expect("chmod");
    let (rc, reply) = header.json(&["permits", "--pass", "p.toml", "--to", TO]);
    assert_eq!(rc, 0, "{reply}");
    let (rc, reply) = header.spend(&[]);
    assert_eq!(rc, 0, "{reply}");
    assert_eq!(reply["seq"], 1, "{reply}");
    assert!(header.witness().is_file());
    let (rc, reply) = header.json(&["doctor", "--pass", "p.toml"]);
    assert_eq!((rc, &reply["result"]), (0, &json!("healthy")), "{reply}");
}

#[test]
fn a_lost_state_file_is_an_arrival_and_a_damaged_one_is_witness_unavailable() {
    let root = tempfile::tempdir().expect("tempdir");
    // Lost: the state file held the witness and every note, so nothing in
    // the state directory shows a witness was recorded here: an arrival.
    let lost = Site::new(root.path(), "lost");
    assert_eq!(lost.spend(&[]).0, 0);
    fs::remove_file(lost.witness()).expect("lose the witness");
    let (rc, reply) = lost.spend(&[]);
    assert_eq!(rc, 1, "{reply}");
    assert_eq!(reply["error"]["code"], "ledger-unwitnessed", "{reply}");

    // Damaged in place.
    let damaged = Site::new(root.path(), "damaged");
    assert_eq!(damaged.spend(&[]).0, 0);
    fs::write(damaged.witness(), "not json\n").expect("damage");
    let (rc, reply) = damaged.spend(&[]);
    assert_eq!(rc, 1, "{reply}");
    assert_eq!(reply["error"]["code"], "witness-unavailable", "{reply}");
}

/// Whether the state file at `path` holds a witness (a state file can hold
/// only notes, such as the revisions a command read).
fn witnessed(path: &std::path::Path) -> bool {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .is_some_and(|v| v.get("seq").is_some())
}
