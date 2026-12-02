//! The audits show every adoption and tie their report to one ledger state
//! (bn-1drk). An adoption that accepted ledger lines its state directory's
//! witness did not record is the `adoption-unwitnessed` gap: a pass and
//! ledger copied to a second state directory and adopted there is a second
//! budget for one approval, and its audits must not be `complete`. Creating
//! a witness first, then putting the copy in place, does not clear the gap.
//! `ledger show` labels a carry by the adoption line's own fields, and an
//! empty checkpoint is `checkpoint-empty`, not a usage error.

#![cfg(feature = "cli")]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const NOW: &str = "2026-11-20T09:00:00Z";
const TO: &str = "192.0.2.10:5060/udp";
const PASS: &str = "p.toml";

const PASS_TEXT: &str = r#"format = 1
id = "adoptions-2026-11"
name = "Adoption audit fixture"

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
calls = 10
"#;

fn write_private(path: &Path, text: &str) {
    fs::write(path, text).expect("write");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod");
}

fn private_dir(path: &Path) {
    fs::create_dir_all(path).expect("dir");
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("chmod");
}

fn copy_dir(from: &Path, to: &Path) {
    private_dir(to);
    for entry in fs::read_dir(from).expect("read dir") {
        let entry = entry.expect("entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("type").is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).expect("copy");
        }
    }
}

/// One working directory with its own state directory.
struct Side {
    dir: PathBuf,
    state: PathBuf,
}

impl Side {
    fn new(root: &Path, name: &str) -> Self {
        let dir = root.join(name);
        let state = root.join(format!("{name}-state"));
        private_dir(&dir);
        private_dir(&state);
        Self { dir, state }
    }

    fn run(&self, json: bool, args: &[&str]) -> (i32, String) {
        let mut command = Command::new(BIN);
        if json {
            command.args(["--format", "json"]);
        }
        let out = command
            .args(args)
            .current_dir(&self.dir)
            .env_remove("HALLPASS_FORMAT")
            .env("HOME", &self.state)
            .env("XDG_STATE_HOME", &self.state)
            .env("HALLPASS_UNSAFE_TEST_CLOCK", NOW)
            .output()
            .expect("run hallpass");
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        (out.status.code().expect("exit code"), text)
    }

    fn json(&self, args: &[&str]) -> (i32, Value) {
        let (rc, text) = self.run(true, args);
        let start = text.find('{').unwrap_or(0);
        let mut stream = serde_json::Deserializer::from_str(&text[start..]).into_iter::<Value>();
        let value = stream
            .next()
            .and_then(Result::ok)
            .unwrap_or_else(|| panic!("not JSON: {text}"));
        (rc, value)
    }

    fn text(&self, args: &[&str]) -> (i32, String) {
        self.run(false, args)
    }

    fn spend(&self, n: usize) {
        for _ in 0..n {
            let (rc, out) = self.json(&["spend", "--pass", PASS, "calls", "--to", TO]);
            assert_eq!(rc, 0, "{out}");
        }
    }

    fn adopt(&self, checkpoint: Option<&str>) -> Value {
        let mut preview = vec!["ledger", "adopt", "--pass", PASS, "--preview"];
        if let Some(cp) = checkpoint {
            preview.extend(["--checkpoint", cp]);
        }
        let (rc, out) = self.json(&preview);
        assert_eq!(rc, 0, "{out}");
        let token = out["token"].as_str().expect("token").to_owned();
        let mut adopt = vec![
            "ledger",
            "adopt",
            "--pass",
            PASS,
            "--reason",
            "audit fixture",
            "--token",
            &token,
        ];
        if let Some(cp) = checkpoint {
            adopt.extend(["--checkpoint", cp]);
        }
        let (rc, done) = self.json(&adopt);
        assert_eq!(rc, 0, "{done}");
        out
    }

    fn audit(&self, which: &str) -> (i32, Value) {
        self.json(&["audit", which, "--pass", PASS, "--archive", "../archive"])
    }
}

/// A pass in `a`, archived, with `spent` calls spent.
fn setup(spent: usize) -> (tempfile::TempDir, Side) {
    let root = tempfile::tempdir().expect("tempdir");
    private_dir(&root.path().join("archive"));
    let a = Side::new(root.path(), "a");
    write_private(&a.dir.join(PASS), PASS_TEXT);
    let (rc, out) = a.json(&["pass", "archive", "--pass", PASS, "--archive", "../archive"]);
    assert_eq!(rc, 0, "{out}");
    a.spend(spent);
    (root, a)
}

fn gap_sequences(report: &Value, reason: &str) -> Option<Vec<u64>> {
    report["gaps"][reason]["sequences"]
        .as_array()
        .map(|seqs| seqs.iter().map(|s| s.as_u64().expect("sequence")).collect())
}

#[test]
fn a_copy_adopted_on_a_second_state_directory_is_never_complete() {
    let (root, a) = setup(3);
    let b = Side::new(root.path(), "b");
    for name in [PASS, "p.toml.ledger"] {
        fs::copy(a.dir.join(name), b.dir.join(name)).expect("copy");
    }
    let preview = b.adopt(None);
    assert_eq!(preview["case"], "no-witness", "{preview}");
    b.spend(2);
    a.spend(2);

    for which in ["charges", "receipts"] {
        let (rc, copy) = b.audit(which);
        assert_eq!(rc, 2, "{copy}");
        assert_eq!(copy["result"], "incomplete", "{copy}");
        assert_eq!(
            gap_sequences(&copy, "adoption-unwitnessed"),
            Some(vec![4]),
            "{copy}"
        );
        assert_eq!(gap_sequences(&copy, "adoption-carry"), None, "{copy}");
        assert_eq!(copy["adoptions"]["count"], 1, "{copy}");
        let row = &copy["adoptions"]["details"][0];
        assert_eq!(row["seq"], 4, "{row}");
        assert_eq!(row["reason"], "audit fixture", "{row}");
        assert_eq!(row["carried"], json!({}), "{row}");
        assert_eq!(row["carried_from"], Value::Null, "{row}");
        assert_eq!(row["witnessed_seq"], Value::Null, "{row}");
        assert_eq!(row["witnessed_line_held"], false, "{row}");

        // The original has no adoption, and so no adoption gap.
        let (_, original) = a.audit(which);
        assert_eq!(original["adoptions"]["count"], 0, "{original}");
        assert_eq!(gap_sequences(&original, "adoption-unwitnessed"), None);
    }

    let (rc, text) = b.text(&[
        "audit",
        "charges",
        "--pass",
        PASS,
        "--archive",
        "../archive",
    ]);
    assert_eq!(rc, 2, "{text}");
    assert!(text.contains("Gap adoption-unwitnessed 1: "), "{text}");
    assert!(text.contains("Adoptions 1\n  #4 at "), "{text}");
    assert!(
        text.contains("carried nothing; no witness was recorded before it"),
        "{text}"
    );

    // The manifest audit has no gaps; it lists the adoption and warns.
    let digest = b.text(&["pass", "digest", "--pass", PASS]).1;
    let manifest = json!({"version": 1, "pass_id": "adoptions-2026-11", "units": [
        {"caller_ref": "absent-ref", "digest": digest.trim(), "charges": [{"counter": "calls", "n": 1}]}
    ]});
    write_private(&b.dir.join("manifest.json"), &manifest.to_string());
    let (_, reconciled) = b.json(&["audit", "manifest", "--pass", PASS, "manifest.json"]);
    assert_eq!(reconciled["adoptions"]["count"], 1, "{reconciled}");
    assert!(
        reconciled["warnings"]
            .as_array()
            .expect("warnings")
            .iter()
            .any(|w| w
                .as_str()
                .unwrap_or_default()
                .starts_with("The adoption at sequence 4 ")),
        "{reconciled}"
    );
    let (_, text) = b.text(&["audit", "manifest", "--pass", PASS, "manifest.json"]);
    assert!(text.contains("Adoptions 1\n  #4 at "), "{text}");

    let (_, shown) = b.text(&["ledger", "show", "--pass", PASS]);
    assert!(
        shown.contains("ADOPTED with no witness, carried: nothing"),
        "{shown}"
    );
}

#[test]
fn a_witness_made_first_does_not_tie_a_copy_put_in_its_place() {
    let (root, a) = setup(3);
    let b = Side::new(root.path(), "b");
    fs::copy(a.dir.join(PASS), b.dir.join(PASS)).expect("copy pass");
    // A fresh ledger here gives this state directory a witness of its own.
    // (Its own reference keeps its line apart from the copy's: under the
    // test clock two spends can write the same bytes.)
    let (rc, out) = b.json(&[
        "spend",
        "--pass",
        PASS,
        "calls",
        "--to",
        TO,
        "--caller-ref",
        "b-own",
    ]);
    assert_eq!(rc, 0, "{out}");
    fs::copy(a.dir.join("p.toml.ledger"), b.dir.join("p.toml.ledger")).expect("copy ledger");
    let preview = b.adopt(None);
    assert_eq!(preview["case"], "ledger-changed", "{preview}");
    assert_eq!(preview["carried"], json!({}), "{preview}");

    let (rc, copy) = b.audit("charges");
    assert_eq!(rc, 2, "{copy}");
    assert_eq!(
        gap_sequences(&copy, "adoption-unwitnessed"),
        Some(vec![4]),
        "{copy}"
    );
    let row = &copy["adoptions"]["details"][0];
    assert_eq!(row["witnessed_seq"], 1, "{row}");
    assert_eq!(row["witnessed_line_held"], false, "{row}");
    let (_, text) = b.text(&[
        "audit",
        "receipts",
        "--pass",
        PASS,
        "--archive",
        "../archive",
    ]);
    assert!(
        text.contains(
            "the witness had recorded sequence 1, which the ledger before it does not hold"
        ),
        "{text}"
    );
}

#[test]
fn a_checkpoint_adoption_on_its_own_witness_is_tied_and_labelled_from_the_checkpoint() {
    let (root, a) = setup(2);
    let snapshot = root.path().join("snapshot");
    private_dir(&snapshot);
    fs::copy(a.dir.join("p.toml.ledger"), snapshot.join("ledger")).expect("copy");
    copy_dir(&a.state, &snapshot.join("state"));
    a.spend(2);
    let (rc, out) = a.json(&[
        "ledger",
        "checkpoint",
        "--pass",
        PASS,
        "--output",
        "../checkpoint.json",
    ]);
    assert_eq!(rc, 0, "{out}");
    // A whole-machine restore: the ledger and the witness go back together.
    fs::copy(snapshot.join("ledger"), a.dir.join("p.toml.ledger")).expect("restore");
    let state = snapshot.join("state");
    for entry in fs::read_dir(&state).expect("state") {
        let entry = entry.expect("entry");
        let target = a.state.join(entry.file_name());
        if entry.file_type().expect("type").is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).expect("restore state");
        }
    }
    a.adopt(Some("../checkpoint.json"));

    let (_, report) = a.audit("charges");
    assert_eq!(
        gap_sequences(&report, "adoption-carry"),
        Some(vec![3]),
        "{report}"
    );
    assert_eq!(
        gap_sequences(&report, "adoption-unwitnessed"),
        None,
        "{report}"
    );
    let row = &report["adoptions"]["details"][0];
    assert_eq!(row["carried"], json!({"calls": 2}), "{row}");
    assert_eq!(row["carried_from"], "checkpoint", "{row}");
    assert_eq!(row["checkpoint_seq"], 4, "{row}");
    assert_eq!(row["witnessed_seq"], 2, "{row}");
    assert_eq!(row["witnessed_line_held"], true, "{row}");

    let (_, shown) = a.text(&["ledger", "show", "--pass", PASS]);
    assert!(
        shown.contains("ADOPTED, carried from the checkpoint of sequence 4: calls 2"),
        "{shown}"
    );
    assert!(!shown.contains("carried from the witness"), "{shown}");
}

#[test]
fn a_lost_ledger_adopted_from_its_witness_carries_and_is_not_tied() {
    let (_root, a) = setup(2);
    fs::remove_file(a.dir.join("p.toml.ledger")).expect("remove ledger");
    let preview = a.adopt(None);
    assert_eq!(preview["case"], "ledger-missing", "{preview}");
    let (_, report) = a.audit("receipts");
    // The lines before it are gone: the carry stands for them.
    assert!(
        gap_sequences(&report, "adoption-carry").is_some(),
        "{report}"
    );
    assert!(
        gap_sequences(&report, "adoption-unwitnessed").is_some(),
        "{report}"
    );
    let row = &report["adoptions"]["details"][0];
    assert_eq!(row["carried_from"], "witness", "{row}");
    assert_eq!(row["witnessed_seq"], 2, "{row}");
    let (_, shown) = a.text(&["ledger", "show", "--pass", PASS]);
    assert!(
        shown.contains("ADOPTED, carried from the witness: calls 2"),
        "{shown}"
    );
}

#[test]
fn audit_reports_name_the_ledger_tip_time_and_version_and_charges_give_totals() {
    let (_root, a) = setup(3);
    let (_, checkpoint) = a.json(&["ledger", "checkpoint", "--pass", PASS]);
    let tip_hash = checkpoint["checkpoint"]["hash"]
        .as_str()
        .expect("hash")
        .to_owned();
    let version = env!("CARGO_PKG_VERSION");
    for which in ["charges", "receipts"] {
        let (_, report) = a.audit(which);
        // The keys of 0.2.0 stay.
        for key in [
            "pass_id",
            "result",
            "gaps",
            "revisions",
            "signatures",
            "witness",
            "warnings",
        ] {
            assert!(report.get(key).is_some(), "{key}: {report}");
        }
        assert_eq!(report["tip"]["seq"], 3, "{report}");
        assert_eq!(report["tip"]["hash"], tip_hash.as_str(), "{report}");
        assert_eq!(report["hallpass_version"], version, "{report}");
        let at = report["audited_at"].as_str().expect("audited_at");
        assert!(at.len() == 20 && at.ends_with('Z'), "{at}");

        let (_, text) = a.text(&["audit", which, "--pass", PASS, "--archive", "../archive"]);
        let second = text.lines().nth(1).unwrap_or_default();
        assert!(
            second.starts_with("Pass adoptions-2026-11 (p.toml); "),
            "{text}"
        );
        assert!(
            second.contains(&format!(
                "ledger tip sequence 3 hash {tip_hash}; audited at "
            )),
            "{text}"
        );
        assert!(
            second.ends_with(&format!(" by hallpass {version}.")),
            "{text}"
        );
    }
    let (_, report) = a.audit("charges");
    assert_eq!(
        report["totals"],
        json!([{"counter": "calls", "spent": 3, "ceiling": 10}]),
        "{report}"
    );
    let digest = a.text(&["pass", "digest", "--pass", PASS]).1;
    assert_eq!(report["ceilings_from"], digest.trim(), "{report}");
    let (_, text) = a.text(&[
        "audit",
        "charges",
        "--pass",
        PASS,
        "--archive",
        "../archive",
    ]);
    assert_eq!(
        text.lines().nth(2),
        Some(
            format!(
                "Totals, carried amounts included, against the ceilings of revision {}: calls 3 of 10.",
                digest.trim()
            )
            .as_str()
        ),
        "{text}"
    );

    // `tip` is a checkpoint: `ledger verify` takes it as one.
    write_private(&a.dir.join("tip.json"), &report["tip"].to_string());
    let (rc, verified) = a.json(&[
        "ledger",
        "verify",
        "--pass",
        PASS,
        "--checkpoint",
        "tip.json",
    ]);
    assert_eq!(rc, 0, "{verified}");
    assert_eq!(verified["result"], "exact", "{verified}");

    let (_, manifest_less) = a.json(&[
        "audit",
        "charges",
        "--pass",
        PASS,
        "--archive",
        "../archive",
    ]);
    assert_eq!(manifest_less["adoptions"]["count"], 0, "{manifest_less}");
}

#[test]
fn an_empty_checkpoint_is_checkpoint_empty() {
    let (_root, a) = setup(0);
    let (rc, out) = a.json(&["ledger", "checkpoint", "--pass", PASS]);
    assert_eq!(rc, 2, "{out}");
    assert_eq!(out["checkpoint"], Value::Null, "{out}");
    write_private(&a.dir.join("reply.json"), &out.to_string());
    write_private(&a.dir.join("null.json"), "null\n");
    write_private(&a.dir.join("blank.json"), "");
    a.spend(1);
    for file in ["reply.json", "null.json", "blank.json"] {
        let (rc, out) = a.json(&["ledger", "verify", "--pass", PASS, "--checkpoint", file]);
        assert_eq!(rc, 1, "{out}");
        assert_eq!(out["error"]["code"], "checkpoint-empty", "{out}");
        let message = out["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains("the checkpoint is empty"), "{message}");
        assert!(!message.contains("invalid type"), "{message}");
        let (rc, text) = a.text(&["ledger", "verify", "--pass", PASS, "--checkpoint", file]);
        assert_eq!(rc, 1, "{text}");
        assert!(text.contains("checkpoint-empty"), "{text}");
        assert!(text.contains("`hallpass help checkpoint`"), "{text}");
    }
}
