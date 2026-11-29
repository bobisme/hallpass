//! `audit manifest` reports the ledger entries a manifest does not cover and
//! `--complete` refuses them; the Rust outcome types share `refusal` and
//! `is_allowed()`; `StateDir::from_xdg_state_home` matches the command line.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use hallpass::time::macros::datetime;
use hallpass::{Charge, Hallpass, NamedTarget, PermitRequest, SpendRequest, StateDir};
use serde_json::{Value, json};

const PASS: &str = r#"format = 1
id = "coverage"
name = "Coverage"

[approval]
owner = "Example owner"
reference = "Documentation fixture"
operator = "Example reviewer"
valid_from = 2026-11-20T08:00:00Z
valid_until = 2026-11-20T17:00:00Z
revoked = false

[[destination]]
label = "web"
address = "192.0.2.10"
protocol = "tcp"
ports = 443

[ceilings]
requests = 3
"#;

struct Case {
    dir: tempfile::TempDir,
}

impl Case {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir(dir.path().join("xdg")).expect("xdg");
        Self { dir }
    }

    fn xdg(&self) -> PathBuf {
        self.dir.path().join("xdg")
    }

    fn pass_file(&self) -> PathBuf {
        let path = self.dir.path().join("coverage.pass.toml");
        fs::write(&path, PASS).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(5);
        fs::File::options()
            .write(true)
            .open(&path)
            .expect("open")
            .set_modified(old)
            .expect("backdate");
        path
    }

    fn handle(&self, pass: &Path) -> Hallpass {
        Hallpass::open(pass)
            .state_dir(StateDir::from_xdg_state_home(self.xdg()))
            .at(datetime!(2026-11-20 09:00 UTC))
    }

    fn cli(&self, args: &[&str]) -> (i32, Value, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_hallpass"))
            .env_remove("HALLPASS_UNSAFE_TEST_CLOCK")
            .env("HOME", self.dir.path())
            .env("XDG_STATE_HOME", self.xdg())
            .arg("--format")
            .arg("json")
            .args(args)
            .output()
            .expect("run");
        let text = Command::new(env!("CARGO_BIN_EXE_hallpass"))
            .env("HOME", self.dir.path())
            .env("XDG_STATE_HOME", self.xdg())
            .args(args)
            .output()
            .expect("run text");
        (
            out.status.code().expect("exit code"),
            serde_json::from_slice(&out.stdout).expect("json"),
            String::from_utf8(text.stdout).expect("utf-8"),
        )
    }
}

/// Three recorded spends: two with references, one without.
fn spend_three(case: &Case, pass: &Path) {
    let handle = case.handle(pass);
    for reference in [Some("run/1"), None, Some("run/2")] {
        let mut request = SpendRequest::new(Charge::new("requests", 1));
        if let Some(reference) = reference {
            request = request.caller_ref(reference);
        }
        assert!(handle.spend(&request).expect("spend").is_recorded());
    }
}

fn manifest(case: &Case, pass: &Path, refs: &[&str]) -> PathBuf {
    let digest = hallpass::load(pass).expect("pass").digest.to_string();
    let units: Vec<Value> = refs
        .iter()
        .map(|r| json!({"caller_ref": r, "digest": digest, "charges": [{"counter": "requests", "n": 1}]}))
        .collect();
    let path = case.dir.path().join("manifest.json");
    fs::write(
        &path,
        json!({"version": 1, "pass_id": "coverage", "units": units}).to_string(),
    )
    .expect("manifest");
    path
}

#[test]
fn a_partial_manifest_still_matches_but_says_what_it_leaves_out() {
    let case = Case::new();
    let pass = case.pass_file();
    spend_three(&case, &pass);
    let manifest = manifest(&case, &pass, &["run/1"]);
    let args = [
        "audit",
        "manifest",
        "--pass",
        pass.to_str().expect("utf-8"),
        manifest.to_str().expect("utf-8"),
    ];
    let (code, json, text) = case.cli(&args);
    assert_eq!(code, 0);
    assert_eq!(json["result"], "match");
    assert_eq!(json["uncovered"], 2);
    assert_eq!(json["uncovered_sequences"], json!([2, 3]));
    assert_eq!(json["uncovered_truncated"], false);
    assert!(text.contains("Uncovered: 2 ledger entries"), "{text}");
    assert!(text.contains("sequences 2-3"), "{text}");
}

#[test]
fn a_full_manifest_reports_zero_uncovered_and_complete_passes() {
    let case = Case::new();
    let pass = case.pass_file();
    let handle = case.handle(&pass);
    for r in ["a", "b"] {
        handle
            .spend(&SpendRequest::new(Charge::new("requests", 1)).caller_ref(r))
            .expect("spend");
    }
    let manifest = manifest(&case, &pass, &["a", "b"]);
    let (code, json, text) = case.cli(&[
        "audit",
        "manifest",
        "--complete",
        "--pass",
        pass.to_str().expect("utf-8"),
        manifest.to_str().expect("utf-8"),
    ]);
    assert_eq!(code, 0);
    assert_eq!(json["uncovered"], 0);
    assert_eq!(json["uncovered_sequences"], json!([]));
    assert!(text.contains("Uncovered: 0"), "{text}");
}

#[test]
fn complete_refuses_an_uncovered_entry() {
    let case = Case::new();
    let pass = case.pass_file();
    spend_three(&case, &pass);
    let manifest = manifest(&case, &pass, &["run/1", "run/2"]);
    let (code, json, text) = case.cli(&[
        "audit",
        "manifest",
        "--complete",
        "--pass",
        pass.to_str().expect("utf-8"),
        manifest.to_str().expect("utf-8"),
    ]);
    assert_eq!(code, 2);
    assert_eq!(json["result"], "discrepancy");
    assert_eq!(json["refusal"]["code"], "manifest-incomplete");
    assert_eq!(json["uncovered"], 1);
    assert!(text.contains("--complete"), "{text}");
}

#[test]
fn every_rust_outcome_has_a_refusal_and_is_allowed() {
    let case = Case::new();
    let pass = case.pass_file();
    let handle = case.handle(&pass);
    let target: NamedTarget = "192.0.2.10:443/tcp".parse().expect("target");
    let other: NamedTarget = "192.0.2.99:443/tcp".parse().expect("target");

    let allowed = handle
        .permits(&PermitRequest::new(target.clone()))
        .expect("permits");
    assert!(allowed.is_allowed() && allowed.refusal.is_none());
    assert_eq!(allowed.labels, ["web"]);
    let refused = handle
        .permits(&PermitRequest::new(target.clone()).to(other))
        .expect("permits");
    assert!(!refused.is_allowed() && refused.labels.is_empty());
    assert_eq!(refused.refused_target, Some(2));
    assert_eq!(
        refused.refusal.expect("refused").code.as_str(),
        "address-not-listed"
    );

    let unit = SpendRequest::new(Charge::new("requests", 1)).to(target);
    let capacity = handle.capacity(&unit).expect("capacity");
    assert!(capacity.is_allowed() && capacity.refusal.is_none());
    assert_eq!(capacity.capacity.expect("count").units, 3);

    // A dry run is allowed and never recorded.
    let preview = handle.spend(&unit.clone().dry_run()).expect("preview");
    assert!(preview.is_allowed() && !preview.is_recorded());
    let real = handle.spend(&unit).expect("spend");
    assert!(real.is_allowed() && real.is_recorded());
    for _ in 0..2 {
        handle.spend(&unit).expect("spend");
    }
    let full = handle.spend(&unit).expect("refused");
    assert!(!full.is_allowed() && !full.is_recorded() && full.refusal.is_some());
    let none_left = handle.capacity(&unit).expect("capacity");
    assert!(!none_left.is_allowed(), "zero units is not allowed");
    assert_eq!(none_left.capacity.expect("count").units, 0);

    let status = handle.status().expect("status");
    assert!(status.is_allowed() && status.refusal.is_none());
}

#[test]
fn a_batch_outcome_says_recorded_and_allowed() {
    let case = Case::new();
    let pass = case.pass_file();
    let handle = case.handle(&pass);
    let units: Vec<SpendRequest> = ["x", "y"]
        .iter()
        .map(|r| {
            SpendRequest::new(Charge::new("requests", 1))
                .caller_ref(*r)
                .require_new_ref()
        })
        .collect();
    let done = handle.spend_batch(&units).expect("batch");
    assert!(done.is_allowed() && done.is_recorded());
    let again = handle.spend_batch(&units).expect("refused");
    assert!(!again.is_allowed() && !again.is_recorded());
}

#[test]
fn from_xdg_state_home_matches_the_command_line_and_new_does_not() {
    let case = Case::new();
    let pass = case.pass_file();
    assert_eq!(
        StateDir::from_xdg_state_home(case.xdg()).path(),
        Ok(case.xdg().join("hallpass").as_path())
    );
    assert_eq!(
        StateDir::new(case.xdg()).path(),
        Ok(case.xdg().as_path()),
        "new uses the directory as it is"
    );
    spend_three(&case, &pass);
    // The command line, with the same XDG_STATE_HOME, sees the witness the
    // library kept: the ledger matches it.
    let (code, json, _) = case.cli(&["ledger", "show", "--pass", pass.to_str().expect("utf-8")]);
    assert_eq!(code, 0, "{json}");
    assert_eq!(json["witness"], "matches");
    assert!(case.xdg().join("hallpass").is_dir());
}
