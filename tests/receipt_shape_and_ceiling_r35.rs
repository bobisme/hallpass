#![cfg(feature = "cli")]
//! One receipt shape wherever a recorded debit is described, the
//! `audit manifest` text summary, and ceilings up to 2^53 with checked sums
//! (bn-aaw4).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use hallpass::{Charge, Hallpass, SpendRequest, StateDir};
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const NOW: &str = "2026-11-20T09:00:00Z";
const SIP: &str = "192.0.2.10:5060/udp";
const TWO_53: u64 = 9_007_199_254_740_992;

fn pass_text(ceiling: u64) -> String {
    format!(
        r#"format = 1
id = "receipt-shape"
name = "Receipt shape"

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
hostname = "sip.example.net"

[ceilings]
calls = {ceiling}
"#
    )
}

fn setup(ceiling: u64) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("dir");
    let pass = dir.path().join("p.toml");
    fs::write(&pass, pass_text(ceiling)).expect("write");
    fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("mode");
    let earlier = std::time::SystemTime::now() - std::time::Duration::from_secs(5);
    fs::File::options()
        .write(true)
        .open(&pass)
        .and_then(|f| f.set_modified(earlier))
        .expect("backdate");
    dir
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .env_remove("HALLPASS_FORMAT")
        .env("HOME", dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .env("HALLPASS_UNSAFE_TEST_CLOCK", NOW)
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run")
}

fn json_of(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("json: {e}\n{}", String::from_utf8_lossy(&out.stdout)))
}

fn text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn jrun(dir: &Path, args: &[&str]) -> (i32, Value) {
    let mut all = vec!["--json"];
    all.extend_from_slice(args);
    let out = run(dir, &all);
    (out.status.code().expect("code"), json_of(&out))
}

fn keys(value: &Value) -> Vec<&str> {
    let mut keys: Vec<&str> = value
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys
}

fn assert_receipt(receipt: &Value, caller_ref: Option<&str>, targets: usize, at: &str) {
    assert_eq!(keys(receipt), ["caller_ref", "targets"], "{at}: {receipt}");
    assert_eq!(receipt["caller_ref"], json!(caller_ref), "{at}");
    let list = receipt["targets"].as_array().expect("targets");
    assert_eq!(list.len(), targets, "{at}");
    for target in list {
        assert_eq!(keys(target), ["label", "name", "target"], "{at}: {target}");
    }
}

#[test]
fn a_recorded_debit_has_one_receipt_shape_in_every_reply() {
    let dir = setup(60);
    // A spend with a reference and a target, then one with neither.
    let (code, spend) = jrun(
        dir.path(),
        &[
            "spend",
            "--pass",
            "p.toml",
            "calls",
            "--to",
            SIP,
            "--caller-ref",
            "run-1",
        ],
    );
    assert_eq!(code, 0, "{spend}");
    assert_receipt(&spend["receipt"], Some("run-1"), 1, "spend");
    // The checked targets stay at the top level; the receipt has the kept ones.
    assert_eq!(spend["targets"].as_array().expect("targets").len(), 1);

    let (code, plain) = jrun(
        dir.path(),
        &["spend", "--pass", "p.toml", "--charge", "calls=1"],
    );
    assert_eq!(code, 0, "{plain}");
    assert_eq!(plain["receipt"], Value::Null);

    // A reference alone: caller_ref set, targets empty.
    let (_, refonly) = jrun(
        dir.path(),
        &[
            "spend",
            "--pass",
            "p.toml",
            "calls",
            "--caller-ref",
            "run-3",
        ],
    );
    assert_receipt(&refonly["receipt"], Some("run-3"), 0, "reference only");

    let (code, shown) = jrun(dir.path(), &["ledger", "show", "--pass", "p.toml"]);
    assert_eq!(code, 0, "{shown}");
    let entries = shown["entries"].as_array().expect("entries");
    assert_eq!(entries.len(), 3);
    assert_receipt(&entries[0]["receipt"], Some("run-1"), 1, "ledger show 1");
    assert_eq!(entries[1]["receipt"], Value::Null);
    assert_receipt(&entries[2]["receipt"], Some("run-3"), 0, "ledger show 3");

    let (code, found) = jrun(
        dir.path(),
        &[
            "ledger",
            "receipt",
            "--pass",
            "p.toml",
            "--caller-ref",
            "run-1",
        ],
    );
    assert_eq!(code, 0, "{found}");
    let matched = &found["matches"][0];
    assert_receipt(&matched["receipt"], Some("run-1"), 1, "ledger receipt");
    assert!(matched.get("targets").is_none(), "{matched}");
    assert!(matched.get("caller_ref").is_none(), "{matched}");
    assert_eq!(matched["receipt"], entries[0]["receipt"]);
    assert_eq!(matched["receipt"], spend["receipt"]);
}

#[test]
fn a_batch_unit_has_the_same_receipt() {
    let dir = setup(60);
    let input = format!(
        "{{\"charges\":[{{\"counter\":\"calls\",\"n\":1}}],\"to\":\"{SIP}\",\"caller_ref\":\"b-1\"}}\n"
    );
    let batch = dir.path().join("batch.jsonl");
    fs::write(&batch, input).expect("batch");
    let (code, reply) = jrun(
        dir.path(),
        &[
            "spend",
            "--pass",
            "p.toml",
            "--batch",
            batch.to_str().expect("utf8"),
        ],
    );
    assert_eq!(code, 0, "{reply}");
    assert_receipt(&reply["units"][0]["receipt"], Some("b-1"), 1, "batch unit");
    let (_, shown) = jrun(dir.path(), &["ledger", "show", "--pass", "p.toml"]);
    assert_eq!(shown["entries"][0]["receipt"], reply["units"][0]["receipt"]);
}

#[test]
fn audit_manifest_text_lists_only_the_rows_that_do_not_match() {
    let dir = setup(60);
    for reference in ["m-1", "m-2"] {
        let (code, _) = jrun(
            dir.path(),
            &[
                "spend",
                "--pass",
                "p.toml",
                "calls",
                "--to",
                SIP,
                "--caller-ref",
                reference,
            ],
        );
        assert_eq!(code, 0);
    }
    let (_, shown) = jrun(dir.path(), &["ledger", "show", "--pass", "p.toml"]);
    let digest = shown["entries"][0]["digest"].as_str().expect("digest");
    let unit = |reference: &str| {
        json!({"caller_ref": reference, "digest": digest,
               "charges": [{"counter": "calls", "n": 1}]})
    };
    let manifest = json!({"version": 1, "pass_id": "receipt-shape",
        "units": [unit("m-1"), unit("m-2"), unit("never-sent")]});
    fs::write(dir.path().join("manifest.json"), manifest.to_string()).expect("manifest");

    let args = ["audit", "manifest", "--pass", "p.toml", "manifest.json"];
    let brief = run(dir.path(), &args);
    let shown = text(&brief);
    assert!(shown.contains("Rows: 3 (1 absent, 2 match)."), "{shown}");
    assert!(
        shown.contains("2 matching rows; add --verbose to list each one."),
        "{shown}"
    );
    assert!(
        shown.contains("absent") && shown.contains("\"never-sent\""),
        "{shown}"
    );
    assert!(!shown.contains("\"m-1\""), "{shown}");
    assert!(!shown.contains("\"m-2\""), "{shown}");

    let verbose = run(
        dir.path(),
        &[
            "--verbose",
            "audit",
            "manifest",
            "--pass",
            "p.toml",
            "manifest.json",
        ],
    );
    let shown = text(&verbose);
    assert!(
        shown.contains("\"m-1\"") && shown.contains("\"m-2\""),
        "{shown}"
    );
    assert!(!shown.contains("add --verbose"), "{shown}");

    // JSON lists every row either way.
    let (_, reply) = jrun(
        dir.path(),
        &["audit", "manifest", "--pass", "p.toml", "manifest.json"],
    );
    assert_eq!(reply["rows"].as_array().expect("rows").len(), 3);
}

#[test]
fn a_ceiling_of_two_to_the_53_is_accepted_and_one_more_is_not() {
    let dir = setup(TWO_53);
    let out = run(dir.path(), &["check", "--pass", "p.toml"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));

    let over = setup(TWO_53 + 1);
    let out = run(over.path(), &["check", "--pass", "p.toml"]);
    assert_ne!(out.status.code(), Some(0));
    let all = format!("{}{}", text(&out), String::from_utf8_lossy(&out.stderr));
    assert!(
        all.contains("is not a whole number from 0 to 9007199254740992"),
        "{all}"
    );
}

#[test]
fn a_spend_at_the_limit_is_recorded_and_the_next_one_is_refused() {
    let dir = setup(TWO_53);
    let n = TWO_53.to_string();
    let (code, reply) = jrun(
        dir.path(),
        &[
            "spend",
            "--pass",
            "p.toml",
            "--charge",
            &format!("calls={n}"),
        ],
    );
    assert_eq!(code, 0, "{reply}");
    assert_eq!(reply["charges"][0]["spent"], TWO_53);
    assert_eq!(reply["charges"][0]["remaining"], 0);

    let (code, reply) = jrun(dir.path(), &["spend", "--pass", "p.toml", "calls"]);
    assert_eq!(code, 2, "{reply}");
    assert_eq!(reply["refusal"]["code"], "ceiling-reached");

    // The ledger and status still read back exactly.
    let (code, status) = jrun(dir.path(), &["status", "--pass", "p.toml"]);
    assert_eq!(code, 0, "{status}");
    assert_eq!(status["counters"][0]["spent"], TWO_53);
}

#[test]
fn an_amount_beyond_the_limit_is_refused_before_anything_is_recorded() {
    let dir = setup(TWO_53);
    for amount in [TWO_53 + 1, u64::MAX] {
        let out = run(
            dir.path(),
            &[
                "--json",
                "spend",
                "--pass",
                "p.toml",
                "--charge",
                &format!("calls={amount}"),
            ],
        );
        assert_ne!(out.status.code(), Some(0), "{amount}");
        let reply = json_of(&out);
        assert_ne!(reply["result"], "allowed", "{reply}");
        assert!(
            reply.to_string().contains("9007199254740992"),
            "names the limit: {reply}"
        );
    }
    assert!(!dir.path().join("p.toml.ledger").exists());
}

#[test]
fn batch_running_totals_are_checked_at_the_limit_and_against_u64_overflow() {
    let dir = setup(TWO_53);
    let state = StateDir::new(dir.path().join("lib-state"));
    let handle = Hallpass::open(dir.path().join("p.toml"))
        .state_dir(state)
        .at(hallpass::time::macros::datetime!(2026-11-20 09:00 UTC));

    // Two units that together pass the ceiling: refused, nothing recorded.
    let two = [
        SpendRequest::new(Charge::new("calls", TWO_53))
            .caller_ref("a")
            .require_new_ref(),
        SpendRequest::new(Charge::new("calls", 1))
            .caller_ref("b")
            .require_new_ref(),
    ];
    let outcome = handle.spend_batch(&two).expect("decision");
    let refusal = outcome.refusal.expect("refused");
    assert_eq!(refusal.code, hallpass::RefusalCode::CeilingReached);
    assert_eq!(outcome.units.len(), 0);

    // The most units a batch takes (1024), each at the limit, sum to 2^63: the
    // running total stays inside u64 and the batch is refused as a ceiling.
    let many: Vec<SpendRequest> = (0..1024)
        .map(|i| {
            SpendRequest::new(Charge::new("calls", TWO_53))
                .caller_ref(format!("u{i}"))
                .require_new_ref()
        })
        .collect();
    let outcome = handle.spend_batch(&many).expect("decision");
    assert_eq!(
        outcome.refusal.expect("refused").code,
        hallpass::RefusalCode::CeilingReached
    );
    assert_eq!(outcome.units.len(), 0);
    let (_, status) = jrun(dir.path(), &["status", "--pass", "p.toml"]);
    assert!(
        status["counters"][0]["spent"]
            .as_u64()
            .is_none_or(|s| s == 0),
        "{status}"
    );
}
