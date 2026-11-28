//! A retained checkpoint whose totals, line hashes or latest time
//! contradict the ledger's own lines at the checkpointed sequence (bn-2nj5).
//! The hash covers none of those parts, so `ledger verify`, `doctor
//! --checkpoint` and `adopt --checkpoint` compare them with the ledger's
//! lines and refuse a checkpoint that disagrees. A checkpoint that agrees
//! still verifies, and so does one from a hallpass that did not record the
//! optional parts.
//!
//! Also: `spend` and `capacity` with FILE and COUNTER swapped say which
//! order they take.

#![cfg(feature = "cli")]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const TO: &str = "192.0.2.10:443/tcp";
const PASS_FILE: &str = "p.toml";
const CHECKPOINT: &str = "cp.json";
const OTHER_HASH: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

struct Case {
    dir: tempfile::TempDir,
}

impl Case {
    /// A pass with ten requests, valid around now.
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir(dir.path().join("home")).expect("home");
        let case = Self { dir };
        let now = OffsetDateTime::now_utc()
            .replace_nanosecond(0)
            .expect("whole second");
        let at = |t: OffsetDateTime| t.format(&Rfc3339).expect("format");
        write_private(
            &case.path(PASS_FILE),
            &format!(
                r#"format = 1
id = "totals"
name = "Eval pass"

[approval]
owner = "Pat Owner"
reference = "email"
operator = "Sam"
valid_from = {}
valid_until = {}
revoked = false

[[destination]]
label = "web"
address = "192.0.2.10"
protocol = "tcp"
ports = [443]

[ceilings]
requests = 10
"#,
                at(now - time::Duration::hours(1)),
                at(now + time::Duration::hours(6)),
            ),
        );
        case
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn run(&self, args: &[&str]) -> (i32, Value) {
        let out = Command::new(BIN)
            .args(["--format", "json"])
            .args(args)
            .current_dir(self.dir.path())
            .env_remove("HALLPASS_FORMAT")
            .env_remove("HALLPASS_UNSAFE_TEST_CLOCK")
            .env("HOME", self.path("home"))
            .env("XDG_STATE_HOME", self.path("home/state"))
            .output()
            .expect("run hallpass");
        let reply = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "not JSON ({e}): {} / {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        (out.status.code().expect("exit code"), reply)
    }

    /// One spend of one request.
    fn spend(&self) {
        let (rc, reply) = self.run(&["spend", "--to", TO, "--pass", PASS_FILE, "--", "requests"]);
        assert_eq!(rc, 0, "{reply}");
        assert_eq!(reply["result"], "allowed", "{reply}");
    }

    /// Export the checkpoint of the ledger as it is now, retained in a file.
    fn export(&self) -> Value {
        let (rc, out) = self.run(&["ledger", "checkpoint", "--pass", PASS_FILE]);
        assert_eq!(rc, 0, "{out}");
        write_private(&self.path(CHECKPOINT), &format!("{out}\n"));
        out
    }

    /// Change the retained checkpoint's own object with `edit`.
    fn edit_checkpoint(&self, edit: impl FnOnce(&mut serde_json::Map<String, Value>)) {
        let mut exported: Value =
            serde_json::from_slice(&fs::read(self.path(CHECKPOINT)).expect("read")).expect("json");
        edit(exported["checkpoint"].as_object_mut().expect("object"));
        write_private(&self.path(CHECKPOINT), &format!("{exported}\n"));
    }

    fn verify(&self) -> (i32, Value) {
        self.run(&[
            "ledger",
            "verify",
            "--pass",
            "p.toml",
            "--checkpoint",
            CHECKPOINT,
        ])
    }
}

fn write_private(path: &Path, text: &str) {
    fs::write(path, text).expect("write");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod");
    fs::File::options()
        .write(true)
        .open(path)
        .expect("open")
        .set_modified(SystemTime::now() - Duration::from_secs(3600))
        .expect("backdate");
}

/// Three spends, then the checkpoint of them.
fn three_spends() -> Case {
    let case = Case::new();
    for _ in 0..3 {
        case.spend();
    }
    case.export();
    case
}

#[test]
fn exported_checkpoint_verifies_exact() {
    let case = three_spends();
    let (rc, reply) = case.verify();
    assert_eq!(rc, 0, "{reply}");
    assert_eq!(reply["result"], "exact", "{reply}");
    assert!(reply.get("contradiction").is_none(), "{reply}");
}

#[test]
fn totals_that_contradict_the_ledger_at_its_line_are_a_mismatch() {
    let case = three_spends();
    case.edit_checkpoint(|cp| {
        cp.insert("totals".to_owned(), serde_json::json!({"requests": 1}));
    });
    let (rc, reply) = case.verify();
    assert_eq!(rc, 2, "{reply}");
    assert_eq!(reply["result"], "totals-mismatch", "{reply}");
    assert_eq!(reply["relation"], "mismatch", "{reply}");
    assert_eq!(reply["contradiction"]["part"], "totals", "{reply}");
    let detail = reply["contradiction"]["detail"].as_str().expect("detail");
    assert!(detail.contains("requests 1"), "{detail}");
    assert!(detail.contains("requests 3"), "{detail}");
}

#[test]
fn totals_are_compared_in_the_extended_case_too() {
    let case = three_spends();
    case.spend();
    let (rc, reply) = case.verify();
    assert_eq!(rc, 0, "{reply}");
    assert_eq!(reply["result"], "extended", "{reply}");
    // The totals at sequence 3 are 3; a checkpoint that claims 4 is wrong
    // even though the ledger is longer.
    case.edit_checkpoint(|cp| {
        cp.insert("totals".to_owned(), serde_json::json!({"requests": 4}));
    });
    let (rc, reply) = case.verify();
    assert_eq!(rc, 2, "{reply}");
    assert_eq!(reply["result"], "totals-mismatch", "{reply}");
}

#[test]
fn a_line_hash_that_differs_from_the_ledger_is_a_mismatch() {
    let case = three_spends();
    case.edit_checkpoint(|cp| {
        let anchors = cp["anchors"].as_object_mut().expect("anchors recorded");
        assert!(!anchors.is_empty(), "the export records line hashes");
        let first = anchors.keys().next().expect("key").clone();
        anchors.insert(first, Value::String(OTHER_HASH.to_owned()));
    });
    let (rc, reply) = case.verify();
    assert_eq!(rc, 2, "{reply}");
    assert_eq!(reply["result"], "anchors-mismatch", "{reply}");
}

#[test]
fn a_latest_time_that_differs_from_the_ledger_is_a_mismatch() {
    let case = three_spends();
    case.edit_checkpoint(|cp| {
        cp.insert(
            "latest".to_owned(),
            Value::String("2026-11-20T09:00:00Z".to_owned()),
        );
    });
    let (rc, reply) = case.verify();
    assert_eq!(rc, 2, "{reply}");
    assert_eq!(reply["result"], "latest-mismatch", "{reply}");
}

#[test]
fn a_checkpoint_without_the_optional_parts_still_verifies() {
    let case = three_spends();
    case.edit_checkpoint(|cp| {
        cp.remove("totals");
        cp.remove("latest");
        cp.remove("anchors");
    });
    let (rc, reply) = case.verify();
    assert_eq!(rc, 0, "{reply}");
    assert_eq!(reply["result"], "exact", "{reply}");
}

#[test]
fn doctor_blocks_a_checkpoint_whose_totals_contradict_the_ledger() {
    let case = three_spends();
    case.edit_checkpoint(|cp| {
        cp.insert("totals".to_owned(), serde_json::json!({"requests": 1}));
    });
    let (rc, reply) = case.run(&["doctor", "--pass", PASS_FILE, "--checkpoint", CHECKPOINT]);
    assert_eq!(rc, 2, "{reply}");
    assert!(
        reply.to_string().contains("checkpoint-contradicted"),
        "{reply}"
    );
}

#[test]
fn adopt_refuses_a_checkpoint_whose_totals_contradict_the_ledger() {
    let case = three_spends();
    case.edit_checkpoint(|cp| {
        cp.insert("totals".to_owned(), serde_json::json!({"requests": 1}));
    });
    let (rc, reply) = case.run(&[
        "ledger",
        "adopt",
        "--pass",
        PASS_FILE,
        "--checkpoint",
        CHECKPOINT,
        "--preview",
    ]);
    assert_ne!(rc, 0, "{reply}");
    let message = reply["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("contradicts"), "{reply}");
    assert!(message.contains("totals"), "{reply}");
}

#[test]
fn spend_with_file_and_counter_swapped_says_the_order() {
    let case = Case::new();
    let (rc, reply) = case.run(&["spend", "--to", TO, "--pass", "requests", "--", PASS_FILE]);
    assert_eq!(rc, 1, "{reply}");
    assert_eq!(
        reply["error"]["next"],
        "--pass names the pass file and COUNTER the counter: try `hallpass spend --pass p.toml requests`",
        "{reply}"
    );
}

#[test]
fn capacity_with_file_and_counter_swapped_says_the_order() {
    let case = Case::new();
    let (rc, reply) = case.run(&[
        "pass", "capacity", "--to", TO, "--pass", "requests", "--", PASS_FILE,
    ]);
    assert_eq!(rc, 1, "{reply}");
    assert_eq!(
        reply["error"]["next"],
        "--pass names the pass file and COUNTER the counter: try `hallpass pass capacity --pass p.toml requests`",
        "{reply}"
    );
}

#[test]
fn no_order_hint_when_the_file_is_not_a_counter_name() {
    let case = Case::new();
    let (rc, reply) = case.run(&[
        "spend",
        "--to",
        TO,
        "--pass",
        "missing.toml",
        "--",
        PASS_FILE,
    ]);
    assert_eq!(rc, 1, "{reply}");
    let next = reply["error"]["next"].as_str().unwrap_or_default();
    assert!(!next.contains("--pass names the pass file"), "{reply}");
}
