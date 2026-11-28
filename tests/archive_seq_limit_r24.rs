//! Round 24 (bn-3cm0): a counter at `u64::MAX` fails closed, and TOML syntax
//! errors in case suites and scenarios read as one line with a line and
//! column, as pass errors do.
//!
//! - `archive.seq` at `u64::MAX`: no entry can be numbered after it. The archive
//!   refuses with `archive-corrupt` instead of wrapping to 0, and an entry
//!   numbered `u64::MAX` gives no order, so the audit reports it ambiguous.
//! - `pass test` suites and `rehearse` scenarios name the line and column of
//!   a TOML syntax error, with no escaped newlines.
//!
//! Tests need OpenSSH `ssh-keygen` and return early without it.
#![cfg(feature = "cli")]

mod live_spend;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

use hallpass::time::{OffsetDateTime, format_description::well_known::Rfc3339};
use serde_json::{Value, json};

const NOW: &str = "2026-11-20T09:00:00Z";
const OWNER: &str = "owner@example.org";
const WEB: &str = "192.0.2.10:443/tcp@app.example.com";

/// Revision A.
fn pass() -> String {
    format!(
        "{}[ceilings]\nrequests = 100\n",
        include_str!("../docs/review-approval.toml")
    )
}

/// The owner's signed narrowing of A.
fn narrowed() -> String {
    pass().replace("requests = 100", "requests = 5")
}

fn have_ssh_keygen() -> bool {
    Command::new("ssh-keygen")
        .arg("-?")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

fn time(at: &str) -> SystemTime {
    OffsetDateTime::parse(at, &Rfc3339).expect("time").into()
}

struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        let env = Self {
            dir: tempfile::tempdir().expect("tempdir"),
        };
        let archive = env.path("arch");
        fs::create_dir(&archive).expect("archive");
        fs::set_permissions(&archive, fs::Permissions::from_mode(0o700)).expect("private");
        env.keygen(&["-q", "-t", "ed25519", "-N", "", "-f", "owner"]);
        let public = fs::read_to_string(env.path("owner.pub")).expect("public key");
        env.write("trust", &format!("{OWNER} {public}"));
        env
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Write a private file, dated back so that hallpass reads it at once.
    fn write(&self, name: &str, text: &str) {
        let path = self.path(name);
        if path.exists() {
            fs::remove_file(&path).expect("replace");
        }
        fs::write(&path, text).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("private");
        let earlier = SystemTime::now() - Duration::from_secs(60);
        fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|file| file.set_modified(earlier))
            .expect("date the file back");
    }

    fn run(&self, args: &[&str], format: &str) -> (i32, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_hallpass"))
            .current_dir(self.dir.path())
            .env("HOME", self.dir.path())
            .env("XDG_STATE_HOME", self.path("state"))
            .env("HALLPASS_UNSAFE_TEST_CLOCK", NOW)
            .env_remove("FORMAT")
            .env_remove("HALLPASS_FORMAT")
            .args(["--format", format])
            .args(args)
            .output()
            .expect("run hallpass");
        let mut text = String::from_utf8(out.stdout).expect("utf8");
        text.push_str(&String::from_utf8(out.stderr).expect("utf8"));
        (out.status.code().expect("exit code"), text)
    }

    fn json(&self, args: &[&str], code: i32) -> Value {
        let (actual, out) = self.run(args, "json");
        assert_eq!(actual, code, "{args:?}: {out}");
        serde_json::from_str(out.trim()).expect("one JSON object")
    }

    fn keygen(&self, args: &[&str]) {
        let out = Command::new("ssh-keygen")
            .args(args)
            .current_dir(self.dir.path())
            .output()
            .expect("ssh-keygen");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Write `text` as `name` and sign it as the owner.
    fn sign_file(&self, name: &str, text: &str) {
        self.write(name, text);
        let _ = fs::remove_file(self.path(&format!("{name}.sig")));
        self.keygen(&[
            "-q",
            "-Y",
            "sign",
            "-f",
            "owner",
            "-n",
            "hallpass-approval-v1",
            name,
        ]);
    }

    /// Record the owner's signature of `name` with `pass verify
    /// --archive`. Returns the digest.
    fn record(&self, name: &str) -> String {
        let signature = format!("{name}.sig");
        let reply = self.json(
            &[
                "pass",
                "verify",
                "--pass",
                name,
                "--signature",
                &signature,
                "--allowed-signers",
                "trust",
                "--principal",
                OWNER,
                "--archive",
                "arch",
            ],
            0,
        );
        assert_eq!(reply["provenance"], "signature-recorded", "{reply}");
        reply["digest"].as_str().expect("digest").to_owned()
    }

    /// Set the entry record of `digest` to `at` and `seq`, dating the bytes
    /// the same, and its signature record to the second.
    fn entered(&self, digest: &str, at: &str, seq: u64) {
        let path = self.path(&format!("arch/{digest}.entry"));
        let mut entry: Value =
            serde_json::from_str(&fs::read_to_string(&path).expect("entry")).expect("JSON");
        entry["archived_at"] = json!(at);
        entry["seq"] = json!(seq);
        fs::write(&path, format!("{entry}\n")).expect("entry");
        fs::File::options()
            .write(true)
            .open(self.path(&format!("arch/{digest}")))
            .and_then(|file| file.set_modified(time(at)))
            .expect("date the bytes");
        let record_path = self.path(&format!("arch/{digest}.approval"));
        let mut record: Value =
            serde_json::from_str(&fs::read_to_string(&record_path).expect("record")).expect("JSON");
        let second = at.split('.').next().expect("second");
        record["archived_at"] = json!(format!("{}Z", second.trim_end_matches('Z')));
        fs::write(&record_path, format!("{record}\n")).expect("record");
    }

    fn spend(&self, at: &str) -> u64 {
        live_spend::spend(&self.path("p.toml"), &self.path("state"), WEB, 1, at)
    }

    fn audit(&self, command: &str, code: i32) -> Value {
        self.json(
            &[
                "audit",
                &command["audit ".len()..],
                "--pass",
                "p.toml",
                "--archive",
                "arch",
                "--allowed-signers",
                "trust",
                "--principal",
                OWNER,
            ],
            code,
        )
    }
}

fn gap_names(audit: &Value) -> Vec<String> {
    audit["gaps"]
        .as_object()
        .expect("gaps")
        .keys()
        .cloned()
        .collect()
}

#[test]
fn a_counter_at_the_largest_number_refuses_to_archive() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    env.write("A.toml", &pass());
    env.write("B.toml", &narrowed());
    let a = {
        let reply = env.json(
            &["pass", "archive", "--pass", "A.toml", "--archive", "arch"],
            0,
        );
        reply["digest"].as_str().expect("digest").to_owned()
    };
    let counter = env.path("arch/archive.seq");
    fs::write(&counter, format!("{}\n", u64::MAX)).expect("damage");

    let reply = env.json(
        &["pass", "archive", "--pass", "B.toml", "--archive", "arch"],
        1,
    );
    assert_eq!(reply["error"]["code"], "archive-corrupt", "{reply}");
    let message = reply["error"]["message"].as_str().expect("message");
    assert!(message.contains("largest number"), "{reply}");
    assert!(message.contains("archive.seq"), "{reply}");

    // Nothing was written: the counter is as it was, and A's record stands.
    assert_eq!(
        fs::read_to_string(&counter).expect("counter"),
        format!("{}\n", u64::MAX)
    );
    let entry: Value = serde_json::from_str(
        &fs::read_to_string(env.path(&format!("arch/{a}.entry"))).expect("entry"),
    )
    .expect("JSON");
    assert_eq!(entry["seq"], 1, "{entry}");
    let b_entries = fs::read_dir(env.path("arch"))
        .expect("archive")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".entry"))
        .count();
    assert_eq!(b_entries, 1);
}

#[test]
fn a_counter_at_the_largest_number_gets_a_readable_text_error() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    env.write("A.toml", &pass());
    env.json(
        &["pass", "archive", "--pass", "A.toml", "--archive", "arch"],
        0,
    );
    fs::write(env.path("arch/archive.seq"), format!("{}\n", u64::MAX)).expect("damage");
    env.write("C.toml", &format!("{}# c\n", pass()));
    let (code, text) = env.run(
        &["pass", "archive", "--pass", "C.toml", "--archive", "arch"],
        "text",
    );
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("archive-corrupt"), "{text}");
    assert!(text.contains("largest number"), "{text}");
    assert!(!text.contains("\\u{"), "{text}");
}

#[test]
fn an_entry_numbered_at_the_largest_number_is_order_ambiguous() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    env.sign_file("A.toml", &pass());
    let a = env.record("A.toml");
    env.sign_file("B.toml", &narrowed());
    let b = env.record("B.toml");
    // Both entered in the same instant; B's number is the largest there is,
    // which says nothing about its place in the order.
    env.entered(&a, "2026-11-20T08:30:00.100000000Z", 1);
    env.entered(&b, "2026-11-20T08:30:00.600000000Z", u64::MAX);
    env.write("p.toml", &pass());
    assert_eq!(env.spend("2026-11-20T08:30:00.900000000Z"), 1);
    let audit = env.audit("audit charges", 2);
    let gaps = gap_names(&audit);
    assert!(
        gaps.iter().any(|g| g == "revision-order-ambiguous"),
        "{audit}"
    );
    assert!(
        !gaps.iter().any(|g| g == "superseded-revision-archived"),
        "{audit}"
    );
}

#[test]
fn a_suite_syntax_error_names_its_line_and_column() {
    let env = Env::new();
    env.write("p.toml", &pass());
    env.write(
        "suite.toml",
        "format = 1\n[[case]]\nto = \"192.0.2.10:443/tcp\"\nexpect = allowed\n",
    );
    let (code, text) = env.run(&["pass", "test", "--pass", "p.toml", "suite.toml"], "text");
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("TOML at line 4, column 10"), "{text}");
    assert!(text.contains("string values must be quoted"), "{text}");
    assert!(!text.contains("\\u{000a}"), "{text}");
    assert!(!text.contains("  |"), "the snippet is not repeated: {text}");
}

#[test]
fn a_scenario_syntax_error_names_its_line_and_column() {
    let env = Env::new();
    env.write("p.toml", &pass());
    env.write("sc.toml", "version = 1\n[[step]\nid = \"a\"\n");
    let (code, text) = env.run(&["pass", "rehearse", "--pass", "p.toml", "sc.toml"], "text");
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("at line 2, column 8"), "{text}");
    assert!(text.contains("unclosed array table"), "{text}");
    assert!(!text.contains("\\u{000a}"), "{text}");
}

#[test]
fn a_scenario_shape_error_is_one_readable_line() {
    let env = Env::new();
    env.write("p.toml", &pass());
    env.write(
        "sc.toml",
        "version = 1\n[[step]]\nat = \"2026-11-20T09:00:00Z\"\n",
    );
    let (code, text) = env.run(&["pass", "rehearse", "--pass", "p.toml", "sc.toml"], "text");
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("missing field `id`"), "{text}");
    assert!(!text.contains("\\u{000a}"), "{text}");
}
