//! The audits order revisions by when their bytes first entered the archive
//! (bn-3uhh).
//!
//! - Recording an old signature late is not approval again: a revision whose
//!   bytes entered the archive before a signed revocation stays a
//!   `revoked-revision-archived` gap when its signature is recorded after it.
//! - Work under a revision after another signed revision of the pass entered
//!   the archive is a `superseded-revision-archived` gap.
//! - An archived `revoked = true` revision without a signature record is
//!   named in a warning with the lines recorded after it.
//! - An upgrade from A to B archived when it is installed, and a genuinely
//!   new revision after a revocation, stay `complete`.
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

/// Another revision: A with one more comment line.
fn revision(note: &str) -> String {
    format!("{}# {note}\n", pass())
}

/// The owner's revocation of A.
fn revoked() -> String {
    pass().replace("revoked = false", "revoked = true")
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
        (
            out.status.code().expect("exit code"),
            String::from_utf8(out.stdout).expect("utf8"),
        )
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

    /// Archive `name` with plain `archive`. Returns the digest.
    fn archive(&self, name: &str) -> String {
        // Archived under a state directory of its own, as on the operator's
        // machine: archive notes the revision it reads, and a revoked one
        // would make this state directory refuse the old bytes put back.
        let out = Command::new(env!("CARGO_BIN_EXE_hallpass"))
            .current_dir(self.dir.path())
            .env("HOME", self.dir.path())
            .env("XDG_STATE_HOME", self.path("archiver-state"))
            .env("HALLPASS_UNSAFE_TEST_CLOCK", NOW)
            .env_remove("FORMAT")
            .env_remove("HALLPASS_FORMAT")
            .args([
                "--format",
                "json",
                "pass",
                "archive",
                "--pass",
                name,
                "--archive",
                "arch",
            ])
            .output()
            .expect("run hallpass");
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let reply: Value = serde_json::from_slice(&out.stdout).expect("one JSON object");
        reply["digest"].as_str().expect("digest").to_owned()
    }

    /// Say that the bytes of `digest` first entered the archive at `at`, in
    /// their entry record and in the time of the bytes file.
    fn entered_at(&self, digest: &str, at: &str) {
        let path = self.path(&format!("arch/{digest}.entry"));
        let mut entry: Value =
            serde_json::from_str(&fs::read_to_string(&path).expect("entry")).expect("JSON");
        assert_eq!(entry["version"], 1, "{entry}");
        assert_eq!(entry["digest"], digest, "{entry}");
        entry["archived_at"] = json!(at);
        fs::write(&path, format!("{entry}\n")).expect("entry");
        self.date_bytes(digest, at);
    }

    fn date_bytes(&self, digest: &str, at: &str) {
        fs::File::options()
            .write(true)
            .open(self.path(&format!("arch/{digest}")))
            .and_then(|file| file.set_modified(time(at)))
            .expect("date the bytes");
    }

    /// Say in the signature record of `digest` that it was written at `at`.
    fn recorded_at(&self, digest: &str, at: &str) {
        let path = self.path(&format!("arch/{digest}.approval"));
        let mut record: Value =
            serde_json::from_str(&fs::read_to_string(&path).expect("record")).expect("JSON");
        record["archived_at"] = json!(at);
        fs::write(&path, format!("{record}\n")).expect("record");
    }

    /// Sign `text` as the owner, record it, date its entry `at`, and put it
    /// in place as the pass: an install at `at`.
    fn approve(&self, text: &str, at: &str) -> String {
        self.sign_file("signed.toml", text);
        let digest = self.record("signed.toml");
        self.entered_at(&digest, at);
        self.recorded_at(&digest, at);
        self.write("p.toml", text);
        digest
    }

    /// Sign `text` as the owner and archive it with its signature at `at`,
    /// without putting it in place.
    fn archive_signed(&self, name: &str, text: &str, at: &str) -> String {
        self.sign_file(name, text);
        let digest = self.record(name);
        self.entered_at(&digest, at);
        self.recorded_at(&digest, at);
        digest
    }

    fn spend(&self, at: &str) -> u64 {
        live_spend::spend(&self.path("p.toml"), &self.path("state"), WEB, 1, at)
    }

    fn audits(&self, code: i32) -> [Value; 2] {
        ["audit receipts", "audit charges"].map(|command| {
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
        })
    }

    fn audit_text(&self, command: &str, code: i32) -> String {
        let (actual, out) = self.run(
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
            "text",
        );
        assert_eq!(actual, code, "{out}");
        out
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

/// A is pinned with plain `archive`, the owner's signed revocation is
/// recorded, and work goes on under A. Recording A's original signature
/// afterwards, as the approval-unverified advice says, gives A a record
/// written after the revocation. That must not hide the work after it.
#[test]
fn recording_an_old_signature_after_a_revocation_is_not_approval_again() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    env.sign_file("A.toml", &pass());
    env.write("p.toml", &pass());
    let a = env.archive("p.toml");
    env.entered_at(&a, "2026-11-20T08:30:00Z");
    assert_eq!(env.spend("2026-11-20T09:00:00Z"), 1);
    let c = env.archive_signed("C.toml", &revoked(), "2026-11-20T09:30:00Z");
    assert_eq!(env.spend("2026-11-20T10:00:00Z"), 2);
    assert_eq!(env.spend("2026-11-20T10:05:00Z"), 3);

    let check = |audit: &Value, names: &[&str]| {
        assert_eq!(audit["result"], "incomplete", "{audit}");
        assert_eq!(gap_names(audit), names, "{audit}");
        let gap = &audit["gaps"]["revoked-revision-archived"];
        assert_eq!(gap["sequences"], json!([2, 3]), "{gap}");
        assert_eq!(gap["digests"][0]["digest"], a.as_str(), "{gap}");
        assert_eq!(gap["digests"][0]["revoked_by"], c.as_str(), "{gap}");
        assert_eq!(gap["digests"][0]["revoked_at"], "2026-11-20T09:30:00Z");
    };
    for audit in env.audits(2) {
        check(
            &audit,
            &["approval-unverified", "revoked-revision-archived"],
        );
    }

    // Following the advice records A's signature now, after the revocation.
    assert_eq!(env.record("A.toml"), a);
    env.recorded_at(&a, "2026-11-20T10:30:00Z");
    for audit in env.audits(2) {
        check(&audit, &["revoked-revision-archived"]);
    }

    // An archive from an older hallpass has no entry record: the time of
    // the bytes file orders A.
    fs::remove_file(env.path(&format!("arch/{a}.entry"))).expect("remove the entry");
    env.date_bytes(&a, "2026-11-20T08:30:00Z");
    for audit in env.audits(2) {
        check(&audit, &["revoked-revision-archived"]);
    }

    // Archiving A again records when it first entered, not now.
    env.archive("A.toml");
    let entry = fs::read_to_string(env.path(&format!("arch/{a}.entry"))).expect("entry");
    assert!(
        entry.contains("\"archived_at\":\"2026-11-20T08:30:00Z\""),
        "{entry}"
    );
}

/// The owner signs a narrower B and it is archived, but the operator keeps
/// working under A.
#[test]
fn work_under_a_revision_after_a_newer_signed_one_was_archived_is_a_gap() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    let a = env.approve(&pass(), "2026-11-20T08:30:00Z");
    assert_eq!(env.spend("2026-11-20T09:00:00Z"), 1);
    let b = env.archive_signed(
        "B.toml",
        &revision("revision B narrows the work"),
        "2026-11-20T09:06:00Z",
    );
    // The same second as B's entry is not after it: an honest switch-over
    // can fall in one second.
    assert_eq!(env.spend("2026-11-20T09:06:00Z"), 2);
    assert_eq!(env.spend("2026-11-20T09:10:00Z"), 3);
    assert_eq!(env.spend("2026-11-20T09:20:00Z"), 4);

    for audit in env.audits(2) {
        assert_eq!(audit["result"], "incomplete", "{audit}");
        assert_eq!(
            gap_names(&audit),
            ["superseded-revision-archived"],
            "{audit}"
        );
        let gap = &audit["gaps"]["superseded-revision-archived"];
        assert_eq!(gap["count"], 2, "{gap}");
        assert_eq!(gap["sequences"], json!([3, 4]), "{gap}");
        let row = &gap["digests"][0];
        assert_eq!(row["digest"], a.as_str(), "{gap}");
        assert_eq!(row["superseded_by"], b.as_str(), "{gap}");
        assert_eq!(row["superseded_at"], "2026-11-20T09:06:00Z", "{gap}");
        assert_eq!(audit["revisions"]["unverified"], 0, "{audit}");
    }
    let text = env.audit_text("audit receipts", 2);
    assert!(
        text.contains(&format!(
            "{a} 2 line(s). Sequences [3, 4]. Superseded by {b}, archived at 2026-11-20T09:06:00Z"
        )),
        "{text}"
    );
    assert!(text.contains("install the newest revision"), "{text}");
}

/// A revision signed by a key the auditor does not trust does not
/// supersede: only a signature that verifies again counts.
#[test]
fn a_newer_revision_whose_signature_does_not_verify_does_not_supersede() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    env.approve(&pass(), "2026-11-20T08:30:00Z");
    env.spend("2026-11-20T09:00:00Z");
    // Someone with another key archives a revision B, recorded against a
    // trusted signers file of their own.
    env.keygen(&["-q", "-t", "ed25519", "-N", "", "-f", "other"]);
    let public = fs::read_to_string(env.path("other.pub")).expect("public key");
    env.write("other_trust", &format!("{OWNER} {public}"));
    env.write("B.toml", &revision("B"));
    env.keygen(&[
        "-q",
        "-Y",
        "sign",
        "-f",
        "other",
        "-n",
        "hallpass-approval-v1",
        "B.toml",
    ]);
    let reply = env.json(
        &[
            "pass",
            "verify",
            "--pass",
            "B.toml",
            "--signature",
            "B.toml.sig",
            "--allowed-signers",
            "other_trust",
            "--principal",
            OWNER,
            "--archive",
            "arch",
        ],
        0,
    );
    let b = reply["digest"].as_str().expect("digest").to_owned();
    env.entered_at(&b, "2026-11-20T09:06:00Z");
    env.spend("2026-11-20T09:10:00Z");
    for audit in env.audits(0) {
        assert_eq!(audit["result"], "complete", "{audit}");
        assert_eq!(audit["gaps"], json!({}), "{audit}");
    }
    // Without --allowed-signers, the record counts, and the audit is not
    // complete anyway.
    let unchecked = env.json(
        &["audit", "receipts", "--pass", "p.toml", "--archive", "arch"],
        2,
    );
    assert!(
        unchecked["gaps"]["superseded-revision-archived"]["sequences"] == json!([2]),
        "{unchecked}"
    );
}

/// An honest upgrade: B is archived when it is installed. A revision the
/// owner pre-signed for a later window does not supersede before it opens.
#[test]
fn an_upgrade_archived_at_install_and_a_later_window_stay_complete() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    env.approve(&pass(), "2026-11-20T08:30:00Z");
    env.spend("2026-11-20T09:00:00Z");
    env.spend("2026-11-20T09:05:00Z");
    env.approve(&revision("revision B"), "2026-11-20T09:06:00Z");
    env.spend("2026-11-20T09:06:00Z");
    env.spend("2026-11-20T09:10:00Z");
    // The owner signs next week's pass now; it is archived now.
    let next = revision("next week")
        .replace(
            "valid_from = 2026-11-20T08:00:00Z",
            "valid_from = 2026-11-27T08:00:00Z",
        )
        .replace(
            "valid_until = 2026-11-20T17:00:00Z",
            "valid_until = 2026-11-27T17:00:00Z",
        );
    env.archive_signed("next.toml", &next, "2026-11-20T09:15:00Z");
    env.spend("2026-11-20T09:20:00Z");
    for audit in env.audits(0) {
        assert_eq!(audit["result"], "complete", "{audit}");
        assert_eq!(audit["gaps"], json!({}), "{audit}");
        assert_eq!(audit["warnings"], json!([]), "{audit}");
    }
}

/// After a revocation, the owner approves again with a new revision: work
/// under it is not a gap.
#[test]
fn a_new_revision_after_a_revocation_stays_complete() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    env.approve(&pass(), "2026-11-20T08:30:00Z");
    env.spend("2026-11-20T09:00:00Z");
    env.archive_signed("C.toml", &revoked(), "2026-11-20T09:30:00Z");
    env.approve(&revision("approved again"), "2026-11-20T10:00:00Z");
    env.spend("2026-11-20T10:30:00Z");
    for audit in env.audits(0) {
        assert_eq!(audit["result"], "complete", "{audit}");
        assert_eq!(audit["gaps"], json!({}), "{audit}");
        assert_eq!(audit["warnings"], json!([]), "{audit}");
    }
}

/// The operator archives a revocation without a signature, then puts A
/// back. Anyone can write such a revision, so it is no gap, but the audit
/// names it and the lines recorded after it.
#[test]
fn an_unsigned_revocation_in_the_archive_is_named_in_a_warning() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    env.approve(&pass(), "2026-11-20T08:30:00Z");
    assert_eq!(env.spend("2026-11-20T09:00:00Z"), 1);
    env.write("C.toml", &revoked());
    let c = env.archive("C.toml");
    env.entered_at(&c, "2026-11-20T09:30:00Z");
    assert_eq!(env.spend("2026-11-20T10:00:00Z"), 2);
    assert_eq!(env.spend("2026-11-20T10:05:00Z"), 3);
    for audit in env.audits(0) {
        assert_eq!(audit["result"], "complete", "{audit}");
        let warnings = audit["warnings"].as_array().expect("warnings");
        assert_eq!(warnings.len(), 1, "{audit}");
        let warning = warnings[0].as_str().expect("text");
        assert!(
            warning.contains(&format!(
                "revoked = true, {c}, that first entered it at 2026-11-20T09:30:00Z"
            )) && warning.contains("it has no signature record")
                && warning
                    .contains("2 line(s) were recorded at or after that time, sequences [2, 3]")
                && warning.ends_with("record it with pass verify --archive"),
            "{warning}"
        );
    }
    let text = env.audit_text("audit charges", 0);
    assert!(text.contains(&c), "{text}");
}

/// A damaged entry record is named, and the file times order the revision.
#[test]
fn a_damaged_entry_record_is_named_and_the_file_time_orders_the_revision() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    let a = env.approve(&pass(), "2026-11-20T08:30:00Z");
    env.spend("2026-11-20T09:00:00Z");
    let c = env.archive_signed("C.toml", &revoked(), "2026-11-20T09:30:00Z");
    env.spend("2026-11-20T10:00:00Z");
    fs::write(env.path(&format!("arch/{a}.entry")), "{}\n").expect("damage");
    for audit in env.audits(2) {
        let gap = &audit["gaps"]["revoked-revision-archived"];
        assert_eq!(gap["sequences"], json!([2]), "{audit}");
        assert_eq!(gap["digests"][0]["revoked_by"], c.as_str(), "{audit}");
        let warnings = audit["warnings"].to_string();
        assert!(
            warnings.contains(&format!(
                "cannot read when archived revision {a} first entered the archive"
            )),
            "{audit}"
        );
    }
}
