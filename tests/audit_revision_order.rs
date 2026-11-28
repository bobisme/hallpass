//! The audits flag a revision used again after a later revision of the same
//! pass, and work recorded after a signed revocation in the archive
//! (bn-35tm).
//!
//! An operator who put the old signed bytes back after the owner narrowed
//! the pass, or after the owner revoked it, got a `complete` audit: every
//! line was decided under a revision the owner had signed. The audits now
//! report `revision-reused` (A, then B, then A again) and
//! `revoked-revision-archived` (a line at or after the archive recorded a
//! signed `revoked = true` revision, under a revision archived before it).
//! A plain upgrade from A to B stays `complete`.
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

/// A later revision, B, or any other: A with one more comment line.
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

struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    /// An archive, and a key for `OWNER` trusted in `trust`.
    fn new() -> Self {
        let env = Self {
            dir: tempfile::tempdir().expect("tempdir"),
        };
        let archive = env.path("arch");
        fs::create_dir(&archive).expect("archive");
        fs::set_permissions(&archive, fs::Permissions::from_mode(0o700)).expect("private");
        env.key("owner", "trust");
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

    /// A new key `key`, trusted for `OWNER` in the file `trust`.
    fn key(&self, key: &str, trust: &str) {
        self.keygen(&["-q", "-t", "ed25519", "-N", "", "-f", key]);
        let public = fs::read_to_string(self.path(&format!("{key}.pub"))).expect("public key");
        self.write(trust, &format!("{OWNER} {public}"));
    }

    /// Write `text` as `name`, sign it with `key`, and record the signature
    /// with `pass verify --archive` against `trust`. Returns the digest.
    fn sign(&self, name: &str, text: &str, key: &str, trust: &str) -> String {
        self.write(name, text);
        let signature = format!("{name}.sig");
        let _ = fs::remove_file(self.path(&signature));
        self.keygen(&[
            "-q",
            "-Y",
            "sign",
            "-f",
            key,
            "-n",
            "hallpass-approval-v1",
            name,
        ]);
        let reply = self.json(
            &[
                "pass",
                "verify",
                "--pass",
                name,
                "--signature",
                &signature,
                "--allowed-signers",
                trust,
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

    /// Sign `text` as the owner, record it as archived at `at`, and put it
    /// in place as the pass.
    fn approve(&self, text: &str, at: &str) -> String {
        let digest = self.sign("signed.toml", text, "owner", "trust");
        self.archived_at(&digest, at);
        self.write("p.toml", text);
        digest
    }

    /// Debit one request at `at`, a real-clock line. Returns its sequence.
    fn spend(&self, at: &str) -> u64 {
        live_spend::spend(&self.path("p.toml"), &self.path("state"), WEB, 1, at)
    }

    fn record_path(&self, digest: &str) -> PathBuf {
        self.path(&format!("arch/{digest}.approval"))
    }

    fn record(&self, digest: &str) -> Value {
        serde_json::from_str(&fs::read_to_string(self.record_path(digest)).expect("record"))
            .expect("JSON record")
    }

    /// Say in the record of `digest` that the archive recorded it at `at`.
    fn archived_at(&self, digest: &str, at: &str) {
        let mut record = self.record(digest);
        assert_eq!(record["version"], 3, "{record}");
        record["archived_at"] = json!(at);
        fs::write(self.record_path(digest), format!("{record}\n")).expect("record");
    }

    /// Both audits, with the owner's trusted signers and principal.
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

    fn audit_text(&self, command: &str) -> String {
        let (code, out) = self.run(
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
        assert_eq!(code, 2, "{out}");
        out
    }
}

impl Env {
    /// Run the reference caller with `args`. Returns the exit code and stderr.
    fn caller(&self, args: &[&str]) -> (i32, String) {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let bin = std::path::Path::new(env!("CARGO_BIN_EXE_hallpass"))
            .parent()
            .expect("binary directory");
        let mut paths = vec![bin.to_path_buf()];
        paths.extend(std::env::split_paths(
            &std::env::var_os("PATH").unwrap_or_default(),
        ));
        let out = Command::new("python3")
            .args(["-I", "-B"])
            .arg(root.join("docs/reference-caller/caller.py"))
            .args(args)
            .current_dir(self.dir.path())
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env("PATH", std::env::join_paths(paths).expect("PATH"))
            .env("HOME", self.dir.path())
            .env("XDG_STATE_HOME", self.path("state"))
            .env("HALLPASS_UNSAFE_TEST_CLOCK", NOW)
            .env_remove("FORMAT")
            .env_remove("HALLPASS_FORMAT")
            .output()
            .expect("run the reference caller");
        (
            out.status.code().expect("exit code"),
            String::from_utf8(out.stderr).expect("utf8"),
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
fn an_upgrade_from_a_to_b_stays_complete_and_so_does_a_revocation_after_the_work() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    env.approve(&pass(), "2026-11-20T08:30:00Z");
    env.spend("2026-11-20T09:00:00Z");
    env.spend("2026-11-20T09:05:00Z");
    env.approve(&revision("revision B"), "2026-11-20T09:06:00Z");
    env.spend("2026-11-20T09:10:00Z");
    for audit in env.audits(0) {
        assert_eq!(audit["result"], "complete", "{audit}");
        assert_eq!(audit["gaps"], json!({}), "{audit}");
        assert_eq!(audit["warnings"], json!([]), "{audit}");
    }

    // The owner revokes after the last line: the work was done before.
    let revocation = env.sign("revoked.toml", &revoked(), "owner", "trust");
    assert!(env.record(&revocation)["archived_at"].is_string());
    env.archived_at(&revocation, "2026-11-20T09:30:00Z");
    for audit in env.audits(0) {
        assert_eq!(audit["result"], "complete", "{audit}");
    }
}

#[test]
fn a_revision_used_again_after_a_later_one_is_a_gap_that_names_both() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    let a = env.approve(&pass(), "2026-11-20T08:30:00Z");
    assert_eq!(env.spend("2026-11-20T09:00:00Z"), 1);
    let b = env.approve(
        &revision("revision B narrows the work"),
        "2026-11-20T09:06:00Z",
    );
    assert_eq!(env.spend("2026-11-20T09:10:00Z"), 2);
    // The operator puts A's signed bytes back.
    env.write("p.toml", &pass());
    assert_eq!(env.spend("2026-11-20T09:20:00Z"), 3);
    assert_eq!(env.spend("2026-11-20T09:30:00Z"), 4);

    for audit in env.audits(2) {
        assert_eq!(audit["result"], "incomplete", "{audit}");
        assert_eq!(gap_names(&audit), ["revision-reused"], "{audit}");
        let gap = &audit["gaps"]["revision-reused"];
        assert_eq!(gap["count"], 2, "{gap}");
        assert_eq!(gap["sequences"], json!([3, 4]), "{gap}");
        let rows = gap["digests"].as_array().expect("digests");
        assert_eq!(rows.len(), 1, "{gap}");
        assert_eq!(rows[0]["digest"], a.as_str());
        assert_eq!(rows[0]["sequences"], json!([3, 4]));
        assert_eq!(rows[0]["later_revision"], b.as_str());
        assert_eq!(rows[0]["later_first_seq"], 2);
        // Both revisions verified: the gap is about their order alone.
        assert_eq!(audit["revisions"]["unverified"], 0, "{audit}");
    }
    let text = env.audit_text("audit receipts");
    assert!(
        text.contains(&format!(
            "{a} 2 line(s). Sequences [3, 4]. Used again after {b}, first used at sequence 2"
        )),
        "{text}"
    );
    assert!(
        text.contains("older approved bytes were put back"),
        "{text}"
    );
}

#[test]
fn work_after_a_signed_revocation_is_a_gap_until_the_owner_signs_again() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    let a = env.approve(&pass(), "2026-11-20T08:30:00Z");
    assert_eq!(env.spend("2026-11-20T09:00:00Z"), 1);
    let revocation = env.sign("revoked.toml", &revoked(), "owner", "trust");
    env.archived_at(&revocation, "2026-11-20T09:30:00Z");
    // The pass on disk is still A: the revocation was never put in place,
    // so no line used it. Its place in the archive is the evidence.
    assert_eq!(env.spend("2026-11-20T10:00:00Z"), 2);
    // The same second as the revocation counts as after it.
    assert_eq!(env.spend("2026-11-20T09:30:00Z"), 3);

    let check = |audit: &Value, sequences: Value| {
        assert_eq!(audit["result"], "incomplete", "{audit}");
        assert_eq!(gap_names(audit), ["revoked-revision-archived"], "{audit}");
        let gap = &audit["gaps"]["revoked-revision-archived"];
        assert_eq!(gap["sequences"], sequences, "{gap}");
        let row = &gap["digests"][0];
        assert_eq!(row["digest"], a.as_str(), "{gap}");
        assert_eq!(row["revoked_by"], revocation.as_str(), "{gap}");
        assert_eq!(row["revoked_at"], "2026-11-20T09:30:00Z", "{gap}");
    };
    for audit in env.audits(2) {
        check(&audit, json!([2, 3]));
    }
    let text = env.audit_text("audit charges");
    assert!(
        text.contains(&format!(
            "Revoked by {revocation}, archived at 2026-11-20T09:30:00Z"
        )),
        "{text}"
    );

    // The owner approves again with a new revision, archived after the
    // revocation: work under it is not a gap.
    env.approve(&revision("approved again"), "2026-11-20T10:30:00Z");
    assert_eq!(env.spend("2026-11-20T11:00:00Z"), 4);
    for audit in env.audits(2) {
        check(&audit, json!([2, 3]));
    }
}

#[test]
fn an_older_record_is_ordered_by_its_file_time() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    env.approve(&pass(), "2026-11-20T08:30:00Z");
    env.spend("2026-11-20T09:00:00Z");
    let revocation = env.sign("revoked.toml", &revoked(), "owner", "trust");
    // A version 2 record, as an older hallpass wrote it, has no time.
    let mut record = env.record(&revocation);
    record["version"] = json!(2);
    record
        .as_object_mut()
        .expect("object")
        .remove("archived_at");
    let path = env.record_path(&revocation);
    fs::write(&path, format!("{record}\n")).expect("older record");
    let at = OffsetDateTime::parse("2026-11-20T09:30:00Z", &Rfc3339).expect("time");
    fs::File::options()
        .write(true)
        .open(&path)
        .and_then(|file| file.set_modified(at.into()))
        .expect("date the record");
    env.spend("2026-11-20T10:00:00Z");
    for audit in env.audits(2) {
        let gap = &audit["gaps"]["revoked-revision-archived"];
        assert_eq!(gap["sequences"], json!([2]), "{audit}");
        assert_eq!(gap["digests"][0]["revoked_at"], "2026-11-20T09:30:00Z");
    }

    // A version 3 record must say when; a version 2 record must not.
    record["version"] = json!(3);
    fs::write(&path, format!("{record}\n")).expect("damaged record");
    let damaged = env.json(
        &["audit", "receipts", "--pass", "p.toml", "--archive", "arch"],
        2,
    );
    let warnings = damaged["warnings"].to_string();
    assert!(warnings.contains("needs `archived_at`"), "{damaged}");
    assert!(
        warnings.contains("cannot tell whether it revokes this pass"),
        "{damaged}"
    );
}

#[test]
fn a_revocation_whose_signature_does_not_verify_is_named_and_ignored() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    env.approve(&pass(), "2026-11-20T08:30:00Z");
    env.spend("2026-11-20T09:00:00Z");
    // Someone with another key writes a revocation into the archive.
    env.key("other", "other_trust");
    let forged = env.sign("revoked.toml", &revoked(), "other", "other_trust");
    env.archived_at(&forged, "2026-11-20T09:30:00Z");
    env.spend("2026-11-20T10:00:00Z");
    for audit in env.audits(0) {
        assert_eq!(audit["result"], "complete", "{audit}");
        let warnings = audit["warnings"].as_array().expect("warnings");
        assert_eq!(warnings.len(), 1, "{audit}");
        let warning = warnings[0].as_str().expect("text");
        assert!(
            warning.contains(&forged) && warning.contains("did not verify again"),
            "{warning}"
        );
    }
}

/// The reference caller pins a digest for its units. It refuses to pin
/// bytes that an earlier pin of the pass journaled when the last pin is
/// another revision: older bytes put back.
#[test]
fn the_reference_caller_refuses_to_pin_older_bytes_again() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    let pin = || env.caller(&["pin", "shift.jsonl", "p.toml", "arch"]);
    env.write("p.toml", &pass());
    assert_eq!(pin(), (0, String::new()));
    env.write("p.toml", &revision("revision B"));
    assert_eq!(pin(), (0, String::new()));
    // Pinning the last revision again is fine.
    assert_eq!(pin(), (0, String::new()));

    env.write("p.toml", &pass());
    let (code, err) = pin();
    assert_eq!(code, 1, "{err}");
    assert!(
        err.contains("which was pinned before the last pin of pass review-example")
            && err.contains("older bytes were put back. Nothing was pinned."),
        "{err}"
    );
    let journal = fs::read_to_string(env.path("shift.jsonl")).expect("journal");
    assert_eq!(journal.lines().count(), 3, "{journal}");

    // A new revision the owner approved pins.
    env.write("p.toml", &revision("approved again"));
    assert_eq!(pin(), (0, String::new()));
}
