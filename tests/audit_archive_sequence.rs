//! Archive entry order within one second (bn-77ok).
//!
//! - `DIGEST.entry` of this version holds a time to the nanosecond and a
//!   `seq` from a counter kept in `archive.seq`, so a signed narrowing
//!   archived in the same second as the original still supersedes it.
//! - An archive from an older hallpass (entry times to the second, no `seq`)
//!   cannot order two revisions of one second: a line after them is a
//!   `revision-order-ambiguous` gap, not silence.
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
        let reply = self.json(&["pass", "archive", "--pass", name, "--archive", "arch"], 0);
        reply["digest"].as_str().expect("digest").to_owned()
    }

    /// Set the entry record of `digest` to `at` and `seq` (None removes
    /// the `seq`, as an older hallpass wrote it), dating the bytes the same,
    /// and its signature record to the second.
    fn entered(&self, digest: &str, at: &str, seq: Option<u64>) {
        let path = self.path(&format!("arch/{digest}.entry"));
        let mut entry: Value =
            serde_json::from_str(&fs::read_to_string(&path).expect("entry")).expect("JSON");
        entry["archived_at"] = json!(at);
        match seq {
            Some(seq) => entry["seq"] = json!(seq),
            None => {
                entry.as_object_mut().expect("object").remove("seq");
            }
        }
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

    /// Archive the owner's A and signed narrowing B, as their entry times
    /// and sequence numbers say, and install A.
    fn two_revisions(&self, a_at: &str, a_seq: Option<u64>, b_at: &str, b_seq: Option<u64>) {
        self.sign_file("A.toml", &pass());
        let a = self.record("A.toml");
        self.sign_file("B.toml", &narrowed());
        let b = self.record("B.toml");
        self.entered(&a, a_at, a_seq);
        self.entered(&b, b_at, b_seq);
        self.write("p.toml", &pass());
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
fn archive_numbers_entries_in_order() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    env.write("A.toml", &pass());
    env.write("B.toml", &narrowed());
    let a = env.archive("A.toml");
    let b = env.archive("B.toml");
    let seq = |digest: &str| -> u64 {
        let text = fs::read_to_string(env.path(&format!("arch/{digest}.entry"))).expect("entry");
        let entry: Value = serde_json::from_str(&text).expect("JSON");
        entry["seq"].as_u64().expect("seq")
    };
    assert_eq!((seq(&a), seq(&b)), (1, 2));
    assert_eq!(
        fs::read_to_string(env.path("arch/archive.seq")).expect("counter"),
        "2\n"
    );
    // Archiving the same bytes again keeps their entry, and a damaged
    // counter is rebuilt from the records.
    assert_eq!(env.archive("A.toml"), a);
    assert_eq!(seq(&a), 1);
    fs::write(env.path("arch/archive.seq"), "not a number\n").expect("damage");
    env.write("C.toml", &format!("{}# c\n", pass()));
    let c = env.archive("C.toml");
    assert_eq!(seq(&c), 3);
}

#[test]
fn a_narrowing_archived_in_the_same_second_supersedes() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    env.two_revisions(
        "2026-11-20T08:30:00.100000000Z",
        Some(1),
        "2026-11-20T08:30:00.600000000Z",
        Some(2),
    );
    // Before B entered, in the same second: not a gap. After: a gap.
    assert_eq!(env.spend("2026-11-20T08:30:00.300000000Z"), 1);
    assert_eq!(env.spend("2026-11-20T08:30:00.900000000Z"), 2);
    for command in ["audit receipts", "audit charges"] {
        let audit = env.audit(command, 2);
        assert_eq!(
            gap_names(&audit),
            ["superseded-revision-archived"],
            "{audit}"
        );
        let gap = &audit["gaps"]["superseded-revision-archived"];
        assert_eq!(gap["sequences"], json!([2]), "{gap}");
    }
}

#[test]
fn sequence_orders_revisions_when_the_times_tie() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    env.two_revisions(
        "2026-11-20T08:30:00.500000000Z",
        Some(1),
        "2026-11-20T08:30:00.500000000Z",
        Some(2),
    );
    assert_eq!(env.spend("2026-11-20T08:30:01Z"), 1);
    let audit = env.audit("audit charges", 2);
    assert_eq!(
        gap_names(&audit),
        ["superseded-revision-archived"],
        "{audit}"
    );
}

#[test]
fn a_same_second_pair_without_sequence_is_ambiguous() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    env.two_revisions("2026-11-20T08:30:00Z", None, "2026-11-20T08:30:00Z", None);
    assert_eq!(env.spend("2026-11-20T08:30:30Z"), 1);
    for command in ["audit receipts", "audit charges"] {
        let audit = env.audit(command, 2);
        assert_eq!(gap_names(&audit), ["revision-order-ambiguous"], "{audit}");
        let gap = &audit["gaps"]["revision-order-ambiguous"];
        assert_eq!(gap["sequences"], json!([1]), "{gap}");
        assert!(gap["digests"][0]["superseded_by"].is_string(), "{gap}");
    }
}

#[test]
fn seconds_apart_without_sequence_still_order() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    env.two_revisions("2026-11-20T08:30:00Z", None, "2026-11-20T08:30:01Z", None);
    assert_eq!(env.spend("2026-11-20T08:30:30Z"), 1);
    let audit = env.audit("audit charges", 2);
    assert_eq!(
        gap_names(&audit),
        ["superseded-revision-archived"],
        "{audit}"
    );
}

#[test]
fn a_rolled_back_counter_does_not_reuse_a_number() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    env.write("A.toml", &pass());
    env.write("B.toml", &narrowed());
    env.archive("A.toml");
    env.archive("B.toml");
    fs::write(env.path("arch/archive.seq"), "1\n").expect("roll back");
    env.write("C.toml", &format!("{}# c\n", pass()));
    let c = env.archive("C.toml");
    let text = fs::read_to_string(env.path(&format!("arch/{c}.entry"))).expect("entry");
    let entry: Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!(entry["seq"], 3, "{entry}");
}

#[test]
fn a_sequence_that_contradicts_the_times_is_ambiguous() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new();
    // B has the higher seq but entered a minute before A by its time.
    env.two_revisions(
        "2026-11-20T08:31:00.100000000Z",
        Some(1),
        "2026-11-20T08:30:00.100000000Z",
        Some(2),
    );
    assert_eq!(env.spend("2026-11-20T08:32:00Z"), 1);
    let audit = env.audit("audit charges", 2);
    assert_eq!(gap_names(&audit), ["revision-order-ambiguous"], "{audit}");
}
