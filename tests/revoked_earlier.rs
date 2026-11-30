//! The state directory remembers a revocation (bn-vyk8): the old signed
//! bytes put back are refused with `revoked-earlier`; a new revision is not.

#![cfg(feature = "cli")]

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, SystemTime},
};

use serde_json::Value;

const NOW: &str = "2026-11-20T09:00:00Z";
const TARGET: &str = "192.0.2.10:443/tcp";
const PASS: &str = r#"format = 1
id = "rv-9"
name = "Eval pass"

[approval]
owner = "Pat Owner"
reference = "email of 2026-11-19"
operator = "Sam Tester"
valid_from = 2026-11-20T00:00:00Z
valid_until = 2026-11-21T00:00:00Z
revoked = false

[[destination]]
label = "web"
address = "192.0.2.10"
protocol = "tcp"
ports = [443]

[ceilings]
calls = 5
"#;

struct Fixture {
    dir: tempfile::TempDir,
    pass: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("directory");
        let pass = dir.path().join("pass.toml");
        let f = Self { dir, pass };
        f.put(PASS);
        f
    }

    /// Replace the pass by a rename, as a deploy does, with an old mtime.
    fn put(&self, text: &str) {
        let temp = self.dir.path().join("incoming");
        fs::write(&temp, text).expect("write");
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o600)).expect("mode");
        let old = SystemTime::now() - Duration::from_secs(60);
        fs::File::options()
            .write(true)
            .open(&temp)
            .expect("open")
            .set_modified(old)
            .expect("backdate");
        fs::rename(&temp, &self.pass).expect("rename");
    }

    fn state(&self) -> PathBuf {
        self.dir.path().join("state").join("hallpass")
    }

    fn run(&self, command: &str, args: &[&str]) -> (i32, Value) {
        let out = Command::new(env!("CARGO_BIN_EXE_hallpass"))
            .args(["--format", "json"])
            .args(command.split(' '))
            .arg("--pass")
            .arg(&self.pass)
            .args(args)
            .env("HALLPASS_UNSAFE_TEST_CLOCK", NOW)
            .env("XDG_STATE_HOME", self.dir.path().join("state"))
            .output()
            .expect("hallpass");
        let json = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        (out.status.code().expect("exit code"), json)
    }

    fn spend(&self) -> (i32, Value) {
        self.run("spend", &["calls", "--to", TARGET])
    }
}

fn code(v: &Value) -> &str {
    v["refusal"]["code"].as_str().unwrap_or("none")
}

fn revoked(reason: &str) -> String {
    PASS.replace(
        "revoked = false",
        &format!("revoked = true\nrevoked_reason = \"{reason}\""),
    )
}

fn newer() -> String {
    PASS.replace("email of 2026-11-19", "email of 2026-11-22")
}

/// Whether `dir` holds the file `name`, or, for a note of earlier releases
/// (`<pass id>.revoked`, `.revisions`, `.pass-file`), whether the state file
/// `<pass id>.state` holds that note.
fn exists(dir: &Path, name: &str) -> bool {
    if dir.join(name).exists() {
        return true;
    }
    let Some((id, note)) = name.rsplit_once('.') else {
        return false;
    };
    fs::read(dir.join(format!("{id}.state")))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .is_some_and(|v| v.get(note.replace('-', "_")).is_some())
}

#[test]
fn old_bytes_put_back_are_refused_everywhere() {
    let f = Fixture::new();
    assert_eq!(f.spend().0, 0);
    f.put(&revoked("owner withdrew approval by phone"));
    let (exit, v) = f.spend();
    assert_eq!((exit, code(&v)), (2, "revoked"));
    assert!(exists(&f.state(), "rv-9.revoked"));

    f.put(PASS);
    let (exit, v) = f.spend();
    assert_eq!((exit, code(&v)), (2, "revoked-earlier"));
    let message = v["refusal"]["message"].as_str().expect("message");
    assert!(
        message.contains("owner withdrew approval by phone"),
        "{message}"
    );
    assert!(message.contains("Nothing was recorded"), "{message}");
    assert!(message.len() <= 600, "{} characters", message.len());
    assert_eq!(v["charges"][0]["spent"], 1, "nothing was recorded");

    let (exit, v) = f.run("permits", &["--to", TARGET]);
    assert_eq!((exit, code(&v)), (2, "revoked-earlier"), "{v}");
    let (exit, v) = f.run("pass capacity", &["--to", TARGET, "--charge", "calls=1"]);
    assert_eq!((exit, code(&v)), (2, "revoked-earlier"), "{v}");
    let (exit, v) = f.run("spend", &["calls", "--to", TARGET, "--dry-run"]);
    assert_eq!((exit, code(&v)), (2, "revoked-earlier"), "{v}");
    // Pinning the old digest does not help.
    let digest = v["digest"].as_str().expect("digest").to_owned();
    let (exit, v) = f.run("spend", &["calls", "--to", TARGET, "--digest", &digest]);
    assert_eq!((exit, code(&v)), (2, "revoked-earlier"), "{v}");

    let (exit, v) = f.run("doctor", &[]);
    assert_ne!(exit, 0);
    assert_eq!(v["problem"], "revoked-earlier", "{v}");
    let (_, v) = f.run("status", &[]);
    assert!(v.to_string().contains("old approval"), "{v}");
}

#[test]
fn a_new_revision_after_the_revocation_is_allowed() {
    let f = Fixture::new();
    assert_eq!(f.spend().0, 0);
    f.put(&revoked("stop"));
    assert_eq!(code(&f.spend().1), "revoked");
    f.put(&newer());
    let (exit, v) = f.spend();
    assert_eq!((exit, code(&v)), (0, "none"), "{v}");
    assert_eq!(f.run("permits", &["--to", TARGET]).0, 0);
    // The new revision stays allowed, and the old bytes stay refused.
    assert_eq!(f.spend().0, 0);
    f.put(PASS);
    assert_eq!(code(&f.spend().1), "revoked-earlier");
}

#[test]
fn the_note_is_private_and_a_later_revocation_keeps_the_earlier_history() {
    let f = Fixture::new();
    assert_eq!(f.spend().0, 0);
    f.put(&revoked("first"));
    assert_eq!(code(&f.spend().1), "revoked");
    let note = f.state().join("rv-9.state");
    assert_eq!(
        fs::metadata(&note).expect("note").permissions().mode() & 0o777,
        0o600
    );
    f.put(&newer());
    assert_eq!(f.spend().0, 0);
    f.put(&newer().replace("revoked = false", "revoked = true"));
    assert_eq!(code(&f.spend().1), "revoked");
    // Both earlier approvals are refused now.
    f.put(&newer());
    assert_eq!(code(&f.spend().1), "revoked-earlier");
    f.put(PASS);
    assert_eq!(code(&f.spend().1), "revoked-earlier");
}

#[test]
fn a_state_directory_without_the_notes_behaves_as_before() {
    let f = Fixture::new();
    assert_eq!(f.spend().0, 0);
    f.put(&revoked("stop"));
    assert_eq!(code(&f.spend().1), "revoked");
    let path = f.state().join("rv-9.state");
    let mut state: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).expect("state")).expect("JSON");
    for name in ["revoked", "revisions", "pass_file"] {
        state.as_object_mut().expect("object").remove(name);
    }
    fs::write(&path, format!("{state}\n")).expect("notes removed");
    f.put(PASS);
    let (exit, v) = f.spend();
    assert_eq!((exit, code(&v)), (0, "none"), "{v}");
}

#[test]
fn a_pass_that_was_never_revoked_is_unaffected() {
    let f = Fixture::new();
    assert_eq!(f.spend().0, 0);
    f.put(&newer());
    assert_eq!(f.spend().0, 0);
    f.put(PASS);
    assert_eq!(f.spend().0, 0);
    assert!(!exists(&f.state(), "rv-9.revoked"));
}
