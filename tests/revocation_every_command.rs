//! Revocation memory on every path that reads a pass, and by declared
//! fields, not bytes (bn-3hq5).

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
id = "rv-7"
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

    fn put(&self, text: &str) {
        let temp = self.dir.path().join("incoming");
        fs::write(&temp, text).expect("write");
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o600)).expect("mode");
        fs::File::options()
            .write(true)
            .open(&temp)
            .expect("open")
            .set_modified(SystemTime::now() - Duration::from_secs(60))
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

fn revoked() -> String {
    PASS.replace(
        "revoked = false",
        "revoked = true\nrevoked_reason = \"owner withdrew\"",
    )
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

/// Spend under the old revision, then revoke it, run only `command`, put the
/// old bytes back, and spend.
fn restored_after(command: &str, extra: &dyn Fn(&Fixture) -> Vec<String>) -> (i32, String) {
    let f = Fixture::new();
    assert_eq!(f.spend().0, 0);
    f.put(&revoked());
    let args = extra(&f);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    f.run(command, &args);
    assert!(
        exists(&f.state(), "rv-7.revoked"),
        "{command} left no revocation note"
    );
    f.put(PASS);
    let (exit, v) = f.spend();
    (exit, code(&v).to_owned())
}

#[test]
fn each_command_that_reads_a_pass_remembers_the_revocation() {
    let none = |_: &Fixture| Vec::<String>::new();
    for command in [
        "doctor",
        "check",
        "pass lint",
        "ledger show",
        "pass digest",
        "status",
        "ledger checkpoint",
    ] {
        assert_eq!(
            restored_after(command, &none),
            (2, "revoked-earlier".to_owned()),
            "{command}"
        );
    }
    let archive = |f: &Fixture| {
        let dir = f.dir.path().join("archive");
        fs::create_dir_all(&dir).expect("archive");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("mode");
        vec!["--archive".to_owned(), dir.display().to_string()]
    };
    assert_eq!(
        restored_after("pass archive", &archive),
        (2, "revoked-earlier".to_owned())
    );
    let scenario = |f: &Fixture| {
        let path = f.dir.path().join("scenario.toml");
        fs::write(&path, "format = 1\n[[step]]\ncharges = { calls = 1 }\n").expect("scenario");
        vec![path.display().to_string()]
    };
    assert_eq!(
        restored_after("pass rehearse", &scenario),
        (2, "revoked-earlier".to_owned())
    );
    let cases = |f: &Fixture| {
        let path = f.dir.path().join("cases.toml");
        fs::write(&path, "format = 1\n").expect("cases");
        vec![path.display().to_string()]
    };
    assert_eq!(
        restored_after("pass test", &cases),
        (2, "revoked-earlier".to_owned())
    );
}

#[test]
fn doctor_writes_the_notes_though_it_writes_nothing_else() {
    let f = Fixture::new();
    assert_eq!(f.spend().0, 0);
    let before: Vec<_> = fs::read_dir(f.state())
        .expect("state")
        .map(|e| e.expect("entry").file_name())
        .collect();
    f.put(&revoked());
    let (exit, v) = f.run("doctor", &[]);
    assert_ne!(exit, 0, "{v}");
    assert!(exists(&f.state(), "rv-7.revoked"));
    assert!(exists(&f.state(), "rv-7.revisions"));
    for name in before {
        assert!(exists(&f.state(), &name.to_string_lossy()));
    }
    assert!(!exists(f.dir.path(), "pass.toml.ledger.tmp"));
}

#[test]
fn a_command_does_not_create_the_state_directory() {
    let f = Fixture::new();
    f.run("check", &[]);
    f.run("doctor", &[]);
    assert!(!f.state().exists());
}

#[test]
fn a_restore_with_a_comment_or_spacing_is_still_refused() {
    let f = Fixture::new();
    assert_eq!(f.spend().0, 0);
    f.put(&revoked());
    assert_eq!(code(&f.spend().1), "revoked");
    for text in [
        format!("{PASS}# restored by deploy\n"),
        PASS.replace("revoked = false", "revoked  = false"),
        PASS.replace("calls = 5", "\n\ncalls   =   5"),
        format!("# header\n{PASS}"),
        PASS.replace("ports = [443]", "ports = [ 443 ]"),
    ] {
        f.put(&text);
        let (exit, v) = f.spend();
        assert_eq!((exit, code(&v)), (2, "revoked-earlier"), "{text}");
        assert_eq!(f.run("doctor", &[]).1["problem"], "revoked-earlier");
    }
}

#[test]
fn a_declared_change_approves_again() {
    let f = Fixture::new();
    assert_eq!(f.spend().0, 0);
    f.put(&revoked());
    assert_eq!(code(&f.spend().1), "revoked");
    // Only turning `revoked` back off is not a new approval.
    f.put(&PASS.replace("revoked = false", "revoked = false\n"));
    assert_eq!(code(&f.spend().1), "revoked-earlier");
    // A new reference is, even with a comment added.
    let newer = PASS.replace("email of 2026-11-19", "email of 2026-11-22");
    f.put(&format!("{newer}# approved again\n"));
    let (exit, v) = f.spend();
    assert_eq!((exit, code(&v)), (0, "none"), "{v}");
    // A window change is too.
    let later = PASS.replace("2026-11-21T00:00:00Z", "2026-11-22T00:00:00Z");
    f.put(&later);
    assert_eq!(f.spend().0, 0);
}

#[test]
fn an_old_revoked_note_without_declared_digests_still_refuses_its_digests() {
    let f = Fixture::new();
    assert_eq!(f.spend().0, 0);
    let (_, v) = f.run("pass digest", &[]);
    let digest = v["digest"].as_str().expect("digest").to_owned();
    f.put(&revoked());
    assert_eq!(code(&f.spend().1), "revoked");
    let note = f.state().join("rv-7.state");
    let mut state: serde_json::Value =
        serde_json::from_slice(&fs::read(&note).expect("state")).expect("JSON");
    state["revoked"] = serde_json::json!({
        "digest": format!("sha256:{}", "0".repeat(64)),
        "time": "2026-11-20T09:00:00Z",
        "before": [digest],
    });
    fs::write(&note, format!("{state}\n")).expect("note");
    fs::set_permissions(&note, fs::Permissions::from_mode(0o600)).expect("mode");
    f.put(PASS);
    assert_eq!(code(&f.spend().1), "revoked-earlier");
    // The old note knows no declared fields, so a comment passes until the
    // revocation is read again.
    f.put(&format!("{PASS}# restored\n"));
    assert_eq!(f.spend().0, 0);
}
