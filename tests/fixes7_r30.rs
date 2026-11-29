//! Round 30: `pass test` accepts `@NAME` targets and native TOML datetimes,
//! `pass capacity` only reads, and the stale command name and plural in
//! messages are fixed.
#![cfg(feature = "cli")]

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, SystemTime},
};

const HEAD: &str = "format = 1\nid = \"p\"\nname = \"n\"\n[approval]\nowner = \"O\"\nreference = \"R\"\noperator = \"Op\"\nvalid_from = 2026-11-20T08:00:00Z\nvalid_until = 2026-11-20T17:00:00Z\nrevoked = false\n";
const APP: &str = "[[destination]]\nlabel = \"app\"\naddress = \"198.51.100.20\"\nprotocol = \"tcp\"\nports = 443\nnames = [\"app.example.com\"]\n";
const CALLS: &str = "[[destination]]\nlabel = \"calls\"\naddress = \"192.0.2.10\"\nprotocol = \"udp\"\nports = 5060\n[ceilings]\ncalls = 3\n";

struct Case {
    dir: tempfile::TempDir,
}

impl Case {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        fs::write(&path, text).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("mode");
        // A pass modified less than 250 ms ago is read again.
        let old = SystemTime::now() - Duration::from_secs(10);
        fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|f| f.set_modified(old))
            .expect("backdate");
        path
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hallpass"));
        cmd.args(args)
            .env("HALLPASS_UNSAFE_TEST_CLOCK", "2026-11-20T09:00:00Z")
            .env("XDG_STATE_HOME", self.dir.path().join("state"));
        cmd
    }

    /// Exit code, standard output, standard error.
    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let out = self.command(args).output().expect("run");
        (
            out.status.code().expect("exit"),
            String::from_utf8(out.stdout).expect("utf8"),
            String::from_utf8(out.stderr).expect("utf8"),
        )
    }

    fn state_dir(&self) -> PathBuf {
        self.dir.path().join("state").join("hallpass")
    }
}

/// A pass for `APP` and `CALLS`, and a suite file holding `cases`.
fn suite(case: &Case, cases: &str) -> (PathBuf, PathBuf) {
    let pass = case.write("pass.toml", &format!("{HEAD}{APP}{CALLS}"));
    let suite = case.write("suite.toml", &format!("version = 1\n{cases}"));
    (pass, suite)
}

fn outcome(case: &Case, pass: &Path, suite: &Path) -> (i32, String, String) {
    case.run(&[
        "pass",
        "test",
        "--pass",
        pass.to_str().expect("utf8"),
        suite.to_str().expect("utf8"),
    ])
}

#[test]
fn pass_test_accepts_a_named_target() {
    let case = Case::new();
    let (pass, suite_file) = suite(
        &case,
        "[[case]]\nid = \"named\"\nat = \"2026-11-20T09:00:00Z\"\nto = \"198.51.100.20:443/tcp@app.example.com\"\nexpected = \"allowed\"\n\n[[case]]\nid = \"wrong-name\"\nat = \"2026-11-20T09:00:00Z\"\nto = \"198.51.100.20:443/tcp@other.example.net\"\nexpected = \"name-not-listed\"\n",
    );
    let (code, out, err) = outcome(&case, &pass, &suite_file);
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    assert!(out.contains("2 case(s), 0 mismatch(es)"), "{out}");
}

#[test]
fn pass_test_keeps_the_name_key() {
    let case = Case::new();
    let (pass, suite_file) = suite(
        &case,
        "[[case]]\nid = \"name-key\"\nat = \"2026-11-20T09:00:00Z\"\nto = \"198.51.100.20:443/tcp\"\nname = \"app.example.com\"\nexpected = \"allowed\"\n",
    );
    let (code, out, err) = outcome(&case, &pass, &suite_file);
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    assert!(out.contains("1 case(s), 0 mismatch(es)"), "{out}");
}

#[test]
fn pass_test_refuses_a_target_name_and_a_name_key_together() {
    let case = Case::new();
    let (pass, suite_file) = suite(
        &case,
        "[[case]]\nid = \"both\"\nat = \"2026-11-20T09:00:00Z\"\nto = \"198.51.100.20:443/tcp@app.example.com\"\nname = \"app.example.com\"\nexpected = \"allowed\"\n",
    );
    let (code, _, err) = outcome(&case, &pass, &suite_file);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("case.to already names a host"), "{err}");
}

#[test]
fn pass_test_accepts_native_toml_datetimes_for_at() {
    let case = Case::new();
    let (pass, suite_file) = suite(
        &case,
        "[[case]]\nid = \"utc\"\nat = 2026-11-20T09:00:00Z\nto = \"198.51.100.20:443/tcp@app.example.com\"\nexpected = \"allowed\"\n\n[[case]]\nid = \"offset\"\nat = 2026-11-20T10:00:00+01:00\nto = \"198.51.100.20:443/tcp@app.example.com\"\nexpected = \"allowed\"\n\n[[case]]\nid = \"quoted\"\nat = \"2026-11-20T09:00:00Z\"\nto = \"198.51.100.20:443/tcp@app.example.com\"\nexpected = \"allowed\"\n",
    );
    let (code, out, err) = outcome(&case, &pass, &suite_file);
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    assert!(out.contains("3 case(s), 0 mismatch(es)"), "{out}");
}

#[test]
fn pass_test_refuses_a_native_datetime_without_an_offset() {
    let case = Case::new();
    let (pass, suite_file) = suite(
        &case,
        "[[case]]\nid = \"local\"\nat = 2026-11-20T09:00:00\nto = \"198.51.100.20:443/tcp\"\nexpected = \"allowed\"\n",
    );
    let (code, _, err) = outcome(&case, &pass, &suite_file);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("has no offset"), "{err}");
}

#[test]
fn already_exists_names_archive_get_output() {
    let case = Case::new();
    let existing = case.write("taken.toml", "x\n");
    let (code, _, err) = case.run(&["init", existing.to_str().expect("utf8")]);
    assert_ne!(code, 0);
    assert!(err.contains("`archive get --output`"), "{err}");
    assert!(!err.contains("retrieve"), "{err}");
}

#[test]
fn capacity_reads_when_the_state_directory_is_read_only() {
    let case = Case::new();
    let pass = case.write("pass.toml", &format!("{HEAD}{APP}{CALLS}"));
    let pass_arg = pass.to_str().expect("utf8");
    let (code, _, err) = case.run(&[
        "spend",
        "--pass",
        pass_arg,
        "calls",
        "--to",
        "192.0.2.10:5060/udp",
    ]);
    assert_eq!(code, 0, "{err}");

    let state = case.state_dir();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o500)).expect("read-only");
    let (code, out, err) = case.run(&[
        "pass",
        "capacity",
        "--pass",
        pass_arg,
        "calls",
        "--to",
        "192.0.2.10:5060/udp",
    ]);
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).expect("restore");
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
    assert!(out.contains("2 unit(s)"), "{out}");
}
