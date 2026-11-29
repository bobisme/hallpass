#![cfg(feature = "cli")]
//! `--pass` is optional: with none given, the one `*.pass.toml` in the
//! current directory is the pass. No parent search, no environment variable.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const NOW: &str = "2026-11-20T09:00:00Z";
const TO: &str = "192.0.2.10:443/tcp";
const FOUND: &str = "hallpass: using engagement.pass.toml (found in this directory)";

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .env_remove("HALLPASS_FORMAT")
        .env_remove("HALLPASS_PASS")
        .env("HOME", dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .env("HALLPASS_UNSAFE_TEST_CLOCK", NOW)
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run hallpass")
}

fn json(dir: &Path, args: &[&str]) -> (i32, Value) {
    let mut all = vec!["--format", "json"];
    all.extend_from_slice(args);
    let out = run(dir, &all);
    let value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{args:?}: not one JSON object ({e})"));
    (out.status.code().expect("exit code"), value)
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn pass_text(id: &str) -> String {
    format!(
        "format = 1\nid = \"{id}\"\nname = \"Discovery\"\n\n[approval]\nowner = \"Pat Owner\"\nreference = \"email of 2026-11-18\"\noperator = \"Sam Tester\"\nvalid_from = 2026-11-20T08:00:00Z\nvalid_until = 2026-11-20T18:00:00Z\nrevoked = false\n\n[[destination]]\nlabel = \"web\"\naddress = \"192.0.2.10\"\nprotocol = \"tcp\"\nports = 443\n\n[ceilings]\nrequests = 5\n"
    )
}

fn private(path: &Path, text: &str) {
    fs::write(path, text).expect("write");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("mode");
    // A pass written less than 250 ms ago is read again until it settles.
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(5);
    fs::File::options()
        .write(true)
        .open(path)
        .and_then(|f| f.set_modified(past))
        .expect("backdate");
}

fn dir_with_pass() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("dir");
    private(&dir.path().join("engagement.pass.toml"), &pass_text("d-1"));
    dir
}

#[test]
fn one_pass_in_the_directory_is_used_and_says_so() {
    let dir = dir_with_pass();
    let out = run(dir.path(), &["status"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stderr(&out).contains(FOUND), "{}", stderr(&out));
    // The data stays alone on standard output.
    assert!(!stdout(&out).contains("found in this directory"));
    assert!(stdout(&out).contains("Pass d-1"), "{}", stdout(&out));

    let (code, status) = json(dir.path(), &["status"]);
    assert_eq!(code, 0, "{status}");
    assert_eq!(status["pass_discovered"], true, "{status}");
    assert_eq!(status["file"], "engagement.pass.toml", "{status}");

    // Given with --pass, nothing was found, and the text does not say so.
    let (code, status) = json(dir.path(), &["status", "--pass", "engagement.pass.toml"]);
    assert_eq!(code, 0, "{status}");
    assert_eq!(status["pass_discovered"], false, "{status}");
    let out = run(dir.path(), &["status", "--pass", "engagement.pass.toml"]);
    assert!(!stderr(&out).contains("found in this directory"));
}

#[test]
fn every_kind_of_command_finds_the_pass() {
    let dir = dir_with_pass();
    let d = dir.path();
    for args in [
        vec!["check"],
        vec!["permits", "--to", TO],
        vec!["spend", "requests", "--to", TO],
        vec!["pass", "capacity", "requests", "--to", TO],
        vec!["pass", "digest"],
        vec!["pass", "lint"],
        vec!["ledger", "show"],
        vec!["doctor"],
    ] {
        let out = run(d, &args);
        assert!(
            stderr(&out).contains(FOUND),
            "{args:?}\n{}{}",
            stdout(&out),
            stderr(&out)
        );
        assert_ne!(out.status.code(), Some(1), "{args:?}\n{}", stderr(&out));
        let mut with_json = vec!["--format", "json"];
        with_json.extend(args.iter().copied());
        let out = run(d, &with_json);
        let value: Value = serde_json::from_slice(&out.stdout).expect("json");
        assert_eq!(value["pass_discovered"], true, "{args:?} {value}");
        // Plain JSON has no note on standard error.
        assert!(
            !stderr(&out).contains("found in this directory"),
            "{args:?}"
        );
    }
    // A command with no pass has no `pass_discovered`.
    let (_, version) = json(d, &["version"]);
    assert!(version.get("pass_discovered").is_none(), "{version}");
}

#[test]
fn pass_diff_discovers_its_pass_and_still_needs_against() {
    let dir = dir_with_pass();
    let d = dir.path();
    private(&d.join("old.toml"), &pass_text("d-1"));
    let out = run(d, &["pass", "diff", "--against", "old.toml"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stderr(&out).contains(FOUND), "{}", stderr(&out));
    let out = run(d, &["pass", "diff"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("--against"), "{}", stderr(&out));
}

#[test]
fn no_pass_in_the_directory_is_a_usage_error() {
    let dir = tempfile::tempdir().expect("dir");
    // Neither another name, nor a pass in the parent directory, nor a
    // variable is a default.
    private(&dir.path().join("p.toml"), &pass_text("d-2"));
    let sub = dir.path().join("sub");
    fs::create_dir(&sub).expect("sub");
    private(&dir.path().join("engagement.pass.toml"), &pass_text("d-2"));
    let out = run(&sub, &["status"]);
    assert_eq!(out.status.code(), Some(1));
    let text = stderr(&out);
    assert!(
        text.contains("no *.pass.toml file in this directory"),
        "{text}"
    );
    assert!(text.contains("Give --pass FILE"), "{text}");
    assert!(!text.contains("found in this directory"), "{text}");

    let (code, error) = json(&sub, &["spend", "requests"]);
    assert_eq!(code, 1, "{error}");
    assert_eq!(error["result"], "error", "{error}");
    assert_eq!(error["error"]["code"], "usage", "{error}");
    assert_eq!(error["error"]["recording"], "not-recorded", "{error}");
    assert_eq!(error["command"], "spend", "{error}");
    assert!(error.get("pass_discovered").is_none(), "{error}");

    let out = Command::new(BIN)
        .env("HALLPASS_PASS", dir.path().join("engagement.pass.toml"))
        .current_dir(&sub)
        .arg("status")
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1), "no variable names a pass");
}

#[test]
fn several_passes_are_listed_and_nothing_is_guessed() {
    let dir = tempfile::tempdir().expect("dir");
    let d = dir.path();
    for name in ["b.pass.toml", "a.pass.toml", "c.pass.toml"] {
        private(&d.join(name), &pass_text("d-3"));
    }
    private(&d.join("other.toml"), &pass_text("d-3"));
    let out = run(d, &["check"]);
    assert_eq!(out.status.code(), Some(1));
    let text = stderr(&out);
    assert!(
        text.contains("3 *.pass.toml files: \"a.pass.toml\", \"b.pass.toml\", \"c.pass.toml\"."),
        "{text}"
    );
    assert!(text.contains("give --pass FILE to name one"), "{text}");
    assert!(!text.contains("other.toml"), "{text}");

    // More than ten: ten names, then a count.
    for i in 0..9 {
        private(&d.join(format!("n{i}.pass.toml")), &pass_text("d-3"));
    }
    let out = run(d, &["check"]);
    let text = stderr(&out);
    assert!(text.contains("12 *.pass.toml files"), "{text}");
    assert!(text.contains("and 2 more"), "{text}");
    // A message stays short enough to read.
    assert!(text.chars().count() < 600, "{} characters", text.len());

    // Naming one works.
    let out = run(d, &["check", "--pass", "a.pass.toml"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}

#[test]
fn a_directory_with_a_pass_name_is_not_a_pass() {
    let dir = dir_with_pass();
    fs::create_dir(dir.path().join("old.pass.toml")).expect("directory");
    let out = run(dir.path(), &["check"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stderr(&out).contains(FOUND), "{}", stderr(&out));
    // A directory alone is the same as none.
    let only = tempfile::tempdir().expect("dir");
    fs::create_dir(only.path().join("x.pass.toml")).expect("directory");
    let out = run(only.path(), &["check"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("no *.pass.toml file in this directory"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn a_linked_pass_is_refused_as_an_explicit_one_is() {
    let dir = tempfile::tempdir().expect("dir");
    let d = dir.path();
    private(&d.join("real.toml"), &pass_text("d-4"));
    std::os::unix::fs::symlink("real.toml", d.join("only.pass.toml")).expect("link");
    let given = run(d, &["check", "--pass", "only.pass.toml"]);
    let found = run(d, &["check"]);
    assert_eq!(given.status.code(), Some(1));
    assert_eq!(found.status.code(), Some(1));
    for out in [&given, &found] {
        assert!(stderr(out).contains("symbolic link"), "{}", stderr(out));
    }
}

#[test]
fn generated_next_commands_keep_an_explicit_pass() {
    let dir = tempfile::tempdir().expect("dir");
    let d = dir.path();
    // A template is a pass that is not valid yet.
    assert_eq!(run(d, &["init"]).status.code(), Some(0));
    let (code, error) = json(d, &["check"]);
    assert_eq!(code, 1, "{error}");
    let next = error["error"]["next"].as_str().expect("next");
    assert!(next.contains("--pass engagement.pass.toml"), "{next}");
}

#[test]
fn init_with_no_file_writes_engagement_pass_toml_and_never_overwrites() {
    let dir = tempfile::tempdir().expect("dir");
    let d = dir.path();
    let out = run(d, &["init"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let path = d.join("engagement.pass.toml");
    assert!(path.exists());
    assert_eq!(
        fs::metadata(&path).expect("meta").permissions().mode() & 0o777,
        0o600
    );
    assert!(
        stdout(&out).contains("engagement.pass.toml"),
        "{}",
        stdout(&out)
    );
    fs::write(&path, "kept\n").expect("write");
    let out = run(d, &["init"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read_to_string(&path).expect("read"), "kept\n");
    // A name still works.
    assert_eq!(run(d, &["init", "other.pass.toml"]).status.code(), Some(0));
    // And the file it wrote is not a second guess: two now exist.
    let out = run(d, &["check"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("2 *.pass.toml files"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn help_says_the_pass_is_optional_and_how_it_is_found() {
    let dir = tempfile::tempdir().expect("dir");
    let (code, page) = json(dir.path(), &["help", "spend"]);
    assert_eq!(code, 0, "{page}");
    let pass = page["arguments"]
        .as_array()
        .expect("arguments")
        .iter()
        .find(|a| a["long"] == "pass")
        .expect("--pass");
    assert_eq!(pass["required"], false, "{pass}");
    assert_eq!(pass["defaults"], serde_json::json!([]), "{pass}");
    let (_, topic) = json(dir.path(), &["help", "pass-file"]);
    let text = topic["text"].as_str().expect("text");
    assert!(text.contains("Finding the pass"), "{text}");
    let out = run(dir.path(), &["tldr"]);
    assert!(stdout(&out).contains("with no --pass, the one *.pass.toml"));
    assert!(!stdout(&out).contains("check --pass engagement.pass.toml"));
}
