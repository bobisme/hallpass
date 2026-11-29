#![cfg(feature = "cli")]
//! The command tree: the hot path at the top, the other commands under the
//! nouns `pass`, `ledger`, `audit` and `archive`, and the pass always named
//! with `--pass`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const NOW: &str = "2026-11-20T09:00:00Z";
const TO: &str = "192.0.2.10:443/tcp";

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .env_remove("HALLPASS_FORMAT")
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

fn text(dir: &Path, args: &[&str]) -> (i32, String) {
    let out = run(dir, args);
    (
        out.status.code().expect("exit code"),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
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

fn pass(id: &str) -> String {
    format!(
        "format = 1\nid = \"{id}\"\nname = \"Reshape\"\n\n[approval]\nowner = \"Pat Owner\"\nreference = \"email of 2026-11-18\"\noperator = \"Sam Tester\"\nvalid_from = 2026-11-20T08:00:00Z\nvalid_until = 2026-11-20T18:00:00Z\nrevoked = false\n\n[[destination]]\nlabel = \"web\"\naddress = \"192.0.2.10\"\nprotocol = \"tcp\"\nports = 443\n\n[ceilings]\nrequests = 5\n"
    )
}

#[test]
fn the_top_level_is_the_hot_path_and_the_nouns() {
    let dir = tempfile::tempdir().expect("dir");
    let (code, help) = json(dir.path(), &["help"]);
    assert_eq!(code, 0, "{help}");
    let names: Vec<&str> = help["commands"]
        .as_array()
        .expect("commands")
        .iter()
        .map(|c| c["name"].as_str().expect("name"))
        .collect();
    assert_eq!(
        names,
        [
            "init", "check", "status", "permits", "spend", "doctor", "pass", "ledger", "audit",
            "archive", "tldr", "help", "version"
        ]
    );
}

#[test]
fn a_noun_alone_lists_its_verbs_with_when_to_use_each() {
    let dir = tempfile::tempdir().expect("dir");
    for (noun, verbs) in [
        (
            "pass",
            &[
                "digest", "id", "lint", "capacity", "diff", "test", "rehearse", "coverage",
                "verify", "archive",
            ][..],
        ),
        (
            "ledger",
            &[
                "show",
                "receipt",
                "repair",
                "adopt",
                "backups",
                "checkpoint",
                "verify",
                "references",
            ][..],
        ),
        ("audit", &["receipts", "charges", "manifest"][..]),
        ("archive", &["get", "list"][..]),
    ] {
        let (code, out) = text(dir.path(), &[noun]);
        assert_eq!(code, 0, "{noun}: {out}");
        for verb in verbs {
            let line = out
                .lines()
                .find(|l| l.split_whitespace().next() == Some(verb))
                .unwrap_or_else(|| panic!("{noun}: no line for {verb}: {out}"));
            assert!(line.split_whitespace().count() > 3, "{noun} {verb}: {line}");
        }
        let (code, listed) = json(dir.path(), &[noun]);
        assert_eq!(code, 0, "{listed}");
        assert_eq!(listed["command"], "help", "{listed}");
        assert_eq!(listed["topic"], noun, "{listed}");
        let names: Vec<&str> = listed["commands"]
            .as_array()
            .expect("verbs")
            .iter()
            .map(|c| c["name"].as_str().expect("name"))
            .collect();
        assert_eq!(names, verbs, "{noun}");
    }
}

#[test]
fn help_takes_a_noun_and_its_verb() {
    let dir = tempfile::tempdir().expect("dir");
    let (code, page) = json(dir.path(), &["help", "ledger", "adopt"]);
    assert_eq!(code, 0, "{page}");
    assert_eq!(page["topic"], "ledger adopt");
    let pass = page["arguments"]
        .as_array()
        .expect("arguments")
        .iter()
        .find(|a| a["long"] == "pass")
        .expect("--pass");
    assert_eq!(pass["required"], false, "{pass}");
    assert_eq!(pass["positional"], false, "{pass}");
    let (code, error) = json(dir.path(), &["ledger", "nope"]);
    assert_eq!(code, 1, "{error}");
    assert_eq!(error["command"], "ledger", "{error}");
}

#[test]
fn the_old_command_names_are_gone() {
    let dir = tempfile::tempdir().expect("dir");
    for old in [
        "adopt",
        "repair",
        "digest",
        "retrieve",
        "compare-backups",
        "verify-checkpoint",
        "reconcile-references",
        "verify-approval",
        "test-pass",
        "cases",
        "approval-id",
        "audit-receipts",
    ] {
        let (code, error) = json(dir.path(), &[old, "--pass", "p.toml"]);
        assert_eq!(code, 1, "{old}: {error}");
        assert_eq!(error["error"]["code"], "usage", "{old}: {error}");
        assert!(error["command"].is_null(), "{old}: {error}");
    }
}

#[test]
fn the_pass_is_named_with_pass_and_a_plain_one_gets_a_hint() {
    let dir = tempfile::tempdir().expect("dir");
    private(&dir.path().join("p.toml"), &pass("reshape-1"));
    let (code, out) = text(dir.path(), &["check", "p.toml"]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("give the pass file with `--pass p.toml`"),
        "{out}"
    );
    let (code, out) = text(dir.path(), &["spend", "p.toml", "requests"]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("give the pass file with `--pass p.toml`"),
        "{out}"
    );
    // Every plain word is a backup candidate here, and no *.pass.toml is
    // in the directory to find.
    let (code, out) = text(
        dir.path(),
        &["ledger", "backups", "p.toml", "p.toml.ledger"],
    );
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("no *.pass.toml file in this directory"),
        "{out}"
    );
    // No environment variable names a default pass.
    let (code, error) = json(dir.path(), &["status"]);
    assert_eq!(code, 1, "{error}");
    assert_eq!(error["error"]["code"], "usage", "{error}");
    let (code, status) = json(dir.path(), &["status", "--pass", "p.toml"]);
    assert_eq!(code, 0, "{status}");
    assert_eq!(status["command"], "status");
}

#[test]
fn a_command_names_itself_with_its_noun() {
    let dir = tempfile::tempdir().expect("dir");
    private(&dir.path().join("p.toml"), &pass("reshape-2"));
    let (code, spent) = json(
        dir.path(),
        &["spend", "--pass", "p.toml", "requests", "--to", TO],
    );
    assert_eq!(code, 0, "{spent}");
    let (code, shown) = json(dir.path(), &["ledger", "show", "--pass", "p.toml"]);
    assert_eq!(code, 0, "{shown}");
    assert_eq!(shown["command"], "ledger show");
    let (code, preview) = json(
        dir.path(),
        &["ledger", "adopt", "--pass", "p.toml", "--preview"],
    );
    assert_eq!(preview["command"], "ledger adopt", "{code}: {preview}");
    let (code, error) = text(
        dir.path(),
        &[
            "ledger",
            "repair",
            "--pass",
            "p.toml",
            "--drop-blank-tail",
            "--preview",
        ],
    );
    assert_eq!(code, 1, "{error}");
    assert!(
        error.starts_with("hallpass ledger repair: error: "),
        "{error}"
    );
}

#[test]
fn ledger_verify_checks_the_ledger_beside_the_pass_or_a_copy() {
    let dir = tempfile::tempdir().expect("dir");
    let d = dir.path();
    private(&d.join("p.toml"), &pass("reshape-3"));
    let (code, spent) = json(d, &["spend", "--pass", "p.toml", "requests", "--to", TO]);
    assert_eq!(code, 0, "{spent}");
    let (code, exported) = json(
        d,
        &[
            "ledger",
            "checkpoint",
            "--pass",
            "p.toml",
            "--output",
            "cp.json",
        ],
    );
    assert_eq!(code, 0, "{exported}");
    fs::copy(d.join("p.toml.ledger"), d.join("copy.ledger")).expect("copy");
    let (code, spent) = json(d, &["spend", "--pass", "p.toml", "requests", "--to", TO]);
    assert_eq!(code, 0, "{spent}");
    let (code, beside) = json(
        d,
        &[
            "ledger",
            "verify",
            "--pass",
            "p.toml",
            "--checkpoint",
            "cp.json",
        ],
    );
    assert_eq!(code, 0, "{beside}");
    assert_eq!(beside["command"], "ledger verify");
    assert_eq!(beside["result"], "extended", "{beside}");
    let (code, copy) = json(
        d,
        &[
            "ledger",
            "verify",
            "--pass",
            "p.toml",
            "--checkpoint",
            "cp.json",
            "--ledger",
            "copy.ledger",
        ],
    );
    assert_eq!(code, 0, "{copy}");
    assert_eq!(copy["result"], "exact", "{copy}");
}

#[test]
fn archive_list_shows_each_revision_and_filters_by_pass_id() {
    let dir = tempfile::tempdir().expect("dir");
    let d = dir.path();
    let archive = d.join("arch");
    fs::create_dir(&archive).expect("archive");
    fs::set_permissions(&archive, fs::Permissions::from_mode(0o700)).expect("mode");
    let (code, empty) = json(d, &["archive", "list", "--archive", "arch"]);
    assert_eq!(code, 0, "{empty}");
    assert_eq!(empty["revisions"], serde_json::json!([]), "{empty}");
    let mut digests = Vec::new();
    for (name, id) in [("a.toml", "reshape-a"), ("b.toml", "reshape-b")] {
        private(&d.join(name), &pass(id));
        let (code, archived) = json(d, &["pass", "archive", "--pass", name, "--archive", "arch"]);
        assert_eq!(code, 0, "{archived}");
        digests.push(archived["digest"].as_str().expect("digest").to_owned());
    }
    let (code, listed) = json(d, &["archive", "list", "--archive", "arch"]);
    assert_eq!(code, 0, "{listed}");
    assert_eq!(listed["command"], "archive list");
    let rows = listed["revisions"].as_array().expect("revisions");
    assert_eq!(rows.len(), 2, "{listed}");
    for row in rows {
        assert_eq!(row["provenance"], "unsigned", "{row}");
        assert!(row["principal"].is_null(), "{row}");
        assert!(digests.iter().any(|d| row["digest"] == d.as_str()), "{row}");
    }
    let (code, one) = json(
        d,
        &[
            "archive",
            "list",
            "--archive",
            "arch",
            "--pass-id",
            "reshape-b",
        ],
    );
    assert_eq!(code, 0, "{one}");
    let rows = one["revisions"].as_array().expect("revisions");
    assert_eq!(rows.len(), 1, "{one}");
    assert_eq!(rows[0]["pass_id"], "reshape-b");
    assert_eq!(rows[0]["digest"], digests[1].as_str());
    let (code, shown) = text(d, &["archive", "list", "--archive", "arch"]);
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("\"reshape-a\""), "{shown}");
    let (code, got) = json(d, &["archive", "get", "--archive", "arch", &digests[0]]);
    assert_eq!(code, 0, "{got}");
    assert_eq!(got["bytes"], pass("reshape-a"));
}
