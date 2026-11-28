//! Help and message wording from the round 27 polish: `pass verify`
//! names the signing command and the namespace, `pass test` lists the
//! decision codes and suggests the nearest one, `diff` prints each
//! warning once, and `receipt` text reads like `ledger`.
#![cfg(feature = "cli")]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Stdio};

const PASS: &str = include_str!("../docs/review-approval.toml");
const SUITE: &str = include_str!("../docs/review-suite.toml");

/// The decision codes a case may expect, as `pass test` lists them.
const CASE_CODES: &[&str] = &[
    "allowed",
    "not-yet-valid",
    "expired",
    "revoked",
    "window-too-short",
    "embedded-ipv4",
    "network-or-broadcast",
    "address-not-listed",
    "port-not-listed",
    "name-required",
    "name-not-listed",
    "unknown-counter",
    "ceiling-reached",
    "pass-changed",
];

fn have_ssh_keygen() -> bool {
    Command::new("ssh-keygen")
        .arg("-?")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

/// Run hallpass in `dir` with text output; returns the exit code and both
/// streams, as a reader sees them.
fn text(dir: &Path, args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hallpass"))
        .current_dir(dir)
        .env("HOME", dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .env("HALLPASS_UNSAFE_TEST_CLOCK", "2026-11-20T09:00:00Z")
        .args(args)
        .output()
        .expect("run hallpass");
    let mut all = String::from_utf8(out.stdout).expect("utf8");
    all.push_str(&String::from_utf8(out.stderr).expect("utf8"));
    (out.status.code().expect("exit code"), all)
}

fn private_file(path: &Path, text: &str) {
    fs::write(path, text).expect("write");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("mode");
}

#[test]
fn verify_approval_help_shows_the_signing_command() {
    let dir = tempfile::tempdir().expect("dir");
    let (code, help) = text(dir.path(), &["help", "pass", "verify"]);
    assert_eq!(code, 0, "{help}");
    assert!(
        help.contains("ssh-keygen -Y sign -n hallpass-approval-v1 -f KEY PASS"),
        "{help}"
    );
}

#[test]
fn a_signature_in_another_namespace_says_so_and_gives_the_sign_command() {
    if !have_ssh_keygen() {
        return;
    }
    let dir = tempfile::tempdir().expect("dir");
    let d = dir.path();
    private_file(&d.join("approval.toml"), PASS);
    let keygen = |args: &[&str]| {
        let out = Command::new("ssh-keygen")
            .args(args)
            .current_dir(d)
            .output()
            .expect("ssh-keygen");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    keygen(&["-q", "-t", "ed25519", "-N", "", "-f", "owner"]);
    let key = fs::read_to_string(d.join("owner.pub")).expect("public key");
    private_file(&d.join("trust"), &format!("owner@example.org {key}"));
    keygen(&[
        "-q",
        "-Y",
        "sign",
        "-f",
        "owner",
        "-n",
        "some-other-namespace",
        "approval.toml",
    ]);

    let (code, out) = text(
        d,
        &[
            "pass",
            "verify",
            "--pass",
            "approval.toml",
            "--signature",
            "approval.toml.sig",
            "--allowed-signers",
            "trust",
            "--principal",
            "owner@example.org",
            "--at",
            "2026-11-20T09:00:00Z",
        ],
    );
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("made for a different namespace, not hallpass-approval-v1"),
        "{out}"
    );
    assert!(
        out.contains("ssh-keygen -Y sign -n hallpass-approval-v1 -f KEY PASS"),
        "{out}"
    );
}

#[test]
fn a_bad_expected_code_lists_the_codes_and_suggests_the_nearest() {
    let dir = tempfile::tempdir().expect("dir");
    let d = dir.path();
    private_file(&d.join("pass.toml"), PASS);
    let suite = SUITE.replace("expected = \"allowed\"", "expected = \"allow\"");
    private_file(&d.join("suite.toml"), &suite);
    let (code, out) = text(d, &["pass", "test", "--pass", "pass.toml", "suite.toml"]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains(
            "case.expected \"allow\" is not a stable decision code; did you mean \"allowed\"?"
        ),
        "{out}"
    );
    for name in CASE_CODES {
        assert!(out.contains(name), "missing {name}: {out}");
    }
}

#[test]
fn a_bad_expected_code_with_no_near_match_gives_no_suggestion() {
    let dir = tempfile::tempdir().expect("dir");
    let d = dir.path();
    private_file(&d.join("pass.toml"), PASS);
    let suite = SUITE.replace(
        "expected = \"allowed\"",
        "expected = \"something-else-entirely\"",
    );
    private_file(&d.join("suite.toml"), &suite);
    let (code, out) = text(d, &["pass", "test", "--pass", "pass.toml", "suite.toml"]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("is not a stable decision code. Use one of: allowed, "),
        "{out}"
    );
    assert!(!out.contains("did you mean"), "{out}");
}

#[test]
fn test_pass_help_lists_the_decision_codes() {
    let dir = tempfile::tempdir().expect("dir");
    // The full list is in the details, under --verbose.
    let (code, help) = text(dir.path(), &["--verbose", "help", "pass", "test"]);
    assert_eq!(code, 0, "{help}");
    for name in CASE_CODES {
        assert!(help.contains(name), "missing {name}: {help}");
    }
}

#[test]
fn diff_prints_a_name_restriction_overlap_once() {
    let dir = tempfile::tempdir().expect("dir");
    let d = dir.path();
    let head = PASS.split("[[destination]]").next().expect("header");
    let web = "[[destination]]\nlabel = \"cdn-web\"\naddress = \"203.0.113.20\"\nprotocol = \"tcp\"\nports = 443\nnames = [\"cdn.example\"]\n";
    let any = "[[destination]]\nlabel = \"cdn-any\"\nnetwork = \"203.0.113.20/32\"\nprotocol = \"tcp\"\nports = 443\n";
    private_file(&d.join("old"), &format!("{head}{web}"));
    private_file(&d.join("new"), &format!("{head}{web}{any}"));
    let (code, out) = text(d, &["pass", "diff", "--pass", "new", "--against", "old"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out.matches("restricts names").count(), 1, "{out}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn receipt_text_lists_each_debit_like_the_ledger() {
    let dir = tempfile::tempdir().expect("dir");
    let d = dir.path();
    let head = PASS.split("[[destination]]").next().expect("header");
    let web = "[[destination]]\nlabel = \"web\"\naddress = \"192.0.2.10\"\nprotocol = \"tcp\"\nports = 443\n";
    private_file(
        &d.join("pass.toml"),
        &format!("{head}{web}[ceilings]\nrequests = 5\nbytes = 100\n"),
    );
    let (code, status) = text(d, &["status", "--pass", "pass.toml"]);
    assert_eq!(code, 0, "{status}");
    let digest = status
        .lines()
        .find_map(|l| l.strip_prefix("Current pass digest: "))
        .or_else(|| status.lines().find_map(|l| l.strip_prefix("Digest: ")))
        .unwrap_or_else(|| panic!("no digest: {status}"))
        .trim()
        .to_owned();
    let (code, out) = text(
        d,
        &[
            "spend",
            "--pass",
            "pass.toml",
            "--digest",
            &digest,
            "--to",
            "192.0.2.10:443/tcp",
            "--record-target",
            "--caller-ref",
            "run-42",
            "--charge",
            "requests=1",
            "--charge",
            "bytes=24",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let (code, one) = text(
        d,
        &[
            "ledger",
            "receipt",
            "--pass",
            "pass.toml",
            "--caller-ref",
            "run-42",
        ],
    );
    assert_eq!(code, 0, "{one}");
    assert!(
        one.starts_with("Receipt found for \"run-42\". 1 match. "),
        "{one}"
    );
    let row = one
        .lines()
        .find(|l| l.contains("requests 1"))
        .unwrap_or_else(|| panic!("{one}"));
    assert!(row.contains("requests 1, bytes 24"), "{row}");
    assert!(
        row.contains("to 192.0.2.10:443/tcp (label \"web\")"),
        "{row}"
    );
    assert!(!one.contains("charges="), "{one}");
    assert!(!one.contains("[{"), "{one}");

    let (code, again) = text(
        d,
        &[
            "spend",
            "--pass",
            "pass.toml",
            "--digest",
            &digest,
            "--to",
            "192.0.2.10:443/tcp",
            "--caller-ref",
            "run-42",
            "--charge",
            "requests=2",
        ],
    );
    assert_eq!(code, 0, "{again}");
    let (code, two) = text(
        d,
        &[
            "ledger",
            "receipt",
            "--pass",
            "pass.toml",
            "--caller-ref",
            "run-42",
        ],
    );
    // Two debits under one reference are ambiguous (exit 2), and say so.
    assert_eq!(code, 2, "{two}");
    assert!(
        two.starts_with("Receipt ambiguous for \"run-42\". 2 matches. "),
        "{two}"
    );
    assert_eq!(
        two.lines().filter(|l| l.contains("requests")).count(),
        2,
        "{two}"
    );
}
