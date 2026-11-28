#![cfg(feature = "cli")]
//! The reference caller's signing-key history (bn-2rim).
//!
//! `handoff` flags every change of signing key between consecutive signed
//! pins since the last explicit acknowledgement, however many pins follow it;
//! `pin` warns and journals the change; only `pin --accept-new-key FPR`
//! acknowledges it, and pinning again does not.
//!
//! Tests need OpenSSH `ssh-keygen` and return early without it.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const NOW: &str = "2026-11-20T09:00:00Z";
const PASSFILE: &str = "engagement.pass.toml";
const OWNER: &str = "owner@example.org";
const TO: &str = "192.0.2.10:443/tcp@app.example.org";
const PASS: &str = r#"format = 1
id = "web-2026-11"
name = "Web edge"
require_target_v1 = true
required_counters_v1 = ["requests"]

[approval]
owner = "Pat Owner"
reference = "email of 2026-11-19"
operator = "Sam Tester"
valid_from = 2026-11-20T08:00:00Z
valid_until = 2026-11-20T17:00:00Z
revoked = false

[[destination]]
label = "web"
address = "192.0.2.10"
protocol = "tcp"
ports = 443
names = ["app.example.org"]

[ceilings]
requests = 5
"#;

fn have_ssh_keygen() -> bool {
    Command::new("ssh-keygen")
        .arg("-?")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

struct Shift {
    dir: tempfile::TempDir,
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Shift {
    /// A signed pass, an archive, and a signers file that trusts the key for `OWNER`.
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let shift = Self { dir };
        for name in ["home", "approval-archive"] {
            let path = shift.path(name);
            fs::create_dir(&path).expect("directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("mode");
        }
        shift.write(PASSFILE, PASS);
        shift.keygen(&["-q", "-t", "ed25519", "-N", "", "-f", "owner_key"]);
        shift.keygen(&["-q", "-t", "ed25519", "-N", "", "-f", "operator_key"]);
        let public = fs::read_to_string(shift.path("owner_key.pub")).expect("public key");
        shift.write("trusted_signers", &format!("{OWNER} {public}"));
        shift.sign("owner_key");
        shift
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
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

    fn sign(&self, key: &str) {
        let signature = self.path(&format!("{PASSFILE}.sig"));
        if signature.exists() {
            fs::remove_file(signature).expect("replace the signature");
        }
        self.keygen(&[
            "-q",
            "-Y",
            "sign",
            "-f",
            key,
            "-n",
            "hallpass-approval-v1",
            PASSFILE,
        ]);
    }

    fn caller(&self, args: &[&str]) -> Run {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/reference-caller/caller.py");
        let bin_dir = Path::new(BIN).parent().expect("binary directory");
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![bin_dir.to_path_buf()];
        paths.extend(std::env::split_paths(&path));
        let home = self.path("home");
        let output = Command::new("python3")
            .arg("-I")
            .arg("-B")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .arg(script)
            .args(args)
            .current_dir(self.dir.path())
            .env("PATH", std::env::join_paths(paths).expect("PATH"))
            .env("HOME", &home)
            .env("XDG_STATE_HOME", home.join("state"))
            .env("HALLPASS_UNSAFE_TEST_CLOCK", NOW)
            .env_remove("FORMAT")
            .env_remove("HALLPASS_FORMAT")
            .output()
            .expect("run the reference caller");
        let run = Run {
            code: output.status.code(),
            stdout: String::from_utf8(output.stdout).expect("utf8"),
            stderr: String::from_utf8(output.stderr).expect("utf8"),
        };
        eprintln!("{args:?}\n{}{}", run.stdout, run.stderr);
        run
    }

    fn pin(&self, extra: &[&str]) -> Run {
        let mut args = vec!["pin", "shift.jsonl", PASSFILE, "approval-archive"];
        args.extend_from_slice(extra);
        self.caller(&args)
    }

    fn signed_pin(&self, extra: &[&str]) -> Run {
        let mut args = vec![
            "--require-signature",
            OWNER,
            "--allowed-signers",
            "trusted_signers",
        ];
        args.extend_from_slice(extra);
        self.pin(&args)
    }

    fn unit(&self, reference: &str) {
        let unit = self.caller(&[
            "run",
            "shift.jsonl",
            PASSFILE,
            reference,
            "--rehearsal",
            "--to",
            TO,
            "--charge",
            "requests=1",
        ]);
        assert_eq!(unit.code, Some(0), "{}", unit.stderr);
    }

    /// Trust the operator's key for `OWNER` by name, as a key rotation does.
    fn trust_second_key(&self) {
        let public = fs::read_to_string(self.path("operator_key.pub")).expect("public key");
        let mut text = fs::read_to_string(self.path("trusted_signers")).expect("signers");
        text = format!("{text}{OWNER} {public}");
        self.write("trusted_signers", &text);
    }

    fn fingerprint(&self, key: &str) -> String {
        let out = Command::new("ssh-keygen")
            .args(["-l", "-f", key])
            .current_dir(self.dir.path())
            .output()
            .expect("ssh-keygen");
        String::from_utf8(out.stdout)
            .expect("utf8")
            .split_whitespace()
            .nth(1)
            .expect("fingerprint")
            .to_string()
    }

    /// Re-sign the pass with `key` after changing its request ceiling to `requests`.
    fn revise(&self, requests: u32, key: &str) {
        self.write(
            PASSFILE,
            &PASS.replace("requests = 5", &format!("requests = {requests}")),
        );
        self.sign(key);
    }

    fn handoff(&self) -> Run {
        self.caller(&["handoff", "shift.jsonl", PASSFILE])
    }

    fn journal_events(&self, event: &str) -> usize {
        fs::read_to_string(self.path("shift.jsonl"))
            .expect("journal")
            .lines()
            .filter(|l| serde_json::from_str::<Value>(l).is_ok_and(|v| v["event"] == event))
            .count()
    }
}

/// Key A pins, key B pins a revision and a unit runs, key B pins once more.
fn hidden_change(shift: &Shift) {
    assert_eq!(shift.signed_pin(&[]).code, Some(0));
    shift.unit("unit-1");
    shift.trust_second_key();
    shift.revise(4, "operator_key");
    let second = shift.signed_pin(&[]);
    assert_eq!(second.code, Some(0), "{}", second.stderr);
    shift.unit("unit-2");
    shift.revise(3, "operator_key");
    assert_eq!(shift.signed_pin(&[]).code, Some(0));
    shift.unit("unit-3");
}

#[test]
fn a_key_change_is_not_hidden_by_a_later_pin_with_the_new_key() {
    if !have_ssh_keygen() {
        return;
    }
    let shift = Shift::new();
    hidden_change(&shift);
    let run = shift.handoff();
    assert_eq!(run.code, Some(2), "{}{}", run.stdout, run.stderr);
    let new_key = shift.fingerprint("operator_key");
    let old_key = shift.fingerprint("owner_key");
    assert!(
        run.stdout.contains("the signing key changed")
            && run.stdout.contains(&new_key)
            && run.stdout.contains(&old_key)
            && run.stdout.contains("units run under it: unit-1")
            && run.stdout.contains("new key: unit-2, unit-3")
            && run.stdout.contains("1 need attention"),
        "{}",
        run.stdout
    );
}

#[test]
fn pin_journals_a_key_change_once() {
    if !have_ssh_keygen() {
        return;
    }
    let shift = Shift::new();
    hidden_change(&shift);
    assert_eq!(shift.journal_events("key_changed"), 1);
    let again = shift.signed_pin(&[]);
    assert_eq!(again.code, Some(0));
    assert!(!again.stderr.contains("warning"), "{}", again.stderr);
    assert_eq!(shift.journal_events("key_changed"), 1);
}

#[test]
fn pin_warns_on_stderr_with_the_command_to_acknowledge() {
    if !have_ssh_keygen() {
        return;
    }
    let shift = Shift::new();
    assert_eq!(shift.signed_pin(&[]).code, Some(0));
    shift.trust_second_key();
    shift.revise(4, "operator_key");
    let run = shift.signed_pin(&[]);
    let new_key = shift.fingerprint("operator_key");
    assert_eq!(run.code, Some(0));
    assert!(
        run.stderr.contains("warning")
            && run.stderr.contains(&format!("--accept-new-key {new_key}")),
        "{}",
        run.stderr
    );
}

#[test]
fn pinning_again_does_not_clear_a_key_change() {
    if !have_ssh_keygen() {
        return;
    }
    let shift = Shift::new();
    hidden_change(&shift);
    assert_eq!(shift.signed_pin(&[]).code, Some(0));
    let run = shift.handoff();
    assert_eq!(run.code, Some(2), "{}{}", run.stdout, run.stderr);
    assert!(
        run.stdout.contains("the signing key changed"),
        "{}",
        run.stdout
    );
}

#[test]
fn accept_new_key_acknowledges_the_change_and_later_changes_still_flag() {
    if !have_ssh_keygen() {
        return;
    }
    let shift = Shift::new();
    hidden_change(&shift);
    let new_key = shift.fingerprint("operator_key");
    let ack = shift.signed_pin(&["--accept-new-key", &new_key]);
    assert_eq!(ack.code, Some(0), "{}", ack.stderr);
    assert_eq!(shift.journal_events("key_ack"), 1);
    let clear = shift.handoff();
    assert_eq!(clear.code, Some(0), "{}{}", clear.stdout, clear.stderr);
    assert!(
        clear.stdout.contains("Nothing needs attention."),
        "{}",
        clear.stdout
    );

    // Back to the first key: a new change, flagged again.
    shift.revise(2, "owner_key");
    let back = shift.signed_pin(&[]);
    assert_eq!(back.code, Some(0), "{}", back.stderr);
    let run = shift.handoff();
    assert_eq!(run.code, Some(2), "{}{}", run.stdout, run.stderr);
    assert!(run.stdout.contains("1 need attention"), "{}", run.stdout);
}

#[test]
fn accept_new_key_can_ride_on_the_pin_that_changes_the_key() {
    if !have_ssh_keygen() {
        return;
    }
    let shift = Shift::new();
    assert_eq!(shift.signed_pin(&[]).code, Some(0));
    shift.trust_second_key();
    shift.revise(4, "operator_key");
    let new_key = shift.fingerprint("operator_key");
    let both = shift.signed_pin(&["--accept-new-key", &new_key]);
    assert_eq!(both.code, Some(0), "{}", both.stderr);
    assert_eq!(shift.journal_events("key_changed"), 1);
    assert_eq!(shift.journal_events("key_ack"), 1);
    assert_eq!(shift.handoff().code, Some(0));
}

#[test]
fn accept_new_key_with_a_wrong_fingerprint_pins_nothing() {
    if !have_ssh_keygen() {
        return;
    }
    let shift = Shift::new();
    assert_eq!(shift.signed_pin(&[]).code, Some(0));
    shift.trust_second_key();
    shift.revise(4, "operator_key");
    let before = fs::read_to_string(shift.path("shift.jsonl")).expect("journal");
    let run = shift.signed_pin(&["--accept-new-key", "SHA256:nottherightkey"]);
    assert_eq!(run.code, Some(1), "{}", run.stdout);
    assert!(
        run.stderr.contains("names no signing key change"),
        "{}",
        run.stderr
    );
    assert_eq!(
        fs::read_to_string(shift.path("shift.jsonl")).expect("journal"),
        before
    );
}

#[test]
fn accept_new_key_needs_a_signature_requirement() {
    if !have_ssh_keygen() {
        return;
    }
    let shift = Shift::new();
    let run = shift.pin(&["--accept-new-key", "SHA256:x"]);
    assert_eq!(run.code, Some(1));
    assert!(
        run.stderr.contains("used only with --require-signature"),
        "{}",
        run.stderr
    );
}
