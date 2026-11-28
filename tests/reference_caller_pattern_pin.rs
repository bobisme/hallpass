#![cfg(feature = "cli")]
//! The reference caller's `pin --require-signature` and a pattern principal
//! (bn-77ok).
//!
//! A key that the signers file trusts for the owner only through a pattern
//! line (`*@example.org`) does not say that the key is the owner's. `pin`
//! refuses it unless `--allow-pattern-principals`, journals the signing key,
//! and `handoff` flags a change of signing key between two signed pins.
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

    /// Trust the operator's key for every principal in the domain, as an
    /// organization-wide signers file does.
    fn trust_pattern(&self) {
        let public = fs::read_to_string(self.path("operator_key.pub")).expect("public key");
        let mut key = public
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        key.insert_str(0, "*@example.org ");
        let mut text = fs::read_to_string(self.path("trusted_signers")).expect("signers");
        text.push_str(&key);
        text.push('\n');
        self.write("trusted_signers", &text);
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

    fn journal(&self) -> Vec<Value> {
        fs::read_to_string(self.path("shift.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).expect("journal line"))
            .collect()
    }
}

#[test]
fn a_pin_journals_the_signing_key() {
    if !have_ssh_keygen() {
        return;
    }
    let shift = Shift::new();
    let run = shift.signed_pin(&[]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    let journal = shift.journal();
    let key = journal[0]["signing_key"].as_str().expect("signing_key");
    assert!(key.starts_with("SHA256:"), "{key}");
    assert_eq!(journal[0]["signed_by"], OWNER);
}

#[test]
fn a_pattern_principal_match_is_refused_unless_allowed() {
    if !have_ssh_keygen() {
        return;
    }
    let shift = Shift::new();
    shift.trust_pattern();
    // The operator widens the ceiling and signs with their own key, which
    // the pattern line trusts for the owner.
    shift.write(PASSFILE, &PASS.replace("requests = 5", "requests = 1000"));
    shift.sign("operator_key");
    let run = shift.signed_pin(&[]);
    assert_eq!(run.code, Some(1), "{}", run.stdout);
    assert!(
        run.stderr
            .contains("only on a line whose principals use a pattern")
            && run.stderr.contains("--allow-pattern-principals"),
        "{}",
        run.stderr
    );
    assert_eq!(shift.journal().len(), 0, "nothing is pinned");

    let allowed = shift.signed_pin(&["--allow-pattern-principals"]);
    assert_eq!(allowed.code, Some(0), "{}", allowed.stderr);
    assert_eq!(shift.journal().len(), 1);

    // The flag belongs to a signed pin.
    let plain = shift.pin(&["--allow-pattern-principals"]);
    assert_eq!(plain.code, Some(1), "{}", plain.stdout);
}

#[test]
fn a_pattern_line_does_not_stop_the_owners_named_key() {
    if !have_ssh_keygen() {
        return;
    }
    let shift = Shift::new();
    shift.trust_pattern();
    let run = shift.signed_pin(&[]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
}

#[test]
fn handoff_flags_a_change_of_signing_key_between_pins() {
    if !have_ssh_keygen() {
        return;
    }
    let shift = Shift::new();
    assert_eq!(shift.signed_pin(&[]).code, Some(0));
    shift.unit("unit-1");
    let same = shift.caller(&["handoff", "shift.jsonl", PASSFILE]);
    assert_eq!(same.code, Some(0), "{}{}", same.stdout, same.stderr);
    assert!(
        same.stdout.contains("Nothing needs attention."),
        "{}",
        same.stdout
    );

    shift.trust_pattern();
    shift.write(PASSFILE, &PASS.replace("requests = 5", "requests = 1000"));
    shift.sign("operator_key");
    assert_eq!(
        shift.signed_pin(&["--allow-pattern-principals"]).code,
        Some(0)
    );
    shift.unit("unit-2");
    let changed = shift.caller(&["handoff", "shift.jsonl", PASSFILE]);
    assert_eq!(
        changed.code,
        Some(2),
        "{}{}",
        changed.stdout,
        changed.stderr
    );
    assert!(
        changed.stdout.contains("the signing key changed")
            && changed.stdout.contains("1 need attention"),
        "{}",
        changed.stdout
    );
}
