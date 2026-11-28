//! Round 23 (bn-1kh2): doctor sees a full (or nearly full) ledger or state
//! file system; `witness-not-updated` has a next step; a symlinked witness
//! gets `rm LINK`, then `mv -n REAL WITNESS`.
//!
//! The full-disk cases mount a small tmpfs in a user namespace
//! (`unshare -rm`) and skip when that is not allowed.

use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{Duration, SystemTime};

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const CLOCK: &str = "HALLPASS_UNSAFE_TEST_CLOCK";
const NOW: &str = "2026-11-20T09:00:00Z";

const PASS: &str = r#"format = 1
id = "example-2026-11"
name = "Example voice edge"
require_target_v1 = true

[approval]
owner = "Pat Owner, Example Corp"
reference = "email of 2026-11-18"
operator = "Sam Tester"
valid_from = 2026-11-20T08:00:00Z
valid_until = 2026-11-20T17:00:00Z
revoked = false

[[destination]]
label = "sip-edge"
address = "192.0.2.10"
protocol = "udp"
ports = [5060]

[ceilings]
calls = 2000
requests = 5
bytes = 500
"#;

struct Case {
    dir: tempfile::TempDir,
}

impl Case {
    fn new() -> Self {
        let case = Self {
            dir: tempfile::tempdir().expect("tempdir"),
        };
        fs::create_dir(case.path("home")).expect("home");
        let path = case.path("p.toml");
        fs::write(&path, PASS).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        File::options()
            .write(true)
            .open(&path)
            .and_then(|f| f.set_modified(SystemTime::now() - Duration::from_secs(3600)))
            .expect("backdate");
        case
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn run(&self, args: &[&str]) -> Output {
        let home = self.path("home");
        Command::new(BIN)
            .current_dir(self.dir.path())
            .env("HOME", &home)
            .env("XDG_STATE_HOME", home.join("state"))
            .env(CLOCK, NOW)
            .env_remove("HALLPASS_FORMAT")
            .args(args)
            .output()
            .expect("run")
    }

    fn spend(&self, caller: &str) -> Output {
        self.run(&[
            "--json",
            "spend",
            "--pass",
            "p.toml",
            "calls",
            "--to",
            "192.0.2.10:5060/udp",
            "--caller-ref",
            caller,
        ])
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn both(out: &Output) -> String {
    format!("{}{}", stdout(out), String::from_utf8_lossy(&out.stderr))
}

#[test]
fn a_symlinked_witness_gets_the_concrete_fix_and_the_fix_works() {
    let case = Case::new();
    let out = case.spend("a1");
    assert_eq!(out.status.code(), Some(0), "{}", both(&out));
    let witness = case.path("home/state/hallpass/example-2026-11.witness");
    fs::rename(&witness, witness.with_extension("witness.real")).expect("move");
    std::os::unix::fs::symlink("example-2026-11.witness.real", &witness).expect("link");

    // The spend points at doctor, not at the state directory.
    let out = case.spend("a2");
    let shown = both(&out);
    assert!(shown.contains("witness-unavailable"), "{shown}");
    assert!(shown.contains("hallpass doctor --pass p.toml"), "{shown}");
    assert!(!shown.contains("exist and be writable"), "{shown}");

    let out = case.run(&["doctor", "--pass", "p.toml"]);
    assert_eq!(out.status.code(), Some(2), "{}", both(&out));
    let shown = stdout(&out);
    let w = "home/state/hallpass/example-2026-11.witness".to_owned();
    assert!(shown.contains(&format!("Next: rm {w}")), "{shown}");
    assert!(shown.contains(&format!("`mv -n {w}.real {w}`")), "{shown}");
    assert!(!shown.contains("Follow the advice"), "{shown}");
    assert!(!shown.contains("Next: no command"), "{shown}");

    fs::remove_file(&witness).expect("rm link");
    fs::rename(witness.with_extension("witness.real"), &witness).expect("mv -n");
    let out = case.run(&["doctor", "--pass", "p.toml"]);
    assert_eq!(out.status.code(), Some(0), "{}", both(&out));
    let out = case.spend("a3");
    assert_eq!(out.status.code(), Some(0), "{}", both(&out));
}

#[test]
fn a_symlinked_witness_to_nothing_still_shows_advice() {
    let case = Case::new();
    let out = case.spend("a1");
    assert_eq!(out.status.code(), Some(0), "{}", both(&out));
    let witness = case.path("home/state/hallpass/example-2026-11.witness");
    fs::remove_file(&witness).expect("rm");
    std::os::unix::fs::symlink("nowhere", &witness).expect("link");
    let out = case.run(&["doctor", "--pass", "p.toml"]);
    let shown = stdout(&out);
    assert!(!shown.contains("Follow the advice"), "{shown}");
    assert!(shown.len() <= 700, "{shown}");
}

/// Runs `script` in a user namespace with `st` and `lf` as 256 KiB tmpfs
/// mounts; None when the namespace cannot be made.
fn in_namespace(case: &Case, script: &str) -> Option<String> {
    let probe = Command::new("unshare")
        .args(["-rm", "true"])
        .output()
        .ok()?;
    if !probe.status.success() {
        return None;
    }
    let out = Command::new("unshare")
        .args(["-rm", "bash", "-c", script])
        .current_dir(case.dir.path())
        .env("H", BIN)
        .env(CLOCK, NOW)
        .env_remove("HALLPASS_FORMAT")
        .output()
        .ok()?;
    Some(both(&out))
}

const SETUP: &str = r"
set -u
mkdir -p st lf
mount -t tmpfs -o size=256k tmpfs st || exit 77
mount -t tmpfs -o size=256k tmpfs lf
export HOME=$PWD/home XDG_STATE_HOME=$PWD/st
cp p.toml lf/p.toml; chmod 600 lf/p.toml; touch -d '1 hour ago' lf/p.toml
cp p.toml st-pass.toml; chmod 600 st-pass.toml; touch -d '1 hour ago' st-pass.toml
T='--to 192.0.2.10:5060/udp'
";

#[test]
fn doctor_reports_a_full_state_file_system() {
    let case = Case::new();
    let script = format!(
        r#"{SETUP}
$H spend --pass st-pass.toml calls $T >/dev/null
dd if=/dev/zero of=st/fill bs=1k count=1000 2>/dev/null
echo "== spend"; $H --json spend --pass st-pass.toml calls $T
echo "== doctor"; $H doctor --pass st-pass.toml
echo "== json"; $H --verbose doctor --pass st-pass.toml
echo "== spend next"; $H --json spend --pass st-pass.toml calls $T
rm st/fill
echo "== after"; $H doctor --pass st-pass.toml; echo "exit $?"
"#
    );
    let Some(shown) = in_namespace(&case, &script) else {
        eprintln!("skipped: no user namespace");
        return;
    };
    if shown.is_empty() {
        eprintln!("skipped: no mount");
        return;
    }
    let spend = shown.split("== doctor").next().expect("section");
    // The failed spend names doctor as its next step.
    assert!(spend.contains("witness-not-updated"), "{shown}");
    assert!(
        spend.contains("hallpass doctor --pass st-pass.toml"),
        "{shown}"
    );
    let doctor = shown.split("== doctor").nth(1).expect("section");
    let doctor_text = doctor.split("== json").next().expect("section");
    assert!(doctor_text.contains("NEEDS ACTION: disk-full"), "{shown}");
    assert!(!doctor_text.contains("HEALTHY"), "{shown}");
    let verbose = doctor.split("== json").nth(1).expect("section");
    assert!(
        verbose.contains("hallpass/example-2026-11.witness"),
        "{shown}"
    );
    assert!(
        doctor_text.len() <= 600,
        "{} chars: {doctor_text}",
        doctor_text.len()
    );
    let verbose = doctor.split("== json").nth(1).expect("section");
    assert!(
        verbose.contains("hallpass/example-2026-11.witness"),
        "{shown}"
    );
    let next = shown
        .split("== spend next")
        .nth(1)
        .expect("section")
        .split("== after")
        .next()
        .expect("section");
    assert!(
        next.contains(
            "the disk is full: free space, then run `hallpass doctor --pass st-pass.toml`"
        ),
        "{shown}"
    );
    assert!(!next.contains("exist and be writable"), "{shown}");
    let after = shown.split("== after").nth(1).expect("section");
    assert!(after.contains("HEALTHY"), "{shown}");
    assert!(after.contains("exit 0"), "{shown}");
}

#[test]
fn doctor_reports_a_full_ledger_file_system() {
    let case = Case::new();
    let script = format!(
        r#"{SETUP}
$H spend --pass lf/p.toml calls $T >/dev/null
dd if=/dev/zero of=lf/fill bs=1k count=1000 2>/dev/null
echo "== spend"; for i in 1 2 3 4 5 6 7 8; do $H --json spend --pass lf/p.toml calls $T --note "$(printf 'z%.0s' $(seq 1 400))" >/dev/null 2>&1 || break; done
$H --json spend --pass lf/p.toml calls $T --note "$(printf 'z%.0s' $(seq 1 400))"
echo "== doctor"; $H doctor --pass lf/p.toml
echo "== verbose"; $H --verbose doctor --pass lf/p.toml
echo "== after"; rm lf/fill; $H doctor --pass lf/p.toml; echo "exit $?"
"#
    );
    let Some(shown) = in_namespace(&case, &script) else {
        eprintln!("skipped: no user namespace");
        return;
    };
    if shown.is_empty() {
        return;
    }
    let spend = shown.split("== doctor").next().expect("section");
    assert!(spend.contains("ledger-append-failed"), "{shown}");
    assert!(
        spend.contains("the disk is full: free space, then run `hallpass doctor --pass lf/p.toml`"),
        "{shown}"
    );
    let doctor = shown.split("== doctor").nth(1).expect("section");
    let doctor_text = doctor.split("== verbose").next().expect("section");
    assert!(doctor_text.contains("NEEDS ACTION: disk-full"), "{shown}");
    let verbose = doctor.split("== verbose").nth(1).expect("section");
    assert!(verbose.contains("lf/p.toml.ledger"), "{shown}");
    assert!(
        doctor_text.len() <= 600,
        "{} chars: {doctor_text}",
        doctor_text.len()
    );
    let after = shown.split("== after").nth(1).expect("section");
    assert!(after.contains("exit 0"), "{shown}");
}
