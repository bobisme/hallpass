//! Round 24 (bn-1gvf): doctor judges writability by the real error, and a
//! spend names the same cause: a read-only file system gets "remount", not
//! `chmod`; a file system with free bytes but no free inodes gets "no free
//! inodes", not "the disk is full".
//!
//! The mount cases run in a user namespace (`unshare -rm`) and skip when
//! that is not allowed.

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
}

fn both(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Runs `script` with bash in a user namespace; None when the namespace or
/// the first mount (the script exits 77) cannot be made.
fn in_namespace(case: &Case, script: &str) -> Option<String> {
    let probe = Command::new("unshare")
        .args(["-rm", "true"])
        .output()
        .ok()?;
    if !probe.status.success() {
        eprintln!("skipped: no user namespace");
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
    if out.status.code() == Some(77) {
        eprintln!("skipped: no mount");
        return None;
    }
    Some(both(&out))
}

/// The text between `== from` and the next `== ` marker, without the
/// test-clock warning.
fn section(shown: &str, from: &str) -> String {
    let start = shown
        .find(&format!("== {from}\n"))
        .unwrap_or_else(|| panic!("no section {from}: {shown}"));
    let rest = &shown[start + from.len() + 4..];
    let text = rest.find("\n== ").map_or(rest, |end| &rest[..end]);
    let mut kept = String::new();
    for line in text.lines() {
        if !line.starts_with("hallpass: WARNING: test clock") {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    kept
}

const SETUP: &str = r"
set -u
exec 2>&1
export HOME=$PWD/home XDG_STATE_HOME=$PWD/st
mkdir -p st
T='--to 192.0.2.10:5060/udp'
";

#[test]
fn a_read_only_state_directory_is_not_a_chmod() {
    let case = Case::new();
    let script = format!(
        r#"{SETUP}
$H spend --pass p.toml calls $T >/dev/null || exit 1
mount --bind st st || exit 77
mount -o remount,ro,bind st || exit 77
echo "== spend"; $H spend --pass p.toml calls $T
echo "== doctor"; $H doctor --pass p.toml; echo "exit $?"
echo "== json"; $H --json doctor --pass p.toml
umount st
echo "== after"; $H doctor --pass p.toml; echo "exit $?"
"#
    );
    let Some(shown) = in_namespace(&case, &script) else {
        return;
    };
    let spend = section(&shown, "spend");
    assert!(spend.contains("witness-unavailable"), "{shown}");
    assert!(spend.contains("mounted read-only"), "{shown}");
    assert!(spend.contains("remount it read-write"), "{shown}");
    assert!(!spend.contains("exist and be writable"), "{shown}");
    assert!(spend.len() <= 600, "{} chars: {spend}", spend.len());
    let doctor = section(&shown, "doctor");
    assert!(
        doctor.starts_with("BLOCKED: witness-unavailable"),
        "{shown}"
    );
    assert!(doctor.contains("mounted read-only"), "{shown}");
    assert!(doctor.contains("XDG_STATE_HOME"), "{shown}");
    assert!(!doctor.contains("Next: chmod"), "{shown}");
    assert!(doctor.contains("exit 2"), "{shown}");
    assert!(doctor.len() <= 600, "{} chars: {doctor}", doctor.len());
    let json = section(&shown, "json");
    assert!(json.contains(r#""next":null"#), "{shown}");
    let after = section(&shown, "after");
    assert!(after.contains("HEALTHY"), "{shown}");
    assert!(after.contains("exit 0"), "{shown}");
}

#[test]
fn a_read_only_ledger_directory_is_not_a_chmod() {
    let case = Case::new();
    let script = format!(
        r#"{SETUP}
mkdir -p ld; cp p.toml ld/p.toml; chmod 600 ld/p.toml; touch -d '1 hour ago' ld/p.toml
mount --bind ld ld || exit 77
mount -o remount,ro,bind ld || exit 77
echo "== spend"; $H spend --pass ld/p.toml calls $T
echo "== doctor"; $H doctor --pass ld/p.toml; echo "exit $?"
"#
    );
    let Some(shown) = in_namespace(&case, &script) else {
        return;
    };
    let spend = section(&shown, "spend");
    assert!(spend.contains("io:"), "{shown}");
    assert!(
        spend.contains("remount the file system read-write"),
        "{shown}"
    );
    assert!(
        !spend.contains("check the path and that this user"),
        "{shown}"
    );
    let doctor = section(&shown, "doctor");
    assert!(doctor.starts_with("BLOCKED: io"), "{shown}");
    assert!(doctor.contains("mounted read-only"), "{shown}");
    assert!(doctor.contains("move the pass"), "{shown}");
    assert!(!doctor.contains("chmod u+w"), "{shown}");
    assert!(doctor.len() <= 600, "{} chars: {doctor}", doctor.len());
}

#[test]
fn no_free_inodes_is_not_a_full_disk() {
    let case = Case::new();
    let script = format!(
        r#"{SETUP}
mount -t tmpfs -o size=4m,nr_inodes=16 tmpfs st || exit 77
$H spend --pass p.toml calls $T >/dev/null || exit 1
i=0; while touch st/f$i 2>/dev/null; do i=$((i+1)); done
echo "== spend"; $H spend --pass p.toml calls $T
echo "== json spend"; $H --json spend --pass p.toml calls $T
echo "== doctor"; $H doctor --pass p.toml; echo "exit $?"
echo "== verbose"; $H --verbose doctor --pass p.toml
echo "== left"; ls -A st/hallpass
rm -f st/f*
echo "== after"; $H doctor --pass p.toml; echo "exit $?"
"#
    );
    let Some(shown) = in_namespace(&case, &script) else {
        return;
    };
    let spend = section(&shown, "spend");
    assert!(spend.contains("witness-unavailable"), "{shown}");
    assert!(spend.contains("no free inodes"), "{shown}");
    assert!(spend.contains("hallpass doctor --pass p.toml"), "{shown}");
    assert!(!spend.contains("the disk is full"), "{shown}");
    assert!(spend.len() <= 600, "{} chars: {spend}", spend.len());
    let json = section(&shown, "json spend");
    assert!(json.contains("no free inodes"), "{shown}");
    let doctor = section(&shown, "doctor");
    assert!(
        doctor.starts_with("BLOCKED: witness-unavailable"),
        "{shown}"
    );
    assert!(doctor.contains("no free inodes"), "{shown}");
    assert!(!doctor.contains("HEALTHY"), "{shown}");
    assert!(doctor.contains("exit 2"), "{shown}");
    assert!(doctor.len() <= 600, "{} chars: {doctor}", doctor.len());
    let verbose = section(&shown, "verbose");
    assert!(
        verbose.contains("the state directory st/hallpass"),
        "{shown}"
    );
    // The probe leaves nothing behind.
    let left = section(&shown, "left");
    assert!(!left.contains("probe"), "{shown}");
    let after = section(&shown, "after");
    assert!(after.contains("HEALTHY"), "{shown}");
    assert!(after.contains("exit 0"), "{shown}");
}

#[test]
fn no_free_inodes_beside_a_ledger_needs_action() {
    let case = Case::new();
    let script = format!(
        r#"{SETUP}
mkdir -p lf
mount -t tmpfs -o size=4m,nr_inodes=16 tmpfs lf || exit 77
cp p.toml lf/p.toml; chmod 600 lf/p.toml; touch -d '1 hour ago' lf/p.toml
$H spend --pass lf/p.toml calls $T >/dev/null || exit 1
i=0; while touch lf/f$i 2>/dev/null; do i=$((i+1)); done
echo "== doctor"; $H doctor --pass lf/p.toml; echo "exit $?"
echo "== spend"; $H spend --pass lf/p.toml calls $T; echo "exit $?"
"#
    );
    let Some(shown) = in_namespace(&case, &script) else {
        return;
    };
    let doctor = section(&shown, "doctor");
    assert!(doctor.contains("NEEDS ACTION: no-free-inodes"), "{shown}");
    assert!(doctor.len() <= 600, "{} chars: {doctor}", doctor.len());
    // An append needs no new inode, so the spend still works.
    let spend = section(&shown, "spend");
    assert!(spend.contains("exit 0"), "{shown}");
}

#[test]
fn the_doctor_probe_leaves_no_file() {
    let case = Case::new();
    let before: Vec<_> = fs::read_dir(case.dir.path())
        .expect("list")
        .map(|e| e.expect("entry").file_name())
        .collect();
    let out = case.run(&["doctor", "--pass", "p.toml"]);
    assert_eq!(out.status.code(), Some(0), "{}", both(&out));
    let after: Vec<_> = fs::read_dir(case.dir.path())
        .expect("list")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(before.len(), after.len(), "{after:?}");
    // No state directory is created either; its parent is probed instead.
    assert!(!case.path("home/state").exists());
    assert_eq!(
        fs::read_dir(case.path("home")).expect("home").count(),
        0,
        "the probe left a file in home"
    );
}
