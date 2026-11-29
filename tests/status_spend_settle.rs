//! bn-2cj4: `status` leads with a revoked-earlier refusal; the single counter
//! fields of a spend reply mirror `charges[0]`; an old pass file is read
//! without the settle wait while a fresh one still waits.

#![cfg(feature = "cli")]

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::Command,
    time::{Duration, Instant, SystemTime},
};

use serde_json::Value;

const NOW: &str = "2026-11-20T09:00:00Z";
const TARGET: &str = "192.0.2.10:443/tcp";
const PASS: &str = r#"format = 1
id = "ss-1"
name = "Status pass"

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
requests = 9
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
        f.put(PASS, Some(Duration::from_secs(60)));
        f
    }

    /// Replace the pass by a rename; `age` backdates it, `None` leaves it fresh.
    fn put(&self, text: &str, age: Option<Duration>) {
        let temp = self.dir.path().join("incoming");
        fs::write(&temp, text).expect("write");
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o600)).expect("mode");
        if let Some(age) = age {
            fs::File::options()
                .write(true)
                .open(&temp)
                .expect("open")
                .set_modified(SystemTime::now() - age)
                .expect("backdate");
        }
        fs::rename(&temp, &self.pass).expect("rename");
    }

    fn run_raw(&self, command: &str, args: &[&str]) -> (i32, String, Value) {
        let out = Command::new(env!("CARGO_BIN_EXE_hallpass"))
            .args(["--format", "json", command, "--pass"])
            .arg(&self.pass)
            .args(args)
            .env("HALLPASS_UNSAFE_TEST_CLOCK", NOW)
            .env("XDG_STATE_HOME", self.dir.path().join("state"))
            .output()
            .expect("hallpass");
        let json = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        (
            out.status.code().expect("exit code"),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            json,
        )
    }

    fn run(&self, command: &str, args: &[&str]) -> (i32, Value) {
        let (code, _, json) = self.run_raw(command, args);
        (code, json)
    }

    fn text(&self, command: &str) -> (i32, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_hallpass"))
            .args([command, "--pass"])
            .arg(&self.pass)
            .env("HALLPASS_UNSAFE_TEST_CLOCK", NOW)
            .env("XDG_STATE_HOME", self.dir.path().join("state"))
            .output()
            .expect("hallpass");
        (
            out.status.code().expect("exit code"),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }
}

#[test]
fn status_on_a_revoked_earlier_pass_leads_with_the_refusal() {
    let f = Fixture::new();
    assert_eq!(f.run("spend", &["calls", "--to", TARGET]).0, 0);
    assert_eq!(f.run("status", &[]).0, 0);
    let revoked = PASS.replace("revoked = false", "revoked = true");
    f.put(&revoked, Some(Duration::from_secs(60)));
    let (revoked_exit, revoked_text) = f.text("status");
    f.put(PASS, Some(Duration::from_secs(60)));

    let (exit, text) = f.text("status");
    let window = text
        .lines()
        .find(|l| l.starts_with("Window:"))
        .expect("window line");
    assert!(
        window.starts_with("Window: REFUSED: revoked-earlier"),
        "{window}"
    );
    assert!(!text.contains("Window: VALID"), "{text}");
    assert!(text.contains("permits NOTHING now"), "{text}");
    // The same exit as a pass that is revoked itself.
    assert_eq!(exit, revoked_exit, "{text}\n{revoked_text}");
    assert_eq!(exit, 2);

    let (exit, v) = f.run("status", &[]);
    assert_eq!(exit, 2);
    assert_eq!(v["result"], "refused");
    assert_eq!(v["refusal"]["code"], "revoked-earlier");
}

#[test]
fn every_charge_and_target_is_in_the_lists_only() {
    let f = Fixture::new();
    let (exit, v) = f.run(
        "spend",
        &[
            "--to",
            TARGET,
            "--charge",
            "calls=2",
            "--charge",
            "requests=3",
        ],
    );
    assert_eq!(exit, 0, "{v}");
    assert_eq!(v["charges"].as_array().expect("charges").len(), 2);
    let first = &v["charges"][0];
    assert_eq!(first["counter"], "calls");
    assert_eq!(first["n"], 2);
    assert_eq!(first["spent"], 2);
    assert_eq!(first["total"], 5);
    assert_eq!(first["remaining"], 3);
    assert_eq!(v["targets"][0]["target"], TARGET);
    // No single-charge or single-target copy beside the lists.
    for key in [
        "counter",
        "n",
        "total",
        "spent",
        "remaining",
        "projected_spent",
        "target",
        "name",
        "label",
    ] {
        assert!(v.get(key).is_none(), "{key}: {v}");
    }
}

#[test]
fn an_old_pass_skips_the_settle_wait_and_a_fresh_one_waits() {
    let f = Fixture::new();
    let started = Instant::now();
    assert_eq!(f.run("status", &[]).0, 0);
    let old = started.elapsed();
    assert!(old < Duration::from_millis(200), "old file took {old:?}");

    f.put(PASS, None);
    let started = Instant::now();
    assert_eq!(f.run("status", &[]).0, 0);
    let fresh = started.elapsed();
    assert!(
        fresh >= Duration::from_millis(200),
        "fresh file took {fresh:?}"
    );
}
