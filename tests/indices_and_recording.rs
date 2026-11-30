//! Every index the Rust API returns is zero-based, so `units[i]` and
//! `targets[i]` work. A spend with targets records them without a flag.
//! The JSON reply says `pass_discovered` (bn-3dlj).

use hallpass::evidence;
use hallpass::time::{OffsetDateTime, macros::datetime};
use hallpass::{
    Charge, Hallpass, NamedTarget, PermitRequest, SpendBatchOutcome, SpendRequest, StateDir,
    Target, ledger_path, load,
};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

const NOW: OffsetDateTime = datetime!(2026-11-20 09:00 UTC);
const WEB: &str = "192.0.2.10:443/tcp";
const OTHER: &str = "198.51.100.9:443/tcp";

struct Env {
    _dir: tempfile::TempDir,
    pass: PathBuf,
    state: StateDir,
}

fn env() -> Env {
    let dir = tempfile::tempdir().expect("temp dir");
    let pass = dir.path().join("p.toml");
    fs::write(&pass, include_str!("../docs/required-counters.toml")).expect("write pass");
    fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("private pass");
    let earlier = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
    fs::File::options()
        .write(true)
        .open(&pass)
        .and_then(|file| file.set_modified(earlier))
        .expect("date the pass back");
    let state = StateDir::new(dir.path().join("state"));
    Env {
        _dir: dir,
        pass,
        state,
    }
}

impl Env {
    fn handle(&self) -> Hallpass {
        Hallpass::open(&self.pass)
            .state_dir(self.state.clone())
            .at(NOW)
    }
}

fn named(text: &str) -> NamedTarget {
    let target: Target = text.parse().expect("target");
    NamedTarget::new(target).named("app.example.org".parse().expect("name"))
}

fn unit(reference: &str) -> SpendRequest {
    SpendRequest::new(Charge::new("requests", 1))
        .charge(Charge::new("bytes", 1))
        .caller_ref(reference)
        .require_new_ref()
}

fn refusing_batch(env: &Env) -> (Vec<SpendRequest>, SpendBatchOutcome) {
    let units = vec![
        unit("job/1"),
        unit("job/2").to(named(WEB)).to(named(OTHER)),
        unit("job/3"),
    ];
    let outcome = env.handle().spend_batch(&units).expect("decision");
    (units, outcome)
}

#[test]
fn a_batch_refusal_indexes_the_slice_it_was_given() {
    let env = env();
    let (units, outcome) = refusing_batch(&env);
    assert!(outcome.refusal.is_some());
    let unit_index = outcome.refused_unit.expect("refused unit");
    assert_eq!(unit_index, 1);
    let target_index = outcome.refused_target.expect("refused target");
    assert_eq!(target_index, 1);
    let refused = &units[unit_index].targets[target_index];
    assert_eq!(refused.target.to_string(), OTHER);
}

#[test]
fn a_batch_ceiling_refusal_names_the_first_unit_as_zero() {
    let env = env();
    let units = [
        SpendRequest::new(Charge::new("requests", 9))
            .charge(Charge::new("bytes", 1))
            .caller_ref("job/1")
            .require_new_ref(),
        unit("job/2"),
    ];
    let outcome = env.handle().spend_batch(&units).expect("decision");
    assert_eq!(outcome.refused_unit, Some(0));
    assert_eq!(outcome.refused_target, None);
    // Text keeps ordinals from one.
    let message = outcome.refusal.expect("refusal").message;
    assert!(message.contains("unit 1 of the atomic batch"), "{message}");
}

#[test]
fn spend_permits_and_capacity_index_the_targets_they_were_given() {
    let env = env();
    let targets = vec![named(WEB), named(OTHER)];
    let mut request = SpendRequest::new(Charge::new("requests", 1)).charge(Charge::new("bytes", 1));
    request.targets.clone_from(&targets);

    let spend = env.handle().spend(&request).expect("decision");
    assert_eq!(spend.refused_target, Some(1));
    assert_eq!(
        targets[spend.refused_target.expect("index")]
            .target
            .to_string(),
        OTHER
    );

    let capacity = env.handle().capacity(&request).expect("decision");
    assert_eq!(capacity.refused_target, Some(1));

    let mut permit = PermitRequest::new(targets[0].clone());
    permit.targets.push(targets[1].clone());
    let permits = env.handle().permits(&permit).expect("decision");
    assert_eq!(permits.refused_target, Some(1));

    // The first target refused is index zero, not "none".
    let mut first = request;
    first.targets = vec![named(OTHER), named(WEB)];
    assert_eq!(
        env.handle().spend(&first).expect("decision").refused_target,
        Some(0)
    );
}

#[test]
fn a_spend_with_targets_records_them_without_a_flag() {
    let env = env();
    let request = unit("job/1").to(named(WEB));
    let outcome = env.handle().spend(&request).expect("decision");
    assert!(outcome.is_recorded(), "{:?}", outcome.refusal);
    let receipt = outcome.receipt.expect("receipt");
    assert_eq!(receipt.targets.len(), 1);
    assert_eq!(receipt.targets[0].target, WEB);
    assert_eq!(receipt.targets[0].name.as_deref(), Some("app.example.org"));
    let loaded = load(&env.pass).expect("pass");
    let found = evidence::lookup_receipt(&loaded, &env.state, "job/1").expect("lookup");
    assert_eq!(found.matches[0].receipt.targets.len(), 1);
}

#[test]
fn a_single_charge_spend_with_a_target_is_recorded_with_it() {
    let env = env();
    let one = SpendRequest::new(Charge::new("requests", 1))
        .charge(Charge::new("bytes", 1))
        .to(named(WEB));
    let outcome = env.handle().spend(&one).expect("decision");
    assert!(outcome.is_recorded());
    assert_eq!(outcome.receipt.expect("receipt").targets.len(), 1);
    let ledger = fs::read_to_string(ledger_path(&env.pass)).expect("ledger");
    assert!(ledger.contains(WEB), "{ledger}");
}

#[test]
fn a_spend_without_targets_keeps_none_and_a_plain_line() {
    let env = env();
    let outcome = env.handle().spend(&unit("job/1")).expect("decision");
    assert!(outcome.is_recorded());
    assert_eq!(outcome.receipt.expect("receipt").targets.len(), 0);
}

#[cfg(feature = "cli")]
mod cli {
    use super::{WEB, env};
    use serde_json::Value;
    use std::process::Command;

    fn run(env: &super::Env, args: &[&str]) -> (i32, Value, String) {
        let dir = env.pass.parent().expect("dir");
        let out = Command::new(env!("CARGO_BIN_EXE_hallpass"))
            .env_remove("HALLPASS_FORMAT")
            .env("HOME", dir)
            .env("XDG_STATE_HOME", dir.join("state"))
            .env("HALLPASS_UNSAFE_TEST_CLOCK", "2026-11-20T09:00:00Z")
            .current_dir(dir)
            .args(["--format", "json"])
            .args(args)
            .output()
            .expect("run hallpass");
        let value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        (
            out.status.code().expect("exit"),
            value,
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    #[test]
    fn the_flag_is_gone_and_the_receipt_holds_the_target() {
        let env = env();
        let file = env.pass.to_str().expect("utf8");
        let (code, error, stderr) = run(
            &env,
            &[
                "spend",
                "--pass",
                file,
                "--charge",
                "requests=1",
                "--charge",
                "bytes=1",
                "--to",
                WEB,
                "--record-target",
            ],
        );
        assert_eq!(code, 1, "{stderr}");
        assert!(
            error.to_string().contains("--record-target"),
            "{error} {stderr}"
        );

        let (code, reply, stderr) = run(
            &env,
            &[
                "spend",
                "--pass",
                file,
                "--charge",
                "requests=1",
                "--charge",
                "bytes=1",
                "--to",
                &format!("{WEB}@app.example.org"),
            ],
        );
        assert_eq!(code, 0, "{stderr} {reply}");
        assert_eq!(
            reply["receipt"]["targets"].as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(reply["pass_discovered"], false);
        assert!(reply.get("pass_found").is_none());
    }

    #[test]
    fn a_refused_target_is_zero_based_in_json() {
        let env = env();
        let file = env.pass.to_str().expect("utf8");
        let (code, reply, _) = run(
            &env,
            &[
                "spend",
                "--pass",
                file,
                "--charge",
                "requests=1",
                "--charge",
                "bytes=1",
                "--to",
                &format!("{WEB}@app.example.org"),
                "--to",
                "198.51.100.9:443/tcp",
            ],
        );
        assert_eq!(code, 2, "{reply}");
        assert_eq!(reply["refused_target"], 1, "{reply}");
        assert_eq!(reply["targets"][1]["target"], "198.51.100.9:443/tcp");
    }
}
