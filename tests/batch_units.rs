//! `Hallpass::spend_batch` units are any spend a single call accepts: several
//! charges, several targets, required counters per unit; all or none, with
//! running totals across the units (bn-3kji).

use hallpass::evidence;
use hallpass::time::{OffsetDateTime, macros::datetime};
use hallpass::{
    Charge, Hallpass, NamedTarget, RefusalCode, SpendBatchOutcome, SpendRequest, StateDir, Target,
    ledger_path, load,
};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const NOW: OffsetDateTime = datetime!(2026-11-20 09:00 UTC);
const WEB: &str = "192.0.2.10:443/tcp";

struct Env {
    _dir: tempfile::TempDir,
    pass: PathBuf,
    state: StateDir,
    arch: PathBuf,
}

/// The required-counters fixture (`requests` and `bytes` on every spend),
/// with these ceilings.
fn env(requests: u64, bytes: u64) -> Env {
    let dir = tempfile::tempdir().expect("temp dir");
    let pass = dir.path().join("p.toml");
    let text = include_str!("../docs/required-counters.toml")
        .replace("requests = 5", &format!("requests = {requests}"))
        .replace("bytes = 100", &format!("bytes = {bytes}"));
    fs::write(&pass, text).expect("write pass");
    fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("private pass");
    let earlier = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
    fs::File::options()
        .write(true)
        .open(&pass)
        .and_then(|file| file.set_modified(earlier))
        .expect("date the pass back");
    let arch = dir.path().join("arch");
    fs::create_dir(&arch).expect("archive directory");
    fs::set_permissions(&arch, fs::Permissions::from_mode(0o700)).expect("private archive");
    let state = StateDir::new(dir.path().join("state"));
    Env {
        _dir: dir,
        pass,
        state,
        arch,
    }
}

impl Env {
    fn handle(&self) -> Hallpass {
        Hallpass::open(&self.pass)
            .state_dir(self.state.clone())
            .at(NOW)
    }

    fn batch(&self, units: &[SpendRequest]) -> SpendBatchOutcome {
        self.handle().spend_batch(units).expect("batch decision")
    }

    fn ledger_bytes(&self) -> Vec<u8> {
        fs::read(ledger_path(&self.pass)).unwrap_or_default()
    }
}

/// The approved destination, with the name its label requires.
fn web() -> NamedTarget {
    named(WEB, "app.example.org")
}

fn named(text: &str, name: &str) -> NamedTarget {
    let target: Target = text.parse().expect("target");
    NamedTarget::new(target).named(name.parse().expect("name"))
}

/// A unit that charges `requests` and `bytes`, with a new reference.
fn unit(reference: &str, requests: u64, bytes: u64) -> SpendRequest {
    SpendRequest::new(Charge::new("requests", requests))
        .charge(Charge::new("bytes", bytes))
        .caller_ref(reference)
        .require_new_ref()
}

fn spent(outcome: &SpendBatchOutcome, counter: &str) -> u64 {
    outcome
        .charges
        .iter()
        .find(|c| c.counter == counter)
        .expect("counter in outcome")
        .spent
}

#[test]
fn units_with_two_counters_commit_with_their_own_seq_and_receipt() {
    let env = env(5, 100);
    let outcome = env.batch(&[unit("job/1", 1, 10), unit("job/2", 2, 30)]);
    assert!(outcome.refusal.is_none(), "{:?}", outcome.refusal);
    assert_eq!(spent(&outcome, "requests"), 3);
    assert_eq!(spent(&outcome, "bytes"), 40);
    assert_eq!(outcome.charges[0].amount, 3, "the batch's whole charge");
    assert_eq!(
        outcome.units.iter().map(|u| u.seq).collect::<Vec<_>>(),
        [1, 2]
    );
    assert_eq!(outcome.units[1].charges.len(), 2);
    assert_eq!(outcome.units[1].charges[0].amount, 2);
    assert_eq!(outcome.units[1].charges[1].counter, "bytes");
    assert_eq!(
        outcome.units[1].receipt.caller_ref.as_deref(),
        Some("job/2")
    );
    let lines = String::from_utf8(env.ledger_bytes()).expect("utf-8");
    assert_eq!(lines.lines().count(), 2, "header and one batch line");

    let loaded = load(&env.pass).expect("pass");
    let view = env.handle().ledger().expect("ledger");
    assert_eq!(view.tally.entries, 2);
    assert_eq!(view.tally.spent("requests"), 3);
    assert_eq!(view.tally.spent("bytes"), 40);
    for (reference, seq, amounts) in [("job/1", 1, [1, 10]), ("job/2", 2, [2, 30])] {
        let found = evidence::lookup_receipt(&loaded, &env.state, reference).expect("lookup");
        assert_eq!(found.match_count, 1, "{reference}");
        assert_eq!(found.matches[0].seq, seq);
        let got: Vec<u64> = found.matches[0].charges.iter().map(|c| c.amount).collect();
        assert_eq!(got, amounts);
    }
}

#[test]
fn a_ceiling_reached_by_the_third_units_second_charge_records_nothing() {
    // requests: 1 + 1 + 1 = 3 fits 5; bytes: 40 + 40 + 40 = 120 passes 100.
    let env = env(5, 100);
    assert!(env.batch(&[unit("first", 1, 1)]).refusal.is_none());
    let before = env.ledger_bytes();
    let outcome = env.batch(&[
        unit("job/1", 1, 40),
        unit("job/2", 1, 40),
        unit("job/3", 1, 40),
    ]);
    let refusal = outcome.refusal.clone().expect("refused");
    assert_eq!(refusal.code, RefusalCode::CeilingReached);
    assert_eq!(outcome.refused_unit, Some(3));
    assert!(refusal.message.contains("unit 3"), "{}", refusal.message);
    assert!(refusal.message.contains("`bytes`"), "{}", refusal.message);
    assert!(
        refusal.message.contains("commits 0 of 3 units"),
        "{}",
        refusal.message
    );
    assert_eq!(outcome.units.len(), 0);
    assert_eq!(spent(&outcome, "requests"), 1);
    assert_eq!(spent(&outcome, "bytes"), 1);
    assert_eq!(env.ledger_bytes(), before, "the ledger is unchanged");
    let view = env.handle().ledger().expect("ledger");
    assert_eq!(view.tally.entries, 1);
}

#[test]
fn a_missing_required_counter_in_one_unit_refuses_the_batch() {
    let env = env(5, 100);
    let bare = SpendRequest::new(Charge::new("requests", 1))
        .caller_ref("job/2")
        .require_new_ref();
    let outcome = env.batch(&[unit("job/1", 1, 10), bare]);
    assert!(outcome.refusal.is_some());
    assert_eq!(outcome.refused_unit, Some(2));
    assert_eq!(outcome.units.len(), 0);
    assert_eq!(env.handle().ledger().expect("ledger").tally.entries, 0);
}

#[test]
fn units_may_have_no_target_one_target_or_several() {
    let env = env(5, 100);
    let outcome = env.batch(&[
        unit("job/1", 1, 1),
        unit("job/2", 1, 1).to(web()).record_target(),
        unit("job/3", 1, 1).to(web()).to(web()).record_target(),
        unit("job/4", 1, 1).to(web()),
    ]);
    assert!(outcome.refusal.is_none(), "{:?}", outcome.refusal);
    let labels: Vec<usize> = outcome.units.iter().map(|u| u.labels.len()).collect();
    assert_eq!(labels, [0, 1, 2, 1]);
    let recorded: Vec<usize> = outcome
        .units
        .iter()
        .map(|u| u.receipt.targets.len())
        .collect();
    assert_eq!(recorded, [0, 1, 2, 0]);
    let loaded = load(&env.pass).expect("pass");
    let found = evidence::lookup_receipt(&loaded, &env.state, "job/3").expect("lookup");
    assert_eq!(found.matches[0].targets.len(), 2);
}

#[test]
fn a_target_outside_the_pass_names_its_unit_and_target() {
    let env = env(5, 100);
    let outcome = env.batch(&[
        unit("job/1", 1, 1),
        unit("job/2", 1, 1)
            .to(web())
            .to(named("198.51.100.9:443/tcp", "app.example.org")),
    ]);
    assert!(outcome.refusal.is_some());
    assert_eq!(outcome.refused_unit, Some(2));
    assert_eq!(outcome.refused_target, Some(2));
    assert_eq!(env.handle().ledger().expect("ledger").tally.entries, 0);
}

#[test]
fn a_dry_run_unit_and_an_unreferenced_unit_are_refused_before_anything() {
    let env = env(5, 100);
    assert!(
        env.handle()
            .spend_batch(&[unit("job/1", 1, 1).dry_run()])
            .is_err()
    );
    let loose = SpendRequest::new(Charge::new("requests", 1)).charge(Charge::new("bytes", 1));
    assert!(env.handle().spend_batch(&[loose]).is_err());
    assert!(
        env.handle()
            .spend_batch(&[unit("job/1", 1, 1), unit("job/1", 1, 1)])
            .is_err()
    );
    assert!(env.ledger_bytes().is_empty(), "no ledger was created");
}

#[test]
fn audit_charges_replays_a_multi_charge_batch() {
    let env = env(5, 100);
    let outcome = env.batch(&[unit("job/1", 2, 10), unit("job/2", 1, 30)]);
    assert!(outcome.refusal.is_none());
    // A later single spend continues the sequence after the batch.
    let later = env
        .handle()
        .spend(&unit("job/3", 1, 5))
        .expect("later spend");
    assert_eq!(later.seq, Some(3));
    let bytes = fs::read(&env.pass).expect("pass bytes");
    evidence::archive_pass_bytes(&bytes, &env.arch).expect("archive the revision");
    let loaded = load(&env.pass).expect("pass");
    let audit = evidence::audit_charges(&loaded, &env.state, Path::new(&env.arch)).expect("audit");
    assert_eq!(audit.checked_debits, 3);
    assert_eq!(audit.mismatches.count, 0, "{:?}", audit.mismatches.details);
    let receipts =
        evidence::audit_receipts(&loaded, &env.state, Path::new(&env.arch)).expect("receipt audit");
    assert_eq!(receipts.pass_id, "metered-example");
    let view = env.handle().ledger().expect("ledger");
    assert_eq!(view.tally.spent("requests"), 4);
    assert_eq!(view.tally.spent("bytes"), 45);
}

#[test]
fn a_reference_in_an_earlier_batch_is_refused_in_a_later_one() {
    let env = env(5, 100);
    assert!(env.batch(&[unit("job/1", 1, 1)]).refusal.is_none());
    let again = env.batch(&[unit("job/2", 1, 1), unit("job/1", 1, 1)]);
    assert!(again.refusal.is_some());
    assert_eq!(again.refused_unit, Some(2));
    assert!(again.reference_evidence.is_some());
}
