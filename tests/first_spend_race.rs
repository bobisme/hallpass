//! Concurrent first spends on a pass with no ledger yet (bn-32kx).
//!
//! A spend, and a read such as `status`, first looks for the ledger and
//! then reads the witness. When another first spend creates the ledger and
//! writes its witness between the two, the witness records lines and the
//! ledger looked absent. That is not a missing ledger: it must not be
//! answered `ledger-missing` (whose advice leads to an adoption), and the
//! spends must still stop at the ceiling.
//!
//! The window is short. It shows on a filesystem where creating and syncing
//! the ledger is fast, so the cases run in `/dev/shm` when it is there.

use hallpass::time::{OffsetDateTime, macros::datetime};
use hallpass::{Charge, Hallpass, SpendRequest, StateDir};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};

const NOW: OffsetDateTime = datetime!(2026-11-20 09:00 UTC);
const CEILING: usize = 6;
const SPENDERS: usize = 16;
const READERS: usize = 4;
const ROUNDS: usize = 40;

const PASS: &str = r#"format = 1
id = "race-2026-11"
name = "First spend race"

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
ports = 5060

[ceilings]
calls = 6
"#;

fn case_dir() -> tempfile::TempDir {
    let shm = Path::new("/dev/shm");
    let in_shm = shm
        .is_dir()
        .then(|| {
            tempfile::Builder::new()
                .prefix("hallpass-race")
                .tempdir_in(shm)
                .ok()
        })
        .flatten();
    in_shm.unwrap_or_else(|| tempfile::tempdir().expect("tempdir"))
}

fn pass(dir: &Path) -> PathBuf {
    let path = dir.join("p.toml");
    fs::write(&path, PASS).expect("write pass");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    let earlier = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    fs::File::options()
        .write(true)
        .open(&path)
        .and_then(|file| file.set_modified(earlier))
        .expect("date the pass back");
    path
}

/// One round: every thread starts at once on a pass with no ledger.
fn round() -> Result<(), String> {
    let dir = case_dir();
    let handle = Hallpass::open(pass(dir.path()))
        .state_dir(StateDir::new(dir.path().join("state")))
        .at(NOW);
    let start = Arc::new(Barrier::new(SPENDERS + READERS));
    let spenders: Vec<_> = (0..SPENDERS)
        .map(|_| {
            let (handle, start) = (handle.clone(), Arc::clone(&start));
            std::thread::spawn(move || {
                start.wait();
                handle
                    .spend(&SpendRequest::new(Charge::new("calls", 1)))
                    .map(|outcome| outcome.refusal.is_none() && outcome.is_recorded())
                    .map_err(|e| format!("spend: {e:?}"))
            })
        })
        .collect();
    let readers: Vec<_> = (0..READERS)
        .map(|_| {
            let (handle, start) = (handle.clone(), Arc::clone(&start));
            std::thread::spawn(move || {
                start.wait();
                for _ in 0..8 {
                    handle.status().map_err(|e| format!("status: {e:?}"))?;
                }
                Ok::<(), String>(())
            })
        })
        .collect();
    let mut recorded = 0;
    let mut errors = Vec::new();
    for spender in spenders {
        match spender.join().expect("join") {
            Ok(true) => recorded += 1,
            Ok(false) => {}
            Err(e) => errors.push(e),
        }
    }
    for reader in readers {
        if let Err(e) = reader.join().expect("join") {
            errors.push(e);
        }
    }
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }
    // Never more than the ceiling; and with no error, every spend was
    // decided, so exactly the ceiling.
    assert_eq!(
        recorded, CEILING,
        "recorded {recorded} of a ceiling of {CEILING}"
    );
    let status = handle.status().map_err(|e| format!("status: {e:?}"))?;
    assert_eq!(status.ledger.tally.spent("calls"), 6);
    Ok(())
}

#[test]
fn concurrent_first_spends_are_never_a_missing_ledger() {
    for n in 1..=ROUNDS {
        if let Err(e) = round() {
            panic!("round {n} of {ROUNDS}:\n{e}");
        }
    }
}
