//! A debit recorded through the library at a fixed instant, without the
//! test clock, so that the ledger holds real-clock lines.
//!
//! The command line marks every line it writes under
//! `HALLPASS_UNSAFE_TEST_CLOCK` as a test-clock line, and an audit of such a
//! ledger is never `complete` (bn-2mm). The audit tests that need a
//! `complete` audit at a pinned date record their debits here instead. The
//! line is the one `spend --charge requests=N --to TARGET --record-target`
//! writes, without the marker.

use std::path::Path;

use hallpass::time::{OffsetDateTime, format_description::well_known::Rfc3339};
use hallpass::{Charge, Hallpass, NamedTarget, SpendRequest, StateDir};

/// Debit `requests=n` from the pass at `pass` for `to`
/// (`ADDRESS:PORT/PROTOCOL`, optionally `@NAME`), recording the target, at
/// `at` (RFC 3339). `state` is the test's `XDG_STATE_HOME`. Returns the
/// ledger sequence of the debit.
pub fn spend(pass: &Path, state: &Path, to: &str, n: u64, at: &str) -> u64 {
    let target: NamedTarget = to.parse().expect("target");
    let request = SpendRequest::new(Charge::new("requests", n))
        .to(target)
        .record_target();
    let now = OffsetDateTime::parse(at, &Rfc3339).expect("RFC 3339 time");
    let outcome = Hallpass::open(pass)
        .state_dir(StateDir::new(state.join("hallpass")))
        .at(now)
        .spend(&request)
        .expect("spend");
    assert!(outcome.refusal.is_none(), "{:?}", outcome.refusal);
    outcome.seq.expect("a recorded debit has a sequence")
}
