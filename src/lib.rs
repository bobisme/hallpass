//! hallpass: the written permission slip for an authorized test.
//!
//! A *pass* records who approved a test, which literal network destinations
//! may be touched, from when until when, and how much. This library reads a
//! pass, decides whether something is permitted at a given instant, and
//! keeps a ledger beside the pass so that ceilings hold across processes.
//!
//! hallpass is advisory: a tool must ask it and obey the answer. It does not
//! stop a tool that does not ask.
//!
//! [`Hallpass::open`] gives a handle on one pass file. Its calls are the
//! whole library API for deciding and counting, and the `hallpass` command
//! line makes the same calls:
//!
//! - [`Hallpass::permits`]: may these targets be touched now? Counts nothing.
//! - [`Hallpass::capacity`]: how many units like this one still fit?
//! - [`Hallpass::spend`]: decide one unit ([`SpendRequest`]) and record it,
//!   all under one lock; [`Hallpass::spend_batch`] does several all or none.
//! - [`Hallpass::receipt`]: was the unit with this caller reference
//!   recorded? Ask it after an error from a spend, before a retry.
//! - [`Hallpass::status`] and [`Hallpass::ledger`]: what the pass allows and
//!   what the ledger has recorded.
//!
//! Each call reads the pass again, verifies the ledger against its
//! *witness* (a record of the ledger's last line in the user's state
//! directory, [`StateDir`], so that a lost or rewound ledger is refused
//! instead of counting from zero), and only then samples the clock.
//!
//! The example needs only hallpass as a dependency: it uses `time` through
//! the re-export [`hallpass::time`](time). The `time::macros::datetime!`
//! macro is not usable that way, because it expands to paths in the `time`
//! crate itself: to use it, add `time` to your own dependencies.
//!
//! ```
//! use hallpass::{Charge, Hallpass, NamedTarget, SpendRequest, StateDir};
//! use hallpass::time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};
//! # use std::{fs, os::unix::fs::PermissionsExt};
//! # let dir = std::env::temp_dir().join(format!("hallpass-doc-{}", std::process::id()));
//! # let _ = fs::remove_dir_all(&dir);
//! # fs::create_dir(&dir)?;
//! # let pass_file = dir.join("engagement.pass.toml");
//! # fs::write(&pass_file, r#"format = 1
//! # id = "voice-2026-11"
//! # name = "Example voice edge"
//! #
//! # [approval]
//! # owner = "Pat Owner, Example Corp"
//! # reference = "email of 2026-11-18"
//! # operator = "Sam Tester"
//! # valid_from = 2026-11-20T08:00:00Z
//! # valid_until = 2026-11-20T18:00:00Z
//! # revoked = false
//! #
//! # [[destination]]
//! # label = "sip-edge"
//! # address = "192.0.2.10"
//! # protocol = "udp"
//! # ports = [5060]
//! #
//! # [ceilings]
//! # calls = 2
//! # "#)?;
//! # fs::set_permissions(&pass_file, fs::Permissions::from_mode(0o600))?;
//! # let state = StateDir::new(dir.join("state"));
//!
//! // A handle on the pass. A test keeps the witness in a temporary
//! // directory and fixes the clock; a real caller needs neither.
//! let nine = OffsetDateTime::parse("2026-11-20T09:00:00Z", &Rfc3339)?;
//! let pass = Hallpass::open(&pass_file).state_dir(state).at(nine);
//!
//! // Once, at the start: validate the pass, show it, keep its digest.
//! let digest = pass.load()?.digest;
//!
//! // Before each call: one decision that checks the digest, the window, the
//! // destination and the ceiling, and records the call only if all allow it.
//! let call = SpendRequest::new(Charge::new("calls", 1))
//!     .to(NamedTarget::new("192.0.2.10:5060/udp".parse()?))
//!     .digest(digest)
//!     .duration(Duration::minutes(2));
//! for _ in 0..2 {
//!     let outcome = pass.spend(&call)?;
//!     assert!(outcome.is_recorded(), "send the call");
//! }
//! let third = pass.spend(&call)?;
//! assert!(!third.is_allowed() && !third.is_recorded());
//! let refusal = third.refusal.expect("the ceiling is reached");
//! assert_eq!(refusal.code.as_str(), "ceiling-reached");
//! assert_eq!(third.charges[0].remaining, Some(0));
//! assert_eq!(pass.status()?.ledger.tally.spent("calls"), 2);
//! # fs::remove_dir_all(&dir)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! [`Pass::permits`] answers for a pass already in memory and reads
//! nothing: use it for further addresses of a unit that has been counted.
//! Recovery (adopting a ledger, repairing a cut-short line, reconciling
//! references) is an operator's decision and is done with the command line
//! (`hallpass ledger adopt`, `hallpass ledger repair`, `hallpass doctor`).

// Without the command line, its messages and recovery helpers are unused.
#![cfg_attr(not(feature = "cli"), allow(dead_code, unused_imports))]

mod address;
mod api;
mod archive;
#[cfg(feature = "cli")]
mod cli;
mod decision;
mod error;
mod files;
mod ledger;
mod literal;
mod name;
mod pass;
mod ports;
mod request;
pub mod review;
mod revocation;
mod template;
mod witness;
mod writable;

// The entry point and its requests and replies.
pub use api::{Charge, Hallpass, PermitRequest, SpendRequest, Status};
pub use ledger::capacity::{BudgetCapacity, CapacityOutcome, CounterCapacity};
pub use ledger::{BatchUnitOutcome, ChargeOutcome, SpendBatchOutcome, SpendOutcome};
pub use ledger::{DebitReceipt, RecordedTarget, ReferenceEvidence};
pub use request::{NamedTarget, PermitOutcome, TargetRefusal};

// The pass and its decisions.
pub use address::{Network, Protocol, Target};
pub use decision::{Decision, Refusal, RefusalCode, WindowState};
pub use files::{Digest, LoadedPass, load};
pub use name::HostName;
pub use pass::{Approval, Destination, Pass, Problem};
pub use ports::PortSet;
pub use revocation::EarlierRevocation;

// The ledger and its witness, as `Hallpass::status` and `Hallpass::ledger`
// read them, and the evidence an audit replays.
pub use ledger::evidence;
pub use ledger::{
    Adoption, Checkpoint, DebitCharge, LedgerDebit, LedgerEntry, LedgerView,
    ReferenceReconciliation, Tally, WitnessStatus, ledger_path, with_test_clock,
};
pub use witness::StateDir;

// Errors, lock waits and limits.
pub use error::{ElsewhereLedger, Error, MissingLedger};
pub use files::{LockWait, MAX_PASS_BYTES, with_lock_wait};
pub use ledger::{MAX_CALLER_REF, MAX_DEBIT_BATCH_UNITS, MAX_NOTE};
pub use pass::{FORMAT_VERSION, MAX_CEILING, MAX_COUNTERS, MAX_DESTINATIONS};
pub use request::MAX_TARGETS;
pub use time;

// Crate-private: the command line's messages, formatting and recovery
// steps, and the ledger internals behind the entry point.
pub(crate) use address::ipv6_transition;
pub(crate) use archive::{
    APPROVAL_NAMESPACE, ArchivedSignature, MAX_SIGNATURE_BYTES, Provenance, SignedApproval,
    archive_pass, archive_pass_bytes, archive_provenance, archive_signer_record, archived_digests,
    is_key_fingerprint, read_revision, retrieve_pass,
};
pub(crate) use decision::{
    span, span_left, span_until, stamp, stamp_with_fraction, whole_seconds_up,
};
pub(crate) use error::{
    BLANK_LINE, COPY_IN_USE, CRLF_LINE, CUT_SHORT, LastResort, MOVED_ON_PURPOSE, NUL_LINE,
    aside_path,
};
pub(crate) use files::{
    check_stream_write, future_mtime_warning, load_with_bytes, lock_holder_pid, open_input,
    open_trusted_signers, refuse_world_writable_directory, shared_directory_warning,
};
pub(crate) use ledger::{
    AdoptCase, AdoptPreview, CheckpointCover, CheckpointExport, CheckpointGap, CheckpointStatus,
    DebitRequest, RehearsalTotals, SpendPolicy, TornTail, UnitCharge, WitnessRelation,
    adopt_guarded_checkpoint, adopt_guarded_rehearsal, capacity, check_adoption_reason,
    compare_checkpoint, display_quoted, display_safe, drop_blank_tail, drop_counted_torn_tail,
    drop_torn_tail, export_checkpoint_observed, last_resort_for, preview_adopt_checkpoint,
    preview_adopt_rehearsal, preview_adopt_with, preview_drop_blank_tail,
    preview_drop_counted_torn_tail, preview_drop_torn_tail, preview_restore_final_newline,
    read_checkpoint, read_ledger, read_reference_list, read_summary, reconcile_references,
    restore_final_newline, rfc3339, scenario, verify_checkpoint,
};
pub(crate) use name::MAX_NAMES;
pub(crate) use pass::is_counter_name;
pub(crate) use template::{write_new_private, write_template};
pub(crate) use witness::{Witnessed, totals_text};
pub(crate) use writable::{
    MOVE_LEDGER, MOVE_STATE, WriteCause, no_free_inodes, probe_directory, write_step,
};

// The unit tests drive the ledger below the entry point.
#[cfg(test)]
pub(crate) use ledger::{
    DebitBatchRequest, ScalarOutcome, adopt, spend_charges_batch_in, spend_in,
};

/// Run the `hallpass` command line (the binary's `main`). Not part of the
/// library API.
#[cfg(feature = "cli")]
#[doc(hidden)]
pub fn run_cli() -> std::process::ExitCode {
    cli::main()
}

/// Compiles the Rust example of `docs/INTEGRATING.md` as a documentation
/// test, so the document cannot show code that no longer builds.
#[cfg(doctest)]
#[doc = include_str!("../docs/INTEGRATING.md")]
pub struct IntegratingDoc;
