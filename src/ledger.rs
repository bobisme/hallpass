//! The ledger: spends recorded across processes, so a ceiling holds for the
//! whole engagement and not only for one command.
//!
//! The ledger is `<pass file>.ledger`, beside the pass, mode 0600. It is
//! JSON Lines: a header line naming the pass id, then one line per scalar
//! event or atomic batch. Every event carries its first sequence number and
//! the SHA-256 of the line before it; a batch assigns a distinct logical
//! sequence to each unit in its one line. A damaged, reordered or cut line is
//! detected. A ledger that
//! cannot be read exactly fails closed: nothing more can be spent.
//!
//! [`spend`] takes an exclusive lock on the ledger, re-reads the pass from
//! disk (so a revocation or an edited window takes effect at once), counts
//! the recorded spends, and appends the new one only if it fits.
//!
//! Recorded spends count against the counter of the same name whatever the
//! digest of the pass was when they were made: an edit that raises a total
//! takes effect, and no edit resets the count.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::address::Target;
use crate::decision::{Refusal, RefusalCode, in_utc, stamp, stamp_with_fraction};
use crate::error::{ElsewhereLedger, Error, MissingLedger};
use crate::files::{
    Digest, LoadedPass, LockBudget, load, lock_shared, open_no_follow, with_requested_wait,
};
use crate::name::HostName;
use crate::pass::{MAX_CEILING, is_counter_name};
use crate::request::{TargetRefusal, decide_targets};
use crate::witness::{
    Fork, StateDir, Witnessed, ledger_identity, same_totals, totals_text, valid_totals,
};
use crate::{MAX_TARGETS, NamedTarget};

mod adopt;
mod append;
pub mod capacity;
mod checkpoint;
mod clock;
mod debit;
pub mod evidence;
mod evidence_adoptions;
mod evidence_charges;
mod evidence_manifest;
mod export;
mod reference;
mod repair;
mod scan;
pub mod scenario;
mod spend;
#[cfg(test)]
mod tests;
mod text;
mod unwitnessed;
mod verify;
mod written;
pub use adopt::*;
pub use checkpoint::{
    CheckpointCover, CheckpointGap, Contradiction, compare_checkpoint, read_checkpoint,
};
pub use clock::with_test_clock;
pub use debit::*;
use debit::{DEBIT_BATCH_EVENT, DebitBatchLine, DebitLine, parse_debit, parse_debit_batch};
pub use export::*;
use reference::{ReconcileLine, parse_reconcile};
pub use reference::{
    ReferenceEvidence, ReferenceReconciliation, read_reference_list, reconcile_references,
};
pub use scan::*;
pub use spend::*;
pub use text::*;
pub use verify::*;
mod blank;
pub use blank::{drop_blank_tail, preview_drop_blank_tail};
mod newline;
pub use newline::{preview_restore_final_newline, restore_final_newline};
pub use repair::{TornTail, drop_torn_tail, preview_drop_torn_tail};
pub use repair::{drop_counted_torn_tail, last_resort_for, preview_drop_counted_torn_tail};

/// The ledger format version.
const LEDGER_VERSION: u32 = 1;
/// The longest note a spend may carry, in characters.
pub const MAX_NOTE: usize = 500;
/// The read buffer for a scan of the whole ledger (fewer, larger reads).
const SCAN_BUFFER: usize = 1 << 16;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    hallpass_ledger: u32,
    pass_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    seq: u64,
    time: String,
    counter: String,
    n: u64,
    digest: String,
    note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    test_clock: Option<bool>,
    prev: String,
}

/// What the ledger has recorded so far.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Tally {
    /// Total recorded per counter name (every digest of the pass counts).
    pub spent: BTreeMap<String, u64>,
    /// The number of spend entries.
    pub entries: u64,
}

impl Tally {
    /// The amount recorded for `counter`.
    #[must_use]
    pub fn spent(&self, counter: &str) -> u64 {
        self.spent.get(counter).copied().unwrap_or(0)
    }
}

/// A spend to record, and optionally the one thing it pays for.
///
/// With [`SpendPolicy::target`] set, one call answers "may I send this
/// much to this address, port and protocol now, and count it": the
/// destination is checked under the same lock, against the same reading of
/// the pass, as the window and the ceiling, and a refusal records nothing.
///
/// Build it with [`SpendPolicy::new`] and set the fields you need; more
/// fields may be added.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct SpendPolicy<'a> {
    /// The counter name (one of the pass's ceilings).
    pub counter: &'a str,
    /// The amount, at least 1.
    pub amount: u64,
    /// An optional free-text note recorded with the entry.
    pub note: Option<&'a str>,
    /// Refuse unless the pass on disk still has this digest.
    pub expect_digest: Option<Digest>,
    /// Refuse unless the window stays open at least this long: the longest
    /// the work this spend pays for may take. Zero means "right now"; a
    /// negative duration is a usage error.
    pub needed: Duration,
    /// Maximum total wait for the locks: both writer locks on a real spend,
    /// the shared ledger lock on a preview. Zero asks once per lock; None
    /// waits indefinitely, or as an enclosing [`crate::with_lock_wait`]
    /// allows. This excludes post-lock I/O.
    pub lock_timeout: Option<std::time::Duration>,
    /// Called once, from the waiting thread, when a lock has been busy for
    /// about two seconds. The library prints nothing itself. None uses the
    /// function of an enclosing [`crate::with_lock_wait`], if any.
    pub on_lock_wait: Option<crate::files::LockNotify>,
    /// What is about to be touched. When set, the spend is also refused,
    /// and nothing is recorded, unless the pass permits this target now
    /// (as [`crate::Pass::permits_named`] decides, with `name` and
    /// `needed`). A pass can require at least one target on every debit.
    pub target: Option<Target>,
    /// The host name the request will carry (see
    /// [`crate::Pass::permits_named`]). Only with `target`; a name without
    /// a target is a usage error.
    pub name: Option<&'a HostName>,
    /// Further targets of this unit, checked in the supplied order.
    pub additional_targets: &'a [NamedTarget],
}

impl<'a> SpendPolicy<'a> {
    /// A spend of `amount` from `counter`: no note, no expected digest, no
    /// duration ("right now"), no target.
    #[must_use]
    pub const fn new(counter: &'a str, amount: u64) -> Self {
        Self {
            counter,
            amount,
            note: None,
            expect_digest: None,
            needed: Duration::ZERO,
            lock_timeout: None,
            on_lock_wait: None,
            target: None,
            name: None,
            additional_targets: &[],
        }
    }

    fn targets(&self) -> impl Iterator<Item = (Target, Option<&HostName>)> {
        self.target
            .into_iter()
            .map(|target| (target, self.name))
            .chain(
                self.additional_targets
                    .iter()
                    .map(|entry| (entry.target, entry.name.as_ref())),
            )
    }
}

/// The result of a spend that was decided (recorded or refused).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScalarOutcome {
    /// Instant used for the decision under the lock.
    pub now: OffsetDateTime,
    /// All matched labels in order when allowed.
    pub labels: Vec<String>,
    /// Zero-based index of a target-specific refusal: `targets[i]` is the refused one.
    pub refused_target: Option<usize>,
    /// `None` when recorded; the refusal otherwise. Nothing is recorded on a
    /// refusal.
    pub refusal: Option<Refusal>,
    /// The counter.
    pub counter: String,
    /// The amount asked for.
    pub amount: u64,
    /// The counter's total in the pass, if the pass defines it.
    pub total: Option<u64>,
    /// The amount recorded for the counter, including this spend if it was
    /// recorded.
    pub spent: u64,
    /// The sequence number of the new entry, when recorded.
    pub seq: Option<u64>,
    /// The digest of the pass the decision was made against.
    pub digest: Digest,
    /// The pass id.
    pub pass_id: String,
    /// The label of the destination that permits [`SpendPolicy::target`],
    /// when a target was given and the spend was recorded.
    pub label: Option<String>,
    /// Things the operator should know about the ledger and its witness, in
    /// words (for example that a witness was recorded for a ledger that had
    /// none).
    pub warnings: Vec<String>,
}

impl ScalarOutcome {
    /// What remains of the total after this decision.
    #[must_use]
    pub fn remaining(&self) -> Option<u64> {
        self.total.map(|t| t.saturating_sub(self.spent))
    }
}

/// The ledger path for a pass: the pass file name with `.ledger` added.
#[must_use]
pub fn ledger_path(pass_path: &Path) -> PathBuf {
    let mut name = pass_path.file_name().unwrap_or_default().to_os_string();
    name.push(".ledger");
    pass_path.with_file_name(name)
}
