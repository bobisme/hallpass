//! The entry point: [`Hallpass`], a handle on one pass file, and the
//! requests it answers.
//!
//! Every call reads the pass and its ledger again, verifies the ledger
//! against its witness, samples the clock only after that, and decides
//! against that one reading. The `hallpass` command line makes the same
//! calls, so the two cannot drift apart.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use time::{Duration, OffsetDateTime};

use crate::capacity::CapacityOutcome;
use crate::files::{LockWait, with_requested_wait};
use crate::ledger::{
    ChargeOutcome, DebitBatchRequest, DebitRequest, ScalarOutcome, SpendBatchOutcome, SpendOutcome,
    SpendPolicy, UnitCharge,
};
use crate::request::{NamedTarget, PermitOutcome};
use crate::{Digest, Error, LedgerView, LoadedPass, Refusal, StateDir, WindowState};

/// A clock: called once per decision, after the locks are held and the
/// ledger is verified.
type ClockFn = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// A handle on one pass file: where its witness is kept, which clock
/// decides, and how long to wait for its locks.
///
/// Opening reads nothing. Each call reads the pass again, so an edit or a
/// revocation takes effect on the next call.
///
/// ```no_run
/// use hallpass::{Charge, Hallpass, SpendRequest};
///
/// let pass = Hallpass::open("engagement.pass.toml");
/// let target: hallpass::Target = "192.0.2.10:5060/udp".parse()?;
/// let request = SpendRequest::new(Charge::new("calls", 1)).to(target);
/// let outcome = pass.spend(&request)?;
/// match &outcome.refusal {
///     None if outcome.is_recorded() => println!("counted as ledger entry {:?}: send", outcome.seq),
///     None => println!("allowed, but nothing was recorded: do not send"),
///     Some(refusal) => println!("do not send: {refusal}"),
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct Hallpass {
    pass: PathBuf,
    state: Option<StateDir>,
    clock: Option<ClockFn>,
    lock_timeout: Option<std::time::Duration>,
    on_lock_wait: Option<crate::files::LockNotify>,
}

impl fmt::Debug for Hallpass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hallpass")
            .field("pass", &self.pass)
            .field("state", &self.state)
            .field("clock", &self.clock.as_ref().map(|_| "caller's clock"))
            .field("lock_timeout", &self.lock_timeout)
            .finish_non_exhaustive()
    }
}

impl Hallpass {
    /// A handle on the pass at `pass`. The ledger is the file beside it
    /// ([`crate::ledger_path`]). By default the witness is kept in the state
    /// directory that the environment names ([`StateDir::from_env`]), the
    /// clock is the system clock, and lock waits have no limit.
    #[must_use]
    pub fn open(pass: impl Into<PathBuf>) -> Self {
        Self {
            pass: pass.into(),
            state: None,
            clock: None,
            lock_timeout: None,
            on_lock_wait: None,
        }
    }

    /// Keep the witness in `state` instead of the directory the
    /// environment names. Tests should always point this at a temporary
    /// directory.
    #[must_use]
    pub fn state_dir(mut self, state: StateDir) -> Self {
        self.state = Some(state);
        self
    }

    /// Decide with `clock` instead of the system clock. It is called once
    /// per decision, after the locks are held and the ledger is verified,
    /// so a line is never stamped before one another writer committed
    /// while this call waited.
    #[must_use]
    pub fn clock(mut self, clock: impl Fn() -> OffsetDateTime + Send + Sync + 'static) -> Self {
        self.clock = Some(Arc::new(clock));
        self
    }

    /// Decide at the fixed instant `now` (for tests and replays).
    #[must_use]
    pub fn at(self, now: OffsetDateTime) -> Self {
        self.clock(move || now)
    }

    /// Wait at most `limit` in all for the locks of each call. Zero asks
    /// once per lock. Without it a call waits as long as an enclosing
    /// [`crate::with_lock_wait`] allows, or indefinitely. Post-lock I/O is
    /// not counted.
    #[must_use]
    pub const fn lock_timeout(mut self, limit: std::time::Duration) -> Self {
        self.lock_timeout = Some(limit);
        self
    }

    /// Call `notify` once, from the waiting thread, when a lock has been
    /// busy for about two seconds. The library prints nothing itself. A
    /// closure may capture what it needs, as with [`Hallpass::clock`].
    #[must_use]
    pub fn on_lock_wait(mut self, notify: impl Fn(&LockWait) + Send + Sync + 'static) -> Self {
        self.on_lock_wait = Some(crate::files::LockNotify::new(notify));
        self
    }

    /// The pass file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.pass
    }

    fn state(&self) -> StateDir {
        self.state.clone().unwrap_or_else(StateDir::from_env)
    }

    fn now(&self) -> OffsetDateTime {
        self.clock
            .as_ref()
            .map_or_else(OffsetDateTime::now_utc, |clock| clock())
    }

    fn waiting<T>(&self, f: impl FnOnce() -> T) -> T {
        with_requested_wait(self.lock_timeout, self.on_lock_wait.clone(), f)
    }

    /// Read and validate the pass, and take its digest. Show it to the
    /// operator once at the start of a run and keep the digest for
    /// [`SpendRequest::digest`].
    ///
    /// # Errors
    ///
    /// An unreadable or invalid pass file.
    pub fn load(&self) -> Result<LoadedPass, Error> {
        crate::load(&self.pass)
    }

    /// May each of these targets be touched now? An uncounted decision:
    /// nothing is recorded. The ledger and witness are verified first, as
    /// for a spend, and every target is checked against one reading of the
    /// pass, in order.
    ///
    /// # Errors
    ///
    /// An invalid request (no target, more than [`crate::MAX_TARGETS`], a
    /// negative duration), an unreadable pass, or a ledger that does not
    /// verify.
    pub fn permits(&self, request: &PermitRequest) -> Result<PermitOutcome, Error> {
        self.waiting(|| {
            crate::request::permits_with_clock_in(
                &self.pass,
                &request.targets,
                request.digest,
                request.duration,
                &self.state(),
                || self.now(),
            )
        })
    }

    /// How many units like `request` fit the remaining budgets now? Each
    /// unit is all of the request's charges, under its targets, digest and
    /// duration. It reserves nothing; `caller_ref`, `require_new_ref`,
    /// `note` and `dry_run` do not apply.
    ///
    /// # Errors
    ///
    /// An invalid request, or an unavailable or inconsistent ledger.
    pub fn capacity(&self, request: &SpendRequest) -> Result<CapacityOutcome, Error> {
        let charges = request.unit_charges();
        let policy = request.policy(&charges, self);
        crate::capacity::capacity_with_clock_in(
            &self.pass,
            &charges,
            &policy,
            &self.state(),
            || self.now(),
        )
    }

    /// Decide `request` and, when every check allows it, record it.
    ///
    /// Under an exclusive lock on the witness and then on the ledger it
    /// reads the pass again, checks the ledger against the witness, then the
    /// expected digest, the window and revocation, every target, the caller
    /// reference, and every ceiling. It then appends one synced ledger line
    /// and updates the witness, or refuses and records nothing. Two
    /// processes spending at once never together exceed a ceiling. With
    /// [`SpendRequest::dry_run`] it decides from a read-only snapshot and
    /// records nothing.
    ///
    /// Only an outcome with no refusal and a sequence number (`seq`)
    /// allows the work ([`SpendOutcome::is_recorded`]). When the ledger had no witness, or the witness saw
    /// it at another path, the witness is recorded before deciding, even if
    /// the spend is then refused; [`SpendOutcome::warnings`] says so.
    ///
    /// # Errors
    ///
    /// Anything that prevents a sure decision: an unreadable or invalid
    /// pass, a damaged or foreign ledger, a ledger that is missing or
    /// changed according to the witness, an unusable state directory, an
    /// invalid request, or a failed write. Do not send after an error.
    /// [`Error::AppendUncertain`] means the append or its sync failed and
    /// the ledger may hold the debit: reconcile before retrying.
    /// [`Error::WitnessNotUpdated`] means the debit is synced and the
    /// witness update failed.
    pub fn spend(&self, request: &SpendRequest) -> Result<SpendOutcome, Error> {
        let charges = request.unit_charges();
        let policy = request.policy(&charges, self);
        // One check of the charges for every shape, before anything is read.
        crate::ledger::validate_unit(&charges, &policy)?;
        let state = self.state();
        let clock = || self.now();
        if request.is_scalar() {
            let scalar = if request.dry_run {
                crate::ledger::preview_spend_with_clock_in(&self.pass, &policy, &state, clock)
            } else {
                crate::ledger::spend_with_clock_in(&self.pass, &policy, &state, clock)
            }?;
            return Ok(scalar_outcome(scalar, request.dry_run));
        }
        let debit = request.debit(&charges, policy);
        crate::ledger::spend_charges_with_clock_in(&self.pass, &debit, &state, clock)
    }

    /// Decide and record several referenced spends all or none, as one
    /// ledger line.
    ///
    /// A unit is any [`SpendRequest`] that [`Hallpass::spend`] accepts
    /// (any charges of any amounts, any number of targets, a digest, a
    /// duration and a note), except a dry run. A pass's required counters
    /// are checked for each unit. Every unit has its own `caller_ref` with
    /// `require_new_ref`, which keeps a retry safe; the checked
    /// targets of each unit are always recorded. There are 1 to [`crate::MAX_DEBIT_BATCH_UNITS`] units.
    /// All references, targets, required counters and ceilings are checked
    /// under one lock, in unit order, and each unit sees the charges of the
    /// units before it. A refusal names the first refused unit
    /// (`refused_unit`, and `refused_target` for a target), records none
    /// and leaves every balance as it was; success gives every unit its
    /// own sequence and receipt.
    ///
    /// # Errors
    ///
    /// As [`Hallpass::spend`]. After an append error the last line may be
    /// whole or cut short, never a valid part of the batch: send nothing
    /// and look up each reference ([`Hallpass::receipt`]) before retrying.
    pub fn spend_batch(&self, units: &[SpendRequest]) -> Result<SpendBatchOutcome, Error> {
        let charges: Vec<Vec<UnitCharge<'_>>> =
            units.iter().map(SpendRequest::unit_charges).collect();
        let debits: Vec<DebitRequest<'_>> = units
            .iter()
            .zip(&charges)
            .map(|(unit, charges)| unit.debit(charges, unit.policy(charges, self)))
            .collect();
        let mut batch = DebitBatchRequest::new(&debits);
        batch.lock_timeout = self.lock_timeout;
        batch.on_lock_wait.clone_from(&self.on_lock_wait);
        crate::ledger::spend_charges_batch_with_clock_in(&self.pass, &batch, &self.state(), || {
            self.now()
        })
    }

    /// Where this pass's verified history shows `caller_ref`: the ledger
    /// lines whose receipt carries it, and the reference reconciliations
    /// that list it. The way to find out, after an error from a spend that
    /// may have reached the ledger, whether it was recorded. The same as
    /// [`crate::evidence::lookup_receipt`] for this pass and state
    /// directory. Read-only.
    ///
    /// # Errors
    ///
    /// An unreadable or invalid pass, a reference that is blank, not
    /// printable or longer than [`crate::MAX_CALLER_REF`] characters, or a
    /// ledger that does not verify.
    pub fn receipt(&self, caller_ref: &str) -> Result<crate::evidence::ReceiptLookup, Error> {
        let loaded = crate::load(&self.pass)?;
        self.waiting(|| crate::evidence::lookup_receipt(&loaded, &self.state(), caller_ref))
    }

    /// The pass, its window now, and what its ledger has recorded: the
    /// totals and how the ledger compares with its witness. Read-only.
    ///
    /// # Errors
    ///
    /// An unreadable or invalid pass, or a ledger that does not verify.
    pub fn status(&self) -> Result<Status, Error> {
        let state = self.state();
        let mut loaded = crate::load(&self.pass)?;
        let mut ledger = self.waiting(|| crate::read_summary(&loaded, &state))?;
        // An old revision put back is a refusal (below), not only a warning.
        let _ = state.observe_revision_warning(&mut loaded);
        let mut warnings = std::mem::take(&mut ledger.warnings);
        warnings.extend(state.observe_pass_file(&loaded));
        warnings.extend(crate::files::future_mtime_warning(&self.pass));
        let now = self.now();
        warnings.extend(ledger.clock_warning(now));
        warnings.extend(ledger.clock_mix_warning(&self.pass));
        let window = loaded.pass.window_at(now);
        let refusal = loaded
            .earlier_revocation
            .as_ref()
            .map(crate::revocation::EarlierRevocation::refusal)
            .or_else(|| loaded.pass.check_window(now, Duration::ZERO).err());
        Ok(Status {
            now,
            loaded,
            ledger,
            window,
            refusal,
            warnings,
        })
    }

    /// Every ledger record, verified against the witness under a shared
    /// lock. Read-only.
    ///
    /// # Errors
    ///
    /// An unreadable or invalid pass, or a ledger that does not verify.
    pub fn ledger(&self) -> Result<LedgerView, Error> {
        let loaded = crate::load(&self.pass)?;
        self.waiting(|| crate::ledger::read_ledger(&loaded, &self.state()))
    }
}

/// The scalar spend's outcome in the shape every spend has.
fn scalar_outcome(scalar: ScalarOutcome, dry_run: bool) -> SpendOutcome {
    let remaining = scalar.remaining();
    let projected_spent = (dry_run && scalar.refusal.is_none())
        .then(|| scalar.spent.checked_add(scalar.amount))
        .flatten();
    SpendOutcome {
        refusal: scalar.refusal,
        charges: vec![ChargeOutcome {
            counter: scalar.counter,
            amount: scalar.amount,
            total: scalar.total,
            spent: scalar.spent,
            remaining,
            projected_spent,
        }],
        seq: scalar.seq,
        digest: scalar.digest,
        now: scalar.now,
        pass_id: scalar.pass_id,
        labels: scalar.labels,
        refused_target: scalar.refused_target,
        receipt: None,
        reference_evidence: None,
        warnings: scalar.warnings,
    }
}

impl SpendOutcome {
    /// True when no check refused the spend: there is no refusal.
    ///
    /// For a real spend this means it was recorded, so [`is_recorded`]
    /// is true too and the work may be sent. For a [`SpendRequest::dry_run`]
    /// it means the spend would be allowed now; nothing was recorded, so
    /// send nothing. Test [`is_recorded`] to know the work may go.
    ///
    /// [`is_recorded`]: SpendOutcome::is_recorded
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        self.refusal.is_none()
    }

    /// True when the spend was written to the ledger (`seq` is set). Only
    /// then is the work counted and free to send. A refusal and a dry run
    /// are never recorded.
    #[must_use]
    pub const fn is_recorded(&self) -> bool {
        self.seq.is_some()
    }
}

impl SpendBatchOutcome {
    /// True when no check refused the batch: there is no refusal. A batch has
    /// no dry run, so this means every unit was recorded, as
    /// [`SpendBatchOutcome::is_recorded`] says.
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        self.refusal.is_none()
    }

    /// True when the batch was written to the ledger: `units` holds one
    /// entry for each unit. A refusal records none.
    #[must_use]
    pub const fn is_recorded(&self) -> bool {
        !self.units.is_empty()
    }
}

impl Status {
    /// True when there is no refusal: the window is open and nothing has
    /// revoked the pass. This reads the pass only; it counts nothing and does
    /// not check any target or budget.
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        self.refusal.is_none()
    }
}

/// An amount to charge to one counter of the pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Charge {
    /// A counter name: one of the pass's ceilings.
    pub counter: String,
    /// The amount, from 1 to [`crate::MAX_CEILING`].
    pub amount: u64,
}

impl Charge {
    /// Charge `amount` to `counter`.
    #[must_use]
    pub fn new(counter: impl Into<String>, amount: u64) -> Self {
        Self {
            counter: counter.into(),
            amount,
        }
    }
}

/// One unit of work to decide and record: what it costs, what it touches,
/// and how it is checked.
///
/// ```
/// use hallpass::{Charge, NamedTarget, SpendRequest, time::Duration};
///
/// let request = SpendRequest::new(Charge::new("requests", 1))
///     .charge(Charge::new("bytes", 24))
///     .to(NamedTarget::new("192.0.2.10:443/tcp".parse()?).named("app.example.org".parse()?))
///     .duration(Duration::seconds(30))
///     .caller_ref("run-7/request-1")
///     .require_new_ref();
/// assert_eq!(request.charges.len(), 2);
/// # Ok::<(), String>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpendRequest {
    /// What the unit costs: at least one charge, each counter once.
    pub charges: Vec<Charge>,
    /// What the unit touches, checked in order; at most
    /// [`crate::MAX_TARGETS`]. A pass with `require_target_v1` refuses a
    /// spend without one.
    pub targets: Vec<NamedTarget>,
    /// A caller or run reference kept in the ledger's receipt, at most
    /// [`crate::MAX_CALLER_REF`] characters.
    pub caller_ref: Option<String>,
    /// Refuse when `caller_ref` is already in this pass's verified history,
    /// or when its absence cannot be shown.
    pub require_new_ref: bool,
    /// Refuse unless the pass on disk still has this digest.
    pub digest: Option<Digest>,
    /// Refuse unless the window stays open at least this long: the longest
    /// the work may take. Zero means "right now"; negative is an error.
    pub duration: Duration,
    /// A free-text note kept with the ledger line, at most
    /// [`crate::MAX_NOTE`] characters.
    pub note: Option<String>,
    /// Decide from a read-only snapshot and record nothing.
    pub dry_run: bool,
}

impl SpendRequest {
    /// A unit that costs `charge`, with no target, reference, digest, note
    /// or duration ("right now").
    #[must_use]
    pub fn new(charge: Charge) -> Self {
        Self {
            charges: vec![charge],
            targets: Vec::new(),
            caller_ref: None,
            require_new_ref: false,
            digest: None,
            duration: Duration::ZERO,
            note: None,
            dry_run: false,
        }
    }

    /// A unit that costs all of `charges`, with no target, reference,
    /// digest, note or duration ("right now"). Several counters of one
    /// pass are charged together: all or none.
    ///
    /// # Errors
    ///
    /// No charges at all. Each counter once, and the amounts, are checked
    /// when the request is used, as for [`SpendRequest::new`].
    pub fn charges(charges: Vec<Charge>) -> Result<Self, String> {
        if charges.is_empty() {
            return Err(
                "a spend needs at least one charge; give a counter and an amount".to_owned(),
            );
        }
        Ok(Self {
            charges,
            ..Self::new(Charge::new("", 0))
        })
    }

    /// Also charge `charge`.
    #[must_use]
    pub fn charge(mut self, charge: Charge) -> Self {
        self.charges.push(charge);
        self
    }

    /// Also check `target` (a [`crate::Target`] or a [`NamedTarget`]).
    #[must_use]
    pub fn to(mut self, target: impl Into<NamedTarget>) -> Self {
        self.targets.push(target.into());
        self
    }

    /// Refuse unless the pass still has `digest`.
    #[must_use]
    pub const fn digest(mut self, digest: Digest) -> Self {
        self.digest = Some(digest);
        self
    }

    /// Refuse unless the window stays open for `duration`.
    #[must_use]
    pub const fn duration(mut self, duration: Duration) -> Self {
        self.duration = duration;
        self
    }

    /// Keep `note` with the ledger line.
    #[must_use]
    pub fn note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }

    /// Keep `reference` in the ledger's receipt.
    #[must_use]
    pub fn caller_ref(mut self, reference: impl Into<String>) -> Self {
        self.caller_ref = Some(reference.into());
        self
    }

    /// Refuse a caller reference that this pass has seen before.
    #[must_use]
    pub const fn require_new_ref(mut self) -> Self {
        self.require_new_ref = true;
        self
    }

    /// Decide only; record nothing.
    #[must_use]
    pub const fn dry_run(mut self) -> Self {
        self.dry_run = true;
        self
    }

    /// One charge and nothing kept in a receipt: recorded as a plain spend
    /// line, as the ledger has always written one.
    const fn is_scalar(&self) -> bool {
        self.charges.len() == 1
            && self.caller_ref.is_none()
            && !self.require_new_ref
            && self.targets.is_empty()
    }

    fn unit_charges(&self) -> Vec<UnitCharge<'_>> {
        self.charges
            .iter()
            .map(|c| UnitCharge {
                counter: &c.counter,
                amount: c.amount,
            })
            .collect()
    }

    fn policy<'a>(&'a self, charges: &[UnitCharge<'a>], handle: &Hallpass) -> SpendPolicy<'a> {
        let first = charges.first().copied().unwrap_or(UnitCharge {
            counter: "",
            amount: 0,
        });
        let mut policy = SpendPolicy::new(first.counter, first.amount);
        policy.note = self.note.as_deref();
        policy.expect_digest = self.digest;
        policy.needed = self.duration;
        policy.lock_timeout = handle.lock_timeout;
        policy.on_lock_wait.clone_from(&handle.on_lock_wait);
        policy.target = self.targets.first().map(|t| t.target);
        policy.name = self.targets.first().and_then(|t| t.name.as_ref());
        policy.additional_targets = self.targets.get(1..).unwrap_or_default();
        policy
    }

    fn debit<'a>(
        &'a self,
        charges: &'a [UnitCharge<'a>],
        policy: SpendPolicy<'a>,
    ) -> DebitRequest<'a> {
        let mut debit = DebitRequest::new(charges);
        debit.policy = policy;
        debit.caller_ref = self.caller_ref.as_deref();
        debit.require_new_ref = self.require_new_ref;
        debit.dry_run = self.dry_run;
        debit
    }
}

/// Targets to check without counting anything.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PermitRequest {
    /// The targets, checked in order: 1 to [`crate::MAX_TARGETS`].
    pub targets: Vec<NamedTarget>,
    /// Refuse unless the pass on disk still has this digest.
    pub digest: Option<Digest>,
    /// Refuse unless the window stays open at least this long.
    pub duration: Duration,
}

impl PermitRequest {
    /// A question about `target` (a [`crate::Target`] or a
    /// [`NamedTarget`]) right now.
    #[must_use]
    pub fn new(target: impl Into<NamedTarget>) -> Self {
        Self {
            targets: vec![target.into()],
            digest: None,
            duration: Duration::ZERO,
        }
    }

    /// Several targets of one unit, in order. An empty list is refused when
    /// asked.
    #[must_use]
    pub const fn targets(targets: Vec<NamedTarget>) -> Self {
        Self {
            targets,
            digest: None,
            duration: Duration::ZERO,
        }
    }

    /// Also check `target`.
    #[must_use]
    pub fn to(mut self, target: impl Into<NamedTarget>) -> Self {
        self.targets.push(target.into());
        self
    }

    /// Refuse unless the pass still has `digest`.
    #[must_use]
    pub const fn digest(mut self, digest: Digest) -> Self {
        self.digest = Some(digest);
        self
    }

    /// Refuse unless the window stays open for `duration`.
    #[must_use]
    pub const fn duration(mut self, duration: Duration) -> Self {
        self.duration = duration;
        self
    }
}

/// What [`Hallpass::status`] read.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Status {
    /// The instant the window was judged at.
    pub now: OffsetDateTime,
    /// The pass, with its digest.
    pub loaded: LoadedPass,
    /// The ledger's totals and witness status (without its entries; see
    /// [`Hallpass::ledger`]). Its warnings are in [`Status::warnings`].
    pub ledger: LedgerView,
    /// Whether the window is open now.
    pub window: WindowState,
    /// Why nothing may be done now (the window, or a revocation), if so.
    pub refusal: Option<Refusal>,
    /// Things the operator should know about the ledger, its witness, the
    /// pass file and the clock, in words.
    pub warnings: Vec<String>,
}
