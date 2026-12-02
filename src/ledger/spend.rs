use super::*;

pub(super) static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Create the ledger with its header if it does not exist. The file appears
/// complete or not at all (written aside, then hard-linked into place), so
/// an empty ledger is always damage.
pub(super) fn create_ledger(path: &Path, pass_id: &str) -> Result<(), Error> {
    if exists(path)? {
        return Ok(());
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let unique = format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let temp = path.with_file_name(unique);
    let header = serde_json::to_string(&Header {
        hallpass_ledger: LEDGER_VERSION,
        pass_id: pass_id.to_owned(),
    })
    .map_err(|e| Error::Usage(e.to_string()))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .map_err(|e| Error::ledger_create(path, &e))?;
    // The header goes to the temporary file first, and the ledger exists only
    // once the link is made: a full disk or a file size limit here records
    // nothing, and is reported like a failed append.
    let written =
        crate::files::write_within_size_limit(&mut file, format!("{header}\n").as_bytes())
            .and_then(|()| file.sync_all());
    if let Err(e) = &written
        && matches!(
            e.kind(),
            std::io::ErrorKind::FileTooLarge
                | std::io::ErrorKind::StorageFull
                | std::io::ErrorKind::QuotaExceeded
        )
    {
        let _ = fs::remove_file(&temp);
        return Err(Error::AppendRolledBack {
            path: path.to_path_buf(),
            event: "ledger header".to_owned(),
            detail: e.to_string(),
        });
    }
    let result = (|| {
        written?;
        match fs::hard_link(&temp, path) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => Err(e),
            _ => Ok(()),
        }
    })();
    let _ = fs::remove_file(&temp);
    result.map_err(|e| Error::io(path, &e))?;
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty())
        && let Ok(dir) = fs::File::open(dir)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

pub(super) fn decide_spend_targets(
    loaded: &LoadedPass,
    request: &SpendPolicy<'_>,
    now: OffsetDateTime,
) -> Result<Vec<String>, TargetRefusal> {
    let labels = decide_targets(
        loaded,
        request.targets(),
        request.expect_digest,
        now,
        request.needed,
    )
    .map_err(|mut refusal| {
        refusal.reason.message.push_str(". Nothing was recorded");
        refusal
    })?;
    if loaded.pass.require_target && labels.is_empty() {
        return Err(TargetRefusal {
            reason: refused_spend(
                RefusalCode::TargetRequired,
                "every debit must check at least one destination; supply a literal target".into(),
            ),
            index: None,
        });
    }
    Ok(labels)
}

/// Refuse the first charged name that is not a ceiling of the pass.
///
/// Runs before [`check_required_charges`], so a misspelt counter is named as
/// unknown rather than as a missing required counter.
pub(super) fn check_known_counters<'a>(
    pass: &crate::Pass,
    counters: impl IntoIterator<Item = &'a str>,
) -> Result<(), Refusal> {
    for counter in counters {
        declared_ceiling(pass, counter)?;
    }
    Ok(())
}

/// Apply the same mandatory-charge policy after scope checks for every debit shape.
pub(super) fn check_required_charges(
    pass: &crate::Pass,
    supplied: impl Fn(&str) -> bool,
) -> Result<(), Refusal> {
    if let Some(missing) = pass.required_counters.iter().find(|name| !supplied(name)) {
        return Err(refused_spend(
            RefusalCode::RequiredCounterMissing,
            format!("every debit must charge `{missing}`; include its positive cost"),
        ));
    }
    Ok(())
}

/// Check one counter against the pass and the locked ledger totals.
pub(super) fn decide_ceiling(
    pass: &crate::Pass,
    counter: &str,
    amount: u64,
    spent: u64,
) -> Result<(), Refusal> {
    let total = declared_ceiling(pass, counter)?;
    if spent.checked_add(amount).is_none_or(|next| next > total) {
        return Err(refused_spend(
            RefusalCode::CeilingReached,
            format!(
                "spending {} {} would exceed the ceiling: {spent} of {total} already spent, {} left; stop, or ask the owner to raise the ceiling in writing",
                amount,
                counter,
                total.saturating_sub(spent)
            ),
        ));
    }
    Ok(())
}

pub(super) fn declared_ceiling(pass: &crate::Pass, counter: &str) -> Result<u64, Refusal> {
    pass.ceilings.get(counter).copied().ok_or_else(|| {
        let known: Vec<&str> = pass.ceilings.keys().map(String::as_str).collect();
        refused_spend(
            RefusalCode::UnknownCounter,
            format!(
                "`{}` is not a ceiling of this pass (it has: {}); only what the owner put a ceiling on can be spent: use one of those names, or ask the owner to add this ceiling to the pass in writing",
                counter,
                if known.is_empty() {
                    "none".to_owned()
                } else {
                    known.join(", ")
                }
            ),
        )
    })
}

pub(super) fn refused_spend(code: RefusalCode, mut message: String) -> Refusal {
    message.push_str(". Nothing was recorded");
    Refusal { code, message }
}

/// A ledger opened for writing under both locks.
pub(super) struct Locked {
    /// The witness lock (held until dropped).
    pub(super) _witness_lock: crate::witness::StateLock,
    /// The ledger, locked exclusively.
    pub(super) file: fs::File,
    pub(super) path: PathBuf,
    /// The pass as read under the locks.
    pub(super) loaded: LoadedPass,
    /// The witness as read under the lock.
    pub(super) witness: Option<Witnessed>,
    /// The ledger as read under the locks.
    pub(super) parsed: Parsed,
    /// True when this call created the ledger.
    pub(super) created: bool,
}

/// Take the witness lock for the pass id, then the ledger lock, and read
/// both. Lock order is always witness, then ledger, for every writer, so
/// writers cannot deadlock; readers take only the ledger lock (shared) and
/// read the witness, which is replaced atomically.
///
/// For a spend (`adopting` false), a missing ledger whose witness recorded
/// spends is [`Error::LedgerMissing`] and nothing is created; otherwise a
/// missing ledger is created. For an adoption, a missing ledger is created
/// only when the witness recorded spends (that is what is adopted).
pub(super) fn lock_for_writing(
    pass_path: &Path,
    state: &StateDir,
    adopting: bool,
    guard: Option<&str>,
    lock_timeout: Option<std::time::Duration>,
    visit: &mut Visitor<'_>,
) -> Result<Locked, Error> {
    let flags = AdoptFlags::default();
    let adopting = adopting.then_some(&flags);
    lock_for_writing_inner(pass_path, state, adopting, guard, lock_timeout, None, visit)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn lock_for_writing_notifying(
    pass_path: &Path,
    state: &StateDir,
    adopting: bool,
    guard: Option<&str>,
    lock_timeout: Option<std::time::Duration>,
    on_wait: Option<crate::files::LockNotify>,
    visit: &mut Visitor<'_>,
) -> Result<Locked, Error> {
    let flags = AdoptFlags::default();
    let adopting = adopting.then_some(&flags);
    lock_for_writing_inner(
        pass_path,
        state,
        adopting,
        guard,
        lock_timeout,
        on_wait,
        visit,
    )
}

/// `adopting` is `Some(flags)` for an adoption (see
/// [`adopt_guarded_rehearsal`]), `None` for every other writer.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
pub(super) fn lock_for_writing_inner(
    pass_path: &Path,
    state: &StateDir,
    adopting: Option<&AdoptFlags>,
    guard: Option<&str>,
    lock_timeout: Option<std::time::Duration>,
    on_wait: Option<crate::files::LockNotify>,
    visit: &mut Visitor<'_>,
) -> Result<Locked, Error> {
    crate::files::refuse_world_writable_directory(pass_path)?;
    if let Some(token) = guard {
        check_token_shape(token, pass_path)?;
    }
    let earlier = load(pass_path)?;
    let id = earlier.pass.id.clone();
    let wait = LockBudget::requested(lock_timeout, on_wait);
    let witness_lock = state.lock(&id, wait.clone())?;
    let beside = exists(&ledger_path(pass_path))?;
    // An adoption beside a ledger replaces a damaged witness and keeps the
    // notes; everything else refuses it.
    let witness = if adopting.is_some() && beside {
        state.read_for_adoption(&id)?
    } else {
        state.read(&id)?
    };
    if let Some(flags) = adopting
        && !beside
    {
        // Before anything is created: a refused adoption leaves no ledger.
        let raised = noted_totals(state, &id, witness.as_ref(), flags.carry_noted, pass_path)?;
        rehearsal_totals(witness.as_ref(), flags, raised.is_some(), pass_path, &id)?;
    }
    if let Some(expected) = guard {
        let flags = adopting.cloned().unwrap_or_default();
        let current = preview_adopt_flags(pass_path, state, &flags).map_err(|e| match e {
            // The preview's own refusal, so that both say the same.
            Error::LedgerElsewhere(_) | Error::LedgerClockMix { .. } => e,
            e @ (Error::WitnessUnavailable { .. } | Error::LockTimeout { .. }) => e,
            _ => stale_token(pass_path),
        })?;
        if current.token != expected {
            return Err(stale_token(pass_path));
        }
    }
    let path = ledger_path(pass_path);
    let created = !exists(&path)?;
    let mut guarded_missing_pass = None;
    if created {
        if let Some(flags) = adopting {
            check_new_ledger_adoption(pass_path, &path, witness.as_ref(), flags, state, &id)?;
        } else {
            compare(pass_path, &path, None, witness.as_ref(), state, &id)?;
        }
        if let Some(expected) = guard {
            let snapshot = load(pass_path)?;
            if snapshot.pass.id != id
                || expected
                    != adoption_token(
                        &snapshot,
                        &path,
                        None,
                        witness.as_ref(),
                        adopting.and_then(AdoptFlags::checkpoint),
                    )
            {
                return Err(stale_token(pass_path));
            }
            guarded_missing_pass = Some(snapshot);
        }
        create_ledger(&path, &id)?;
    }
    let file = open_no_follow(&path, OpenOptions::new().read(true).append(true))
        .map_err(|e| Error::ledger_append(&path, e))?;
    check_private(&path, &file)?;
    wait.exclusive(&file, &path, |e| Error::io(&path, e))?;

    // Everything below holds both locks. The pass is read again: what counts
    // is the pass as it is now, not as it was a moment ago.
    let loaded = match guarded_missing_pass {
        Some(snapshot) => snapshot,
        None => crate::files::load_after(pass_path, &earlier)?,
    };
    if loaded.pass.id != id {
        return Err(Error::Usage(format!(
            "the pass id changed from `{id_s}` to `{}` while waiting for the ledger; nothing was recorded. Run the command again",
            loaded.pass.id,
            id_s = crate::error::short_id(&id)
        )));
    }
    let parsed = scan_ledger(
        &path,
        BufReader::with_capacity(SCAN_BUFFER, &file),
        false,
        witness.as_ref().map(|w| w.seq),
        None,
        visit,
    )?
    .for_pass(&path, &id)?;
    clock::check_kind(&path, &parsed)?;
    if !created
        && guard.is_some_and(|expected| {
            expected
                != adoption_token(
                    &loaded,
                    &path,
                    Some(&parsed),
                    witness.as_ref(),
                    adopting.and_then(AdoptFlags::checkpoint),
                )
        })
    {
        return Err(stale_token(pass_path));
    }

    // What the notes say of an earlier revocation is read now; the notes are
    // written by `commit_prepared`, once the call is going to record.
    let mut loaded = loaded;
    state.peek_revision(&mut loaded);
    Ok(Locked {
        _witness_lock: witness_lock,
        file,
        path,
        loaded,
        witness,
        parsed,
        created,
    })
}

/// Before an adoption starts a new ledger: refuse it when there is nothing
/// to adopt (no witnessed spend, no checkpoint totals) or when the ledger
/// the witness last saw is intact elsewhere, and check the witness it
/// would write fits.
pub(super) fn check_new_ledger_adoption(
    pass_path: &Path,
    path: &Path,
    witness: Option<&Witnessed>,
    flags: &AdoptFlags,
    state: &StateDir,
    id: &str,
) -> Result<(), Error> {
    let checkpoint = flags.checkpoint().and_then(|cp| cp.totals.as_ref());
    match (witness.filter(|w| w.seq > 0), checkpoint) {
        (Some(known), _) => {
            // A ledger intact where the witness last saw it is not lost:
            // adopting would start a second history for this id, even when
            // that ledger has grown past the witness.
            refuse_fork(pass_path, path, Some(known), state, id)?;
            let mut totals = known.totals.clone();
            for (counter, n) in checkpoint.into_iter().flatten() {
                let total = totals.entry(counter.clone()).or_insert(0);
                *total = (*total).max(*n);
            }
            check_projected_witness_size(state, id, path, 1, &totals)
        }
        (None, Some(recorded)) => check_projected_witness_size(state, id, path, 1, recorded),
        (None, None) => Err(Error::Usage(
            "there is no ledger and no witness of any spend for this pass: nothing to adopt. Nothing was recorded".to_owned(),
        )),
    }
}

/// A recorded time exactly as the ledger writes it (UTC, full precision).
#[must_use]
pub fn rfc3339(now: OffsetDateTime) -> String {
    in_utc(now)
        .and_then(|utc| utc.format(&Rfc3339).ok())
        .unwrap_or_else(|| stamp(now))
}

/// Refuse a clock that cannot be written into the ledger (a UTC year
/// outside 0001 to 9999), before anything is touched.
pub(super) fn check_clock(now: OffsetDateTime) -> Result<(), Error> {
    if in_utc(now).is_some() {
        return Ok(());
    }
    Err(Error::Usage(format!(
        "the clock says {}, which is outside the years 0001 to 9999 in UTC; fix the clock the caller passes. Nothing was recorded",
        stamp(now)
    )))
}

/// Append one line (without its newline) to the locked ledger and sync it.
/// A failed write is rolled back under the lock ([`append::append_line`]).
pub(super) fn append(locked: &mut Locked, line: &str, what: &str) -> Result<(), Error> {
    append::append_line(
        &mut locked.file,
        &locked.path,
        format!("{line}\n").as_bytes(),
        what,
    )
}

/// Atomically check and record a spend against the pass at `pass_path`,
/// keeping its witness in `state`.
///
/// Under an exclusive lock on the witness and then on the ledger it re-reads
/// the pass, checks the ledger against the witness, the expected digest, the
/// window and revocation at `now`, the destination (when the request names
/// a target), and the remaining total, then appends the
/// entry (and syncs it to disk) and updates the witness, or refuses and
/// records nothing in the ledger. Two processes spending at once never
/// together exceed the total.
///
/// The witness is written after the ledger. A crash between the two leaves
/// the witness one line behind, which the next call accepts (the ledger
/// only grew). When the ledger had no witness, or the witness saw it at
/// another path, the witness is recorded before deciding, even if the
/// spend is then refused; [`ScalarOutcome::warnings`] says so.
///
/// # Errors
///
/// Anything that prevents a sure decision: an unreadable or invalid pass, a
/// damaged or foreign ledger, a ledger that is missing or changed according
/// to the witness, a state directory that cannot be used, a malformed
/// request, or a failed write. [`Error::AppendUncertain`] means the
/// append or sync failed and its outcome requires reconciliation.
/// [`Error::WitnessNotUpdated`] means the debit synced and the witness
/// update failed.
#[cfg(test)]
pub fn spend_in(
    pass_path: &Path,
    request: &SpendPolicy<'_>,
    now: OffsetDateTime,
    state: &StateDir,
) -> Result<ScalarOutcome, Error> {
    check_clock(now)?;
    spend_with_clock_in(pass_path, request, state, || now)
}

pub(super) fn validate_request(request: &SpendPolicy<'_>) -> Result<(), Error> {
    if request.amount == 0 || request.amount > MAX_CEILING {
        return Err(Error::Usage(format!(
            "the amount must be a whole number from 1 to {MAX_CEILING}; nothing was recorded"
        )));
    }
    validate_spend_policy(request)
}

pub(super) fn validate_spend_policy(request: &SpendPolicy<'_>) -> Result<(), Error> {
    if request.needed.is_negative() {
        return Err(Error::Usage(
            "the duration the work may take is negative; pass zero for \"right now\", or how long the work may take. Nothing was recorded".to_owned(),
        ));
    }
    if request.name.is_some() && request.target.is_none() {
        return Err(Error::Usage(
            "a host name was given without a target; a name is only checked together with the address, port and protocol it is sent to. Nothing was recorded".to_owned(),
        ));
    }
    if let Some(note) = request.note {
        check_new_note(note).map_err(|m| Error::Usage(format!("{m}; nothing was recorded")))?;
    }
    if !request.additional_targets.is_empty() && request.target.is_none()
        || request.additional_targets.len() >= MAX_TARGETS
    {
        return Err(Error::Usage(format!(
            "provide a first target and at most {MAX_TARGETS} targets total"
        )));
    }
    Ok(())
}

/// With no ledger beside the pass, the refusal `decide` gives (or `None`),
/// decided before anything is locked or created: a refusal on a pass that
/// has never spent leaves no ledger, no witness and no note.
///
/// With no ledger the tally is empty, so what refuses here (the window, the
/// digest, a target, a counter, a ceiling, a reference) refuses under the
/// locks too; and a ledger that appears meanwhile only adds to the tally.
/// A call that is not refused here is decided again under the locks, which
/// sample the clock again: a spend that starts a ledger may sample it twice.
/// `decide` is given the pass, the empty tally, the instant, whether a
/// witness exists, and the warnings the locked path would show.
///
/// A witness that recorded lines for a ledger that is missing is still the
/// error it always was, and nothing is read that the locked path would not.
/// When the ledger is there again after that witness was read, another
/// first spend started it meanwhile, and the locked path decides.
pub(super) fn refusal_without_ledger<T>(
    pass_path: &Path,
    state: &StateDir,
    clock: &mut impl FnMut() -> OffsetDateTime,
    decide: impl FnOnce(&LoadedPass, &Tally, OffsetDateTime, bool, Vec<String>) -> Option<T>,
) -> Result<Option<T>, Error> {
    crate::files::refuse_world_writable_directory(pass_path)?;
    let path = ledger_path(pass_path);
    if exists(&path)? {
        return Ok(None);
    }
    let mut loaded = load(pass_path)?;
    let id = loaded.pass.id.clone();
    let witness = state.read(&id)?;
    if appeared_meanwhile(&path, witness.as_ref())? {
        // Another first spend started the ledger: decide under the locks.
        return Ok(None);
    }
    compare(pass_path, &path, None, witness.as_ref(), state, &id)?;
    state.peek_revision(&mut loaded);
    let mut warnings: Vec<String> = Vec::new();
    warnings.extend(crate::files::shared_directory_warning(pass_path));
    warnings.extend(crate::files::future_mtime_warning(pass_path));
    warnings.extend(state.peek_pass_file(&loaded));
    let now = clock();
    check_clock(now)?;
    let refused = decide(&loaded, &Tally::default(), now, witness.is_some(), warnings);
    if refused.is_some() {
        remember_revocation(state, &loaded);
    }
    Ok(refused)
}

/// Sample the supplied clock after acquiring both writer locks and verifying the ledger.
///
/// # Errors
/// As for [`spend_in`]. A failed append/sync has an uncertain outcome.
pub fn spend_with_clock_in(
    pass_path: &Path,
    request: &SpendPolicy<'_>,
    state: &StateDir,
    mut clock: impl FnMut() -> OffsetDateTime,
) -> Result<ScalarOutcome, Error> {
    validate_request(request)?;
    if let Some(refused) = refusal_without_ledger(
        pass_path,
        state,
        &mut clock,
        |loaded, tally, now, _witnessed, warnings| {
            let outcome = evaluate_spend(loaded, request, tally, now, warnings, None);
            outcome.refusal.is_some().then_some(outcome)
        },
    )? {
        return Ok(refused);
    }
    let mut locked = lock_for_writing_notifying(
        pass_path,
        state,
        false,
        None,
        request.lock_timeout,
        request.on_lock_wait.clone(),
        &mut |_| Ok(()),
    )?;
    let id = locked.loaded.pass.id.clone();
    let prepared = prepare_witness(pass_path, &locked, state)?;
    let now = clock();
    check_clock(now)?;
    let mut outcome = evaluate_spend(
        &locked.loaded,
        request,
        &locked.parsed.tally,
        now,
        prepared.warnings,
        locked.parsed.latest,
    );
    if outcome.refusal.is_some() {
        remember_revocation(state, &locked.loaded);
        return Ok(outcome);
    }
    commit_prepared(state, &locked, prepared.witness.as_ref())?;
    let here = prepared.here;
    let loaded = &locked.loaded;
    let spent_after = outcome
        .spent
        .checked_add(request.amount)
        .filter(|total| *total <= MAX_CEILING)
        .ok_or_else(|| {
            Error::Usage(format!(
                "the total for counter `{}` would pass {MAX_CEILING}; nothing was recorded. Charge a smaller amount",
                request.counter
            ))
        })?;
    let entry = Entry {
        seq: locked.parsed.seq + 1,
        time: rfc3339(now),
        counter: request.counter.to_owned(),
        n: request.amount,
        digest: loaded.digest.to_string(),
        note: request.note.map(str::to_owned),
        test_clock: clock::marker(),
        prev: locked.parsed.tail().to_string(),
    };
    let line = serde_json::to_string(&entry).map_err(|e| Error::Usage(e.to_string()))?;
    let mut totals = locked.parsed.tally.spent.clone();
    let _ = add(&mut totals, request.counter, request.amount);
    let prepared = state.prepare(
        &id,
        &Witnessed {
            ledger: here,
            seq: entry.seq,
            tail: Digest::of(line.as_bytes()),
            totals,
            updated: stamp(now),
            test_clock: locked.parsed.rehearsal_witness(true),
        },
    )?;
    append(&mut locked, &line, "spend")?;
    state
        .publish(&id, &prepared)
        .map_err(|e| Error::WitnessNotUpdated {
            path: locked.path.clone(),
            seq: entry.seq,
            detail: e.to_string(),
        })?;
    outcome.spent = spent_after;
    outcome.seq = Some(entry.seq);
    Ok(outcome)
}

/// The warning for a decision clock before `latest`, the latest time recorded
/// in the ledger and the line that records it, when it is before.
pub(super) fn clock_rollback_warning(
    now: OffsetDateTime,
    latest: Option<(OffsetDateTime, u64)>,
) -> Option<String> {
    let (time, seq) = latest.filter(|(time, _)| now < *time)?;
    let gap = time - now;
    if gap >= time::Duration::SECOND {
        // Whole seconds for a whole-second instant; the fraction shows when
        // the instant has one, so 07:59:59.999Z is not read as 07:59:59Z.
        return Some(format!(
            "the decision clock ({}) precedes {}, the latest time recorded in the ledger (sequence {seq}); check the system clock before continuing",
            stamp_with_fraction(now),
            stamp_with_fraction(time)
        ));
    }
    // Under a second the two stamps would read the same, so show the digits
    // that differ. A gap this small is usually a caller that sampled `now`
    // before it took the lock while another writer committed first; it is
    // not a clock that was set back.
    Some(format!(
        "the decision clock ({}) precedes {}, the latest time recorded in the ledger (sequence {seq}), by {}; if the caller took `now` before taking the ledger lock (for example several batch writers at once), sample the clock after the lock instead: give `Hallpass::clock` a clock function, not `Hallpass::at` with an instant taken earlier; otherwise check the system clock before continuing",
        fine_stamp(now, gap),
        fine_stamp(time, gap),
        gap_text(gap)
    ))
}

/// `stamp` with fractional seconds, enough of them to show a gap under one
/// second: milliseconds, or microseconds or nanoseconds for a smaller gap.
pub(super) fn fine_stamp(instant: OffsetDateTime, gap: time::Duration) -> String {
    let whole = stamp(instant);
    let digits = if gap >= time::Duration::MILLISECOND {
        3
    } else if gap >= time::Duration::MICROSECOND {
        6
    } else {
        9
    };
    let fraction = format!("{:09}", instant.nanosecond());
    whole.strip_suffix('Z').map_or_else(
        || whole.clone(),
        |base| format!("{base}.{}Z", &fraction[..digits]),
    )
}

pub(super) fn gap_text(gap: time::Duration) -> String {
    let nanos = gap.whole_nanoseconds();
    if nanos >= 1_000_000 {
        format!("{} ms", nanos / 1_000_000)
    } else if nanos >= 1_000 {
        format!("{} us", nanos / 1_000)
    } else {
        format!("{nanos} ns")
    }
}

pub(super) fn warn_clock_rollback(
    now: OffsetDateTime,
    latest: Option<(OffsetDateTime, u64)>,
    warnings: &mut Vec<String>,
) {
    warnings.extend(clock_rollback_warning(now, latest));
}

/// The most counters a left-the-pass warning names before it counts the rest.
pub(super) const LEFT_COUNTERS_LISTED: usize = 4;

/// A warning when the ledger holds spend on a counter that the pass no longer
/// has, as after a rename. That spend does not count against any ceiling in
/// the pass, so a new counter starts from nothing. The warning names each such
/// counter and its spend, and each counter of the pass with no spend. Advice
/// only: an owner may drop a counter.
pub(super) fn warn_left_counters(pass: &crate::Pass, tally: &Tally, warnings: &mut Vec<String>) {
    let left: Vec<(&String, u64)> = tally
        .spent
        .iter()
        .filter(|(name, spent)| **spent > 0 && !pass.ceilings.contains_key(*name))
        .map(|(name, spent)| (name, *spent))
        .collect();
    if left.is_empty() {
        return;
    }
    let list = |items: Vec<String>| {
        let more = items.len().saturating_sub(LEFT_COUNTERS_LISTED);
        let mut text = items
            .into_iter()
            .take(LEFT_COUNTERS_LISTED)
            .collect::<Vec<_>>()
            .join(", ");
        if more > 0 {
            let _ = write!(text, " and {more} more");
        }
        text
    };
    let gone = list(
        left.iter()
            .map(|(name, spent)| format!("{} ({spent} spent)", display_quoted(name)))
            .collect(),
    );
    let fresh: Vec<String> = pass
        .ceilings
        .keys()
        .filter(|name| tally.spent(name) == 0)
        .map(|name| display_quoted(name))
        .collect();
    let new_note = if fresh.is_empty() {
        String::new()
    } else {
        format!(
            "; the pass has counters with nothing spent: {}. If this is a rename, the old spend does not count against the new ceiling",
            list(fresh)
        )
    };
    warnings.push(format!(
        "the ledger has spend on counters that the pass no longer has: {gone}{new_note}. Ask the owner whether the counter was dropped on purpose, and restore its name if not"
    ));
}

pub(super) fn evaluate_spend(
    loaded: &LoadedPass,
    request: &SpendPolicy<'_>,
    tally: &Tally,
    now: OffsetDateTime,
    mut warnings: Vec<String>,
    latest: Option<(OffsetDateTime, u64)>,
) -> ScalarOutcome {
    warn_clock_rollback(now, latest, &mut warnings);
    warn_left_counters(&loaded.pass, tally, &mut warnings);
    let total = loaded.pass.ceilings.get(request.counter).copied();
    let spent = tally.spent(request.counter);
    let mut outcome = ScalarOutcome {
        now,
        labels: Vec::new(),
        refused_target: None,
        refusal: None,
        counter: request.counter.to_owned(),
        amount: request.amount,
        total,
        spent,
        seq: None,
        digest: loaded.digest,
        pass_id: loaded.pass.id.clone(),
        label: None,
        warnings,
    };
    match decide_spend_targets(loaded, request, now) {
        Ok(labels) => match check_known_counters(&loaded.pass, [request.counter])
            .and_then(|()| check_required_charges(&loaded.pass, |name| name == request.counter))
            .and_then(|()| decide_ceiling(&loaded.pass, request.counter, request.amount, spent))
        {
            Ok(()) => {
                outcome.label = labels.first().cloned();
                outcome.labels = labels;
            }
            Err(reason) => outcome.refusal = Some(reason),
        },
        Err(r) => {
            outcome.refused_target = r.index;
            outcome.refusal = Some(r.reason);
        }
    }
    outcome
}

/// Predict the policy decision from a verified read-only snapshot.
/// The returned spent and remaining values reflect the snapshot, and seq is absent.
///
/// # Errors
/// An unusable witness, invalid request/pass or ledger inconsistency.
#[cfg(test)]
pub fn preview_spend_in(
    path: &Path,
    request: &SpendPolicy<'_>,
    now: OffsetDateTime,
    state: &StateDir,
) -> Result<ScalarOutcome, Error> {
    check_clock(now)?;
    preview_spend_with_clock_in(path, request, state, || now)
}

/// Predict a spend with a clock sampled after verifying the snapshot.
///
/// # Errors
/// As [`preview_spend_in`].
pub fn preview_spend_with_clock_in(
    path: &Path,
    request: &SpendPolicy<'_>,
    state: &StateDir,
    clock: impl FnOnce() -> OffsetDateTime,
) -> Result<ScalarOutcome, Error> {
    validate_request(request)?;
    let (loaded, mut view) =
        with_requested_wait(request.lock_timeout, request.on_lock_wait.clone(), || {
            preview_snapshot(path, state)
        })?;
    clock::check_view(&view)?;
    let now = clock();
    check_clock(now)?;
    let outcome = evaluate_spend(
        &loaded,
        request,
        &view.tally,
        now,
        std::mem::take(&mut view.warnings),
        view.latest_time,
    );
    if outcome.refusal.is_none() {
        let projected = view.tally.spent(request.counter) + request.amount;
        view.tally
            .spent
            .insert(request.counter.to_owned(), projected);
        view.check_next_witness(state, &loaded.pass.id)?;
    }
    Ok(outcome)
}

impl LedgerView {
    /// A warning when the decision clock `now` is before the latest time
    /// recorded in the ledger, naming that time and its sequence number: the
    /// clock was set back, or a line was written with a clock set ahead.
    /// Spends, previews, `permits` and `status` give it.
    #[must_use]
    pub(crate) fn clock_warning(&self, now: OffsetDateTime) -> Option<String> {
        clock_rollback_warning(now, self.rollback_latest())
    }

    pub(super) fn check_next_witness(&self, state: &StateDir, id: &str) -> Result<(), Error> {
        check_projected_witness_size(
            state,
            id,
            &self.path,
            self.tip.as_ref().map_or(0, |tip| tip.seq) + 1,
            &self.tally.spent,
        )
    }
}

pub(super) fn verified_snapshot(
    path: &Path,
    state: &StateDir,
) -> Result<(LoadedPass, LedgerView), Error> {
    visit_verified_snapshot(path, state, &mut |_| Ok(()))
}

pub(super) fn visit_verified_snapshot(
    path: &Path,
    state: &StateDir,
    visit: &mut Visitor<'_>,
) -> Result<(LoadedPass, LedgerView), Error> {
    let mut loaded = load(path)?;
    let view = visit_view(&loaded, state, false, visit)?;
    state.observe_revision(&mut loaded);
    if let WitnessStatus::NotChecked { reason } = view.witness {
        return Err(Error::WitnessUnavailable {
            pass_id: loaded.pass.id,
            dir: state.path().ok().map(Path::to_path_buf),
            detail: reason,
        });
    }
    Ok((loaded, view))
}

pub(super) fn preview_snapshot(
    path: &Path,
    state: &StateDir,
) -> Result<(LoadedPass, LedgerView), Error> {
    visit_preview_snapshot(path, state, &mut |_| Ok(()))
}

/// The snapshot a read-only preflight (`capacity`) decides from: verified
/// and witnessed, like a preview, but it needs no write access to the state
/// directory or the ledger, as `permits` and `rehearse` need none.
pub(super) fn read_preflight_snapshot(
    path: &Path,
    state: &StateDir,
) -> Result<(LoadedPass, LedgerView), Error> {
    let (loaded, view) = visit_verified_snapshot(path, state, &mut |_| Ok(()))?;
    view.check_witnessed(path, &loaded.pass.id)?;
    Ok((loaded, view))
}

pub(super) fn visit_preview_snapshot(
    path: &Path,
    state: &StateDir,
    visit: &mut Visitor<'_>,
) -> Result<(LoadedPass, LedgerView), Error> {
    let (loaded, view) = visit_verified_snapshot(path, state, visit)?;
    view.check_witnessed(path, &loaded.pass.id)?;
    check_preview_write_access(path, &view.path, view.exists, state, &loaded.pass.id)?;
    Ok((loaded, view))
}

pub(super) fn check_preview_write_access(
    pass: &Path,
    ledger: &Path,
    exists: bool,
    state: &StateDir,
    id: &str,
) -> Result<(), Error> {
    state.preview_write_access(id)?;
    if exists {
        open_no_follow(ledger, OpenOptions::new().append(true))?;
    } else {
        crate::files::writable_directory(
            pass.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new(".")),
        )?;
    }
    Ok(())
}

/// What a spend learned from the witness under the locks: where the ledger
/// is, the warnings, and the witness to write when it is going to record.
pub(super) struct Prepared {
    pub(super) here: String,
    pub(super) warnings: Vec<String>,
    pub(super) witness: Option<Witnessed>,
}

/// Compare the locked ledger with its witness before a decision. Nothing
/// is written: a spend that refuses leaves the state directory as it was.
/// [`commit_prepared`] writes the witness (when it is behind, moved or, for
/// a ledger with no entries yet, missing) and the notes, once the spend is
/// going to record.
///
/// # Errors
/// As [`compare`], and [`Error::LedgerUnwitnessed`] for a ledger with
/// entries and no witness: nothing is written until it is adopted.
pub(super) fn prepare_witness(
    pass_path: &Path,
    locked: &Locked,
    state: &StateDir,
) -> Result<Prepared, Error> {
    let id = &locked.loaded.pass.id;
    let here = ledger_identity(&locked.path);
    let (status, moved) = compare(
        pass_path,
        &locked.path,
        Some(&locked.parsed),
        locked.witness.as_ref(),
        state,
        id,
    )?;
    let mut warnings = warnings(&status, moved.as_ref(), (id, pass_path), locked.parsed.seq);
    if status == WitnessStatus::Missing {
        // This call started the ledger, or an earlier first spend left only
        // its header (the entry could not be written): it has no witness
        // because it holds nothing yet, not because it came from somewhere
        // else, and there is no history to lose.
        warnings.clear();
    }
    warnings.extend(crate::files::shared_directory_warning(pass_path));
    warnings.extend(crate::files::future_mtime_warning(pass_path));
    warnings.extend(state.peek_pass_file(&locked.loaded));
    unwitnessed::check(pass_path, &locked.path, id, &status, locked.parsed.seq)?;
    let witness = (status != WitnessStatus::Matches || moved.is_some()).then(|| Witnessed {
        ledger: here.clone(),
        seq: locked.parsed.seq,
        tail: locked.parsed.tail(),
        totals: locked.parsed.tally.spent.clone(),
        updated: locked
            .parsed
            .last_time
            .map(stamp)
            .or_else(|| locked.witness.as_ref().map(|w| w.updated.clone()))
            .unwrap_or_else(|| stamp(OffsetDateTime::UNIX_EPOCH)),
        test_clock: locked.parsed.rehearsal_witness(false),
    });
    Ok(Prepared {
        here,
        warnings,
        witness,
    })
}

/// A refusal writes nothing, with one exception: a pass that says it is
/// revoked is remembered as revoked, so that putting an older, unrevoked
/// copy back is refused (`revoked-earlier`). The note is written only in a
/// state directory that already exists.
pub(super) fn remember_revocation(state: &StateDir, loaded: &LoadedPass) {
    if loaded.pass.approval.revoked {
        state.note_revision(loaded);
    }
}

/// Write what [`prepare_witness`] held back, once the spend is going to
/// record: the notes of the pass file and its revision, and the witness.
pub(super) fn commit_prepared(
    state: &StateDir,
    locked: &Locked,
    witness: Option<&Witnessed>,
) -> Result<(), Error> {
    // One replace of the state file: the notes and the witness together.
    state.commit(&locked.loaded, witness)
}
