use super::*;
use crate::error::shell_path;

/// The result of an adoption.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AdoptOutcome {
    /// The situation that was resolved.
    pub case: AdoptCase,
    /// The adoption as recorded in the ledger.
    pub adoption: Adoption,
    /// The ledger file.
    pub ledger: PathBuf,
    /// True when the ledger was missing and a new one was started.
    pub created: bool,
    /// The pass id.
    pub pass_id: String,
    /// The totals after the adoption (spends and carried amounts).
    pub totals: BTreeMap<String, u64>,
    /// The counters whose carried total came from the note of a damaged
    /// witness (with `--carry-noted-totals`), and that noted total: the
    /// verified total was higher than the witness's. Empty otherwise.
    pub from_note: BTreeMap<String, u64>,
    /// When the witness proved a rehearsal ([`Witnessed::test_clock`]):
    /// whether its totals, rehearsal units, were dropped or carried.
    /// `None` when it proved none, and under a test clock without a choice
    /// (a rehearsal adopting its own units).
    pub rehearsal: Option<RehearsalTotals>,
}

/// What an adoption does with the totals of a witness that may count a
/// rehearsal.
///
/// A witness written for a ledger of test-clock lines only is marked
/// ([`Witnessed::test_clock`]). The mark is a hint: it makes an adoption on
/// the real clock refuse by default, but it never lowers a count. Only
/// [`RehearsalTotals::Drop`] lowers one, and only after the rehearsal
/// ledger it names proves the rehearsal (see [`adopt_guarded_rehearsal`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum RehearsalTotals {
    /// On the real clock, refuse an adoption from a marked witness and say
    /// what the choices do; otherwise adopt as before.
    #[default]
    Refuse,
    /// Carry nothing from the witness, when the rehearsal ledger at this
    /// path, moved aside from beside the pass, proves that every unit the
    /// witness counts was a rehearsal: the rehearsal spent nothing real.
    Drop(PathBuf),
    /// Carry them: the rehearsal units count against the ceilings.
    Carry,
}

impl RehearsalTotals {
    pub(super) const fn drops(this: Option<&Self>) -> bool {
        matches!(this, Some(Self::Drop(_)))
    }
}

/// The adoption choices: see [`adopt_guarded_rehearsal`].
#[derive(Clone, Debug, Default)]
pub(super) struct AdoptFlags {
    pub(super) carry_noted: bool,
    pub(super) rehearsal: RehearsalTotals,
    /// `adopt --checkpoint`: the retained checkpoint to act on.
    pub(super) checkpoint: Option<checkpoint::Given>,
}

impl AdoptFlags {
    pub(super) fn checkpoint(&self) -> Option<&Checkpoint> {
        self.checkpoint.as_ref().map(|g| &g.checkpoint)
    }

    /// With a checkpoint: the refusal when it cannot be acted on, checked
    /// before anything is locked or created, or the gap it shows.
    pub(super) fn check_checkpoint(
        &self,
        loaded: &LoadedPass,
    ) -> Result<Option<CheckpointGap>, Error> {
        let Some(given) = &self.checkpoint else {
            return Ok(None);
        };
        if let RehearsalTotals::Drop(_) = self.rehearsal {
            return Err(Error::Usage(
                "--checkpoint and --drop-rehearsal cannot be used together: a checkpoint's totals may count the rehearsal's units. Adopt with --drop-rehearsal first, then run `hallpass doctor --pass PASS --checkpoint CHECKPOINT` again; nothing was recorded".to_owned(),
            ));
        }
        given.behind(loaded).map(Some)
    }
}

/// What this adoption does with the totals of `witness` as a rehearsal's,
/// or `None` when it treats them as any totals; the refusals of
/// [`adopt_guarded_rehearsal`].
pub(super) fn rehearsal_totals(
    witness: Option<&Witnessed>,
    flags: &AdoptFlags,
    noted: bool,
    pass_path: &Path,
    id: &str,
) -> Result<Option<RehearsalTotals>, Error> {
    let pass = crate::witness::quote_path(pass_path);
    match &flags.rehearsal {
        RehearsalTotals::Drop(file) => {
            let Some(w) = witness.filter(|w| w.seq > 0) else {
                return Err(Error::Usage(format!(
                    "--drop-rehearsal: there is no witness of any entry for pass `{id_s}`, so there is nothing to drop; nothing was recorded. Run `hallpass ledger adopt --pass {pass} --preview` without it",
                    id_s = crate::error::short_id(id)
                )));
            };
            if noted {
                return Err(Error::Usage(format!(
                    "--drop-rehearsal: the witness of pass `{id_s}` was found damaged, so it cannot show which entries it counts; nothing was recorded. Run `hallpass ledger adopt --pass {pass} --preview --carry-noted-totals` without --drop-rehearsal",
                    id_s = crate::error::short_id(id)
                )));
            }
            prove_rehearsal(file, &ledger_path(pass_path), w, id)?;
            Ok(Some(flags.rehearsal.clone()))
        }
        RehearsalTotals::Carry => {
            if witness.is_some_and(|w| w.test_clock) {
                return Ok(Some(RehearsalTotals::Carry));
            }
            Err(Error::Usage(format!(
                "--carry-rehearsal: the witness of pass `{id_s}` does not show a rehearsal (hallpass marks a witness when every entry it counts was recorded under a test clock), so its totals are carried as they are; nothing was recorded. Run `hallpass ledger adopt --pass {pass} --preview` without it",
                id_s = crate::error::short_id(id)
            )))
        }
        RehearsalTotals::Refuse => {
            let Some(w) = witness.filter(|w| w.test_clock) else {
                return Ok(None);
            };
            if w.totals.values().all(|n| *n == 0) || clock::marker().is_some() {
                return Ok(None);
            }
            Err(Error::Usage(format!(
                "the witness of pass `{id_s}` marks a rehearsal: it was written for a ledger whose entries, to sequence {}, were all recorded under a test clock (HALLPASS_UNSAFE_TEST_CLOCK), so its totals (spent: {}) look like rehearsal units. This adoption uses the real clock and would carry them into the live count, so nothing was recorded. If you moved the rehearsal ledger aside, run `hallpass ledger adopt --pass {pass} --preview --drop-rehearsal REHEARSAL_LEDGER` with that file: hallpass checks that it is the witnessed ledger and that every entry is a rehearsal, then carries nothing. To count the units against the ceilings, use --carry-rehearsal instead",
                w.seq,
                totals_text(&w.totals),
                id_s = crate::error::short_id(id)
            )))
        }
    }
}

/// Check that `file`, given with `--drop-rehearsal`, proves that `w`
/// counts only a rehearsal: it is a ledger of pass `id`, opened under the
/// rules for any ledger, other than the one beside the pass (`ledger`), its
/// whole chain verifies, it ends with the line the witness recorded, every
/// entry is a test-clock line, no adoption in it carried an amount, and its
/// totals are the witness's. Any doubt refuses: the mark alone is not proof.
pub(super) fn prove_rehearsal(
    file: &Path,
    ledger: &Path,
    w: &Witnessed,
    id: &str,
) -> Result<(), Error> {
    let refuse = |why: String| {
        Error::Usage(format!(
            "--drop-rehearsal: {} does not prove that the witness of pass `{id_s}` counts only a rehearsal: {why}. Nothing was recorded. Give the rehearsal ledger that was moved aside from beside the pass, unchanged; if there is none, the totals stay counted: adopt without --drop-rehearsal, or use a pass with a new id",
            crate::witness::quote_path(file),
            id_s = crate::error::short_id(id)
        ))
    };
    if let (Ok(a), Ok(b)) = (fs::canonicalize(file), fs::canonicalize(ledger))
        && a == b
    {
        return Err(refuse(
            "it is the ledger beside the pass, not one moved aside".to_owned(),
        ));
    }
    let parsed = match inspect_candidate(file, Some(w.seq)).and_then(|p| p.for_pass(file, id)) {
        Ok(parsed) => parsed,
        Err(e @ Error::LockTimeout { .. }) => return Err(e),
        Err(e) => {
            return Err(refuse(format!(
                "it is not an intact ledger of this pass ({e})"
            )));
        }
    };
    if parsed.seq != w.seq || parsed.tail() != w.tail {
        let why = if parsed.prefix == Some((w.seq, w.tail)) {
            format!(
                "it holds entries after sequence {}, the last one the witness recorded",
                w.seq
            )
        } else {
            format!(
                "it does not end with the line the witness recorded (sequence {}), so it is not the witnessed ledger",
                w.seq
            )
        };
        return Err(refuse(why));
    }
    if let Some(seq) = parsed.real_clock_seq {
        return Err(refuse(format!(
            "entry {seq} was recorded at the real time, so it may be live work"
        )));
    }
    if let Some(seq) = parsed.carried_seq {
        return Err(refuse(format!(
            "the adoption at entry {seq} carried an amount, which may be live work"
        )));
    }
    if parsed.test_clock_seq.is_none() || !same_totals(&parsed.tally.spent, &w.totals) {
        return Err(refuse(format!(
            "its totals (spent: {}) are not the witness's (spent: {})",
            totals_text(&parsed.tally.spent),
            totals_text(&w.totals)
        )));
    }
    Ok(())
}

/// Read-only adoption snapshot and its guarded-apply token.
#[derive(Clone, Debug)]
pub struct AdoptPreview {
    /// The recovery situation.
    pub case: AdoptCase,
    /// Pass ID.
    pub pass_id: String,
    /// Present ledger sequence, or zero if absent.
    pub seq: u64,
    /// Present totals.
    pub present: BTreeMap<String, u64>,
    /// Additional amounts to carry from the witness.
    pub carried: BTreeMap<String, u64>,
    /// Projected totals after adoption.
    pub totals: BTreeMap<String, u64>,
    /// Witness used by the snapshot.
    pub previous: Option<Witnessed>,
    /// Opaque versioned reviewed-state token.
    pub token: String,
    /// As [`AdoptOutcome::from_note`].
    pub from_note: BTreeMap<String, u64>,
    /// A file at the other path where the witness last saw the ledger,
    /// that hallpass read and found is not this pass's intact ledger
    /// (damaged, for another id), and why: the witness may be behind it, so
    /// the carried totals may be too low. `None` otherwise (a file it could
    /// not read refuses the adoption instead).
    pub last_seen_unchecked: Option<(PathBuf, String)>,
    /// As [`AdoptOutcome::rehearsal`].
    pub rehearsal: Option<RehearsalTotals>,
    /// The checkpoint the adoption acts on (`adopt --checkpoint`), if any.
    pub checkpoint: Option<Checkpoint>,
    /// What that checkpoint shows about the ledger: the lines it proves are
    /// its own, and the carry.
    pub checkpoint_gap: Option<CheckpointGap>,
}

impl AdoptPreview {
    /// Whether this adoption would accept a ledger that may lack lines, and
    /// so caller references, that hallpass had recorded. After it, every
    /// guarded spend (`--require-new-ref`) on this ledger is refused as
    /// `reference-inconclusive` until a reference reconciliation follows, as
    /// for [`Adoption::makes_references_inconclusive`].
    #[must_use]
    pub fn makes_references_inconclusive(&self) -> bool {
        self.checkpoint.is_some()
            || reference::may_lose_references(
                &self.carried,
                self.previous.as_ref(),
                clock::marker().is_none(),
            )
    }
}

impl Adoption {
    /// Whether this adoption accepted a ledger that may lack lines, and so
    /// caller references, that hallpass had recorded: it carried an amount,
    /// or recorded a previous witness of at least one line. From it on,
    /// every guarded spend (`--require-new-ref`) on this ledger is refused
    /// as `reference-inconclusive`, until a reference reconciliation
    /// (`hallpass ledger references`) names it or a later such adoption.
    #[must_use]
    pub fn makes_references_inconclusive(&self) -> bool {
        self.checkpoint.is_some()
            || reference::may_lose_references(
                &self.carried,
                self.previous.as_ref(),
                !self.test_clock,
            )
    }
}

/// The refusal when the ledger and its witness agree, for `adopt` and its
/// preview alike.
pub(super) fn nothing_to_adopt(ledger: &Path, pass_path: &Path) -> Error {
    Error::Usage(format!(
        "the ledger {} matches its witness, so there is nothing to adopt. Adopt only after the ledger was lost or changed, or when it has no witness; run `hallpass status` to see the current count. If the ledger and the state directory were both restored from an older copy, run `hallpass doctor --pass {} --checkpoint CHECKPOINT` with a checkpoint you retained elsewhere. Nothing was recorded",
        shell_path(ledger),
        shell_path(pass_path)
    ))
}

pub(super) fn carry(
    present: &BTreeMap<String, u64>,
    witness: Option<&Witnessed>,
) -> BTreeMap<String, u64> {
    let mut carried = BTreeMap::new();
    if let Some(w) = witness {
        for (counter, n) in &w.totals {
            let have = present.get(counter).copied().unwrap_or(0);
            if *n > have {
                carried.insert(counter.clone(), n - have);
            }
        }
    }
    carried
}

/// The previous witness as the adoption line records it, and whether it
/// records it as a rehearsal's: only when the rehearsal ledger proved it
/// (`Drop`), on the real clock. The witness's own mark is a hint only.
pub(super) fn recorded_previous(
    witness: Option<Witnessed>,
    rehearsal: Option<&RehearsalTotals>,
) -> (bool, Option<Witnessed>) {
    let proved = RehearsalTotals::drops(rehearsal) && clock::marker().is_none();
    let previous = witness.map(|mut w| {
        w.test_clock = proved;
        w
    });
    (proved, previous)
}

/// What an adoption carries over `present` from `witness` (or `raised`, the
/// witness with noted totals), and which counters the note raised: nothing
/// when it drops a rehearsal's units.
pub(super) fn adoption_carry(
    present: &BTreeMap<String, u64>,
    raised: Option<&Witnessed>,
    witness: Option<&Witnessed>,
    rehearsal: Option<&RehearsalTotals>,
) -> (BTreeMap<String, u64>, BTreeMap<String, u64>) {
    if RehearsalTotals::drops(rehearsal) {
        return (BTreeMap::new(), BTreeMap::new());
    }
    (
        carry(present, raised.or(witness)),
        raised_counters(raised, witness),
    )
}

/// The counters `raised` (the witness with noted totals) carries above the
/// witness itself, with the noted total.
pub(super) fn raised_counters(
    raised: Option<&Witnessed>,
    witness: Option<&Witnessed>,
) -> BTreeMap<String, u64> {
    let (Some(raised), Some(w)) = (raised, witness) else {
        return BTreeMap::new();
    };
    raised
        .totals
        .iter()
        .filter(|(c, n)| **n > w.totals.get(*c).copied().unwrap_or(0))
        .map(|(c, n)| (c.clone(), *n))
        .collect()
}

/// Note where an adoption replaced the history the witness recorded, so
/// that a copy of that history is later named as one.
pub(super) fn note_fork(
    state: &StateDir,
    id: &str,
    line: &AdoptLine,
    text: &str,
    now: OffsetDateTime,
) {
    state.record_fork(
        id,
        Fork {
            seq: line.seq,
            hash: Digest::of(text.as_bytes()).to_string(),
            prev: line.prev.clone(),
            time: stamp(now),
        },
    );
}

/// The witness to carry totals from when a command proved this witness
/// damaged (a note in the state directory matches its bytes): refused
/// without `carry_noted`; with it, the witness with, per counter, the
/// higher of its own and the verified total noted. `None` when there is no
/// note, so the witness is used as it is.
pub(super) fn noted_totals(
    state: &StateDir,
    id: &str,
    witness: Option<&Witnessed>,
    carry_noted: bool,
    pass_path: &Path,
) -> Result<Option<Witnessed>, Error> {
    let note = witness.and_then(|_| state.noted_damage(id));
    let (Some(w), Some(note)) = (witness, note) else {
        if carry_noted {
            return Err(Error::Usage(format!(
                "--carry-noted-totals: no damage is noted for the witness of pass `{id_s}`, so there are no noted totals to carry; nothing was recorded. Run `hallpass ledger adopt --pass {} --preview` without it",
                shell_path(pass_path),
                id_s = crate::error::short_id(id)
            )));
        }
        return Ok(None);
    };
    if !carry_noted {
        return Err(state.noted_as_damaged(
            id,
            &format!(
                "a command found that it records spent: {1} at sequence {2}, while the verified ledger had spent: {3} there, and an adoption would carry those totals. Put the ledger back beside the pass, or a backup that holds sequence {2}. If no copy is left, run `hallpass ledger adopt --pass {0} --preview --carry-noted-totals`, review it, then `hallpass ledger adopt --pass {0} --reason \"...\" --carry-noted-totals --token TOKEN`: it carries, per counter, the higher of the two totals",
                shell_path(pass_path),
                totals_text(&note.recorded),
                note.seq,
                totals_text(&note.verified)
            ),
        ));
    }
    let mut raised = w.clone();
    for (counter, n) in &note.verified {
        let total = raised.totals.entry(counter.clone()).or_insert(0);
        *total = (*total).max(*n);
    }
    Ok(Some(raised))
}

pub(super) fn adoption_token(
    loaded: &LoadedPass,
    path: &Path,
    parsed: Option<&Parsed>,
    witness: Option<&Witnessed>,
    checkpoint: Option<&Checkpoint>,
) -> String {
    let w = witness.map(|w| WitnessLine {
        ledger: w.ledger.clone(),
        seq: w.seq,
        tail: w.tail.to_string(),
        totals: w.totals.clone(),
        updated: w.updated.clone(),
        test_clock: (w.test_clock && clock::marker().is_none()).then_some(true),
    });
    let mut input = serde_json::json!({"version": 1, "pass_id": loaded.pass.id, "pass_digest": loaded.digest.to_string(), "ledger": ledger_identity(path), "exists": parsed.is_some(), "seq": parsed.map_or(0, |p| p.seq), "tail": parsed.map(|p| p.tail.to_string()), "witness": w });
    // Only an adoption that acts on a checkpoint commits to it, so every
    // other token is as before.
    if let (Some(cp), Some(map)) = (checkpoint, input.as_object_mut()) {
        map.insert("checkpoint".to_owned(), serde_json::json!(cp));
    }
    format!("v1:{}", Digest::of(input.to_string().as_bytes()))
}

/// Refuse an adoption token that is not shaped like one `adopt --preview`
/// prints (`v1:` and a digest), before any lock is taken.
pub(super) fn check_token_shape(token: &str, pass_path: &Path) -> Result<(), Error> {
    if token
        .strip_prefix("v1:")
        .is_some_and(|d| d.parse::<Digest>().is_ok())
    {
        return Ok(());
    }
    Err(Error::Usage(format!(
        "`{token}` is not an adoption token (a token looks like v1:sha256:<64 hex digits>); nothing was recorded. Run `hallpass ledger adopt --pass {} --preview` and use the token it prints",
        shell_path(pass_path)
    )))
}

/// The refusal for a well-formed token that no longer matches.
pub(super) fn stale_token(pass_path: &Path) -> Error {
    Error::Usage(format!(
        "the adoption token is stale: the pass, the ledger or the witness changed since that preview; nothing was recorded. Run `hallpass ledger adopt --pass {} --preview` again and use the new token",
        shell_path(pass_path)
    ))
}

/// Inspect an adoptable state without creating files or locks.
///
/// # Errors
/// If the state is not adoptable or any evidence is invalid.
#[cfg(test)]
pub fn preview_adopt(pass_path: &Path, state: &StateDir) -> Result<AdoptPreview, Error> {
    preview_adopt_with(pass_path, state, false)
}

/// [`preview_adopt`], and with `carry_noted` the preview of an adoption
/// that carries the totals noted for a damaged witness (see
/// [`adopt_guarded_with`]).
///
/// # Errors
/// As [`preview_adopt`]; a witness noted as damaged without `carry_noted`
/// ([`Error::WitnessUnavailable`]); `carry_noted` with no such note.
pub fn preview_adopt_with(
    pass_path: &Path,
    state: &StateDir,
    carry_noted: bool,
) -> Result<AdoptPreview, Error> {
    preview_adopt_rehearsal(pass_path, state, carry_noted, RehearsalTotals::Refuse)
}

/// [`preview_adopt_with`], and with `rehearsal` the preview of an adoption
/// that drops or carries the totals of a witness that proves a rehearsal
/// (see [`adopt_guarded_rehearsal`]).
///
/// # Errors
/// As [`preview_adopt_with`]; on the real clock, a witness that proves a
/// rehearsal with [`RehearsalTotals::Refuse`] ([`Error::Usage`]); another
/// choice when the witness proves no rehearsal ([`Error::Usage`]).
pub fn preview_adopt_rehearsal(
    pass_path: &Path,
    state: &StateDir,
    carry_noted: bool,
    rehearsal: RehearsalTotals,
) -> Result<AdoptPreview, Error> {
    preview_adopt_flags(
        pass_path,
        state,
        &AdoptFlags {
            carry_noted,
            rehearsal,
            checkpoint: None,
        },
    )
}

/// [`preview_adopt_rehearsal`] for `adopt --checkpoint`: the preview of an
/// adoption that acts on the retained checkpoint in `checkpoint` (read as
/// [`read_checkpoint`] and `ledger verify` read it).
///
/// The checkpoint must show that the ledger is behind it: the ledger (or a
/// missing one) ends before the checkpointed sequence, no adoption in it
/// acted on this checkpoint yet, the checkpoint records totals, and the
/// ledger counts no counter higher than they do. The adoption then
/// carries, per counter, what the checkpoint's totals record beyond the
/// ledger's (and beyond what the witness carries, in the other adoption
/// cases), so no count goes down. Its case is
/// [`AdoptCase::CheckpointBehind`] when the ledger and witness agree.
///
/// The checkpoint proves only that the ledger once held more entries;
/// nothing authenticates its totals beyond the operator who kept it. A
/// higher count is the safe side for spending; a total edited lower would
/// carry too little. The adoption always makes references inconclusive
/// ([`AdoptPreview::makes_references_inconclusive`]).
///
/// # Errors
/// As [`preview_adopt_rehearsal`]; a checkpoint that cannot be read; a
/// ledger that holds the checkpointed line, already adopted it, records
/// another history at it, or counts more than it records; a checkpoint
/// without totals or for another pass; `--drop-rehearsal` with it (all
/// [`Error::Usage`], naming the next step).
pub fn preview_adopt_checkpoint(
    pass_path: &Path,
    state: &StateDir,
    carry_noted: bool,
    rehearsal: RehearsalTotals,
    checkpoint: &Path,
) -> Result<AdoptPreview, Error> {
    preview_adopt_flags(
        pass_path,
        state,
        &AdoptFlags {
            carry_noted,
            rehearsal,
            checkpoint: Some(checkpoint::Given::read(checkpoint)?),
        },
    )
}

#[allow(clippy::too_many_lines)]
pub(super) fn preview_adopt_flags(
    pass_path: &Path,
    state: &StateDir,
    flags: &AdoptFlags,
) -> Result<AdoptPreview, Error> {
    let loaded = load(pass_path)?;
    let gap = flags.check_checkpoint(&loaded)?;
    let id = &loaded.pass.id;
    let path = ledger_path(pass_path);
    let file = if exists(&path)? {
        let file = open_no_follow(&path, OpenOptions::new().read(true))?;
        check_private(&path, &file)?;
        lock_shared(&file, &path)?;
        Some(file)
    } else {
        None
    };
    let witness = if file.is_some() {
        state.read_for_adoption(id)?
    } else {
        state.read(id)?
    };
    let parsed = file
        .as_ref()
        .map(|f| {
            parse_ledger(
                &path,
                BufReader::new(f),
                id,
                false,
                witness.as_ref().map(|w| w.seq),
            )
        })
        .transpose()?;
    if let Some(parsed) = &parsed {
        clock::check_kind(&path, parsed)?;
    }
    let case = match compare(
        pass_path,
        &path,
        parsed.as_ref(),
        witness.as_ref(),
        state,
        id,
    ) {
        Err(Error::LedgerMissing(_)) => {
            refuse_fork(pass_path, &path, witness.as_ref(), state, id)?;
            AdoptCase::LedgerMissing
        }
        Err(Error::LedgerChanged { .. }) => {
            refuse_fork(pass_path, &path, witness.as_ref(), state, id)?;
            AdoptCase::LedgerChanged
        }
        Ok((WitnessStatus::Missing, _)) => AdoptCase::NoWitness,
        Ok(_) if flags.checkpoint.is_some() => AdoptCase::CheckpointBehind,
        Ok(_) => return Err(nothing_to_adopt(&path, pass_path)),
        // The verified ledger beside the pass contradicts the witness: the
        // ledger holds the count, and the adoption replaces the witness.
        Err(e) if state.is_damage(id, &e) => AdoptCase::NoWitness,
        Err(e) => return Err(e),
    };
    if let (Some(given), Some(gap), Some(parsed)) = (&flags.checkpoint, &gap, &parsed) {
        given.still_behind(gap, parsed, pass_path)?;
    }
    check_preview_write_access(pass_path, &path, parsed.is_some(), state, id)?;
    // The token covers a damaged witness; the adoption carries nothing from
    // it.
    let read = witness.clone();
    let witness = if case == AdoptCase::NoWitness {
        None
    } else {
        witness
    };
    let present = parsed
        .as_ref()
        .map_or_else(BTreeMap::new, |p| p.tally.spent.clone());
    let raised = noted_totals(state, id, witness.as_ref(), flags.carry_noted, pass_path)?;
    let rehearsal = rehearsal_totals(witness.as_ref(), flags, raised.is_some(), pass_path, id)?;
    let (mut carried, from_note) = adoption_carry(
        &present,
        raised.as_ref(),
        witness.as_ref(),
        rehearsal.as_ref(),
    );
    if let Some(gap) = &gap {
        checkpoint::Given::raise(gap, &mut carried);
    }
    // As the adoption line will record it: a proved rehearsal, on the
    // real clock.
    let mut totals = present.clone();
    for (counter, n) in &carried {
        let _ = add(&mut totals, counter, *n);
    }
    let seq = parsed.as_ref().map_or(0, |p| p.seq);
    check_projected_witness_size(state, id, &path, seq + 1, &totals)?;
    let token = adoption_token(
        &loaded,
        &path,
        parsed.as_ref(),
        read.as_ref(),
        flags.checkpoint(),
    );
    let last_seen_unchecked = match (&case, &witness) {
        (AdoptCase::LedgerMissing | AdoptCase::LedgerChanged, Some(w)) => {
            match last_seen_ledger(&path, w, id)? {
                LastSeen::Unchecked(at, why) => Some((at, why)),
                _ => None,
            }
        }
        _ => None,
    };
    let (_, previous) = recorded_previous(witness, rehearsal.as_ref());
    Ok(AdoptPreview {
        case,
        pass_id: id.clone(),
        seq,
        present,
        carried,
        totals,
        previous,
        token,
        from_note,
        last_seen_unchecked,
        rehearsal,
        checkpoint: flags.checkpoint().cloned(),
        checkpoint_gap: gap,
    })
}

// The next tail hash and UTC timestamp have fixed serialized widths.
pub(super) fn check_projected_witness_size(
    state: &StateDir,
    id: &str,
    path: &Path,
    next_seq: u64,
    totals: &BTreeMap<String, u64>,
) -> Result<(), Error> {
    state.prepare(
        id,
        &Witnessed {
            ledger: ledger_identity(path),
            seq: next_seq,
            tail: Digest::of(b""),
            totals: totals.clone(),
            updated: stamp(OffsetDateTime::UNIX_EPOCH),
            // The longer witness, when a write now may mark it.
            test_clock: clock::marker().is_some(),
        },
    )?;
    Ok(())
}

/// The case an adoption under `locked` resolves, or why there is none. A
/// changed ledger is refused as for a missing one (see
/// `lock_for_writing_inner`) while the ledger the witness last saw is intact
/// elsewhere.
pub(super) fn locked_adopt_case(
    pass_path: &Path,
    locked: &Locked,
    state: &StateDir,
    id: &str,
    checkpoint: bool,
) -> Result<AdoptCase, Error> {
    if locked.created {
        if checkpoint && locked.witness.as_ref().is_none_or(|w| w.seq == 0) {
            return Ok(AdoptCase::CheckpointBehind);
        }
        return Ok(AdoptCase::LedgerMissing);
    }
    let witness = locked.witness.as_ref();
    match compare(
        pass_path,
        &locked.path,
        Some(&locked.parsed),
        witness,
        state,
        id,
    ) {
        Err(Error::LedgerChanged { .. }) => {
            refuse_fork(pass_path, &locked.path, witness, state, id)?;
            Ok(AdoptCase::LedgerChanged)
        }
        Ok((WitnessStatus::Missing, _)) => Ok(AdoptCase::NoWitness),
        Ok(_) if checkpoint => Ok(AdoptCase::CheckpointBehind),
        Ok(_) => Err(nothing_to_adopt(&locked.path, pass_path)),
        Err(e) if state.is_damage(id, &e) => Ok(AdoptCase::NoWitness),
        Err(e) => Err(e),
    }
}

/// Acknowledge, with a reason, a ledger that hallpass would otherwise
/// refuse or warn about, and record that acknowledgment in the ledger.
///
/// - The ledger is missing but the witness recorded spends: a new ledger is
///   started, and the adoption carries the witness's totals.
/// - The ledger does not hold the line the witness recorded: the adoption
///   is appended, carrying, per counter, whatever the witness recorded
///   beyond what the ledger holds.
/// - The ledger has no witness: the adoption is appended, carrying nothing.
///
/// In each case the witness then records the new last line. An adoption
/// never lowers a count below what the witness recorded; a new budget is a
/// raised ceiling in the pass or a new pass. The window is not checked: an
/// adoption records, it permits nothing.
///
/// # Errors
///
/// [`Error::Usage`] when the reason is missing or not one plain line, or
/// when there is nothing to adopt (the ledger matches its witness, or there
/// is neither a ledger nor a witnessed spend). Otherwise as [`spend_in`]: an
/// invalid pass, a damaged or foreign ledger (repair or move it aside
/// first), an unusable state directory, a failed write.
#[cfg(test)]
pub fn adopt(
    pass_path: &Path,
    reason: &str,
    now: OffsetDateTime,
    state: &StateDir,
) -> Result<AdoptOutcome, Error> {
    adopt_guarded(pass_path, reason, now, state, None)
}

/// Adopt with an optional token returned by [`preview_adopt`].
///
/// # Errors
/// As [`adopt`], or a stale preview token.
#[cfg(test)]
pub fn adopt_guarded(
    pass_path: &Path,
    reason: &str,
    now: OffsetDateTime,
    state: &StateDir,
    token: Option<&str>,
) -> Result<AdoptOutcome, Error> {
    adopt_guarded_with(pass_path, reason, now, state, token, false)
}

/// [`adopt_guarded`], choosing what to do with a witness that a command
/// proved damaged against its ledger before the ledger was lost or replaced
/// (hallpass notes that in the state directory).
///
/// Without `carry_noted` such an adoption is refused: the witness's totals
/// are known to be wrong. With it, the adoption carries, per counter, the
/// higher of the witness's total and the verified total noted, so no count
/// is lowered. Restoring the ledger, or a backup that holds the noted
/// sequence, is better: it keeps the receipts.
///
/// # Errors
/// As [`adopt_guarded`]; a witness noted as damaged without `carry_noted`
/// ([`Error::WitnessUnavailable`]); `carry_noted` with no such note
/// ([`Error::Usage`]).
#[cfg(test)]
pub fn adopt_guarded_with(
    pass_path: &Path,
    reason: &str,
    now: OffsetDateTime,
    state: &StateDir,
    token: Option<&str>,
    carry_noted: bool,
) -> Result<AdoptOutcome, Error> {
    adopt_guarded_rehearsal(
        pass_path,
        reason,
        now,
        state,
        token,
        carry_noted,
        RehearsalTotals::Refuse,
    )
}

/// [`adopt_guarded_with`], choosing what to do with the totals of a witness
/// that may count a rehearsal.
///
/// A witness marked as a rehearsal's ([`Witnessed::test_clock`]) is a
/// hint. On the real clock, [`RehearsalTotals::Refuse`] refuses an
/// adoption from it: carrying rehearsal units would spend live budget on
/// work that was never sent. [`RehearsalTotals::Carry`] carries them as
/// before. [`RehearsalTotals::Drop`] carries nothing from the witness, only
/// when the file it names proves the rehearsal: a ledger of this pass,
/// other than the one beside the pass, that verifies whole, ends with the
/// line the witness recorded, holds only test-clock entries and no
/// adoption that carried an amount, and has the witness's totals. The
/// mark is not needed for `Drop`, and never enough. Under
/// [`crate::with_test_clock`], `Refuse` carries the totals as any. A
/// witness without the mark is adopted as by [`adopt_guarded_with`].
///
/// # Errors
/// As [`adopt_guarded_with`]; the refusals above, and a `Drop` file that
/// does not prove the rehearsal, naming what failed ([`Error::Usage`]);
/// `Drop` with `carry_noted` ([`Error::Usage`]: a witness found damaged
/// proves nothing).
#[allow(clippy::too_many_arguments)]
pub fn adopt_guarded_rehearsal(
    pass_path: &Path,
    reason: &str,
    now: OffsetDateTime,
    state: &StateDir,
    token: Option<&str>,
    carry_noted: bool,
    rehearsal: RehearsalTotals,
) -> Result<AdoptOutcome, Error> {
    adopt_flags(
        pass_path,
        reason,
        now,
        state,
        token,
        &AdoptFlags {
            carry_noted,
            rehearsal,
            checkpoint: None,
        },
    )
}

/// [`adopt_guarded_rehearsal`] for `adopt --checkpoint`.
///
/// It records the adoption that [`preview_adopt_checkpoint`] previews,
/// carrying what the retained checkpoint in `checkpoint` records beyond
/// the ledger. The adoption line records the checkpoint, so that
/// `doctor --checkpoint` and a second adoption see it was acted on.
///
/// # Errors
/// As [`adopt_guarded_rehearsal`] and [`preview_adopt_checkpoint`]; a
/// ledger that changed under the lock so that it is no longer behind the
/// checkpoint ([`Error::Usage`]).
#[allow(clippy::too_many_arguments)]
pub fn adopt_guarded_checkpoint(
    pass_path: &Path,
    reason: &str,
    now: OffsetDateTime,
    state: &StateDir,
    token: Option<&str>,
    carry_noted: bool,
    rehearsal: RehearsalTotals,
    checkpoint: &Path,
) -> Result<AdoptOutcome, Error> {
    adopt_flags(
        pass_path,
        reason,
        now,
        state,
        token,
        &AdoptFlags {
            carry_noted,
            rehearsal,
            checkpoint: Some(checkpoint::Given::read(checkpoint)?),
        },
    )
}

#[allow(clippy::too_many_lines)]
pub(super) fn adopt_flags(
    pass_path: &Path,
    reason: &str,
    now: OffsetDateTime,
    state: &StateDir,
    token: Option<&str>,
    flags: &AdoptFlags,
) -> Result<AdoptOutcome, Error> {
    check_clock(now)?;
    let gap = if flags.checkpoint.is_some() {
        flags.check_checkpoint(&load(pass_path)?)?
    } else {
        None
    };
    check_reason(reason).map_err(|m| Error::Usage(format!("{m}; nothing was recorded")))?;
    let mut locked = lock_for_writing_inner(
        pass_path,
        state,
        Some(flags),
        token,
        None,
        None,
        &mut |_| Ok(()),
    )?;
    state.note_revision(&locked.loaded);
    let id = locked.loaded.pass.id.clone();
    let here = ledger_identity(&locked.path);
    let case = locked_adopt_case(pass_path, &locked, state, &id, flags.checkpoint.is_some())?;
    if case == AdoptCase::NoWitness {
        // A damaged witness beside a verified ledger: replaced, carrying
        // nothing (the token above covered it).
        locked.witness = None;
    }
    if let (Some(given), Some(gap)) = (&flags.checkpoint, &gap) {
        given.still_behind(gap, &locked.parsed, pass_path)?;
    }
    let raised = noted_totals(
        state,
        &id,
        locked.witness.as_ref(),
        flags.carry_noted,
        pass_path,
    )?;
    let rehearsal = rehearsal_totals(
        locked.witness.as_ref(),
        flags,
        raised.is_some(),
        pass_path,
        &id,
    )?;
    let (mut carried, from_note) = adoption_carry(
        &locked.parsed.tally.spent,
        raised.as_ref(),
        locked.witness.as_ref(),
        rehearsal.as_ref(),
    );
    if let Some(gap) = &gap {
        checkpoint::Given::raise(gap, &mut carried);
    }
    let (proved, previous) = recorded_previous(locked.witness.clone(), rehearsal.as_ref());
    let line = AdoptLine {
        seq: locked.parsed.seq + 1,
        time: rfc3339(now),
        event: "adopt".to_owned(),
        reason: reason.to_owned(),
        digest: locked.loaded.digest.to_string(),
        carried: carried.clone(),
        witness: locked.witness.as_ref().map(|w| WitnessLine {
            ledger: w.ledger.clone(),
            seq: w.seq,
            tail: w.tail.to_string(),
            totals: w.totals.clone(),
            updated: w.updated.clone(),
            test_clock: proved.then_some(true),
        }),
        checkpoint: flags
            .checkpoint
            .as_ref()
            .map(|given| Box::new(given.recorded())),
        test_clock: clock::marker(),
        prev: locked.parsed.tail().to_string(),
    };
    let text = serde_json::to_string(&line).map_err(|e| Error::Usage(e.to_string()))?;
    let mut totals = locked.parsed.tally.spent.clone();
    for (counter, n) in &carried {
        let _ = add(&mut totals, counter, *n);
    }
    let prepared = state.prepare(
        &id,
        &Witnessed {
            ledger: here,
            seq: line.seq,
            tail: Digest::of(text.as_bytes()),
            totals: totals.clone(),
            updated: stamp(now),
            test_clock: carried.is_empty() && locked.parsed.rehearsal_witness(true),
        },
    )?;
    append(&mut locked, &text, "adoption")?;
    if !matches!(case, AdoptCase::NoWitness | AdoptCase::CheckpointBehind) {
        note_fork(state, &id, &line, &text, now);
    }
    state.publish(&id, &prepared)
        .map_err(|e| Error::WitnessUnavailable {
            pass_id: id.clone(),
            dir: state.path().ok().map(Path::to_path_buf),
            detail: format!(
                "the adoption was recorded in the ledger as entry {}, but the witness could not be updated ({e}); fix the state directory and run `hallpass ledger adopt` again",
                line.seq
            ),
        })?;
    Ok(AdoptOutcome {
        case,
        adoption: Adoption {
            seq: line.seq,
            time: now,
            reason: reason.to_owned(),
            digest: locked.loaded.digest,
            carried,
            previous,
            checkpoint: line.checkpoint.as_deref().cloned(),
            test_clock: line.test_clock == Some(true),
        },
        ledger: locked.path.clone(),
        created: locked.created,
        pass_id: id,
        totals,
        from_note,
        rehearsal,
    })
}
