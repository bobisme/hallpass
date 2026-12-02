use super::*;

/// Read what the ledger beside `loaded` has recorded. A missing ledger
/// means nothing was spent. Takes a shared lock, so it never sees half of a
/// spend.
///
/// This reads the ledger only and does not consult the witness, so it
/// cannot tell a lost ledger from an unused one: [`read_ledger`] does.
///
/// # Errors
///
/// A ledger that is a link, not private, damaged, or for another pass id.
#[cfg(test)]
pub fn tally(loaded: &LoadedPass) -> Result<Tally, Error> {
    Ok(read_shared(loaded, false, None)?
        .0
        .map_or_else(Tally::default, |p| p.tally))
}

/// Read and verify the whole ledger beside `loaded` under a shared lock:
/// `None` when there is no ledger. The lock is held as long as the returned
/// file is.
#[cfg(test)]
pub(super) fn read_shared(
    loaded: &LoadedPass,
    collect: bool,
    requested: Option<u64>,
) -> Result<(Option<Parsed>, Option<fs::File>), Error> {
    let path = ledger_path(&loaded.path);
    if !exists(&path)? {
        return Ok((None, None));
    }
    let file = open_no_follow(&path, OpenOptions::new().read(true))?;
    check_private(&path, &file)?;
    lock_shared(&file, &path)?;
    let parsed = parse_ledger(
        &path,
        BufReader::new(&file),
        &loaded.pass.id,
        collect,
        requested,
    )?;
    Ok((Some(parsed), Some(file)))
}

/// Whether anything (even a dangling link) is at `path`.
pub(super) fn exists(path: &Path) -> Result<bool, Error> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(Error::io(path, &e)),
    }
}

/// Whether the ledger at `path`, found absent before `witness` was read,
/// is there now while that witness records lines. A first spend creates the
/// ledger and then writes the witness, so a call that looks for the ledger
/// before it and reads the witness after it sees a witness of recorded lines
/// and no ledger: that is not a missing ledger, and the caller reads the
/// ledger again. A witness of recorded lines read before the ledger is found
/// absent is a ledger that went away after it was written.
pub(super) fn appeared_meanwhile(path: &Path, witness: Option<&Witnessed>) -> Result<bool, Error> {
    if witness.is_some_and(|w| w.seq > 0) {
        exists(path)
    } else {
        Ok(false)
    }
}

/// Compare the ledger (or its absence) with the witness. The errors are the
/// cases that fail closed; the second value is where the witness last saw
/// the ledger, when that was another path.
#[allow(clippy::too_many_lines)] // One comparison with every ledger-and-witness case.
pub(super) fn compare(
    pass_path: &Path,
    ledger: &Path,
    parsed: Option<&Parsed>,
    witness: Option<&Witnessed>,
    state: &StateDir,
    pass_id: &str,
) -> Result<(WitnessStatus, Option<String>), Error> {
    let witness_file = state.state_path(pass_id).unwrap_or_default();
    match (parsed, witness) {
        (None, None) => Ok((WitnessStatus::Fresh, None)),
        (None, Some(w)) if w.seq == 0 => Ok((WitnessStatus::Fresh, None)),
        (None, Some(w)) => Err(missing_ledger(pass_path, ledger, w, witness_file, pass_id)),
        (Some(_), None) => Ok((WitnessStatus::Missing, None)),
        (Some(p), Some(w)) => {
            let here = ledger_identity(ledger);
            let moved = (w.ledger != here).then(|| w.ledger.clone());
            let witnessed = p.prefix == Some((w.seq, w.tail));
            if witnessed {
                // The ledger holds the witnessed line, so its verified
                // totals there are the ones hallpass recorded; a witness
                // that says otherwise was damaged after it was written.
                if let Some(spent) = &p.prefix_spent
                    && !same_totals(spent, &w.totals)
                {
                    // Remember it: once the ledger is lost, nothing else
                    // could show that these totals are wrong.
                    state.record_damage(pass_id, w, w.seq, spent);
                    return Err(state.damaged(
                        pass_id,
                        &format!(
                            "it records spent: {} at sequence {}, but the verified ledger has spent: {} there",
                            totals_text(&w.totals),
                            w.seq,
                            totals_text(spent)
                        ),
                    ));
                }
                let added = p.seq - w.seq;
                let status = if added == 0 {
                    WitnessStatus::Matches
                } else {
                    WitnessStatus::Extended { added }
                };
                return Ok((status, moved));
            }
            // The ledger verifies and holds the line the witness names, but
            // at another sequence: the line records its own sequence, so
            // hallpass wrote it there, and the witness's sequence was
            // changed after it was written.
            if let Some((seq, spent)) = witnessed_line_at(ledger, w) {
                if !same_totals(&spent, &w.totals) {
                    state.record_damage(pass_id, w, seq, &spent);
                }
                return Err(state.damaged(
                    pass_id,
                    &format!(
                        "it records sequence {}, but the line it names is sequence {seq} of the verified ledger, with spent: {} there",
                        w.seq,
                        totals_text(&spent)
                    ),
                ));
            }
            let fork = divergence(ledger, p.seq, &state.forks(pass_id));
            let mut detail = match (w.seq > p.seq, fork) {
                (true, None) => format!(
                    "the witness recorded logical sequence {} (spent: {}) on {}, but this ledger ends at sequence {}: entries were removed, or this is an older copy",
                    w.seq,
                    totals_text(&w.totals),
                    w.updated,
                    p.seq
                ),
                (true, Some(f)) => format!(
                    "the witness recorded logical sequence {} (spent: {}) on {}, but this ledger ends at sequence {} and is a different history from sequence {}: hallpass adopted another copy of the ledger there on {}",
                    w.seq,
                    totals_text(&w.totals),
                    w.updated,
                    p.seq,
                    f.seq,
                    f.time
                ),
                (false, None) => format!(
                    "entry {} is not the line hallpass wrote there on {}: it was edited, or this is a different ledger for the same pass id",
                    w.seq, w.updated
                ),
                (false, Some(f)) => format!(
                    "entry {} is not the line hallpass wrote there on {}: this ledger is a different history from sequence {}, where hallpass adopted another copy of the ledger on {}",
                    w.seq, w.updated, f.seq, f.time
                ),
            };
            if let Some(other) = &moved {
                if Path::new(other).exists() {
                    let _ = write!(
                        detail,
                        "; another ledger for pass `{pass_id_s}` exists at {}: if two pass files share this id, give one of them its own id",
                        crate::error::shell_word(other),
                        pass_id_s = crate::error::short_id(pass_id)
                    );
                } else {
                    let _ = write!(
                        detail,
                        "; the witness last saw the ledger at {}",
                        crate::error::shell_word(other)
                    );
                }
            }
            // A copy of the pass and ledger spent from elsewhere: the ledger
            // the witness last saw is intact, so adopting this one would fork.
            if moved.is_some()
                && let LastSeen::Intact(live) = last_seen_ledger(ledger, w, pass_id)?
            {
                return Err(elsewhere(pass_path, ledger, w, witness_file, pass_id, live));
            }
            Err(Error::LedgerChanged {
                path: ledger.to_path_buf(),
                pass: pass_path.to_path_buf(),
                witness: witness_file,
                detail,
            })
        }
    }
}

/// The adoption at which `ledger` (verified to sequence `seq`) leaves the
/// history hallpass recorded: it holds the line before the adoption, and a
/// different line where the adoption is. `None` when no noted adoption is
/// such a point, or the ledger cannot be read again. Only the words of a
/// refusal depend on this.
pub(super) fn divergence(ledger: &Path, seq: u64, forks: &[Fork]) -> Option<Fork> {
    let forks: Vec<&Fork> = forks.iter().filter(|f| f.seq > 0 && f.seq <= seq).collect();
    if forks.is_empty() {
        return None;
    }
    let wanted: std::collections::BTreeSet<u64> =
        forks.iter().flat_map(|f| [f.seq - 1, f.seq]).collect();
    let mut found = BTreeMap::new();
    // The caller holds a lock on this ledger, so no writer changes it; a
    // second shared lock from this process could wait on the first.
    let file = open_no_follow(ledger, OpenOptions::new().read(true)).ok()?;
    scan_ledger(
        ledger,
        BufReader::new(&file),
        false,
        None,
        Some((&wanted, &mut found)),
        &mut |_| Ok(()),
    )
    .ok()?;
    let written = |seq: u64, hash: &str| {
        found
            .get(&seq)
            .is_some_and(|d: &Digest| d.to_string() == hash)
    };
    forks
        .into_iter()
        .find(|f| written(f.seq - 1, &f.prev) && !written(f.seq, &f.hash))
        .cloned()
}

/// The sequence of the line in `ledger` (verified to its end by the caller,
/// which holds its lock) whose hash is the witness's `tail`, when that is
/// not the witnessed sequence, and the verified totals there. Each line
/// records its own sequence and the hash of the line before it, so such a
/// line is the one hallpass wrote at that sequence, with that history: the
/// witness, not the ledger, was changed. `None` when no line has that hash
/// or the ledger cannot be read again. Read only on the way to a refusal.
pub(super) fn witnessed_line_at(
    ledger: &Path,
    w: &Witnessed,
) -> Option<(u64, BTreeMap<String, u64>)> {
    // The caller holds a lock on this ledger (see `divergence`).
    let file = open_no_follow(ledger, OpenOptions::new().read(true)).ok()?;
    let mut reader = BufReader::new(&file);
    let mut line = Vec::new();
    let mut seq = None;
    let mut header = true;
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line).ok()? == 0 {
            break;
        }
        if line.pop() != Some(b'\n') {
            break;
        }
        if Digest::of(&line) == w.tail {
            seq = Some(if header {
                0
            } else {
                match Line::decode(&line)? {
                    Line::Spend(e) => e.seq,
                    Line::Debit(e) => e.seq,
                    Line::DebitBatch(e) => e
                        .seq
                        .checked_add(u64::try_from(e.units.len().checked_sub(1)?).ok()?)?,
                    Line::Adopt(a) => a.seq,
                    Line::Reconcile(r) => r.seq,
                }
            });
            break;
        }
        header = false;
    }
    let seq = seq.filter(|seq| *seq != w.seq)?;
    let file = open_no_follow(ledger, OpenOptions::new().read(true)).ok()?;
    let parsed = scan_ledger(
        ledger,
        BufReader::new(&file),
        false,
        Some(seq),
        None,
        &mut |_| Ok(()),
    )
    .ok()?;
    (parsed.prefix == Some((seq, w.tail)))
        .then_some(parsed.prefix_spent)
        .flatten()
        .map(|spent| (seq, spent))
}

/// The error for a pass with no ledger beside it whose witness recorded
/// lines: [`Error::LedgerElsewhere`] when the ledger is intact where the
/// witness last saw it, else [`Error::LedgerMissing`].
pub(super) fn missing_ledger(
    pass_path: &Path,
    ledger: &Path,
    w: &Witnessed,
    witness_file: PathBuf,
    pass_id: &str,
) -> Error {
    match last_seen_ledger(ledger, w, pass_id) {
        Ok(LastSeen::Intact(live)) => elsewhere(pass_path, ledger, w, witness_file, pass_id, live),
        Err(e) => e,
        Ok(_) => Error::LedgerMissing(Box::new(MissingLedger {
            path: ledger.to_path_buf(),
            pass: pass_path.to_path_buf(),
            pass_id: pass_id.to_owned(),
            witness: witness_file,
            seq: w.seq,
            last_seen: w.ledger.clone(),
            totals: w.totals.clone(),
            updated: w.updated.clone(),
            // Under a test clock, an adoption carries a rehearsal's units.
            rehearsal: w.test_clock && clock::marker().is_none(),
        })),
    }
}

/// The [`Error::LedgerElsewhere`] refusal for a pass whose ledger at
/// `ledger` is missing or not the history the witness recorded, while
/// `live`, where the witness last saw the ledger, is intact.
pub(super) fn elsewhere(
    pass_path: &Path,
    ledger: &Path,
    w: &Witnessed,
    witness_file: PathBuf,
    pass_id: &str,
    live: LiveLedger,
) -> Error {
    let live_pass = live
        .path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix(".ledger"))
        .filter(|name| !name.is_empty())
        .map(|name| live.path.with_file_name(name))
        .filter(|pass| fs::symlink_metadata(pass).is_ok_and(|m| m.file_type().is_file()));
    let live_path = live.path.clone();
    Error::LedgerElsewhere(Box::new(ElsewhereLedger {
        path: ledger.to_path_buf(),
        pass: pass_path.to_path_buf(),
        pass_id: pass_id.to_owned(),
        witness: witness_file,
        seq: live.seq,
        live: live.path,
        live_pass,
        totals: live.totals,
        updated: w.updated.clone(),
        witness_seq: w.seq,
        expected_exists: exists(ledger).unwrap_or(true),
        stale_seq: stale_prefix_seq(ledger, &live_path),
    }))
}

/// The last sequence of the ledger at `ledger` when it is an older copy of
/// the ledger at `live`: both verify, and `live` holds `ledger`'s last line
/// at that sequence.
pub(super) fn stale_prefix_seq(ledger: &Path, live: &Path) -> Option<u64> {
    // No lock: the caller may hold the lock on `ledger`.
    let scan = |path: &Path, requested: Option<u64>| {
        let file = open_no_follow(path, OpenOptions::new().read(true)).ok()?;
        scan_ledger(
            path,
            BufReader::new(&file),
            false,
            requested,
            None,
            &mut |_| Ok(()),
        )
        .ok()
    };
    let own = scan(ledger, None)?;
    let seq = own.seq;
    let theirs = scan(live, Some(seq))?;
    (theirs.pass_id == own.pass_id && theirs.prefix == Some((seq, own.tail))).then_some(seq)
}

/// A ledger verified where the witness last saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveLedger {
    /// Its path, as the witness recorded it.
    pub path: PathBuf,
    /// Its last logical sequence number: the witnessed one or later.
    pub seq: u64,
    /// Its verified totals now.
    pub totals: BTreeMap<String, u64>,
}

/// What is at the path where the witness last saw the ledger, when that is
/// not the ledger beside this pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LastSeen {
    /// The witness last saw the ledger beside this pass, or recorded no
    /// absolute path.
    Here,
    /// Nothing is there.
    Absent,
    /// It is intact: it opens under the rules for any ledger, its whole
    /// chain verifies, it belongs to the pass id, and it holds the line the
    /// witness recorded at the witnessed sequence. It may have grown past
    /// the witness (the same test as [`WitnessStatus::Extended`]).
    Intact(LiveLedger),
    /// It verifies, but does not hold the line the witness recorded: another
    /// history, or an older copy.
    Other(PathBuf),
    /// Something is there that hallpass read and found is not this pass's
    /// intact ledger (damaged, for another pass id, not a regular file),
    /// but whose history it could not compare; the reason.
    Unchecked(PathBuf, String),
    /// Something is there that hallpass did not read (a link, not private,
    /// or not readable by this user): it may well be the intact ledger.
    Unreadable {
        /// The path.
        path: PathBuf,
        /// Why, in words.
        why: String,
        /// Its mode, when that is all that is wrong (other users have
        /// access).
        mode: Option<u32>,
    },
}

/// Whether `e`, from opening a ledger to check it, came before its bytes
/// were read: the file may still be an intact ledger.
pub(super) const fn before_reading(e: &Error) -> bool {
    matches!(
        e,
        Error::Io { .. }
            | Error::Symlink { .. }
            | Error::Insecure { .. }
            | Error::UntrustedOwner { .. }
    )
}

/// The refusal of an adoption while the ledger where the witness last saw
/// it is [`LastSeen::Unreadable`].
pub(super) fn unreadable_refusal(
    path: &Path,
    why: &str,
    mode: Option<u32>,
    pass_id: &str,
) -> Error {
    if let Some(mode) = mode {
        return Error::Insecure {
            path: path.to_path_buf(),
            mode,
            who: "other users can read or change it",
            fix: "600",
            advice: "run the command again: the witness last saw this pass's ledger there, and hallpass checks that file before it adopts, because adopting beside an intact ledger would start a second count. Nothing was recorded",
        };
    }
    Error::Io {
        path: path.to_path_buf(),
        message: format!(
            "the witness last saw the ledger of pass `{pass_id_s}` here, but hallpass could not read this file ({}). It may be the intact ledger, and adopting beside it would start a second count, so nothing was recorded. Put the real ledger file here in place of a link, or make it readable by this user, then run the command again. If this file is not a ledger of this pass, move it away first.",
            without_stop(why),
            pass_id_s = crate::error::short_id(pass_id)
        ),
    }
}

pub(super) fn without_stop(text: &str) -> &str {
    text.strip_suffix('.').unwrap_or(text)
}

/// Classify the ledger where the witness `w` last saw it, against `ledger`,
/// the ledger beside this pass. Read-only: it takes a shared lock on the
/// other ledger while it reads it, and writes nothing.
///
/// A ledger is trusted only when it verifies: one that merely exists is
/// [`LastSeen::Unreadable`], [`LastSeen::Unchecked`] or [`LastSeen::Other`],
/// never [`LastSeen::Intact`].
///
/// # Errors
///
/// Only [`Error::LockTimeout`]: another process holds that ledger for
/// longer than the lock-wait budget. A ledger being written is likely live,
/// so this is not "could not be checked": the caller fails closed.
pub fn last_seen_ledger(ledger: &Path, w: &Witnessed, pass_id: &str) -> Result<LastSeen, Error> {
    let seen = Path::new(&w.ledger);
    if !seen.is_absolute() || w.ledger == ledger_identity(ledger) {
        return Ok(LastSeen::Here);
    }
    match exists(seen) {
        Ok(false) => return Ok(LastSeen::Absent),
        Ok(true) => {}
        Err(e) => {
            return Ok(LastSeen::Unreadable {
                path: seen.to_path_buf(),
                why: e.to_string(),
                mode: None,
            });
        }
    }
    Ok(
        match inspect_candidate(seen, Some(w.seq)).and_then(|p| p.for_pass(seen, pass_id)) {
            Ok(parsed) if parsed.prefix == Some((w.seq, w.tail)) => LastSeen::Intact(LiveLedger {
                path: seen.to_path_buf(),
                seq: parsed.seq,
                totals: parsed.tally.spent,
            }),
            Ok(_) => LastSeen::Other(seen.to_path_buf()),
            Err(e @ Error::LockTimeout { .. }) => return Err(e),
            Err(e) if before_reading(&e) => LastSeen::Unreadable {
                path: seen.to_path_buf(),
                mode: match &e {
                    Error::Insecure { mode, .. } => Some(*mode),
                    _ => None,
                },
                why: e.to_string(),
            },
            Err(e) => LastSeen::Unchecked(seen.to_path_buf(), e.to_string()),
        },
    )
}

/// Refuse an adoption on the ledger at `ledger` (missing, or not the history
/// the witness recorded) while the ledger where the witness last saw it is
/// intact, or might be (hallpass could not read it): adopting would start a
/// second count for this id beside a live one.
pub(super) fn refuse_fork(
    pass_path: &Path,
    ledger: &Path,
    witness: Option<&Witnessed>,
    state: &StateDir,
    pass_id: &str,
) -> Result<(), Error> {
    let Some(w) = witness.filter(|w| w.seq > 0) else {
        return Ok(());
    };
    match last_seen_ledger(ledger, w, pass_id)? {
        LastSeen::Intact(live) => Err(elsewhere(
            pass_path,
            ledger,
            w,
            state.state_path(pass_id).unwrap_or_default(),
            pass_id,
            live,
        )),
        LastSeen::Unreadable { path, why, mode } => {
            Err(unreadable_refusal(&path, &why, mode, pass_id))
        }
        _ => Ok(()),
    }
}

/// The reason a witness was not checked. A witness error is reduced to its
/// detail, because callers that refuse on it wrap the detail in a full
/// witness message again; anything else is shown whole.
pub(super) fn not_checked_reason(e: &Error) -> String {
    match e {
        Error::WitnessUnavailable { detail, .. } => without_stop(detail).to_owned(),
        other => other.to_string(),
    }
}

/// Warnings for a comparison that did not fail, for a ledger with `seq`
/// logical entries beside the pass file `pass`.
pub(super) fn warnings(
    status: &WitnessStatus,
    moved: Option<&String>,
    (pass_id, pass): (&str, &Path),
    seq: u64,
) -> Vec<String> {
    let mut out = Vec::new();
    match status {
        WitnessStatus::Missing => out.push(unwitnessed::warning(pass_id, pass, seq)),
        WitnessStatus::Extended { added } => out.push(format!(
            "the ledger extends the witness by {added} logical entries (a spend, debit batch, adoption or reference reconciliation stopped before updating the witness, or a hallpass that keeps none); they are counted"
        )),
        WitnessStatus::NotChecked { reason } => {
            out.push(format!("the ledger was not checked against its witness: {reason}"));
        }
        WitnessStatus::Fresh | WitnessStatus::Matches => {}
    }
    if let Some(from) = moved {
        // The old copy is refused only when this witness guards it (the
        // same state directory). A copy with a witness of its own, on
        // another machine, account or state directory, stays live.
        out.push(format!(
            "the witness last saw this ledger at {}; it was moved or copied. Spend from one copy only. A copy that uses this same state directory will now be refused as changed. A copy on another machine, account or state directory has its own witness and is not refused: it stays live until its ledger is moved away there, after which it is refused as `ledger-missing`",
            crate::error::shell_word(from)
        ));
    }
    out
}

/// Read and verify every entry of the ledger beside `loaded`, and compare
/// it with its witness in `state`.
///
/// The chain is verified under a shared lock, so it never sees half of a
/// spend. A missing ledger with no witness of any spend is returned with
/// `exists: false` and no entries.
///
/// Read-only: it never writes the ledger or the witness. A witness that
/// cannot be read is reported in `witness` and `warnings`, not as an error.
///
/// # Errors
///
/// As [`tally`] (a ledger that is a link, not private, damaged, or for
/// another pass id), plus [`Error::LedgerMissing`] when the ledger is gone
/// but the witness recorded spends, and [`Error::LedgerChanged`] when the
/// ledger does not hold the line the witness recorded.
pub fn read_ledger(loaded: &LoadedPass, state: &StateDir) -> Result<LedgerView, Error> {
    read_view(loaded, state, true)
}

/// Read and verify a ledger without retaining its individual events.
///
/// # Errors
/// As [`read_ledger`].
pub fn read_summary(loaded: &LoadedPass, state: &StateDir) -> Result<LedgerView, Error> {
    read_view(loaded, state, false)
}

pub(super) fn read_view(
    loaded: &LoadedPass,
    state: &StateDir,
    collect: bool,
) -> Result<LedgerView, Error> {
    visit_view(loaded, state, collect, &mut |_| Ok(()))
}

/// A ledger under a shared lock, and the witness read after it.
type SharedWithWitness = (Option<fs::File>, Result<Option<Witnessed>, Error>);

/// The ledger at `path` under a shared lock (`None` when there is none),
/// and the witness read after it. A ledger another first spend started
/// meanwhile is opened then, with its witness read again.
fn shared_with_witness(
    path: &Path,
    state: &StateDir,
    id: &str,
) -> Result<SharedWithWitness, Error> {
    let open = || -> Result<Option<fs::File>, Error> {
        if !exists(path)? {
            return Ok(None);
        }
        let file = open_no_follow(path, OpenOptions::new().read(true))?;
        check_private(path, &file)?;
        lock_shared(&file, path)?;
        Ok(Some(file))
    };
    let file = open()?;
    let witness = state.read(id);
    if file.is_none() && appeared_meanwhile(path, witness.as_ref().ok().and_then(Option::as_ref))? {
        return Ok((open()?, state.read(id)));
    }
    Ok((file, witness))
}

pub(super) fn visit_view(
    loaded: &LoadedPass,
    state: &StateDir,
    collect: bool,
    visit: &mut Visitor<'_>,
) -> Result<LedgerView, Error> {
    let path = ledger_path(&loaded.path);
    let id = &loaded.pass.id;
    let (file, saved_witness) = shared_with_witness(&path, state, id)?;
    let requested = saved_witness
        .as_ref()
        .ok()
        .and_then(|w| w.as_ref())
        .map(|w| w.seq);
    let parsed = file
        .as_ref()
        .map(|f| {
            let reader = BufReader::with_capacity(SCAN_BUFFER, f);
            scan_ledger(&path, reader, collect, requested, None, visit)?.for_pass(&path, id)
        })
        .transpose()?;
    let (witness, moved) = match saved_witness {
        Err(e) => (
            WitnessStatus::NotChecked {
                reason: not_checked_reason(&e),
            },
            None,
        ),
        Ok(w) => match compare(&loaded.path, &path, parsed.as_ref(), w.as_ref(), state, id) {
            // A witness that contradicts the ledger is a damaged witness:
            // answered with a warning, as one that does not parse.
            Err(e @ Error::WitnessUnavailable { .. }) => (
                WitnessStatus::NotChecked {
                    reason: not_checked_reason(&e),
                },
                None,
            ),
            other => other?,
        },
    };
    let seq = parsed.as_ref().map_or(0, |p| p.seq);
    let mut warnings = warnings(&witness, moved.as_ref(), (id, &loaded.path), seq);
    warnings.extend(crate::files::shared_directory_warning(&loaded.path));
    warnings.extend(crate::files::future_mtime_warning(&loaded.path));
    let exists = parsed.is_some();
    let parsed = parsed.unwrap_or_else(|| Parsed {
        pass_id: id.clone(),
        tally: Tally::default(),
        entries: Vec::new(),
        debits: Vec::new(),
        adoptions: Vec::new(),
        reconciliations: Vec::new(),
        lossy_adoption: None,
        reconciled_adoption: None,
        tail: Digest::of(b""),
        prefix: None,
        prefix_spent: None,
        prefix_latest: None,
        last_time: None,
        latest: None,
        adoption_count: 0,
        unwitnessed_adoption: None,
        test_clock_seq: None,
        real_clock_seq: None,
        carried_seq: None,
        checkpoint_adoptions: Vec::new(),
        seq: 0,
        valid_targets: Vec::new(),
        last_digest: None,
    });
    let unreconciled_adoption = parsed.unreconciled_adoption();
    Ok(LedgerView {
        path,
        exists,
        tip: exists.then(|| Checkpoint {
            version: 1,
            pass_id: parsed.pass_id,
            seq: parsed.seq,
            hash: parsed.tail.to_string(),
            totals: None,
            latest: None,
            anchors: None,
        }),
        entries: parsed.entries,
        unreconciled_adoption,
        debits: parsed.debits,
        adoptions: parsed.adoptions,
        reconciliations: parsed.reconciliations,
        tally: parsed.tally,
        last_time: parsed.last_time,
        latest_time: parsed.latest,
        adoption_count: parsed.adoption_count,
        test_clock_from: parsed.test_clock_seq,
        real_clock_from: parsed.real_clock_seq,
        witness,
        moved_from: moved,
        warnings,
    })
}
