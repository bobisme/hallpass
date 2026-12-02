use super::*;

/// One recorded spend, as read back from the ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LedgerEntry {
    /// The sequence number, from 1.
    pub seq: u64,
    /// When the spend was recorded (the caller's clock at the time).
    pub time: OffsetDateTime,
    /// The counter.
    pub counter: String,
    /// The amount.
    pub amount: u64,
    /// The digest of the pass the spend was decided against.
    pub digest: Digest,
    /// The note, if one was given. Operator-supplied text: escape it before
    /// showing it on a terminal.
    pub note: Option<String>,
    /// True when the line was written under a test clock
    /// ([`crate::with_test_clock`]): its time is not the real time.
    pub test_clock: bool,
}

/// An adoption recorded in the ledger: the operator acknowledged a ledger
/// that was lost, changed outside hallpass, or had no witness, and gave a
/// reason. It sits in the hash chain like a spend.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Adoption {
    /// The sequence number (shared with spends).
    pub seq: u64,
    /// When it was recorded.
    pub time: OffsetDateTime,
    /// Why, in the operator's words. Escape it before showing it on a
    /// terminal.
    pub reason: String,
    /// The digest of the pass at the time.
    pub digest: Digest,
    /// Amounts the witness had recorded that this ledger did not hold, per
    /// counter. They count as spent, so an adoption never lowers a count.
    pub carried: BTreeMap<String, u64>,
    /// What the witness recorded before the adoption, if there was one.
    pub previous: Option<Witnessed>,
    /// The retained checkpoint the adoption acted on (`adopt --checkpoint`),
    /// if any: the ledger was shorter than it, and the adoption carried what
    /// its totals record beyond the ledger's.
    pub checkpoint: Option<Checkpoint>,
    /// True when the line was written under a test clock
    /// ([`crate::with_test_clock`]): its time is not the real time.
    pub test_clock: bool,
}

/// Which situation an adoption resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdoptCase {
    /// There was no ledger, but the witness recorded spends.
    LedgerMissing,
    /// The ledger did not contain the line the witness recorded.
    LedgerChanged,
    /// The ledger had no witness (for example a pass brought from another
    /// machine).
    NoWitness,
    /// The ledger and its witness agree (or there is neither), but a
    /// retained checkpoint shows that the ledger once held more entries:
    /// both were restored from an older copy (`adopt --checkpoint`).
    CheckpointBehind,
}

impl AdoptCase {
    /// The stable spelling used in JSON output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LedgerMissing => "ledger-missing",
            Self::LedgerChanged => "ledger-changed",
            Self::NoWitness => "no-witness",
            Self::CheckpointBehind => "checkpoint-behind",
        }
    }
}

/// How the ledger compares with its witness, when the comparison does not
/// fail closed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WitnessStatus {
    /// No ledger, and no witness of any spend: nothing was recorded.
    Fresh,
    /// The ledger ends with exactly the line the witness recorded.
    Matches,
    /// The ledger holds the line the witness recorded, followed by `added`
    /// more lines: a spend that stopped between writing the ledger and the
    /// witness, or one made by a hallpass that keeps no witness. Lines are
    /// only ever added, so the count cannot have gone down; they are
    /// counted.
    Extended {
        /// Logical entries after the witnessed one.
        added: u64,
    },
    /// There is a ledger but no witness for this pass id: a pass brought
    /// from another machine, user or state directory, or a ledger from
    /// before witnesses existed.
    Missing,
    /// The witness could not be read, so nothing was compared.
    NotChecked {
        /// Why.
        reason: String,
    },
}

impl WitnessStatus {
    /// The stable spelling used in JSON output.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Matches => "matches",
            Self::Extended { .. } => "extended",
            Self::Missing => "missing",
            Self::NotChecked { .. } => "not-checked",
        }
    }
}

/// The whole ledger of a pass, read and verified, and compared with its
/// witness.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LedgerView {
    /// The ledger file.
    pub path: PathBuf,
    /// False when there is no ledger yet (nothing was spent).
    pub exists: bool,
    /// Tip of the verified scan, or None for a missing ledger.
    pub tip: Option<Checkpoint>,
    /// Every legacy single-counter spend, in order.
    pub entries: Vec<LedgerEntry>,
    /// Every versioned debit, in order. Shares the sequence with entries and adoptions.
    pub debits: Vec<LedgerDebit>,
    /// Every adoption, in order.
    pub adoptions: Vec<Adoption>,
    /// Every reference reconciliation, in order.
    pub reconciliations: Vec<ReferenceReconciliation>,
    /// The latest adoption that may have lost lines, and so caller
    /// references, when no reference reconciliation follows it: until one
    /// does, guarded spends are refused as `reference-inconclusive`. `None`
    /// when no adoption may have lost lines, or the latest one is reconciled.
    pub unreconciled_adoption: Option<u64>,
    /// The totals (spends and carried amounts).
    pub tally: Tally,
    /// The time of the last logical entry, if any. An entry after one written with a
    /// clock set ahead can have an earlier time: see `latest_time`.
    pub last_time: Option<OffsetDateTime>,
    /// The latest time recorded on any entry, and the sequence number of the
    /// first entry that records it. A decision clock before it was set back.
    pub latest_time: Option<(OffsetDateTime, u64)>,
    /// Number of adoption records.
    pub adoption_count: u64,
    /// The sequence number of the first entry written under a test clock
    /// ([`crate::with_test_clock`]), or None when the ledger has none. A
    /// writer refuses to mix such lines with real-clock ones.
    pub test_clock_from: Option<u64>,
    /// The first entry written at the real time, for a preview to refuse
    /// what the write would ([`clock::check_view`]).
    pub(super) real_clock_from: Option<u64>,
    /// How the ledger compares with its witness.
    pub witness: WitnessStatus,
    /// Where the witness last saw this ledger, when that was another path
    /// (the pass was moved, or copied with its ledger).
    pub moved_from: Option<String>,
    /// Things the operator should know, in words (no ledger witness yet, a
    /// moved ledger, a witness that could not be read).
    pub warnings: Vec<String>,
}

/// A ledger parsed and verified.
pub(super) struct Parsed {
    pub(super) pass_id: String,
    pub(super) tally: Tally,
    pub(super) entries: Vec<LedgerEntry>,
    pub(super) debits: Vec<LedgerDebit>,
    pub(super) adoptions: Vec<Adoption>,
    pub(super) reconciliations: Vec<ReferenceReconciliation>,
    /// The latest adoption that may have lost lines, if any.
    pub(super) lossy_adoption: Option<u64>,
    /// The adoption that the latest reference reconciliation names, if any.
    pub(super) reconciled_adoption: Option<u64>,
    /// The hash of the last physical line scanned.
    pub(super) tail: Digest,
    pub(super) prefix: Option<(u64, Digest)>,
    /// The totals at the requested sequence, when the scan reached it: what
    /// a witness of that sequence must record.
    pub(super) prefix_spent: Option<BTreeMap<String, u64>>,
    /// The latest time on any line through the requested sequence, when the
    /// scan reached it.
    pub(super) prefix_latest: Option<OffsetDateTime>,
    pub(super) last_time: Option<OffsetDateTime>,
    /// The latest time on any line, and the first line that records it.
    pub(super) latest: Option<(OffsetDateTime, u64)>,
    pub(super) adoption_count: u64,
    /// The first adoption recorded with no witness, if any.
    pub(super) unwitnessed_adoption: Option<u64>,
    /// The first entry written under a test clock, if any.
    pub(super) test_clock_seq: Option<u64>,
    /// The first entry written without a test clock, if any.
    pub(super) real_clock_seq: Option<u64>,
    /// The first adoption that carried an amount, if any.
    pub(super) carried_seq: Option<u64>,
    /// Each adoption that recorded a checkpoint: its own sequence, and the
    /// checkpoint's sequence and hash.
    pub(super) checkpoint_adoptions: Vec<(u64, u64, Digest)>,
    /// The last sequence number (0 when there are only the header).
    pub(super) seq: u64,
    /// Recorded targets this scan already found valid, so that a target
    /// repeated on many lines is checked once (see `debit::KNOWN_TARGETS`).
    pub(super) valid_targets: Vec<RecordedTarget>,
    /// The pass digest text this scan read last, and its value.
    pub(super) last_digest: Option<(String, Digest)>,
}

impl Parsed {
    pub(super) fn for_pass(self, path: &Path, id: &str) -> Result<Self, Error> {
        if self.pass_id == id {
            Ok(self)
        } else {
            Err(Error::LedgerForeign {
                path: path.to_owned(),
                ledger_id: self.pass_id,
                pass_id: id.to_owned(),
            })
        }
    }

    pub(super) const fn tail(&self) -> Digest {
        self.tail
    }

    /// The witness marker for this ledger: true when it proves a rehearsal,
    /// that is every entry was written under a test clock and no adoption
    /// carried an amount (a carried amount may come from live work). With
    /// `appending`, for the ledger after a line written now is appended
    /// (an adoption that carries an amount clears it itself).
    pub(super) fn rehearsal_witness(&self, appending: bool) -> bool {
        let marked = if appending {
            clock::marker() == Some(true)
        } else {
            self.seq > 0 && self.test_clock_seq.is_some()
        };
        marked && self.real_clock_seq.is_none() && self.carried_seq.is_none()
    }

    /// The latest adoption that may have lost lines, unless a reference
    /// reconciliation names it.
    pub(super) fn unreconciled_adoption(&self) -> Option<u64> {
        self.lossy_adoption
            .filter(|seq| self.reconciled_adoption != Some(*seq))
    }

    /// The pass digest that a spend or debit line records as `text`. A
    /// digest's value depends only on its text, and a line usually repeats
    /// the digest of the line before, so that text is compared, not parsed
    /// again.
    pub(super) fn pass_digest(&mut self, text: &str) -> Option<Digest> {
        if let Some((last, digest)) = &self.last_digest
            && last == text
        {
            return Some(*digest);
        }
        let digest = text.parse::<Digest>().ok()?;
        self.last_digest = Some((text.to_owned(), digest));
        Some(digest)
    }
}

pub(super) enum Line {
    Spend(Entry),
    Debit(DebitLine),
    DebitBatch(DebitBatchLine),
    Adopt(AdoptLine),
    Reconcile(ReconcileLine),
}

/// Which record shape a ledger line has.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Shape {
    Spend,
    Debit,
    DebitBatch,
    Adopt,
    Reconcile,
}

impl Line {
    /// Decode one ledger line as one of the four record shapes.
    ///
    /// This accepts exactly the lines that an untagged enum of the four shapes
    /// accepts, but it does not first buffer every line into an untyped value
    /// (which cost more than hashing the line). Each shape refuses unknown
    /// fields and requires a field that the other three refuse (`counter`,
    /// `charges`, `carried`, `references`), so at most one shape decodes a
    /// line, and the order of the attempts cannot change the result. The
    /// likely shape is tried first, because a failed attempt costs more than
    /// a decode.
    ///
    /// The reference reconciliation is the newest shape. A hallpass from
    /// before it has only the other shapes, each refusing the field
    /// `references`, so it decodes no shape from such a line and stops with
    /// `ledger-corrupt` at that line: it fails closed, and never counts
    /// around the line or skips it.
    ///
    /// Every line is checked as UTF-8 once, as a whole. A line that is not
    /// UTF-8 is not JSON either, so this refuses nothing that JSON decoding
    /// accepts. A line in the exact spelling hallpass writes is then read
    /// directly ([`written`]), with the same result as `serde_json`.
    pub(super) fn decode(bytes: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(bytes).ok()?;
        if let Some(line) = written::read(text) {
            return Some(line);
        }
        let attempt = |shape: Shape| match shape {
            Shape::Spend => serde_json::from_str(text).ok().map(Self::Spend),
            Shape::Debit => serde_json::from_str(text).ok().map(Self::Debit),
            Shape::DebitBatch => serde_json::from_str(text).ok().map(Self::DebitBatch),
            Shape::Adopt => serde_json::from_str(text).ok().map(Self::Adopt),
            Shape::Reconcile => serde_json::from_str(text).ok().map(Self::Reconcile),
        };
        let first = Shape::guess(text);
        attempt(first).or_else(|| {
            [
                Shape::Spend,
                Shape::Debit,
                Shape::DebitBatch,
                Shape::Adopt,
                Shape::Reconcile,
            ]
            .into_iter()
            .filter(|shape| *shape != first)
            .find_map(attempt)
        })
    }
}

impl Shape {
    /// The shape to try first: only a guess, see [`Line::decode`].
    pub(super) fn guess(text: &str) -> Self {
        if text.contains("\"charges\":") {
            Self::Debit
        } else if text.contains("\"units\":") {
            Self::DebitBatch
        } else if text.contains("\"carried\":") {
            Self::Adopt
        } else if text.contains("\"references\":") {
            Self::Reconcile
        } else {
            Self::Spend
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AdoptLine {
    pub(super) seq: u64,
    pub(super) time: String,
    pub(super) event: String,
    pub(super) reason: String,
    pub(super) digest: String,
    pub(super) carried: BTreeMap<String, u64>,
    pub(super) witness: Option<WitnessLine>,
    /// The checkpoint an `adopt --checkpoint` acted on; absent otherwise,
    /// so every other adoption line is as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) checkpoint: Option<Box<Checkpoint>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) test_clock: Option<bool>,
    pub(super) prev: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct WitnessLine {
    pub(super) ledger: String,
    pub(super) seq: u64,
    pub(super) tail: String,
    pub(super) totals: BTreeMap<String, u64>,
    pub(super) updated: String,
    /// `true` when that witness showed a rehearsal
    /// ([`Witnessed::test_clock`]) and the adoption is on the real clock;
    /// absent otherwise, so a rehearsal's own lines are as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) test_clock: Option<bool>,
}

/// Add `n` to `counter` in `totals`, refusing a sum beyond any ceiling.
pub(super) fn add(totals: &mut BTreeMap<String, u64>, counter: &str, n: u64) -> Option<()> {
    // Look up before inserting: a scan adds to the same few counters on every
    // line, and an owned key would be allocated (and dropped) each time.
    if let Some(total) = totals.get_mut(counter) {
        *total = total.checked_add(n).filter(|t| *t <= MAX_CEILING)?;
        return Some(());
    }
    let total = totals.entry(counter.to_owned()).or_insert(0);
    *total = total.checked_add(n).filter(|t| *t <= MAX_CEILING)?;
    Some(())
}

/// Parse the whole ledger. Any doubt is an error, never an empty count.
pub(super) fn parse_ledger(
    path: &Path,
    reader: impl BufRead,
    pass_id: &str,
    collect: bool,
    requested: Option<u64>,
) -> Result<Parsed, Error> {
    scan_ledger(path, reader, collect, requested, None, &mut |_| Ok(()))?.for_pass(path, pass_id)
}

pub(super) enum VerifiedEvent {
    Spend(LedgerEntry),
    Debit(LedgerDebit),
    Adopt(Box<Adoption>),
    Reconcile(ReferenceReconciliation),
}

pub(super) type Visitor<'a> = dyn FnMut(&VerifiedEvent) -> Result<(), Error> + 'a;

pub(super) fn record_checkpoint(
    checkpoints: &mut Option<(&std::collections::BTreeSet<u64>, &mut BTreeMap<u64, Digest>)>,
    seq: u64,
    hash: Digest,
) {
    if let Some((wanted, found)) = checkpoints.as_mut()
        && wanted.contains(&seq)
    {
        found.insert(seq, hash);
    }
}

#[allow(clippy::too_many_lines)]
pub(super) fn scan_ledger(
    path: &Path,
    reader: impl BufRead,
    collect: bool,
    requested: Option<u64>,
    mut checkpoints: Option<(&std::collections::BTreeSet<u64>, &mut BTreeMap<u64, Digest>)>,
    visit: &mut Visitor<'_>,
) -> Result<Parsed, Error> {
    // Whether the line being checked is the last in the file, for the advice.
    let at_end = std::cell::Cell::new(false);
    let corrupt = |line: usize, detail: &str| Error::LedgerCorrupt {
        path: path.to_path_buf(),
        line,
        detail: detail.to_owned(),
        last: at_end.get(),
        complete: false,
    };
    let mut reader = reader;
    let mut first = Vec::new();
    reader
        .read_until(b'\n', &mut first)
        .map_err(|e| Error::io(path, &e))?;
    at_end.set(reader.fill_buf().is_ok_and(<[u8]>::is_empty));
    if first.is_empty() {
        return Err(corrupt(
            1,
            "the file is empty, but a ledger always starts with a header line (was it truncated?)",
        ));
    }
    if first.pop() != Some(b'\n') {
        return Err(corrupt(1, crate::error::CUT_SHORT));
    }
    let header: Header = serde_json::from_slice(&first)
        .map_err(|_| corrupt(1, "the header line is not a hallpass ledger header"))?;
    if header.hallpass_ledger != LEDGER_VERSION {
        return Err(corrupt(
            1,
            "the ledger version is not one this hallpass reads (if a newer hallpass wrote it, use that one)",
        ));
    }
    let mut parsed = Parsed {
        pass_id: header.pass_id,
        tally: Tally::default(),
        entries: Vec::new(),
        debits: Vec::new(),
        adoptions: Vec::new(),
        reconciliations: Vec::new(),
        lossy_adoption: None,
        reconciled_adoption: None,
        tail: Digest::of(&first),
        prefix: (requested == Some(0)).then(|| (0, Digest::of(&first))),
        prefix_spent: (requested == Some(0)).then(BTreeMap::new),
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
    };
    record_checkpoint(&mut checkpoints, 0, parsed.tail);
    let mut number = 1;
    let mut line = Vec::new();
    loop {
        line.clear();
        if reader
            .read_until(b'\n', &mut line)
            .map_err(|e| Error::io(path, &e))?
            == 0
        {
            break;
        }
        number += 1;
        at_end.set(reader.fill_buf().is_ok_and(<[u8]>::is_empty));
        if line.pop() != Some(b'\n') {
            return Err(corrupt(number, crate::error::CUT_SHORT));
        }
        let record = Line::decode(&line).ok_or_else(|| {
            if let Some(detail) = unknown_event(&line).or_else(|| invalid_record(&line)) {
                // The line is whole JSON, so it was not cut short.
                return Error::LedgerCorrupt {
                    path: path.to_path_buf(),
                    line: number,
                    detail,
                    last: at_end.get(),
                    complete: true,
                };
            }
            if line.iter().all(u8::is_ascii_whitespace) {
                return corrupt(number, crate::error::BLANK_LINE);
            }
            if line.contains(&0) && line.iter().all(|b| *b == 0 || b.is_ascii_whitespace()) {
                return corrupt(number, crate::error::NUL_LINE);
            }
            corrupt(number, "the line is not a complete ledger entry")
        })?;
        let (seq, last_seq, prev, marker) = match &record {
            Line::Spend(e) => (e.seq, e.seq, &e.prev, e.test_clock),
            Line::Debit(e) => (e.seq, e.seq, &e.prev, e.test_clock),
            Line::DebitBatch(e) => {
                let Some(last) = e
                    .units
                    .len()
                    .checked_sub(1)
                    .and_then(|n| u64::try_from(n).ok())
                    .and_then(|n| e.seq.checked_add(n))
                else {
                    return Err(corrupt(number, "the debit batch sequence range is invalid"));
                };
                (e.seq, last, &e.prev, e.test_clock)
            }
            Line::Adopt(a) => (a.seq, a.seq, &a.prev, a.test_clock),
            Line::Reconcile(r) => (r.seq, r.seq, &r.prev, r.test_clock),
        };
        if seq != parsed.seq + 1 {
            return Err(corrupt(
                number,
                "the sequence number is out of order (a line is missing or was moved)",
            ));
        }
        if !parsed.tail().is_written_as(prev) {
            // A line that keeps its carriage return was saved with CRLF ends.
            let what = if line.ends_with(b"\r") {
                crate::error::CRLF_LINE.to_owned()
            } else {
                format!(
                    "line {number} does not follow line {}: one of the two was changed, or a line between them was removed or moved",
                    number - 1
                )
            };
            return Err(corrupt(number, &what));
        }
        let kind = if clock::read_marker(marker).map_err(|detail| corrupt(number, detail))? {
            &mut parsed.test_clock_seq
        } else {
            &mut parsed.real_clock_seq
        };
        kind.get_or_insert(seq);
        let events = match record {
            Line::Spend(entry) => parse_spend(&mut parsed, entry)
                .map(VerifiedEvent::Spend)
                .map(|event| vec![event]),
            Line::Debit(debit) => parse_debit(&mut parsed, debit)
                .map(VerifiedEvent::Debit)
                .map(|event| vec![event]),
            Line::DebitBatch(batch) => parse_debit_batch(&mut parsed, batch)
                .map(|debits| debits.into_iter().map(VerifiedEvent::Debit).collect()),
            Line::Adopt(adopt) => parse_adopt(&mut parsed, adopt)
                .map(|a| VerifiedEvent::Adopt(Box::new(a)))
                .map(|event| vec![event]),
            Line::Reconcile(line) => parse_reconcile(&mut parsed, line)
                .map(VerifiedEvent::Reconcile)
                .map(|event| vec![event]),
        }
        .map_err(|detail| corrupt(number, detail))?;
        for event in events {
            visit(&event)?;
            if collect {
                match event {
                    VerifiedEvent::Spend(entry) => parsed.entries.push(entry),
                    VerifiedEvent::Debit(debit) => parsed.debits.push(debit),
                    VerifiedEvent::Adopt(adopt) => parsed.adoptions.push(*adopt),
                    VerifiedEvent::Reconcile(r) => parsed.reconciliations.push(r),
                }
            }
        }
        parsed.seq = last_seq;
        if let Some(time) = parsed.last_time
            && parsed.latest.is_none_or(|(latest, _)| time > latest)
        {
            parsed.latest = Some((time, seq));
        }
        parsed.tail = Digest::of(&line);
        record_checkpoint(&mut checkpoints, last_seq, parsed.tail);
        if requested == Some(last_seq) {
            parsed.prefix = Some((last_seq, parsed.tail));
            parsed.prefix_spent = Some(parsed.tally.spent.clone());
            parsed.prefix_latest = parsed.latest.map(|(time, _)| time);
        }
    }
    Ok(parsed)
}

/// The events that the line shapes of this hallpass record.
///
/// These are ledger bytes, hashed into the chain: they are not command
/// names, and renaming a command must not change them. The CLI reshape
/// (bn-1fkw) renamed the reconciliation event from `reconcile-references` to
/// `ledger references` by accident; 0.2.0 shipped with that name, so it
/// stays (owner decision 2026-12-01), and
/// `the_ledger_event_names_are_pinned` keeps all four fixed.
pub(super) const KNOWN_EVENTS: [&str; 4] = [
    "debit",
    DEBIT_BATCH_EVENT,
    "adopt",
    reference::RECONCILE_EVENT,
];

/// For a line that no shape decodes: when it is a complete JSON object
/// whose `event` this hallpass does not know, say so. A newer hallpass may
/// have written it, and it is not a line cut short.
pub(super) fn unknown_event(line: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(line).ok()?;
    let event = value.get("event")?.as_str()?;
    (!KNOWN_EVENTS.contains(&event)).then(|| {
        format!(
            "the line is a complete record of an event this hallpass does not know ({}), perhaps written by a newer hallpass: read this ledger with that one",
            display_quoted(event)
        )
    })
}

/// For a line that no shape decodes but that is a complete JSON object: say
/// which record it looks like and which value is not valid, so the damage is
/// not mistaken for a line cut short.
pub(super) fn invalid_record(line: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(line).ok()?;
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    value.as_object()?;
    let (record, error) = match Shape::guess(text) {
        Shape::Debit => ("debit", serde_json::from_str::<DebitLine>(text).err()),
        Shape::DebitBatch => (
            "debit batch",
            serde_json::from_str::<DebitBatchLine>(text).err(),
        ),
        Shape::Adopt => ("adoption", serde_json::from_str::<AdoptLine>(text).err()),
        Shape::Reconcile => (
            "reconciliation",
            serde_json::from_str::<reference::ReconcileLine>(text).err(),
        ),
        Shape::Spend => ("spend", serde_json::from_str::<Entry>(text).err()),
    };
    let error = error?;
    let full = error.to_string();
    let reason = full
        .rsplit_once(" at line ")
        .map_or(full.as_str(), |(reason, _)| reason);
    let field = text
        .get(..error.column().saturating_sub(1))
        .filter(|_| {
            error.classify() == serde_json::error::Category::Data && reason.starts_with("invalid ")
        })
        .map(key_path)
        .filter(|path| !path.is_empty());
    Some(field.map_or_else(
        || format!("the line is a complete {record} record, but it is not valid ({reason})"),
        |name| {
            format!(
                "the line is a complete {record} record, but the value of {} is not valid ({reason})",
                display_quoted(&name)
            )
        },
    ))
}

/// The object keys that enclose the end of a JSON prefix, joined by `.`, such
/// as `carried.requests` for a prefix that stops inside that value.
pub(super) fn key_path(head: &str) -> String {
    let mut keys: Vec<String> = Vec::new();
    let mut depth = 0_usize;
    let mut chars = head.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                keys.truncate(depth);
            }
            '"' => {
                let mut name = String::new();
                while let Some(d) = chars.next() {
                    match d {
                        '\\' => {
                            chars.next();
                        }
                        '"' => break,
                        _ => name.push(d),
                    }
                }
                if chars.peek() == Some(&':') {
                    keys.truncate(depth.saturating_sub(1));
                    keys.push(name);
                }
            }
            _ => {}
        }
    }
    keys.join(".")
}

pub(super) fn parse_spend(parsed: &mut Parsed, entry: Entry) -> Result<LedgerEntry, &'static str> {
    if !is_counter_name(&entry.counter) || entry.n == 0 || entry.n > MAX_CEILING {
        return Err("the counter name or amount is not valid");
    }
    let (Some(digest), Ok(time)) = (
        parsed.pass_digest(&entry.digest),
        OffsetDateTime::parse(&entry.time, &Rfc3339),
    ) else {
        return Err("the time, digest or note is not valid");
    };
    if entry
        .note
        .as_deref()
        .is_some_and(|n| check_note(n).is_err())
    {
        return Err("the time, digest or note is not valid");
    }
    parsed.last_time = Some(time);
    add(&mut parsed.tally.spent, &entry.counter, entry.n)
        .ok_or("the recorded amounts add up beyond any ceiling")?;
    parsed.tally.entries += 1;
    Ok(LedgerEntry {
        seq: entry.seq,
        time,
        counter: entry.counter,
        amount: entry.n,
        digest,
        note: entry.note,
        test_clock: entry.test_clock == Some(true),
    })
}

pub(super) fn parse_adopt(parsed: &mut Parsed, line: AdoptLine) -> Result<Adoption, &'static str> {
    let bad = "the adoption record is not valid";
    let (Ok(digest), Ok(time)) = (
        line.digest.parse::<Digest>(),
        OffsetDateTime::parse(&line.time, &Rfc3339),
    ) else {
        return Err(bad);
    };
    if line.event != "adopt"
        || !valid_recorded_reason(&line.reason)
        || !valid_totals(&line.carried)
        || line.carried.values().any(|n| *n == 0)
    {
        return Err(bad);
    }
    let previous = match line.witness {
        None => None,
        Some(w) => {
            let tail = w.tail.parse::<Digest>().map_err(|_| bad)?;
            if !valid_totals(&w.totals)
                || w.ledger.len() > 4096
                || w.updated.len() > 64
                || w.test_clock == Some(false)
            {
                return Err(bad);
            }
            Some(Witnessed {
                ledger: w.ledger,
                seq: w.seq,
                tail,
                totals: w.totals,
                updated: w.updated,
                test_clock: w.test_clock == Some(true),
            })
        }
    };
    if let Some(cp) = &line.checkpoint {
        let hash = checkpoint::check(cp).map_err(|_| bad)?;
        // The checkpoint's sequence may be below the adoption's: a ledger
        // that reached it with other lines is adopted too.
        if cp.pass_id != parsed.pass_id {
            return Err(bad);
        }
        parsed.checkpoint_adoptions.push((line.seq, cp.seq, hash));
    }
    parsed.last_time = Some(time);
    parsed.adoption_count += 1;
    if previous.is_none() {
        parsed.unwitnessed_adoption.get_or_insert(line.seq);
    }
    if !line.carried.is_empty() {
        parsed.carried_seq.get_or_insert(line.seq);
    }
    for (counter, n) in &line.carried {
        add(&mut parsed.tally.spent, counter, *n)
            .ok_or("the recorded amounts add up beyond any ceiling")?;
    }
    if line.checkpoint.is_some()
        || reference::may_lose_references(
            &line.carried,
            previous.as_ref(),
            line.test_clock != Some(true),
        )
    {
        parsed.lossy_adoption = Some(line.seq);
    }
    Ok(Adoption {
        seq: line.seq,
        time,
        reason: line.reason,
        digest,
        carried: line.carried,
        previous,
        checkpoint: line.checkpoint.map(|cp| *cp),
        test_clock: line.test_clock == Some(true),
    })
}

/// Check a new adoption reason: required, and a new note in every other way.
pub(super) fn check_reason(reason: &str) -> Result<(), String> {
    if reason.trim().is_empty() {
        return Err("the reason is empty; say why the ledger is being adopted".to_owned());
    }
    check_new_note(reason).map_err(|m| m.replace("the note", "the reason"))
}

/// Check an adoption reason as `adopt` does before it records anything, so
/// a caller can refuse a bad reason before any other refusal.
///
/// # Errors
/// [`Error::Usage`] when the reason is empty or not a plain note.
pub fn check_adoption_reason(reason: &str) -> Result<(), Error> {
    check_reason(reason).map_err(|m| Error::Usage(format!("{m}; nothing was recorded")))
}

/// Check a recorded adoption or reconciliation reason: nonblank, printable,
/// at most [`MAX_NOTE`] characters, without a line separator or
/// bidirectional control. This is the rule reasons were written under
/// before every Unicode format character was refused, so a ledger written
/// earlier stays readable; a new reason must pass [`check_reason`].
pub(super) fn valid_recorded_reason(reason: &str) -> bool {
    !reason.trim().is_empty()
        && !reason.chars().any(is_line_or_bidi_control)
        && check_note(reason).is_ok()
}

pub(super) fn check_private(path: &Path, file: &fs::File) -> Result<(), Error> {
    let meta = file.metadata().map_err(|e| Error::io(path, &e))?;
    if meta.mode() & 0o077 != 0 {
        return Err(Error::Insecure {
            path: path.to_path_buf(),
            mode: meta.mode() & 0o7777,
            who: "other users can read or change the ledger",
            fix: "600",
            advice: "check that no other user or process changed it, since hallpass, not the owner, wrote this ledger",
        });
    }
    Ok(())
}
