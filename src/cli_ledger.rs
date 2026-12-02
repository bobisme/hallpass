use super::*;
use crate::error::shell_path;

/// Counter name, amount spent, and the pass's total for it.
pub(super) type Total<'a> = (&'a str, u64, Option<u64>);

/// What `--tail` and `--since` left of the ledger.
pub(super) struct Slice {
    pub(super) tail: Option<usize>,
    pub(super) since: Option<u64>,
    pub(super) from: Option<u64>,
    pub(super) to: Option<u64>,
    pub(super) of: usize,
}

impl Slice {
    pub(super) fn json(&self) -> Value {
        json!({"from": self.from, "to": self.to, "of": self.of})
    }

    pub(super) fn text(&self) -> String {
        let mut by = Vec::new();
        if let Some(since) = self.since {
            by.push(format!("--since {since}"));
        }
        if let Some(tail) = self.tail {
            by.push(format!("--tail {tail}"));
        }
        let which = match (self.from, self.to) {
            (Some(from), Some(to)) => format!("entries {from} to {to}"),
            _ => "no entries".to_owned(),
        };
        format!(
            "Showing {which} of {} in the ledger ({}); totals cover the whole ledger.",
            self.of,
            by.join(", ")
        )
    }
}

/// The ledger events to print, after `--counter`, `--since` and `--tail`.
pub(super) struct Selected<'a> {
    pub(super) entries: Vec<&'a crate::LedgerEntry>,
    pub(super) debits: Vec<&'a crate::LedgerDebit>,
    pub(super) adoptions: Vec<&'a crate::Adoption>,
    pub(super) reconciliations: Vec<&'a crate::ReferenceReconciliation>,
    pub(super) slice: Option<Slice>,
}

pub(super) fn select_rows<'a>(
    view: &'a crate::LedgerView,
    counter: Option<&str>,
    tail: Option<usize>,
    since: Option<u64>,
) -> Selected<'a> {
    let wanted = |name: &str| counter.is_none_or(|c| c == name);
    let mut entries: Vec<&crate::LedgerEntry> =
        view.entries.iter().filter(|e| wanted(&e.counter)).collect();
    let mut debits: Vec<&crate::LedgerDebit> = view
        .debits
        .iter()
        .filter(|e| e.charges.iter().any(|charge| wanted(&charge.counter)))
        .collect();
    let mut adoptions: Vec<&crate::Adoption> = view.adoptions.iter().collect();
    let mut reconciliations: Vec<&crate::ReferenceReconciliation> =
        view.reconciliations.iter().collect();
    let slice = if tail.is_some() || since.is_some() {
        let mut seqs: Vec<u64> = entries
            .iter()
            .map(|e| e.seq)
            .chain(debits.iter().map(|e| e.seq))
            .chain(adoptions.iter().map(|a| a.seq))
            .chain(reconciliations.iter().map(|r| r.seq))
            .filter(|seq| since.is_none_or(|s| *seq >= s))
            .collect();
        seqs.sort_unstable();
        if let Some(n) = tail {
            seqs.drain(..seqs.len().saturating_sub(n));
        }
        let keep: std::collections::HashSet<u64> = seqs.iter().copied().collect();
        entries.retain(|e| keep.contains(&e.seq));
        debits.retain(|e| keep.contains(&e.seq));
        adoptions.retain(|a| keep.contains(&a.seq));
        reconciliations.retain(|r| keep.contains(&r.seq));
        Some(Slice {
            tail,
            since,
            from: seqs.first().copied(),
            to: seqs.last().copied(),
            of: view.entries.len()
                + view.debits.len()
                + view.adoptions.len()
                + view.reconciliations.len(),
        })
    } else {
        None
    };
    Selected {
        entries,
        debits,
        adoptions,
        reconciliations,
        slice,
    }
}

/// The last `ledger` column. A receipt and a note each carry their own label.
/// The receipt comes first, with every value in it quoted, and the note comes
/// last and runs to the end of the line, so a note cannot pass for a receipt.
pub(super) fn details_text(note: Option<&str>, receipt: Option<&str>) -> String {
    let mut parts = Vec::new();
    if let Some(receipt) = receipt {
        parts.push(format!("receipt: {receipt}"));
    }
    if let Some(note) = note {
        parts.push(format!("note: {}", safe(note)));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" {}", parts.join("  "))
    }
}

/// How many references of a reconciliation `ledger` text names.
pub(super) const SHOWN_REFERENCES: usize = 10;

/// A reference reconciliation as one row of `ledger` text: the adoption it
/// reconciles and the number of references, then, as in the details column,
/// the first few references, each quoted, and the reason last, so the
/// reason runs to the end of the line and cannot pass for a reference.
pub(super) fn reconciliation_row_text(r: &crate::ReferenceReconciliation) -> String {
    let mut shown: Vec<String> = r
        .references
        .iter()
        .take(SHOWN_REFERENCES)
        .map(|reference| quoted(reference))
        .collect();
    if r.references.len() > SHOWN_REFERENCES {
        shown.push(format!(
            "and {} more (see --format json)",
            r.references.len() - SHOWN_REFERENCES
        ));
    }
    let listed = if shown.is_empty() {
        String::new()
    } else {
        format!("  references: {}", shown.join(", "))
    };
    format!(
        "  {:>5}  {:<20}  REFERENCES RECONCILED for the adoption at {}: {} reference(s){listed}  reason: {}",
        r.seq,
        stamp(r.time),
        r.adoption,
        r.references.len(),
        safe(&r.reason)
    )
}

/// One line per charge of a debit unit, in the columns of a plain spend; the
/// first line carries the sequence, time, digest and details.
pub(super) fn debit_rows_text(e: &crate::LedgerDebit, counter: Option<&str>) -> String {
    let details = details_text(
        e.note.as_deref(),
        e.receipt.as_ref().map(debit_receipt_text).as_deref(),
    );
    // One line per charge, in the same columns as a plain spend; the
    // first line carries the sequence, time, digest and note. With
    // --counter, only that counter's charge is a row.
    let mut lines = Vec::new();
    let charges = e
        .charges
        .iter()
        .filter(|charge| counter.is_none_or(|c| c == charge.counter));
    for (i, charge) in charges.enumerate() {
        let (seq, time, digest, tail) = if i == 0 {
            (
                e.seq.to_string(),
                stamp(e.time),
                short_digest(&e.digest),
                format!("DEBIT of {} counter(s){details}", e.charges.len()),
            )
        } else {
            (String::new(), String::new(), String::new(), String::new())
        };
        lines.push(
            format!(
                "  {seq:>5}  {time:<20}  {:<16} {:>8}  {digest:<19}  {tail}",
                charge.counter, charge.amount
            )
            .trim_end()
            .to_owned(),
        );
    }
    lines.join("\n")
}

/// An adoption as one row of `ledger` text. The carry is labelled by the
/// line's own fields: a checkpoint it records, else the witness it records,
/// else none.
fn adoption_row_text(a: &crate::Adoption) -> String {
    let label = match (&a.checkpoint, &a.previous) {
        (Some(cp), _) => format!(
            "ADOPTED, carried from the checkpoint of sequence {}",
            cp.seq
        ),
        (None, Some(_)) => "ADOPTED, carried from the witness".to_owned(),
        (None, None) => "ADOPTED with no witness, carried".to_owned(),
    };
    format!(
        "  {:>5}  {:<20}  {label}: {}; reason: {}",
        a.seq,
        stamp(a.time),
        crate::totals_text(&a.carried),
        safe(&a.reason)
    )
}

pub(super) fn ledger_text(
    loaded: &LoadedPass,
    view: &crate::LedgerView,
    selected: &Selected<'_>,
    totals: &[Total<'_>],
    counter: Option<&str>,
) -> String {
    let (entries, debits, adoptions) = (&selected.entries, &selected.debits, &selected.adoptions);
    let pass = &loaded.pass;
    let mut text = String::new();
    let ledger_shown = shell_path(&view.path);
    if view.exists {
        let _ = writeln!(
            text,
            "Ledger of pass {} ({ledger_shown})",
            crate::error::short_id(&pass.id)
        );
        text.push_str(&rehearsal_text(view));
        if let Some(c) = counter {
            let _ = writeln!(
                text,
                "Only counter {c} (adoptions and reference reconciliations are always shown)."
            );
        }
        if let Some(slice) = &selected.slice {
            let _ = writeln!(text, "{}", slice.text());
        }
        let mut rows: Vec<(u64, String)> = entries
            .iter()
            .map(|e| {
                (
                    e.seq,
                    format!(
                        "  {:>5}  {:<20}  {:<16} {:>8}  {:<19} {}",
                        e.seq,
                        stamp(e.time),
                        e.counter,
                        e.amount,
                        short_digest(&e.digest),
                        details_text(e.note.as_deref(), None)
                    ),
                )
            })
            .collect();
        rows.extend(debits.iter().map(|e| (e.seq, debit_rows_text(e, counter))));
        rows.extend(adoptions.iter().map(|a| (a.seq, adoption_row_text(a))));
        rows.extend(
            selected
                .reconciliations
                .iter()
                .map(|r| (r.seq, reconciliation_row_text(r))),
        );
        rows.sort_by_key(|(seq, _)| *seq);
        if rows.is_empty() {
            text.push_str("  no entries\n");
        } else {
            let _ = writeln!(
                text,
                "  {:>5}  {:<20}  {:<16} {:>8}  {:<19}  details",
                "seq", "time", "counter", "n", "digest"
            );
        }
        for (_, row) in rows {
            let _ = writeln!(text, "{}", row.trim_end());
        }
    } else {
        let _ = writeln!(
            text,
            "No ledger yet for pass {} ({ledger_shown} does not exist): nothing has been spent.",
            crate::error::short_id(&pass.id)
        );
    }
    text.push_str("Totals:\n");
    if totals.is_empty() {
        text.push_str("  none\n");
    }
    for (name, spent, total) in totals {
        let _ = match total {
            Some(t) if spent > t => writeln!(
                text,
                "  {name:<16} {spent} spent of {t}: OVER by {}",
                spent - t
            ),
            Some(t) => writeln!(text, "  {name:<16} {spent} spent of {t}"),
            None => writeln!(text, "  {name:<16} {spent} spent (no ceiling in this pass)"),
        };
    }
    let _ = writeln!(text, "Ledger: {}", ledger_state_text(view));
    if let Some(seq) = view.unreconciled_adoption {
        let _ = writeln!(
            text,
            "References: the adoption at {seq} may have lost lines and is not reconciled, so guarded spends (--require-new-ref) are refused as reference-inconclusive (see hallpass help ledger references)."
        );
    }
    let _ = writeln!(text, "Current pass digest: {}", loaded.digest);
    text
}

/// The line that says a ledger holds test-clock lines, or nothing.
pub(super) fn rehearsal_text(view: &crate::LedgerView) -> String {
    view.test_clock_from.map_or_else(String::new, |seq| {
        format!(
            "REHEARSAL: from entry {seq}, this ledger was recorded under a test clock (HALLPASS_UNSAFE_TEST_CLOCK). Those times are not the real time, and an audit of this ledger is never complete.\n"
        )
    })
}

/// One line on the ledger and its witness, for `status` and `ledger`.
pub(super) fn ledger_state_text(view: &crate::LedgerView) -> String {
    use crate::WitnessStatus as W;
    if !view.exists {
        return "none yet (nothing spent)".to_owned();
    }
    let entries = view.tip.as_ref().map_or(0, |tip| tip.seq);
    let witness = match &view.witness {
        W::Matches => "the witness matches",
        W::Extended { .. } => "the witness is behind (see the warning)",
        W::Missing if entries > 0 => "NO WITNESS here, so spends are refused (see the warning)",
        W::Missing => "NO WITNESS yet (see the warning)",
        W::NotChecked { .. } => "the witness was NOT CHECKED (see the warning)",
        _ => "",
    };
    format!(
        "logical entries after the header: {entries}; chain verified, {witness}{}",
        if view.moved_from.is_some() {
            "; it was moved or copied (see the warning)"
        } else {
            ""
        }
    )
}

/// The `ledger` object in `status` output.
pub(super) fn ledger_json(view: &crate::LedgerView) -> Value {
    json!({
        "path": view.path.display().to_string(),
        "exists": view.exists,
        "entries": view.tally.entries,
        "adoptions": view.adoption_count,
        "witness": view.witness.as_str(),
        "moved_from": view.moved_from,
    })
}

pub(super) fn witnessed_json(w: &crate::Witnessed) -> Value {
    json!({
        "ledger": w.ledger,
        "seq": w.seq,
        "totals": w.totals,
        "updated": w.updated,
        "test_clock": w.test_clock,
    })
}

pub(super) fn spend_events_json(
    entries: &[&crate::LedgerEntry],
    debits: &[&crate::LedgerDebit],
) -> Vec<Value> {
    let mut events: Vec<_> = entries
        .iter()
        .map(|e| {
            (
                e.seq,
                json!({
                    "seq": e.seq,
                    "time": crate::rfc3339(e.time),
                    "counter": e.counter,
                    "n": e.amount,
                    "digest": e.digest.to_string(),
                    "note": e.note,
                    "test_clock": e.test_clock,
                }),
            )
        })
        .chain(debits.iter().map(|e| {
            (
                e.seq,
                json!({
                    "seq": e.seq,
                    "time": crate::rfc3339(e.time),
                    "event": "debit",
                    "version": 1,
                    "charges": e.charges,
                    "digest": e.digest.to_string(),
                    "note": e.note,
                    "receipt": e.receipt.as_ref().map(super::cli_debit::ReceiptReply::from),
                    "test_clock": e.test_clock,
                }),
            )
        }))
        .collect();
    events.sort_by_key(|(seq, _)| *seq);

    events.into_iter().map(|(_, entry)| entry).collect()
}

pub(super) fn ledger(
    file: &Path,
    counter: Option<&str>,
    tail: Option<usize>,
    since: Option<u64>,
) -> Output {
    if let Some(name) = counter
        && !crate::is_counter_name(name)
    {
        return error_output(
            "ledger show",
            Some(file),
            &Error::Usage(format!(
                "--counter: `{}` is not a counter name (lower-case letters, digits, `_` and `-`, starting with a letter)",
                safe(name)
            )),
        );
    }
    let loaded = match crate::load(file) {
        Ok(l) => l,
        Err(e) => return error_output("ledger show", Some(file), &e),
    };
    StateDir::from_env().note_revision(&loaded);
    let view = match crate::read_ledger(&loaded, &StateDir::from_env()) {
        Ok(v) => v,
        Err(e) => return error_output("ledger show", Some(file), &e),
    };
    let pass = &loaded.pass;
    let wanted = |name: &str| counter.is_none_or(|c| c == name);
    let selected = select_rows(&view, counter, tail, since);
    let mut names: Vec<&str> = pass
        .ceilings
        .keys()
        .chain(view.tally.spent.keys())
        .map(String::as_str)
        .filter(|n| wanted(n))
        .collect();
    if let Some(c) = counter {
        names.push(c);
    }
    names.sort_unstable();
    names.dedup();
    let totals: Vec<Total<'_>> = names
        .iter()
        .map(|n| (*n, view.tally.spent(n), pass.ceilings.get(*n).copied()))
        .collect();

    let text = ledger_text(&loaded, &view, &selected, &totals, counter);

    Output {
        code: OK,
        json: json!({
            "command": "ledger show",
            "result": "ok",
            "file": file.display().to_string(),
            "ledger": view.path.display().to_string(),
            "exists": view.exists,
            "pass_id": pass.id,
            "digest": loaded.digest.to_string(),
            "counter": counter,
            "shown": selected.slice.as_ref().map(Slice::json),
            "verified": true,
            "witness": view.witness.as_str(),
            "moved_from": view.moved_from,
            "entries": spend_events_json(&selected.entries, &selected.debits),
            "adoptions": selected.adoptions.iter().map(|a| json!({
                "seq": a.seq,
                "time": crate::rfc3339(a.time),
                "reason": a.reason,
                "digest": a.digest.to_string(),
                "carried": a.carried,
                "previous": a.previous.as_ref().map(witnessed_json),
                "may_have_lost_references": a.makes_references_inconclusive(),
                "checkpoint": a.checkpoint,
                "test_clock": a.test_clock,
            })).collect::<Vec<_>>(),
            "reference_reconciliations": selected.reconciliations.iter().map(|r| json!({
                "seq": r.seq,
                "time": crate::rfc3339(r.time),
                "adoption": r.adoption,
                "reason": r.reason,
                "digest": r.digest.to_string(),
                "references": r.references,
                "test_clock": r.test_clock,
            })).collect::<Vec<_>>(),
            "unreconciled_adoption": view.unreconciled_adoption,
            "test_clock_from": view.test_clock_from,
            "totals": totals.iter().map(|(name, spent, total)| json!({
                "name": name,
                "spent": spent,
                "total": total,
                "remaining": total.map(|t| t.saturating_sub(*spent)),
                "over_ceiling": total.is_some_and(|t| *spent > t),
                "over_by": total.map(|t| spent.saturating_sub(t)),
            })).collect::<Vec<_>>(),
            "warnings": view.warnings,
        }),
        text,
    }
}
