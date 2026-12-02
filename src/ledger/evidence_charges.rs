//! Replay numerical and mandatory charge terms against archived revisions.
use super::evidence::{
    DETAIL_LIMIT, EvidenceGap, LastRevision, Reverify, RevisionGroup, RevisionTracker,
    SignatureCheck, record_clock_gaps,
};
use super::evidence_adoptions::{AdoptionGroup, Adoptions, AuditStamp};
use super::{VerifiedEvent, add, check_required_charges, decide_ceiling, visit_view};
use crate::{Error, LoadedPass, StateDir};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Serialize)]
pub struct ChargeMismatch {
    pub seq: u64,
    pub counter: String,
    pub reason: &'static str,
}
#[derive(Default, Debug, Serialize)]
pub struct ChargeMismatches {
    pub count: u64,
    pub details: Vec<ChargeMismatch>,
    pub truncated: bool,
}
/// One counter's total through the ledger's last line, against a ceiling.
#[derive(Debug, Serialize)]
pub struct CounterTotal {
    pub counter: String,
    /// What the ledger counts, carried amounts included.
    pub spent: u64,
    /// The ceiling of the revision named by `ceilings_from`, or null when
    /// that revision has none for this counter or no revision was replayed.
    pub ceiling: Option<u64>,
}
#[derive(Debug, Serialize)]
pub struct ChargeAudit {
    pub pass_id: String,
    /// When the audit ran, by which hallpass, and the ledger tip it read.
    #[serde(flatten)]
    pub stamp: AuditStamp,
    pub result: &'static str,
    pub checked_debits: u64,
    pub mismatches: ChargeMismatches,
    pub gaps: BTreeMap<&'static str, EvidenceGap>,
    pub revisions: RevisionGroup,
    pub signatures: SignatureCheck,
    /// Every adoption in the ledger.
    pub adoptions: AdoptionGroup,
    /// Per counter, the ledger's total and the ceiling it is held against,
    /// in counter order: every counter the ledger counts or that revision
    /// names.
    pub totals: Vec<CounterTotal>,
    /// The archived revision whose ceilings `totals` gives: the last one
    /// the audit replayed, or null when it replayed none.
    pub ceilings_from: Option<String>,
    pub witness: &'static str,
    pub warnings: Vec<String>,
}
fn mismatch(group: &mut ChargeMismatches, seq: u64, counter: &str, reason: &'static str) {
    group.count += 1;
    if group.details.len() < DETAIL_LIMIT {
        group.details.push(ChargeMismatch {
            seq,
            counter: counter.into(),
            reason,
        });
    } else {
        group.truncated = true;
    }
}
/// Audit recorded charges independently of endpoints or external actions.
///
/// Signature records are read without being verified again, so the result
/// is never `complete` for a revision with a signature record: use
/// [`audit_charges_with`].
///
/// # Errors
/// Returns an error for invalid archive data or failed ledger verification.
/// An archived revision whose bytes match their digest but break a pass rule
/// of this version is a `revision-unparsable` gap, not an error.
pub fn audit_charges(
    loaded: &LoadedPass,
    state: &StateDir,
    directory: &Path,
) -> Result<ChargeAudit, Error> {
    audit_charges_with(loaded, state, directory, None)
}

/// [`audit_charges`], verifying every recorded signature again with
/// `reverify` when it is given, as
/// [`audit_receipts_with`](super::evidence::audit_receipts_with) does:
/// after the ledger lock is released, over the bytes read under it.
///
/// # Errors
/// As [`audit_charges`], and any error of `reverify.check`.
pub fn audit_charges_with(
    loaded: &LoadedPass,
    state: &StateDir,
    directory: &Path,
    reverify: Option<Reverify<'_>>,
) -> Result<ChargeAudit, Error> {
    crate::archive::check_directory(directory)?;
    let mut totals = BTreeMap::new();
    let mut last = LastRevision::default();
    let mut mismatches = ChargeMismatches::default();
    let mut gaps = BTreeMap::new();
    let mut revisions = RevisionTracker::new(directory, &loaded.pass.id, reverify)?;
    let mut checked = 0;
    let mut debits = 0;
    let mut adoptions = Adoptions::default();
    let mut ceilings: Option<(crate::Digest, BTreeMap<String, u64>)> = None;
    let now = time::OffsetDateTime::now_utc();
    let view = visit_view(loaded, state, false, &mut |event| {
        record_clock_gaps(&mut gaps, event, now);
        let (seq, time, digest, charges): (_, _, _, Vec<(&str, u64)>) = match event {
            VerifiedEvent::Adopt(a) => {
                adoptions.note(a, Some(&mut gaps));
                for (counter, amount) in &a.carried {
                    let _ = add(&mut totals, counter, *amount);
                }
                return Ok(());
            }
            // A reference reconciliation charges nothing.
            VerifiedEvent::Reconcile(_) => return Ok(()),
            VerifiedEvent::Spend(s) => (s.seq, s.time, s.digest, vec![(&s.counter, s.amount)]),
            VerifiedEvent::Debit(d) => (
                d.seq,
                d.time,
                d.digest,
                d.charges
                    .iter()
                    .map(|c| (c.counter.as_str(), c.amount))
                    .collect(),
            ),
        };
        debits += 1;
        revisions.note(digest, seq, time)?;
        if let Some(pass) = last.replay(directory, &loaded.pass.id, digest, seq, &mut gaps)? {
            checked += 1;
            if ceilings.as_ref().is_none_or(|(from, _)| *from != digest) {
                ceilings = Some((digest, pass.ceilings.clone()));
            }
            if check_required_charges(pass, |name| charges.iter().any(|(c, _)| *c == name)).is_err()
            {
                for name in &pass.required_counters {
                    if !charges.iter().any(|(c, _)| *c == name) {
                        mismatch(&mut mismatches, seq, name, "required-counter-missing");
                    }
                }
            }
            for (counter, amount) in &charges {
                let spent = totals.get(*counter).copied().unwrap_or(0);
                if let Err(reason) = decide_ceiling(pass, counter, *amount, spent) {
                    mismatch(&mut mismatches, seq, counter, reason.code.as_str());
                }
            }
        }
        for (counter, amount) in charges {
            let _ = add(&mut totals, counter, amount);
        }
        Ok(())
    })?;
    // The ledger lock is released: verify the signatures now.
    let mut warnings = view.warnings;
    let (adoptions, _) = adoptions.finish(
        &view.path,
        view.tip.as_ref(),
        Some(&mut gaps),
        &mut warnings,
    )?;
    let (revisions, signatures) = revisions.finish(&mut gaps, &mut warnings)?.report();
    // `complete` needs a signature this audit verified over every revision used.
    let result = if mismatches.count > 0 {
        "mismatch"
    } else if debits == 0 && gaps.is_empty() {
        "empty"
    } else if !gaps.is_empty() || revisions.unverified > 0 {
        "incomplete"
    } else {
        "complete"
    };
    let (totals, ceilings_from) = counter_totals(&totals, ceilings);
    Ok(ChargeAudit {
        pass_id: loaded.pass.id.clone(),
        stamp: AuditStamp::new(now, view.tip),
        result,
        checked_debits: checked,
        mismatches,
        gaps,
        revisions,
        signatures,
        adoptions,
        totals,
        ceilings_from,
        witness: view.witness.as_str(),
        warnings,
    })
}

/// Each counter's total, against the ceilings of the last revision replayed
/// (`ceilings`), and that revision's digest.
fn counter_totals(
    totals: &BTreeMap<String, u64>,
    ceilings: Option<(crate::Digest, BTreeMap<String, u64>)>,
) -> (Vec<CounterTotal>, Option<String>) {
    let (from, ceilings) = ceilings.map_or((None, BTreeMap::new()), |(from, c)| {
        (Some(from.to_string()), c)
    });
    let counters: std::collections::BTreeSet<&String> =
        totals.keys().chain(ceilings.keys()).collect();
    let rows = counters
        .into_iter()
        .map(|counter| CounterTotal {
            counter: counter.clone(),
            spent: totals.get(counter).copied().unwrap_or(0),
            ceiling: ceilings.get(counter).copied(),
        })
        .collect();
    (rows, from)
}
