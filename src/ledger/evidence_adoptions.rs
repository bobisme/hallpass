//! What an audit says about the ledger it read: every adoption in it, the
//! tip it ended at, and when and by which hallpass the audit ran.
use super::evidence::{DETAIL_LIMIT, EvidenceGap, record_gap};
use super::{Adoption, Checkpoint, inspect_candidate_checkpoints, rfc3339};
use crate::{Digest, Error};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use time::OffsetDateTime;

/// The gap of an adoption that carried totals: they are not original
/// debits.
pub const ADOPTION_CARRY: &str = "adoption-carry";

/// The gap of an adoption not tied to the ledger lines before it.
///
/// Those lines do not hold the line this state directory's witness
/// recorded: no witness was recorded
/// (the ledger arrived from another state directory), or the witness
/// recorded a line that is not among them (the ledger was missing,
/// replaced or rolled back). The audit cannot show that those lines are the
/// whole history: a copy may have been spent elsewhere.
pub const ADOPTION_UNWITNESSED: &str = "adoption-unwitnessed";

/// One adoption line, as the audits report it.
#[derive(Debug, Serialize)]
#[non_exhaustive]
pub struct AuditAdoption {
    /// Its sequence.
    pub seq: u64,
    /// When it was recorded (RFC 3339, as the line records it).
    pub time: String,
    /// Why, in the operator's words.
    pub reason: String,
    /// The digest of the pass at the time.
    pub digest: String,
    /// What it carried, per counter (empty when nothing).
    pub carried: BTreeMap<String, u64>,
    /// Where the carried amounts came from: `checkpoint` for an adoption
    /// that acted on a retained checkpoint, `witness` otherwise, and null
    /// when it carried nothing.
    pub carried_from: Option<&'static str>,
    /// The checkpoint's sequence, for an adoption that acted on one.
    pub checkpoint_seq: Option<u64>,
    /// The sequence the witness had recorded before the adoption, or null
    /// when no witness was recorded: the ledger arrived on a state
    /// directory that had never seen the pass.
    pub witnessed_seq: Option<u64>,
    /// True when the ledger lines before the adoption hold the line the
    /// witness recorded (at its sequence, with its hash; never the header,
    /// which every ledger of the pass shares). False is an
    /// `adoption-unwitnessed` gap.
    pub witnessed_line_held: bool,
    /// True when the line was written under a test clock.
    pub test_clock: bool,
}

/// Every adoption the audit read: the count, the first [`DETAIL_LIMIT`],
/// and whether more were left out.
#[derive(Debug, Default, Serialize)]
pub struct AdoptionGroup {
    pub count: u64,
    pub details: Vec<AuditAdoption>,
    pub truncated: bool,
}

/// What ties an audit report to one ledger state: when it ran, which
/// hallpass ran it, and the ledger's last line.
#[derive(Debug, Serialize)]
pub struct AuditStamp {
    /// When the audit ran, by the system clock (UTC, to the second).
    pub audited_at: String,
    /// The version of the hallpass that ran it.
    pub hallpass_version: &'static str,
    /// The ledger's last line as the audit read it (`seq` and `hash`), or
    /// null when there is no ledger.
    pub tip: Option<Checkpoint>,
}

impl AuditStamp {
    pub(super) fn new(now: OffsetDateTime, tip: Option<Checkpoint>) -> Self {
        Self {
            audited_at: crate::stamp(now),
            hallpass_version: env!("CARGO_PKG_VERSION"),
            tip,
        }
    }
}

/// Collects the adoptions while the ledger is scanned.
#[derive(Default)]
pub(super) struct Adoptions {
    group: AdoptionGroup,
    /// Every adoption's sequence, with the line its witness recorded.
    witnessed: Vec<(u64, Option<(u64, Digest)>)>,
}

impl Adoptions {
    /// Note one adoption, and its `adoption-carry` gap when `gaps` is given.
    pub(super) fn note(
        &mut self,
        a: &Adoption,
        gaps: Option<&mut BTreeMap<&'static str, EvidenceGap>>,
    ) {
        if let Some(gaps) = gaps
            && !a.carried.is_empty()
        {
            record_gap(gaps, ADOPTION_CARRY, a.seq);
        }
        self.witnessed
            .push((a.seq, a.previous.as_ref().map(|w| (w.seq, w.tail))));
        self.group.count += 1;
        if self.group.details.len() >= DETAIL_LIMIT {
            self.group.truncated = true;
            return;
        }
        let carried_from = match (a.carried.is_empty(), &a.checkpoint) {
            (true, _) => None,
            (false, Some(_)) => Some("checkpoint"),
            (false, None) => Some("witness"),
        };
        self.group.details.push(AuditAdoption {
            seq: a.seq,
            time: rfc3339(a.time),
            reason: a.reason.clone(),
            digest: a.digest.to_string(),
            carried: a.carried.clone(),
            carried_from,
            checkpoint_seq: a.checkpoint.as_ref().map(|cp| cp.seq),
            witnessed_seq: a.previous.as_ref().map(|w| w.seq),
            // Set by `finish`, from the ledger's own lines.
            witnessed_line_held: false,
            test_clock: a.test_clock,
        });
    }

    /// After the scan, with the ledger lock released: find which adoptions
    /// the witness tied to the ledger before them. Each other one is an
    /// `adoption-unwitnessed` gap when `gaps` is given.
    ///
    /// The line hashes come from a second scan of `ledger`, used only when
    /// it holds the `tip` the first scan ended at, so both read one history.
    /// When it does not (the ledger was replaced meanwhile), no adoption is
    /// taken as tied, and a warning says why.
    ///
    /// Returns the group, and the sequence of every adoption not tied.
    pub(super) fn finish(
        mut self,
        ledger: &Path,
        tip: Option<&Checkpoint>,
        gaps: Option<&mut BTreeMap<&'static str, EvidenceGap>>,
        warnings: &mut Vec<String>,
    ) -> Result<(AdoptionGroup, Vec<u64>), Error> {
        // The header is the same in every ledger of the pass, so a witness
        // of it ties nothing. A line at or after the adoption is not before it.
        let before = |seq: u64, w: Option<(u64, Digest)>| w.filter(|(at, _)| *at > 0 && *at < seq);
        let wanted: BTreeSet<u64> = self
            .witnessed
            .iter()
            .filter_map(|(seq, w)| before(*seq, *w).map(|(at, _)| at))
            .collect();
        let mut hashes = BTreeMap::new();
        if let (Some(tip), false) = (tip, wanted.is_empty()) {
            let (parsed, found) = inspect_candidate_checkpoints(ledger, Some(tip.seq), &wanted)?;
            if parsed
                .prefix
                .is_some_and(|(seq, hash)| seq == tip.seq && hash.to_string() == tip.hash)
            {
                hashes = found;
            } else {
                warnings.push(format!(
                    "The ledger changed while it was audited: it no longer holds sequence {} as the audit read it. No adoption is taken as tied to its witness; run the audit again.",
                    tip.seq
                ));
            }
        }
        let held: BTreeSet<u64> = self
            .witnessed
            .iter()
            .filter(|(seq, w)| {
                before(*seq, *w).is_some_and(|(at, tail)| hashes.get(&at) == Some(&tail))
            })
            .map(|(seq, _)| *seq)
            .collect();
        for row in &mut self.group.details {
            row.witnessed_line_held = held.contains(&row.seq);
        }
        let untied: Vec<u64> = self
            .witnessed
            .iter()
            .map(|(seq, _)| *seq)
            .filter(|seq| !held.contains(seq))
            .collect();
        if let Some(gaps) = gaps {
            for seq in &untied {
                record_gap(gaps, ADOPTION_UNWITNESSED, *seq);
            }
        }
        Ok((self.group, untied))
    }
}

/// The warning `audit manifest` gives for adoptions the witness did not tie
/// to the ledger before them, or None when there are none.
pub(super) fn untied_warning(untied: &[u64]) -> Option<String> {
    let (first, rest) = untied.split_first()?;
    let at = if rest.is_empty() {
        format!("The adoption at sequence {first}")
    } else {
        format!("{} adoptions, the first at sequence {first},", untied.len())
    };
    Some(format!(
        "{at} accepted ledger lines that this state directory's witness did not record (see adoptions). Nothing shows that the lines before it are the whole history: a copy of the ledger may have been spent elsewhere, a second budget for one approval."
    ))
}
