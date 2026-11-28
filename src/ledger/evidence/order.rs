//! The order in which the ledger used pass revisions, against what the
//! archive says the owner approved last:
//!
//! - `revision-reused`: a line decided under a revision after a later
//!   revision of the same pass had been used (A, then B, then A again), as
//!   when an operator puts older signed bytes back;
//! - `revoked-revision-archived`: a line recorded at or after the time a
//!   signed revision of the same pass with `revoked = true` first entered the
//!   archive, decided under a revision that did not first enter the archive,
//!   with a signature record, after it;
//! - `superseded-revision-archived`: a line recorded after the time another
//!   signed revision of the same pass first entered the archive, decided
//!   under a revision that first entered the archive before it. A revision
//!   that is not in the archive has no place in its order, so its lines are
//!   never this gap (nor `revision-order-ambiguous`): they are
//!   `archive-missing`.
//!
//! A line under a revision that is not in the archive can still be
//! `revoked-revision-archived`: the archive does not show that the owner
//! signed it after the revocation.
//!
//! A revision is ordered by when its bytes first entered the archive: the
//! earliest of the time in `DIGEST.entry`, the modification time of the
//! bytes, and the `archived_at` of its signature record (or the modification
//! time of an older record without one). Recording a signature late does not
//! make old bytes new.
//!
//! Ledger lines carry nanoseconds, and an entry record that an archive of this
//! version wrote does too, with a sequence number that orders entries within
//! one instant. Where both sides have it, times are compared at full
//! precision. An entry record from an older hallpass is to the second only:
//! a line recorded in the same second as such a revocation counts as after
//! it, and a line in the same second as such a superseding revision does not,
//! because an honest switch-over can fall in one second. Two revisions that
//! entered in the same second, with no sequence to tell them apart, cannot be
//! ordered, and a line after the later one is a `revision-order-ambiguous`
//! gap.
//!
//! An archived revision with `revoked = true` that does not count, because it
//! has no signature record or its signature does not verify again, is named
//! in a warning with the lines recorded at or after it.
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use super::{
    Approval, AsOf, DETAIL_LIMIT, EvidenceGap, Pending, Reverify, Used, record_revision_gap,
    rfc3339, verify,
};
use crate::{
    Digest, Error,
    archive::{Stamp, first_entry, read_revision},
    time::{OffsetDateTime, format_description::well_known::Rfc3339},
};

/// The gap of a line decided under a revision after a later one was used.
pub(super) const REUSED: &str = "revision-reused";
/// The gap of a line recorded after the archive's signed revocation.
pub(super) const REVOKED: &str = "revoked-revision-archived";
/// The gap of a line recorded after a later signed revision was archived.
pub(super) const SUPERSEDED: &str = "superseded-revision-archived";
/// The gap of a line recorded after a later signed revision was archived,
/// when the order in which it and the revision used entered is not known.
pub(super) const AMBIGUOUS: &str = "revision-order-ambiguous";

/// A signed revision of the pass in the archive that later lines are
/// ordered against.
struct Archived {
    digest: Digest,
    /// When its bytes first entered the archive.
    at: OffsetDateTime,
    /// When and in what order, for comparing with other revisions.
    stamp: Stamp,
    /// The start of its window, when it can be read. A revision does not
    /// supersede another before its window opens.
    valid_from: Option<OffsetDateTime>,
}

/// A signed revision of the pass that does not revoke it. Its signature is
/// verified only when a line would be superseded by it, after the ledger
/// lock is released, and then once: a revision the ledger used keeps the
/// verdict the audit gave it.
struct Candidate {
    archived: Archived,
    /// What to verify, with [`Reverify`], until it is verified.
    pending: Option<(crate::SignedApproval, Pending)>,
    /// Whether it counts: its signature verified, or the audit does not
    /// verify. None until that is known.
    counts: Option<bool>,
}

/// A line that a later signed revision may supersede, once the signatures
/// are verified: its sequence and time, and the revision it used.
struct Deferred {
    seq: u64,
    time: OffsetDateTime,
    used: usize,
}

/// A revision with `revoked = true` that this audit does not count as a
/// revocation, and the lines recorded at or after it.
struct Ignored {
    digest: Digest,
    at: OffsetDateTime,
    /// Whether `at` is to the nanosecond.
    precise: bool,
    why: String,
    count: u64,
    sequences: Vec<u64>,
}

/// The revisions of one pass in the archive, as the order gaps need them.
#[derive(Default)]
pub(super) struct Order {
    /// Signed revocations that count, in order of entry.
    revocations: Vec<Archived>,
    /// Signed revisions that do not revoke, in order of entry.
    signed: Vec<Candidate>,
    /// Lines that one of `signed` may supersede, in ledger order.
    deferred: Vec<Deferred>,
    ignored: Vec<Ignored>,
}

/// `time` to the second.
fn second(time: OffsetDateTime) -> OffsetDateTime {
    time.replace_nanosecond(0).unwrap_or(time)
}

/// The time of a ledger line, as it is compared with an archive time that is
/// `precise` or to the second only.
fn line_time(time: OffsetDateTime, precise: bool) -> OffsetDateTime {
    if precise { time } else { second(time) }
}

/// Whether the pass `bytes` is a revision of pass `id`, and if so whether
/// it has `revoked = true` and when its window opens. Only these fields are
/// read, so a revision that breaks a later pass rule still counts.
fn revision_of(bytes: &[u8], id: &str) -> Option<(bool, Option<OffsetDateTime>)> {
    let table = std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| text.parse::<toml::Table>().ok())?;
    if table.get("id").and_then(toml::Value::as_str) != Some(id) {
        return None;
    }
    let approval = table.get("approval");
    let revoked = approval
        .and_then(|a| a.get("revoked"))
        .and_then(toml::Value::as_bool)
        == Some(true);
    let valid_from = approval
        .and_then(|a| a.get("valid_from"))
        .and_then(toml::Value::as_datetime)
        .and_then(|d| OffsetDateTime::parse(&d.to_string(), &Rfc3339).ok());
    Some((revoked, valid_from))
}

/// Read every revision of pass `id` in `directory`. With `reverify`, a
/// signed revision counts only when its signature verifies again, as of when
/// it first entered the archive; a revocation that does not is named in
/// `warnings`. Revisions that cannot be read are named in `warnings` too.
///
/// This runs before the audit takes the ledger lock, so a slow verifier
/// does not hold up spends.
pub(super) fn scan(
    directory: &Path,
    id: &str,
    mut reverify: Option<&mut Reverify<'_>>,
    warnings: &mut Vec<String>,
) -> Result<Order, Error> {
    let entries = fs::read_dir(directory).map_err(|e| Error::io(directory, &e))?;
    let mut order = Order::default();
    for entry in entries {
        let entry = entry.map_err(|e| Error::io(directory, &e))?;
        let Some(digest) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<Digest>().ok())
        else {
            continue;
        };
        let revision = match read_revision(directory, digest) {
            Ok(Some(revision)) => revision,
            Ok(None) => continue,
            Err(error) => {
                warnings.push(format!(
                    "cannot read archived revision {digest}, so this audit cannot tell whether it revokes this pass: {error}"
                ));
                continue;
            }
        };
        let Some((revoked, valid_from)) = revision_of(&revision.bytes, id) else {
            continue;
        };
        let stamp = entered(
            directory,
            digest,
            revision.signed.as_ref().map(|(r, _)| r),
            warnings,
        )?;
        let at = stamp.at;
        let Some((record, signature)) = revision.signed else {
            if revoked {
                order.ignored.push(Ignored {
                    digest,
                    at,
                    precise: stamp.precise,
                    why: "it has no signature record, and anyone who can write the archive can archive one".to_owned(),
                    count: 0,
                    sequences: Vec::new(),
                });
            }
            continue;
        };
        let archived = Archived {
            digest,
            at,
            stamp,
            valid_from,
        };
        if !revoked {
            let pending = reverify.is_some().then_some((
                record,
                Pending {
                    bytes: revision.bytes,
                    signature,
                },
            ));
            order.signed.push(Candidate {
                counts: pending.is_none().then_some(true),
                archived,
                pending,
            });
            continue;
        }
        if let Some(reverify) = reverify.as_deref_mut() {
            let as_of = match reverify.as_of {
                AsOf::FirstUse => at,
                AsOf::Instant(instant) => instant,
            };
            let pending = Pending {
                bytes: revision.bytes,
                signature,
            };
            match verify(reverify, digest, record, &pending, as_of)? {
                Approval::Verified { .. } => (),
                Approval::Rejected(_, why) => {
                    order.ignored.push(Ignored {
                        digest,
                        at,
                        precise: stamp.precise,
                        why: format!("its signature did not verify again ({why})"),
                        count: 0,
                        sequences: Vec::new(),
                    });
                    continue;
                }
                _ => continue,
            }
        }
        order.revocations.push(archived);
    }
    let key = |r: &Archived| (r.at, r.stamp.seq, r.digest.to_string());
    order.revocations.sort_by_key(key);
    order.signed.sort_by_key(|c| key(&c.archived));
    order.ignored.sort_by_key(|r| (r.at, r.digest.to_string()));
    Ok(order)
}

/// When the archived bytes of `digest` first entered the archive, and in what
/// order. An entry record that cannot be read is named in `warnings`, and
/// the file times order the revision.
pub(super) fn entered(
    directory: &Path,
    digest: Digest,
    record: Option<&crate::SignedApproval>,
    warnings: &mut Vec<String>,
) -> Result<Stamp, Error> {
    let entry = first_entry(directory, digest, record)?;
    if let Some(error) = entry.damaged {
        warnings.push(format!(
            "cannot read when archived revision {digest} first entered the archive, so this audit orders it by its file times: {error}"
        ));
    }
    Ok(entry.stamp)
}

/// Record the order gaps of line `seq`, recorded at `time` and decided
/// under `used[i]`. `used` is in order of first use.
pub(super) fn note_line(
    gaps: &mut BTreeMap<&'static str, EvidenceGap>,
    used: &[Used],
    i: usize,
    order: &mut Order,
    seq: u64,
    time: OffsetDateTime,
) {
    let this = &used[i];
    let digest = this.digest;
    let reused = used.get(i + 1);
    // Every revision after `i` was first used after it, and before this line.
    if let Some(later) = reused
        && let Some(row) = record_revision_gap(gaps, REUSED, seq, digest)
        && row.later_revision.is_none()
    {
        row.later_revision = Some(later.digest.to_string());
        row.later_first_seq = Some(later.first_seq);
    }
    // A revision with a signature record whose bytes first entered the
    // archive after the revocation is the owner's approval again. Recording
    // a signature of older bytes late is not.
    let signed = this.approval.record().is_some();
    let approved_after = |r: &Archived| {
        signed
            && this
                .entered
                .is_some_and(|e| e.order(&r.stamp) == Some(Ordering::Greater))
    };
    let revocation = order.revocations.iter().find(|r| {
        r.digest != digest && line_time(time, r.stamp.precise) >= r.at && !approved_after(r)
    });
    if let Some(revocation) = revocation {
        if let Some(row) = record_revision_gap(gaps, REVOKED, seq, digest)
            && row.revoked_by.is_none()
        {
            row.revoked_by = Some(revocation.digest.to_string());
            row.revoked_at = Some(rfc3339(revocation.at));
        }
    } else if reused.is_none()
        && order
            .signed
            .iter()
            .any(|c| supersedes(&c.archived, this, time) != Verdict::No)
    {
        // A line that a revocation or a later use already flags is not
        // flagged again.
        order.deferred.push(Deferred { seq, time, used: i });
    }
    for ignored in &mut order.ignored {
        if ignored.digest != digest && line_time(time, ignored.precise) >= ignored.at {
            ignored.count += 1;
            if ignored.sequences.len() < DETAIL_LIMIT {
                ignored.sequences.push(seq);
            }
        }
    }
}

/// Whether `newer` supersedes a revision.
#[derive(PartialEq, Eq, Clone, Copy)]
enum Verdict {
    No,
    Yes,
    /// The line is after `newer`, but which of the two revisions entered the
    /// archive first is not known.
    Ambiguous,
}

/// Whether `newer` supersedes the revision `this` for a line at `time`:
/// `this` is in the archive, `newer` first entered it after `this` did and
/// before `time`, and its window had opened.
fn supersedes(newer: &Archived, this: &Used, time: OffsetDateTime) -> Verdict {
    let time = line_time(time, newer.stamp.precise);
    if newer.digest == this.digest
        || time <= newer.at
        || newer.valid_from.is_some_and(|from| time < from)
    {
        return Verdict::No;
    }
    // A revision that is not in the archive has no place in its order: the
    // archive cannot say that `newer` replaced it (it may be newer still),
    // and its line is an `archive-missing` gap already.
    match this.entered.map(|e| e.order(&newer.stamp)) {
        Some(Some(Ordering::Less)) => Verdict::Yes,
        None | Some(Some(_)) => Verdict::No,
        Some(None) => Verdict::Ambiguous,
    }
}

/// Record the `superseded-revision-archived` gaps, once the signatures of
/// `used` are verified. A later revision counts only when its signature
/// verifies: a revision the ledger used keeps the verdict it got, and one it
/// did not use is verified here, once, as of when it first entered the
/// archive (or the audit's instant).
pub(super) fn superseded_gaps(
    order: &mut Order,
    used: &[Used],
    index: &std::collections::HashMap<Digest, usize>,
    mut reverify: Option<&mut Reverify<'_>>,
    gaps: &mut BTreeMap<&'static str, EvidenceGap>,
) -> Result<(), Error> {
    for line in std::mem::take(&mut order.deferred) {
        let this = &used[line.used];
        let mut newer = None;
        for candidate in &mut order.signed {
            let verdict = supersedes(&candidate.archived, this, line.time);
            if verdict == Verdict::No || (newer.is_some() && verdict == Verdict::Ambiguous) {
                continue;
            }
            if candidate.counts.is_none() {
                candidate.counts = Some(match index.get(&candidate.archived.digest) {
                    Some(&j) => matches!(used[j].approval, Approval::Verified { .. }),
                    None => match (candidate.pending.take(), reverify.as_deref_mut()) {
                        (Some((record, pending)), Some(reverify)) => {
                            let as_of = match reverify.as_of {
                                AsOf::FirstUse => candidate.archived.at,
                                AsOf::Instant(instant) => instant,
                            };
                            let digest = candidate.archived.digest;
                            matches!(
                                verify(reverify, digest, record, &pending, as_of)?,
                                Approval::Verified { .. }
                            )
                        }
                        _ => true,
                    },
                });
            }
            if candidate.counts == Some(true) {
                newer = Some((&candidate.archived, verdict));
                if verdict == Verdict::Yes {
                    break;
                }
            }
        }
        if let Some((newer, verdict)) = newer {
            let reason = if verdict == Verdict::Yes {
                SUPERSEDED
            } else {
                AMBIGUOUS
            };
            if let Some(row) = record_revision_gap(gaps, reason, line.seq, this.digest)
                && row.superseded_by.is_none()
            {
                row.superseded_by = Some(newer.digest.to_string());
                row.superseded_at = Some(rfc3339(newer.at));
            }
        }
    }
    Ok(())
}

/// A warning for each revocation this audit did not count, with the lines
/// recorded at or after it.
pub(super) fn ignored_warnings(order: &Order, warnings: &mut Vec<String>) {
    for ignored in &order.ignored {
        let mut text = format!(
            "the archive holds a revision of this pass with revoked = true, {}, that first entered it at {}, and this audit ignores it: {}. ",
            ignored.digest,
            rfc3339(ignored.at),
            ignored.why
        );
        if ignored.count == 0 {
            text.push_str("No line was recorded at or after that time");
        } else {
            let _ = write!(
                text,
                "{} line(s) were recorded at or after that time, sequences {:?}{}",
                ignored.count,
                ignored.sequences,
                if ignored.count > ignored.sequences.len() as u64 {
                    " (additional sequences omitted)"
                } else {
                    ""
                }
            );
        }
        text.push_str(
            ". Ask the owner whether the pass is revoked; if it is, stop work under it, and have the owner sign the revocation and record it with verify-approval --archive",
        );
        warnings.push(text);
    }
}
