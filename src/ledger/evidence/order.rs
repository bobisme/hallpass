//! The order in which the ledger used pass revisions, against what the
//! archive says the owner approved last:
//!
//! - `revision-reused`: a line decided under a revision after a later
//!   revision of the same pass had been used (A, then B, then A again), as
//!   when an operator puts older signed bytes back;
//! - `revoked-revision-archived`: a line recorded at or after the time the
//!   archive holds a signed revision of the same pass with `revoked = true`,
//!   decided under a revision that was not archived after it.
//!
//! A revocation is ordered by when the archive recorded it: the record's
//! `archived_at`, or the modification time of an older record that has none.
//! Ledger times are to the second, so a line recorded in the same second as
//! the revocation counts as after it.
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use super::{
    Approval, AsOf, EvidenceGap, Pending, Reverify, Used, record_revision_gap, rfc3339, verify,
};
use crate::{Digest, Error, archive::read_revision, time::OffsetDateTime};

/// The gap of a line decided under a revision after a later one was used.
pub(super) const REUSED: &str = "revision-reused";
/// The gap of a line recorded after the archive's signed revocation.
pub(super) const REVOKED: &str = "revoked-revision-archived";

/// A signed revision in the archive that revokes the pass.
pub(super) struct Revocation {
    digest: Digest,
    /// When the archive recorded it, to the second.
    at: OffsetDateTime,
}

/// `time` to the second, as the ledger records it.
fn second(time: OffsetDateTime) -> OffsetDateTime {
    time.replace_nanosecond(0).unwrap_or(time)
}

/// Whether the pass `bytes` is a revision of pass `id` with
/// `revoked = true`. Only the two fields are read, so a revision that breaks
/// a later pass rule still counts.
fn revokes(bytes: &[u8], id: &str) -> bool {
    let Some(table) = std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| text.parse::<toml::Table>().ok())
    else {
        return false;
    };
    table.get("id").and_then(toml::Value::as_str) == Some(id)
        && table
            .get("approval")
            .and_then(|a| a.get("revoked"))
            .and_then(toml::Value::as_bool)
            == Some(true)
}

/// Every signed revision of pass `id` in `directory` that revokes it, in
/// order of when the archive recorded it. With `reverify`, only those whose
/// signature verifies again count; the others are named in `warnings`.
/// Records that cannot be read are named in `warnings` too.
///
/// This runs before the audit takes the ledger lock, so a slow verifier
/// does not hold up spends.
pub(super) fn revocations(
    directory: &Path,
    id: &str,
    mut reverify: Option<&mut Reverify<'_>>,
    warnings: &mut Vec<String>,
) -> Result<Vec<Revocation>, Error> {
    let entries = fs::read_dir(directory).map_err(|e| Error::io(directory, &e))?;
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| Error::io(directory, &e))?;
        let name = entry.file_name();
        let Some(digest) = name
            .to_str()
            .and_then(|n| n.strip_suffix(".approval"))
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
        let Some((record, signature)) = revision.signed else {
            continue;
        };
        if !revokes(&revision.bytes, id) {
            continue;
        }
        let at = if let Some(at) = record.archived_at {
            at
        } else {
            let path = entry.path();
            let modified = fs::symlink_metadata(&path)
                .and_then(|m| m.modified())
                .map_err(|e| Error::io(&path, &e))?;
            OffsetDateTime::from(modified)
        };
        let at = second(at);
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
                    warnings.push(format!(
                        "the archive holds a revocation of this pass, {digest}, whose signature did not verify again ({why}); this audit ignores it"
                    ));
                    continue;
                }
                _ => continue,
            }
        }
        found.push(Revocation { digest, at });
    }
    found.sort_by_key(|r| (r.at, r.digest.to_string()));
    Ok(found)
}

/// Record the order gaps of line `seq`, recorded at `time` and decided
/// under `used[i]`. `used` is in order of first use.
pub(super) fn note_line(
    gaps: &mut BTreeMap<&'static str, EvidenceGap>,
    used: &[Used],
    i: usize,
    revocations: &[Revocation],
    seq: u64,
    time: OffsetDateTime,
) {
    let digest = used[i].digest;
    // Every revision after `i` was first used after it, and before this line.
    if let Some(later) = used.get(i + 1)
        && let Some(row) = record_revision_gap(gaps, REUSED, seq, digest)
        && row.later_revision.is_none()
    {
        row.later_revision = Some(later.digest.to_string());
        row.later_first_seq = Some(later.first_seq);
    }
    // A revision the archive recorded after the revocation is the owner's
    // approval again.
    let archived = used[i].approval.record().and_then(|r| r.archived_at);
    let time = second(time);
    if let Some(revocation) = revocations
        .iter()
        .find(|r| r.digest != digest && time >= r.at && archived.is_none_or(|a| second(a) <= r.at))
        && let Some(row) = record_revision_gap(gaps, REVOKED, seq, digest)
        && row.revoked_by.is_none()
    {
        row.revoked_by = Some(revocation.digest.to_string());
        row.revoked_at = Some(rfc3339(revocation.at));
    }
}
