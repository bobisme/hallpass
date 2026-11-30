//! The state directory remembers a revocation.
//!
//! Two small notes beside the witness, both advisory in the sense of
//! `witness.rs` (a missing or damaged note gives the behaviour of earlier
//! releases) and both written atomically with mode 0600:
//!
//! - `<pass id>.revisions`: the digests of the pass files `spend`, `permits`,
//!   `capacity` and `status` have read, oldest first (the latest 256).
//! - `<pass id>.revoked`: written when one of those commands reads a pass with
//!   `revoked = true`. It holds the revoked digest, the reason, the time, and
//!   the digests read before that (`before`). It is replaced only by a later
//!   revocation, which keeps the earlier `before` digests.
//!
//! Rule for a genuinely new revision: after a revocation, a pass that is not
//! revoked is refused (`revoked-earlier`) when its digest is one of `before`,
//! or when its declared fields (every field, ignoring `revoked` and
//! `revoked_reason`) match those of a revision read before the revocation, or
//! of the revoked revision itself (`before_declared`). Those are the old
//! approval put back, with or without a comment or other layout change. Any
//! other pass is a new revision and is allowed: re-approval needs a declared
//! change, such as a new `approval.reference`. A revision this state
//! directory never read cannot be told from a new one.
//!
//! Every command that reads a pass and knows its state directory notes the
//! revision (`StateDir::note_revision`), `doctor` too: the notes are
//! state-directory metadata, written even when the directory is opened
//! read-only.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{Digest, LoadedPass, Pass, Refusal, RefusalCode, StateDir, stamp};

/// The digest of a pass's declared fields, ignoring `revoked` and
/// `revoked_reason`: the same for two files that differ only in comments,
/// whitespace, key order or the spelling of a value.
#[must_use]
pub fn declared_digest(pass: &Pass) -> String {
    let a = &pass.approval;
    let canonical = serde_json::json!({
        "id": pass.id,
        "name": pass.name,
        "owner": a.owner,
        "reference": a.reference,
        "operator": a.operator,
        "valid_from": a.valid_from.unix_timestamp_nanos().to_string(),
        "valid_until": a.valid_until.unix_timestamp_nanos().to_string(),
        "destinations": pass.destinations.iter().map(crate::review::grant).collect::<Vec<_>>(),
        "ceilings": pass.ceilings,
        "required_counters": pass.required_counters,
        "require_target": pass.require_target,
    });
    Digest::of(canonical.to_string().as_bytes()).to_string()
}

/// The most digests a note keeps (the latest ones).
const MAX_DIGESTS: usize = 256;

/// A revocation the state directory remembers, found for a pass that is not
/// revoked and was read before it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EarlierRevocation {
    /// The digest of the revoked revision.
    pub digest: String,
    /// The reason it gave, when it gave one.
    pub reason: Option<String>,
    /// When this state directory first read it (UTC).
    pub time: String,
}

impl EarlierRevocation {
    /// The refusal for spending, or asking about, the old revision.
    #[must_use]
    pub fn refusal(&self) -> Refusal {
        let reason = self
            .reason
            .as_ref()
            .map_or_else(String::new, |r| format!(" ({})", crate::display_quoted(r)));
        Refusal {
            code: RefusalCode::RevokedEarlier,
            message: format!(
                "this pass file is a revision hallpass read before the owner revoked the pass{reason}; the revoked revision {} was read on {}. This is the old approval put back (a comment or spacing may differ); stop. If the owner approves again, have them sign a new revision with a changed declared field (such as a new approval.reference; a comment or spacing is not enough) and replace this file with it",
                self.digest, self.time
            ),
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevisionsNote {
    hallpass_revisions: u32,
    pass_id: String,
    digests: Vec<String>,
    /// The declared-field digests of those revisions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    declared: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokedNote {
    hallpass_revoked: u32,
    pass_id: String,
    digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    time: String,
    before: Vec<String>,
    /// The declared-field digests of `before` and of the revoked revision.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    before_declared: Vec<String>,
}

fn push_latest(list: &mut Vec<String>, digest: &str) -> bool {
    if list.iter().any(|d| d == digest) {
        return false;
    }
    list.push(digest.to_owned());
    let excess = list.len().saturating_sub(MAX_DIGESTS);
    list.drain(..excess);
    true
}

impl StateDir {
    /// [`StateDir::observe_revision`] without the writes: set
    /// `loaded.earlier_revocation` from what the notes already say, and
    /// note nothing. A spend decides with this and notes the revision only
    /// once it is going to record, so a refusal leaves the disk as it was.
    pub(crate) fn peek_revision(&self, loaded: &mut LoadedPass) {
        loaded.earlier_revocation = self.observe(loaded, false);
    }

    /// [`StateDir::observe_revision`], and the words for `status` when the
    /// pass is an old revision put back.
    pub(crate) fn observe_revision_warning(&self, loaded: &mut LoadedPass) -> Option<String> {
        self.observe_revision(loaded);
        loaded
            .earlier_revocation
            .as_ref()
            .map(|e| e.refusal().message)
    }

    /// Note the revision just read, for a command that does not act on the
    /// answer: remember a revocation or the digest. Best effort.
    pub(crate) fn note_revision(&self, loaded: &LoadedPass) {
        let _ = self.observe(loaded, true);
    }

    /// Note the revision just read: remember a revocation when the pass is
    /// revoked, remember the digest otherwise, and set
    /// `loaded.earlier_revocation` when a pass that is not revoked is one
    /// read before the pass was revoked (by digest or by declared fields).
    /// Best effort and never creates the state directory.
    pub(crate) fn observe_revision(&self, loaded: &mut LoadedPass) {
        loaded.earlier_revocation = self.observe(loaded, true);
    }

    /// The notes' reading of `loaded`; with `write` false, no note is
    /// written.
    fn observe(&self, loaded: &LoadedPass, write: bool) -> Option<EarlierRevocation> {
        let id = loaded.pass.id.clone();
        let digest = loaded.digest.to_string();
        let declared = declared_digest(&loaded.pass);
        let note = self
            .read_note::<RevisionsNote>(&id, "revisions")
            .filter(|n| n.hallpass_revisions == 1 && n.pass_id == id);
        let (mut seen, mut seen_declared) =
            note.map_or_else(|| (Vec::new(), Vec::new()), |n| (n.digests, n.declared));
        if let Some(last) = self.last_pass_file_digest(&id) {
            push_latest(&mut seen, &last);
        }
        let noted = self
            .read_note::<RevokedNote>(&id, "revoked")
            .filter(|n| n.hallpass_revoked == 1 && n.pass_id == id);
        if loaded.pass.approval.revoked {
            if write
                && noted
                    .as_ref()
                    .is_none_or(|n| n.digest != digest || !n.before_declared.contains(&declared))
            {
                let (mut before, mut before_declared) = noted.map_or_else(
                    || (Vec::new(), Vec::new()),
                    |n| (n.before, n.before_declared),
                );
                for d in &seen {
                    push_latest(&mut before, d);
                }
                for d in &seen_declared {
                    push_latest(&mut before_declared, d);
                }
                push_latest(&mut before_declared, &declared);
                self.write_state_note(
                    &id,
                    "revoked",
                    &RevokedNote {
                        hallpass_revoked: 1,
                        pass_id: id.clone(),
                        digest: digest.clone(),
                        reason: loaded.pass.approval.revoked_reason.clone(),
                        time: stamp(OffsetDateTime::now_utc()),
                        before,
                        before_declared,
                    },
                );
            }
        } else if let Some(n) = noted
            && (n.before.contains(&digest) || n.before_declared.contains(&declared))
        {
            return Some(EarlierRevocation {
                digest: n.digest,
                reason: n.reason,
                time: n.time,
            });
        }
        let new_digest = push_latest(&mut seen, &digest);
        let new_declared = push_latest(&mut seen_declared, &declared);
        if write && (new_digest || new_declared) {
            self.write_state_note(
                &id,
                "revisions",
                &RevisionsNote {
                    hallpass_revisions: 1,
                    pass_id: id.clone(),
                    digests: seen,
                    declared: seen_declared,
                },
            );
        }
        None
    }
}
