//! The state directory remembers a revocation.
//!
//! Two notes in the state file (`<pass id>.state`, see `witness.rs`), both
//! advisory: a state file without them gives the behaviour of a state
//! directory that never read the pass.
//!
//! - `revisions`: the digests of the pass files `spend`, `permits`,
//!   `capacity` and `status` have read, oldest first (the latest 256).
//! - `revoked`: written when one of those commands reads a pass with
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

/// The `revisions` note of the state file.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionsNote {
    digests: Vec<String>,
    /// The declared-field digests of those revisions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    declared: Vec<String>,
}

/// The `revoked` note of the state file.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokedNote {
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
        if write {
            self.update_revisions(&loaded.pass.id, |state, last| {
                observe_in(state, last, loaded)
            })
        } else {
            self.peek_notes(&loaded.pass.id, |state, last| {
                observe_in(state, last, loaded).1
            })
        }
    }
}

/// Note the revision `loaded` in `state`, whose `pass_file` note last saw
/// the digest `last`: whether the notes changed, and the revocation it
/// shows when `loaded` is a revision read before one.
pub fn observe_in(
    state: &mut crate::witness::StateFile,
    last: Option<String>,
    loaded: &LoadedPass,
) -> (bool, Option<EarlierRevocation>) {
    let digest = loaded.digest.to_string();
    let declared = declared_digest(&loaded.pass);
    let RevisionsNote {
        digests: mut seen,
        declared: mut seen_declared,
    } = state.revisions.clone().unwrap_or_default();
    if let Some(last) = last {
        push_latest(&mut seen, &last);
    }
    let mut changed = false;
    if loaded.pass.approval.revoked {
        let noted = state.revoked.take();
        if noted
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
            state.revoked = Some(RevokedNote {
                digest: digest.clone(),
                reason: loaded.pass.approval.revoked_reason.clone(),
                time: stamp(OffsetDateTime::now_utc()),
                before,
                before_declared,
            });
            changed = true;
        } else {
            state.revoked = noted;
        }
    } else if let Some(n) = &state.revoked
        && (n.before.contains(&digest) || n.before_declared.contains(&declared))
    {
        let earlier = EarlierRevocation {
            digest: n.digest.clone(),
            reason: n.reason.clone(),
            time: n.time.clone(),
        };
        return (false, Some(earlier));
    }
    let new_digest = push_latest(&mut seen, &digest);
    let new_declared = push_latest(&mut seen_declared, &declared);
    if new_digest || new_declared {
        state.revisions = Some(RevisionsNote {
            digests: seen,
            declared: seen_declared,
        });
        changed = true;
    }
    (changed, None)
}
