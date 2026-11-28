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
//! revoked is refused (`revoked-earlier`) when its digest is one of `before`:
//! those bytes were read here before the owner withdrew the approval, so they
//! are the old approval put back. Any other digest is a new revision and is
//! allowed. A revision this state directory never read cannot be told from a
//! new one.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{LoadedPass, Refusal, RefusalCode, StateDir, stamp};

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
                "this pass file is a revision hallpass read before the owner revoked the pass{reason}; the revoked revision {} was read on {}. These are the old approval's bytes put back; stop. If the owner approves again, have them sign a new revision (any changed byte, such as a new reference) and replace this file with it",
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
    /// `loaded`, after [`StateDir::observe_revision`].
    pub(crate) fn observed_revision(&self, mut loaded: LoadedPass) -> LoadedPass {
        self.observe_revision(&mut loaded);
        loaded
    }

    /// [`StateDir::observe_revision`], and the words for `status` when the
    /// pass is an old revision put back.
    pub fn observe_revision_warning(&self, loaded: &mut LoadedPass) -> Option<String> {
        self.observe_revision(loaded);
        loaded
            .earlier_revocation
            .as_ref()
            .map(|e| e.refusal().message)
    }

    /// Note the revision just read: remember a revocation when the pass is
    /// revoked, remember the digest otherwise, and set
    /// `loaded.earlier_revocation` when a pass that is not revoked is one
    /// read before the pass was revoked. Best effort and never creates the
    /// state directory.
    pub fn observe_revision(&self, loaded: &mut LoadedPass) {
        loaded.earlier_revocation = None;
        let id = loaded.pass.id.clone();
        let digest = loaded.digest.to_string();
        let mut seen = self
            .read_note::<RevisionsNote>(&id, "revisions")
            .filter(|n| n.hallpass_revisions == 1 && n.pass_id == id)
            .map_or_else(Vec::new, |n| n.digests);
        if let Some(last) = self.last_pass_file_digest(&id) {
            push_latest(&mut seen, &last);
        }
        let noted = self
            .read_note::<RevokedNote>(&id, "revoked")
            .filter(|n| n.hallpass_revoked == 1 && n.pass_id == id);
        if loaded.pass.approval.revoked {
            if noted.as_ref().is_none_or(|n| n.digest != digest) {
                let mut before = noted.map_or_else(Vec::new, |n| n.before);
                for d in &seen {
                    push_latest(&mut before, d);
                }
                self.write_note(
                    &id,
                    "revoked",
                    &RevokedNote {
                        hallpass_revoked: 1,
                        pass_id: id.clone(),
                        digest: digest.clone(),
                        reason: loaded.pass.approval.revoked_reason.clone(),
                        time: stamp(OffsetDateTime::now_utc()),
                        before,
                    },
                );
            }
        } else if let Some(n) = noted
            && n.before.contains(&digest)
        {
            loaded.earlier_revocation = Some(EarlierRevocation {
                digest: n.digest,
                reason: n.reason,
                time: n.time,
            });
            return;
        }
        if push_latest(&mut seen, &digest) {
            self.write_note(
                &id,
                "revisions",
                &RevisionsNote {
                    hallpass_revisions: 1,
                    pass_id: id.clone(),
                    digests: seen,
                },
            );
        }
    }
}
