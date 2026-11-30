//! A ledger with entries that arrived without its witness (bn-2t02).
//!
//! The witness lives in the state directory of the account that spent. A
//! ledger copied or moved to another machine, account or state directory
//! arrives there with entries and no witness. hallpass cannot tell whether
//! it is the whole history, or whether a copy of it is still spent on
//! elsewhere (two budgets for one approval). So nothing is recorded on it,
//! and the preflights (`spend --dry-run`, `permits`, `capacity`) refuse it
//! the same way, until `hallpass ledger adopt` records its arrival as an adoption
//! line. A ledger with no entries yet (only its header, or none) still
//! starts a witness on its first spend: there is no history to lose.
//!
//! A state file lost from the state directory that recorded it is the
//! same case: the witness and its notes are one file, so nothing shows that
//! a witness was recorded here (see `tests/witness_lost.rs`).

use crate::error::shell_path;
use std::path::Path;

use super::{LedgerView, WitnessStatus};
use crate::Error;

/// [`Error::LedgerUnwitnessed`] when `status` is no witness and the ledger
/// at `ledger` has `seq` logical entries (more than none).
pub(super) fn check(
    pass: &Path,
    ledger: &Path,
    pass_id: &str,
    status: &WitnessStatus,
    seq: u64,
) -> Result<(), Error> {
    if *status == WitnessStatus::Missing && seq > 0 {
        return Err(Error::LedgerUnwitnessed {
            path: ledger.to_path_buf(),
            pass: pass.to_path_buf(),
            pass_id: pass_id.to_owned(),
            seq,
        });
    }
    Ok(())
}

impl LedgerView {
    /// [`Error::LedgerUnwitnessed`] when this ledger has entries but no
    /// witness in this state directory, as a spend would refuse it; `pass`
    /// is the pass file. Reads only.
    ///
    /// # Errors
    /// [`Error::LedgerUnwitnessed`].
    pub(crate) fn check_witnessed(&self, pass: &Path, pass_id: &str) -> Result<(), Error> {
        check(
            pass,
            &self.path,
            pass_id,
            &self.witness,
            self.tip.as_ref().map_or(0, |tip| tip.seq),
        )
    }
}

/// The warning for a ledger read without its witness: `seq` logical
/// entries, beside the pass file `pass`.
pub(super) fn warning(pass_id: &str, pass: &Path, seq: u64) -> String {
    if seq == 0 {
        return format!(
            "there is no witness for pass `{pass_id_s}` yet; its ledger has no entries, so the first spend records one",
            pass_id_s = crate::error::short_id(pass_id)
        );
    }
    format!(
        "there is no witness for pass `{pass_id_s}` in this state directory, but its ledger has entries (last logical sequence {seq}): it was copied or moved here (from another machine, account or state directory, or a backup). Spends, permits and capacity refuse it as ledger-unwitnessed until it is adopted. Run `hallpass doctor --pass {}`, which names the safe step.",
        shell_path(pass),
        pass_id_s = crate::error::short_id(pass_id)
    )
}
