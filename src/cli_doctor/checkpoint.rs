//! `hallpass doctor --pass FILE --checkpoint CHECKPOINT`: compare the ledger with
//! a retained checkpoint, read only, as `ledger verify` does, and say
//! what the result means for the count.
//!
//! A ledger behind the checkpoint, or holding another history at its
//! sequence, blocks: the ledger and its witness may both be an older copy
//! (a whole-machine restore), and then they agree while entries are lost.
//! Both are placed by the checkpoint's line hashes, and both name the
//! adoption when the checkpoint's totals can be carried.

use std::path::Path;

use hallpass::{Checkpoint, CheckpointCover, CheckpointGap, Error, LoadedPass, StateDir};

use super::{Diagnosis, Issue, argv, error_issue, lock_issue, shown};

/// The checkpoint's findings, or the problem it shows.
pub(super) fn findings(
    d: &mut Diagnosis,
    file: &Path,
    loaded: &LoadedPass,
    path: &Path,
    cp: &Checkpoint,
    state: &StateDir,
) {
    let named = hallpass::display_quoted(&shown(path));
    match hallpass::compare_checkpoint(loaded, cp) {
        Err(Error::LockTimeout { path }) => d.block(lock_issue(file, &path)),
        Err(e) => d.block(error_issue(file, state, &e)),
        Ok(CheckpointCover::Holds { added }) => d.find(
            "checkpoint-holds",
            format!(
                "the ledger holds the line the checkpoint {named} commits to (sequence {}){}, so nothing it records is missing",
                cp.seq,
                match added {
                    0 => String::new(),
                    1 => ", followed by 1 later entry".to_owned(),
                    _ => format!(", followed by {added} later entries"),
                }
            ),
        ),
        Ok(CheckpointCover::Adopted { seq }) => d.find(
            "checkpoint-adopted",
            format!(
                "the adoption at entry {seq} acted on the checkpoint {named} (sequence {}): the ledger did not hold the line it commits to, and the adoption carried from its totals what the ledger's lines it proved its own did not count",
                cp.seq
            ),
        ),
        Ok(CheckpointCover::Behind(gap) | CheckpointCover::Parted(gap)) => {
            d.block(behind_issue(file, path, &named, cp, &gap));
        }
        Ok(CheckpointCover::Forked { ledger_seq }) => d.block(Issue {
            code: "checkpoint-fork".to_owned(),
            headline: Some(
                "the ledger and a retained checkpoint record different histories".to_owned(),
            ),
            lines: vec![
                format!(
                    "the ledger reaches sequence {} (it ends at {ledger_seq}), but its line there is not the one the checkpoint {named} commits to: from some entry on, the ledger and the checkpoint record different histories of pass `{}` (ledger verify says relation mismatch).",
                    cp.seq, loaded.pass.id
                ),
                "hallpass does not merge two histories, and the entries of the other one are not counted here.".to_owned(),
            ],
            next: None,
            step: no_merge_step(path, cp.seq),
        }),
        Ok(CheckpointCover::Contradicted(contradiction)) => d.block(Issue {
            code: "checkpoint-contradicted".to_owned(),
            headline: Some(
                "a retained checkpoint contradicts the ledger's entries".to_owned(),
            ),
            lines: vec![format!(
                "the ledger holds the line the checkpoint {named} commits to (sequence {}), but the checkpoint's {} part does not match its lines: {} (ledger verify says {}-mismatch). hallpass does not carry from a checkpoint that its own lines contradict.",
                cp.seq,
                contradiction.part.name(),
                contradiction.detail,
                contradiction.part.name()
            )],
            next: None,
            step: format!(
                "Give the checkpoint exported from this ledger, then run `hallpass doctor --pass {} --checkpoint CHECKPOINT` again.",
                shown(file)
            ),
        }),
        Ok(CheckpointCover::Foreign { checkpoint_id }) => d.block(Issue {
            code: "checkpoint-foreign".to_owned(),
            headline: Some("the checkpoint is for another pass".to_owned()),
            lines: vec![format!(
                "the checkpoint {named} is for pass `{checkpoint_id}`, not `{}`, so it shows nothing about this ledger.",
                loaded.pass.id
            )],
            next: None,
            step: format!(
                "Give the checkpoint exported for this pass, then run `hallpass doctor --pass {} --checkpoint CHECKPOINT` again.",
                shown(file)
            ),
        }),
        Ok(_) => {}
    }
}

/// The problem for a ledger that ends before the checkpointed line, or
/// holds another line at its sequence.
fn behind_issue(
    file: &Path,
    path: &Path,
    named: &str,
    cp: &Checkpoint,
    gap: &CheckpointGap,
) -> Issue {
    let missing = if gap.reaches() {
        format!(
            "the ledger reaches sequence {} (it ends at {}), but its line there is not the one the checkpoint {named} commits to (ledger verify says relation mismatch): from some entry on, the ledger does not hold the checkpointed history, and checkpointed entries are not here (for example the ledger and the state directory were both restored from an older copy, and spends were made since). A spend now counts only what the ledger holds. {}",
            gap.checkpoint_seq,
            gap.ledger_seq,
            gap.placement()
        )
    } else {
        format!(
            "the ledger ends at sequence {}, but the checkpoint {named} commits to sequence {}: the ledger once reached it, and checkpointed entries are not here (for example the ledger and the state directory were both restored from an older copy). A spend now counts only what the ledger holds. {}",
            gap.ledger_seq,
            gap.checkpoint_seq,
            gap.placement()
        )
    };
    let Some(recorded) = &gap.recorded else {
        return Issue {
            code: "checkpoint-behind".to_owned(),
            headline: Some(headline(gap)),
            lines: vec![
                missing,
                "The checkpoint records no totals (a hallpass before this one exported it), so it cannot show what the missing entries counted, and an adoption cannot carry them.".to_owned(),
            ],
            next: None,
            step: no_merge_step(path, cp.seq),
        };
    };
    if !gap.above.is_empty() {
        return Issue {
            code: "checkpoint-fork".to_owned(),
            headline: Some(
                "the ledger and a retained checkpoint record different histories".to_owned(),
            ),
            lines: vec![
                missing,
                format!(
                    "But the ledger's entries 1 to {}, which the checkpoint's line hashes prove are checkpointed ones, count more than the checkpoint records (spent in them: {}; in the checkpoint: {}). Counts only grow, so the checkpoint's totals do not belong to its line hashes, and hallpass does not carry from it.",
                    gap.shared,
                    hallpass::totals_text(&gap.above),
                    hallpass::totals_text(recorded)
                ),
            ],
            next: None,
            step: no_merge_step(path, cp.seq),
        };
    }
    let pass = shown(file);
    let cp_file = shown(path);
    Issue {
        code: "checkpoint-behind".to_owned(),
        headline: Some(headline(gap)),
        lines: vec![
            missing,
            format!(
                "The checkpoint records spent: {}; the ledger counts spent: {}. It cannot show what the missing entries were, and its hash does not cover its totals: they are what the checkpoint file says.",
                hallpass::totals_text(recorded),
                hallpass::totals_text(&gap.present)
            ),
        ],
        next: argv([
            "hallpass",
            "ledger",
            "adopt",
            "--pass",
            &pass,
            "--checkpoint",
            &cp_file,
            "--preview",
        ]),
        step: format!(
            "If a copy of the ledger that holds sequence {seq} is left (`hallpass ledger verify --pass PASS --ledger COPY --checkpoint {cp_file}` says exact or extended for it), put it back instead: it keeps the receipts. Otherwise the preview shows an adoption that carries, per counter, what the checkpoint records beyond {what} ({carry}), so no count goes down, and prints its token. Compare the totals with your run records, then run `hallpass ledger adopt --pass {pass} --checkpoint {cp_file} --reason \"...\" --token TOKEN`. After it, a spend with --require-new-ref is refused as reference-inconclusive until the references that may be in the lost entries are reconciled; doctor then names that command.",
            seq = cp.seq,
            carry = hallpass::totals_text(&gap.carry),
            what = if gap.exact() {
                "the ledger".to_owned()
            } else if gap.shared == 0 {
                "nothing, counting every ledger entry as new".to_owned()
            } else {
                format!(
                    "the ledger's entries 1 to {}, counting its later entries as new",
                    gap.shared
                )
            },
        ),
    }
}

fn headline(gap: &CheckpointGap) -> String {
    gap.headline()
}

/// The step when hallpass cannot count what the checkpoint shows is lost.
fn no_merge_step(path: &Path, seq: u64) -> String {
    format!(
        "Find a copy of the ledger that holds sequence {seq} (`hallpass ledger verify --pass PASS --ledger COPY --checkpoint {}` says exact or extended for it) and put it back beside the pass. If no copy is left, stop spending under this pass and have the owner decide, for example on a new pass with lower ceilings.",
        shown(path)
    )
}
