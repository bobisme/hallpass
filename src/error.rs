//! Errors: anything other than a policy refusal.

use std::path::{Path, PathBuf};

use crate::pass::Problem;

/// Something went wrong that is not a policy refusal: a file could not be
/// read, a pass is invalid, a ledger is damaged. Every variant fails
/// closed.
///
/// An append error may leave a debit; a witness update error after sync identifies a durable debit.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The file could not be read or written.
    #[error("{}: {message}", shell_path(path))]
    Io {
        /// The file.
        path: PathBuf,
        /// What the operating system said, in words.
        message: String,
    },
    /// The path is a symbolic link, which hallpass never follows.
    #[error(
        "{} is a symbolic link; hallpass does not follow links for a pass, a ledger or any other file it reads. Use the path of the real file.",
        shell_path(path)
    )]
    Symlink {
        /// The link.
        path: PathBuf,
    },
    /// The path is not a regular file.
    #[error("{}", not_regular_text(path))]
    NotRegular {
        /// The path.
        path: PathBuf,
    },
    /// The file is larger than a pass can be.
    #[error(
        "{} is larger than {limit} bytes, too large for a pass; a pass is a short text file: check that this is the pass file.",
        shell_path(path)
    )]
    TooLarge {
        /// The file.
        path: PathBuf,
        /// The limit in bytes.
        limit: u64,
    },
    /// Other users may change the file.
    #[error(
        "{0} has mode {mode:04o}, so {who}; run `chmod {fix} {0}`, then {advice}.",
        shell_path(path)
    )]
    Insecure {
        /// The file.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
        /// Who else has access, in words.
        who: &'static str,
        /// The mode to set.
        fix: &'static str,
        /// What to check once the mode is fixed, in words, without a full stop.
        advice: &'static str,
    },
    /// Any user can rename or delete files in the directory that holds the pass.
    #[error(
        "{0} has mode {mode:04o}: any user can write it and it lacks the sticky bit, so another user can rename or delete the pass, its ledger and its lock file there, or put an older copy of the pass back; run `chmod go-w {0}` (or `chmod +t {0}` if the directory must stay shared), then check that the pass is the one the owner approved. Nothing was recorded.",
        shell_path(path)
    )]
    SharedDirectory {
        /// The directory.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// A mutable approval must be controlled by the caller or system administrator.
    #[error(
        "{} is owned by UID {owner}; use a file owned by effective UID {effective} or root after verifying its content",
        shell_path(path)
    )]
    UntrustedOwner {
        /// The file or directory.
        path: PathBuf,
        /// The user id that owns it.
        owner: u32,
        /// The effective user id of this process.
        effective: u32,
    },
    /// The pass does not validate.
    #[error("{} is not a valid pass ({} problem(s)); {}", shell_path(path), problems.len(), invalid_advice(problems))]
    Invalid {
        /// The pass file.
        path: PathBuf,
        /// Every problem found.
        problems: Vec<Problem>,
    },
    /// The ledger cannot be trusted.
    #[error(
        "the ledger {} is damaged at line {line}: {}. hallpass will not guess the count, so nothing more can be spent under this pass until it is repaired: {}",
        shell_path(path),
        without_stop(detail),
        corrupt_advice(path, *line, detail, *last, *complete)
    )]
    LedgerCorrupt {
        /// The ledger file.
        path: PathBuf,
        /// The line (1-based).
        line: usize,
        /// What is wrong.
        detail: String,
        /// True when `line` is the last line of the file. Only then can the
        /// damage be a final line cut short.
        last: bool,
        /// True when the damaged line is whole JSON: it is invalid, not cut
        /// short, so removing it is never the advice.
        complete: bool,
    },
    /// The ledger belongs to a different pass id.
    #[error(
        "the ledger {} belongs to pass `{shown_ledger}`, but the pass now says `{shown_pass}`. Changing the id does not start a new count. If the owner gave a new approval, write it as a new pass file; otherwise restore id = \"{ledger_id}\".",
        shell_path(path),
        shown_ledger = short_id(ledger_id),
        shown_pass = short_id(pass_id)
    )]
    LedgerForeign {
        /// The ledger file.
        path: PathBuf,
        /// The id the ledger records.
        ledger_id: String,
        /// The id in the pass.
        pass_id: String,
    },
    /// A write would put a test-clock line in a ledger of real-clock lines,
    /// or a real-clock line in a ledger of test-clock lines. Rehearsal and
    /// live lines never mix in one ledger.
    #[error("{}", clock_mix_message(path, *seq, *rehearsal))]
    LedgerClockMix {
        /// The ledger file.
        path: PathBuf,
        /// The first entry of the other kind.
        seq: u64,
        /// True when the ledger holds test-clock lines (a rehearsal ledger)
        /// and the write uses the real clock; false when the ledger holds
        /// real-clock lines and the write uses the test clock.
        rehearsal: bool,
    },
    /// The ledger is gone, but the witness says spends were recorded.
    #[error("{0}")]
    LedgerMissing(Box<MissingLedger>),
    /// The pass has no ledger beside it, but the ledger of its pass id is
    /// intact where the witness last saw it: a second pass file with the
    /// same id, or a pass moved without its ledger. Adopting would fork the
    /// history, so nothing is adopted.
    #[error("{0}")]
    LedgerElsewhere(Box<ElsewhereLedger>),
    /// The ledger does not contain the line the witness recorded.
    #[error(
        "the ledger {} was changed outside hallpass: {detail} (witness: {}). hallpass will not trust its count. Restore the ledger hallpass last wrote (from a backup); if this ledger is the one to keep, run `hallpass ledger adopt --pass {2} --preview`, review what it carries, then `hallpass ledger adopt --pass {2} --reason \"...\" --token TOKEN`, which records the adoption in the ledger and never lowers a count below what the witness recorded. {3}",
        shell_path(path),
        shell_path(witness),
        shell_path(pass),
        LastResort::AdoptInPlace.receipts(None)
    )]
    LedgerChanged {
        /// The ledger file.
        path: PathBuf,
        /// The pass file.
        pass: PathBuf,
        /// The witness file.
        witness: PathBuf,
        /// What differs.
        detail: String,
    },
    /// The ledger has entries, but there is no witness for it in this state
    /// directory and no sign that one was lost here: it was copied or moved
    /// here from another machine, account or state directory. Nothing is
    /// recorded on it until `hallpass ledger adopt` records its arrival.
    #[error("{}", unwitnessed_message(path, pass, pass_id, *seq))]
    LedgerUnwitnessed {
        /// The ledger file.
        path: PathBuf,
        /// The pass file.
        pass: PathBuf,
        /// The pass id.
        pass_id: String,
        /// The ledger's last logical sequence (more than 0).
        seq: u64,
    },
    /// The witness cannot be read or written, so a spend cannot be checked
    /// against it.
    #[error(
        "the witness for pass `{pass_id_s}` cannot be used: {}. hallpass keeps a record of each ledger's last line in its state directory ({}) so that a lost or rewound ledger is noticed, and does not record a spend without it.{}",
        without_stop(detail),
        dir.as_ref().map_or_else(|| "none".to_owned(), shell_path),
        witness_advice(detail)
    , pass_id_s = crate::error::short_id(pass_id))]
    WitnessUnavailable {
        /// The pass id.
        pass_id: String,
        /// The state directory, when one could be determined.
        dir: Option<PathBuf>,
        /// What went wrong.
        detail: String,
    },
    /// The spend was recorded in the ledger, but the witness could not be
    /// updated afterwards.
    #[error(
        "the spend was recorded in {} as entry {seq}, but the witness could not be updated afterwards ({detail}). Treat this spend as NOT permitted; it still counts against the ceiling. The next command accepts the ledger, since it only adds to what the witness recorded.",
        shell_path(path)
    )]
    WitnessNotUpdated {
        /// The ledger file.
        path: PathBuf,
        /// The entry that was recorded.
        seq: u64,
        /// What went wrong.
        detail: String,
    },
    /// Append or sync failed. Reconcile the ledger before another attempt.
    #[error(
        "could not confirm the {event} in {} ({detail}); inspect the ledger before continuing.",
        shell_path(path)
    )]
    AppendUncertain {
        /// The ledger file.
        path: PathBuf,
        /// What was being written, such as `spend`.
        event: String,
        /// What went wrong.
        detail: String,
    },
    /// Writing the line failed, and hallpass cut the ledger back to its
    /// length before the write and synced it, still under the lock, before
    /// the witness was updated: the ledger holds its previous bytes and
    /// nothing was recorded.
    #[error(
        "could not write the {event} to {} ({detail}); hallpass left the ledger as it was before the write, so nothing was recorded. Free disk space or raise the file size limit, then run the command again.",
        shell_path(path)
    )]
    AppendRolledBack {
        /// The ledger file.
        path: PathBuf,
        /// What was being written, such as `spend`.
        event: String,
        /// What went wrong.
        detail: String,
    },
    /// The lock-wait budget ran out before the command took the lock, so it
    /// read and recorded nothing.
    #[error(
        "timed out waiting for the lock on {0}, which another process holds; this command recorded nothing. Retry, or find and stop the process holding it (`fuser {0}`). The lock is released automatically when its holder exits or crashes, so a stale lock does not need removing.",
        shell_path(path)
    )]
    LockTimeout {
        /// The locked file.
        path: PathBuf,
    },
    /// The file already exists (`init` and `archive get --output` never overwrite).
    #[error(
        "{} already exists; hallpass never overwrites a file or follows a link (`init`, `archive get --output`). Choose another path.",
        shell_path(path)
    )]
    Exists {
        /// The file.
        path: PathBuf,
    },
    /// The request itself is malformed (for example `--n 0`).
    #[error("{0}")]
    Usage(String),
    /// `repair --drop-torn-tail` refused: the cut-short last line is one the
    /// witness counted, so removing it would lower the count.
    #[error("{0}")]
    TornLineCounted(String),
    /// Archived bytes do not match their digest, or a signature record or
    /// its `.sig` file is damaged. The archive was changed or is broken.
    #[error("{0}")]
    ArchiveCorrupt(String),
    /// A checkpoint file that holds no checkpoint: `ledger checkpoint` ran
    /// before anything was spent (its JSON says `"checkpoint": null`), or
    /// the file is empty, as its text output then leaves it.
    #[error(
        "{}: the checkpoint is empty: it commits to no ledger line, so there is nothing to compare. `hallpass ledger checkpoint` writes no checkpoint when nothing has been spent on the pass yet; export one after the first spend, and keep the file only when that command exits 0",
        shell_path(path)
    )]
    CheckpointEmpty {
        /// The checkpoint file.
        path: PathBuf,
    },
}

/// The stop condition of a missing ledger: it may have been moved to
/// another account on purpose. The short forms always keep it.
pub const MOVED_ON_PURPOSE: &str = "If the ledger was moved to another account on purpose, do not adopt or spend here: that account now holds the count.";

/// The stop condition of a ledger that arrived without its witness: a copy
/// still in use elsewhere. The short forms always keep it.
pub const COPY_IN_USE: &str = "If a copy is still spent on elsewhere, do not adopt or spend here: two copies are two budgets for one approval.";

/// The message for [`Error::LedgerUnwitnessed`].
fn unwitnessed_message(
    path: &std::path::Path,
    pass: &std::path::Path,
    id: &str,
    seq: u64,
) -> String {
    format!(
        "the ledger {} for pass `{id_s}` has entries (last logical sequence {seq}) but no witness in this state directory: it was copied or moved here. hallpass cannot tell whether it is the whole history, so nothing is recorded on it until it is adopted. If it is the whole history, run `hallpass ledger adopt --pass {} --preview`, then adopt with a reason and the token. {COPY_IN_USE} {MOVED_ON_PURPOSE}",
        shell_path(path),
        shell_path(pass),
        id_s = crate::error::short_id(id)
    )
}

/// The message for [`Error::LedgerClockMix`].
fn clock_mix_message(path: &std::path::Path, seq: u64, rehearsal: bool) -> String {
    if rehearsal {
        let mut aside = path.as_os_str().to_owned();
        aside.push(".rehearsal");
        format!(
            "the ledger {} is a rehearsal ledger: entry {seq} was recorded under a test clock (HALLPASS_UNSAFE_TEST_CLOCK), and this command uses the real clock. Rehearsal and live lines must not mix in one ledger, so nothing was recorded. To go on rehearsing, use a debug build with HALLPASS_UNSAFE_TEST_CLOCK set. To go live with this pass, move the rehearsal ledger aside and keep it (`mv -n {} {}`), then run `hallpass ledger adopt --pass {} --preview --drop-rehearsal {}`: when that file proves that every entry the witness counts was a rehearsal, the adoption starts a live ledger that carries nothing. If it refuses, use a pass with a new id, with no ledger yet.",
            shell_path(path),
            crate::witness::quote_path(path),
            crate::witness::quote_path(&aside),
            crate::witness::quote_path(path.with_extension("")),
            crate::witness::quote_path(&aside)
        )
    } else {
        format!(
            "the ledger {} is a live ledger: entry {seq} was recorded at the real time, and this command runs under a test clock (HALLPASS_UNSAFE_TEST_CLOCK). Rehearsal and live lines must not mix in one ledger, so nothing was recorded. Unset HALLPASS_UNSAFE_TEST_CLOCK to record at the real time; to rehearse, use a copy of the pass with a new id and its own state directory (XDG_STATE_HOME).",
            shell_path(path)
        )
    }
}

/// The next step for an invalid pass. A read that caught a save in progress
/// has nothing to fix: the step is to run the command again.
fn invalid_advice(problems: &[Problem]) -> &'static str {
    if problems
        .iter()
        .any(|p| p.message == crate::files::CHANGED_WHILE_READ)
    {
        "it changed while it was read, so run the command again once the save has finished"
    } else if problems
        .iter()
        .any(|p| p.message.contains(crate::files::NOT_A_PASS))
    {
        "give the pass file, not this file"
    } else {
        "fix each one, then run `hallpass check`"
    }
}

impl Error {
    /// The last resort when no backup copy can replace the ledger:
    /// [`LastResort::AdoptInPlace`] for [`Error::LedgerChanged`] (the
    /// ledger verifies as a chain), [`LastResort::MoveAside`] for
    /// [`Error::LedgerCorrupt`] (it does not), `None` for every other error.
    /// It says which recovery loses least; whether one may be taken at all
    /// (no other ledger for the pass id in sight, no repair that applies)
    /// is for the caller to check first.
    #[must_use]
    pub(crate) const fn last_resort(&self) -> Option<LastResort> {
        match self {
            Self::LedgerChanged { .. } => Some(LastResort::AdoptInPlace),
            Self::LedgerCorrupt { .. } => Some(LastResort::MoveAside),
            _ => None,
        }
    }

    /// The message for a command that cannot write. It never advises
    /// `hallpass ledger adopt`: a read-only command that sends the reader to adopt a
    /// copy can fork the ledger of a live pass.
    #[must_use]
    pub(crate) fn read_only_message(&self) -> String {
        let text = self.to_string();
        match self {
            Self::LedgerMissing(_) => {
                let from = text.find("; if it is really lost").unwrap_or(text.len());
                let tail = text[from..]
                    .find(". If this pass")
                    .map_or("", |i| &text[from + i..]);
                format!(
                    "{}. This command only reads and changed nothing; run `hallpass status` on the pass to see how to recover{tail}",
                    &text[..from]
                )
            }
            Self::LedgerElsewhere(e) => e.lines(true).join(" "),
            Self::LedgerChanged { .. } => {
                let from = text
                    .find("; if this ledger is the one to keep")
                    .unwrap_or(text.len());
                format!(
                    "{}. This command only reads and changed nothing; run `hallpass status` on the pass to see how to recover",
                    &text[..from]
                )
            }
            Self::LedgerUnwitnessed { pass, .. } => {
                let from = text
                    .find(" If it is the whole history")
                    .unwrap_or(text.len());
                format!(
                    "{} {COPY_IN_USE} This command only reads and changed nothing; run `hallpass doctor --pass {}`, which names the safe step.",
                    &text[..from],
                    shell_path(pass)
                )
            }
            Self::LedgerCorrupt { .. } => {
                // The last resort ends in `adopt`: a reader that cannot
                // write is told only to restore from a backup.
                let end = "are not in the new chain.";
                match (
                    text.find(" With no backup, the last resort"),
                    text.find(end),
                ) {
                    (Some(from), Some(to)) if from < to => {
                        format!("{}{}", &text[..from], &text[to + end.len()..])
                    }
                    _ => text,
                }
            }
            Self::WitnessUnavailable { .. } => text
                .replace(
                    &format!(
                        "; move it aside and run `hallpass ledger adopt` to record a new one. {}",
                        crate::witness::UNREADABLE_LOSS
                    ),
                    "; this command only reads and changed nothing",
                )
                .replace(
                    "; move it aside and run `hallpass ledger adopt` to record a new one",
                    "; this command only reads and changed nothing",
                )
                .replace(
                    &format!("; {}", crate::witness::DAMAGED_STEP),
                    "; this command only reads and changed nothing",
                ),
            _ => text,
        }
    }

    /// The message as separate lines, for text output: a short first line,
    /// then the details and steps. Joined with a space, they are the
    /// message ([`Error::to_string`], or [`Error::read_only_message`] when
    /// `read_only`). Most errors are one line.
    #[must_use]
    pub(crate) fn message_lines(&self, read_only: bool) -> Vec<String> {
        match self {
            Self::LedgerElsewhere(e) => e.lines(read_only),
            _ if read_only => vec![self.read_only_message()],
            _ => vec![self.to_string()],
        }
    }

    /// The message for text output: a short headline (one sentence, no
    /// path), the next step when there is one, then the full message as
    /// detail lines. An error with no headline of its own uses the first
    /// line of its message, and the detail is the rest. The read-only form
    /// never advises `hallpass ledger adopt`.
    #[must_use]
    pub(crate) fn summary(&self, read_only: bool) -> Summary {
        let mut detail = self.message_lines(read_only);
        let Some((headline, next)) = self.headline(read_only) else {
            let headline = if detail.is_empty() {
                String::new()
            } else {
                detail.remove(0)
            };
            return Summary {
                headline,
                next: None,
                detail,
            };
        };
        Summary {
            headline,
            next,
            detail,
        }
    }

    /// The headline and next step, for the errors that have them.
    #[allow(clippy::too_many_lines)] // One exhaustive table keeps every headline reviewable.
    fn headline(&self, read_only: bool) -> Option<(String, Option<String>)> {
        let doctor = |pass: &std::path::Path| {
            Some(format!(
                "run `hallpass doctor --pass {}`, which names the safe step",
                shell_path(pass)
            ))
        };
        let (headline, next): (String, Option<String>) = match self {
            Self::LedgerClockMix {
                path,
                rehearsal: true,
                ..
            } => (
                "the ledger holds rehearsal (test-clock) entries, and this command uses the real clock".into(),
                doctor(&pass_of(path)),
            ),
            Self::LedgerClockMix { .. } => (
                "the ledger holds live entries, and this command runs under a test clock".into(),
                Some("unset HALLPASS_UNSAFE_TEST_CLOCK, then run the command again".into()),
            ),
            Self::LedgerChanged { pass, .. } => (
                "the ledger was changed outside hallpass, so its count is not trusted".into(),
                doctor(pass),
            ),
            Self::LedgerUnwitnessed { pass, .. } => (
                "the ledger has entries but no witness here, so nothing is recorded until it is adopted".into(),
                if read_only {
                    doctor(pass)
                } else {
                    Some(format!(
                        "run `hallpass ledger adopt --pass {} --preview`, which records nothing",
                        shell_path(pass)
                    ))
                },
            ),
            Self::LedgerMissing(m) => (
                "the ledger is missing, but the witness says spends were recorded".into(),
                doctor(&m.pass),
            ),
            Self::LedgerElsewhere(e) => (
                e.stale_seq.filter(|_| e.expected_exists).map_or_else(
                    || "the ledger for this pass id is intact elsewhere, not beside this pass file".to_owned(),
                    |n| {
                        format!(
                            "the ledger beside this pass is an older copy (sequence {n}) of the live one, intact elsewhere"
                        )
                    },
                ),
                if read_only || e.live_pass.is_some() || e.expected_exists {
                    doctor(&e.pass)
                } else {
                    Some(format!(
                        "move the live ledger here: `mv {} {}`",
                        shell_path(&e.live),
                        shell_path(&e.path)
                    ))
                },
            ),
            Self::LedgerCorrupt { path, detail, .. } if detail == CRLF_LINE => (
                "the ledger has CRLF line ends, so its line endings were converted from LF; nothing more can be spent".into(),
                Some(format!(
                    "keep a copy, then convert the line ends back to LF: `sed -i 's/\\r$//' {}`",
                    shell_path(path)
                )),
            ),
            Self::LedgerCorrupt {
                path,
                line,
                last,
                complete,
                detail,
            } => (
                format!("the ledger is damaged at line {line}, so nothing more can be spent"),
                if (*last && !*complete && (detail == CUT_SHORT || detail == NUL_LINE))
                    || detail == BLANK_LINE
                {
                    doctor(&pass_of(path))
                } else {
                    Some(format!(
                        "restore the ledger from a backup: `hallpass ledger backups --pass {} {} BACKUP...` shows the good copy",
                        shell_path(pass_of(path)),
                        shell_path(path)
                    ))
                },
            ),
            Self::LedgerForeign { .. } => (
                "the ledger belongs to another pass id than the one the pass now has".into(),
                None,
            ),
            Self::WitnessUnavailable { dir, detail, .. } => (
                "the witness for this pass cannot be read or written".into(),
                match dir {
                    Some(dir)
                        if let Some(step) = crate::WriteCause::of_text(detail, dir).and_then(
                            |cause| {
                                crate::write_step(
                                    cause,
                                    dir,
                                    crate::MOVE_STATE,
                                    "run the command again",
                                )
                            },
                        ) =>
                    {
                        Some(step)
                    }
                    Some(dir) if !witness_advice(detail).is_empty() => Some(format!(
                        "make the state directory {} exist and be writable by this user",
                        shell_path(dir)
                    )),
                    _ => None,
                },
            ),
            Self::WitnessNotUpdated { path, .. } => (
                "the spend was recorded, but the witness was not updated: treat it as NOT permitted".into(),
                doctor(&pass_of(path)),
            ),
            Self::LockTimeout { path } => (
                "another process holds the lock, and the wait ran out; nothing was recorded".into(),
                Some(format!(
                    "run the command again, or find the process that holds the lock with `fuser {}`",
                    shell_path(path)
                )),
            ),
            Self::AppendUncertain { event, .. } => (
                format!("could not confirm the {event} in the ledger; it may have been recorded"),
                Some("inspect the ledger before you continue; do not retry automatically".into()),
            ),
            Self::AppendRolledBack { event, path, detail } => (
                format!("could not write the {event} to the ledger; nothing was recorded"),
                Some(room_step(detail, path).unwrap_or_else(|| {
                    if detail.contains("No space left") {
                        format!(
                            "the disk is full: free space, then run `hallpass doctor --pass {}`",
                            shell_path(pass_of(path))
                        )
                    } else {
                        "free disk space or raise the file size limit, then run the command again"
                            .into()
                    }
                })),
            ),
            Self::Insecure {
                path,
                mode,
                who,
                fix,
                ..
            } => (
                format!(
                    "{} has mode {mode:04o}: {who}",
                    if std::fs::metadata(path).is_ok_and(|m| m.is_dir()) {
                        "the directory"
                    } else {
                        "the file"
                    }
                ),
                Some(format!(
                    "run `chmod {fix} {}`",
                    shell_path(path)
                )),
            ),
            Self::SharedDirectory { path, .. } => (
                "the pass directory is writable by any user and lacks the sticky bit".into(),
                Some(format!(
                    "run `chmod go-w {}`",
                    shell_path(path)
                )),
            ),
            Self::Invalid { path, problems } => (
                format!(
                    "the pass is not valid ({} problem{})",
                    problems.len(),
                    if problems.len() == 1 { "" } else { "s" }
                ),
                Some(if invalid_advice(problems).starts_with("it changed") {
                    "run the command again once the save has finished".to_owned()
                } else if invalid_advice(problems).starts_with("give the pass") {
                    "give the pass file (the TOML file), not this file".to_owned()
                } else {
                    format!(
                        "fix each problem below, then run `hallpass check --pass {}`",
                        shell_path(path)
                    )
                }),
            ),
            Self::Symlink { .. } => (
                "the path is a symbolic link, and hallpass does not follow links".into(),
                Some("use the path of the real file".into()),
            ),
            Self::NotRegular { .. } => ("the path is not a regular file".into(), None),
            Self::TooLarge { limit, .. } => (
                format!("the file is larger than {limit} bytes, too large for a pass"),
                Some("check that this is the pass file".into()),
            ),
            Self::Exists { .. } => (
                "the file already exists, and hallpass never overwrites one".into(),
                Some("choose another path".into()),
            ),
            Self::Io { .. }
            | Self::UntrustedOwner { .. }
            | Self::Usage(_)
            | Self::TornLineCounted(_) => return None,
            Self::ArchiveCorrupt(why) if why.starts_with("signature record") => (
                "a signature record in the archive is damaged".into(),
                Some("restore that record from a copy, or remove it and its .sig, then run `hallpass pass verify` with --archive again".into()),
            ),
            Self::ArchiveCorrupt(why) if why.starts_with("archive counter") => (
                "the archive cannot number a new entry, because its counter is at the largest number".into(),
                Some("restore archive.seq from a copy, or remove it so the count is rebuilt from the entry records, then archive again".into()),
            ),
            Self::CheckpointEmpty { .. } => (
                "the checkpoint is empty: it commits to no ledger line".into(),
                Some("export a checkpoint after the first spend with `hallpass ledger checkpoint`, and keep it only when that exits 0".into()),
            ),
            Self::ArchiveCorrupt(_) => (
                "an archive entry does not match its digest".into(),
                Some("restore that entry from its backup (never edit it), then run the audit again".into()),
            ),
        };
        Some((headline, next))
    }

    /// A stable code for JSON output.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Io { .. } => "io",
            Self::LockTimeout { .. } => "lock-timeout",
            Self::AppendUncertain { .. } => "ledger-append-uncertain",
            Self::AppendRolledBack { .. } => "ledger-append-failed",
            Self::Symlink { .. } => "symlink",
            Self::NotRegular { .. } => "not-regular-file",
            Self::TooLarge { .. } => "too-large",
            Self::Insecure { .. } => "insecure-permissions",
            Self::SharedDirectory { .. } => "shared-directory",
            Self::Invalid { .. } => "invalid-pass",
            Self::UntrustedOwner { .. } => "untrusted-owner",
            Self::LedgerCorrupt { .. } => "ledger-corrupt",
            Self::LedgerForeign { .. } => "ledger-foreign",
            Self::LedgerClockMix { .. } => "ledger-clock-mix",
            Self::LedgerMissing(_) => "ledger-missing",
            Self::LedgerElsewhere(_) => "ledger-elsewhere",
            Self::LedgerChanged { .. } => "ledger-changed",
            Self::LedgerUnwitnessed { .. } => "ledger-unwitnessed",
            Self::WitnessUnavailable { .. } => "witness-unavailable",
            Self::WitnessNotUpdated { .. } => "witness-not-updated",
            Self::Exists { .. } => "exists",
            Self::Usage(_) => "usage",
            Self::TornLineCounted(_) => "torn-line-counted",
            Self::ArchiveCorrupt(_) => "archive-corrupt",
            Self::CheckpointEmpty { .. } => "checkpoint-empty",
        }
    }

    /// The error for a ledger that could not be created beside its pass. A
    /// refused permission is the directory's, not a file's: the file does not
    /// exist yet.
    pub(crate) fn ledger_create(ledger: &std::path::Path, error: &std::io::Error) -> Self {
        if error.kind() != std::io::ErrorKind::PermissionDenied {
            return Self::io(ledger, error);
        }
        let dir = ledger
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        Self::Io {
            path: dir.to_path_buf(),
            message: format!(
                "permission denied: hallpass cannot create the ledger {} in this directory because this user cannot write to it. Run `chmod u+w {}` (or ask the directory's owner to), then run the command again.",
                shell_path(ledger),
                shell_path(dir)
            ),
        }
    }

    /// The error for an existing ledger that could not be opened to append.
    /// A refused permission names the mode to give the file.
    pub(crate) fn ledger_append(ledger: &std::path::Path, error: Self) -> Self {
        match error {
            Self::Io { message, .. } if message.starts_with("permission denied") => Self::Io {
                path: ledger.to_path_buf(),
                message: format!(
                    "permission denied: this user cannot write to the ledger. Run `chmod 600 {}` (or ask the file's owner to), then run the command again.",
                    shell_path(ledger)
                ),
            },
            other => other,
        }
    }

    pub(crate) fn io(path: &std::path::Path, error: &std::io::Error) -> Self {
        use crate::WriteCause as C;
        let message = match error.kind() {
            std::io::ErrorKind::NotFound => "no such file; check the path.".to_owned(),
            std::io::ErrorKind::PermissionDenied => {
                "permission denied; check the file's owner and mode.".to_owned()
            }
            _ => match C::of(error, path.parent().unwrap_or(path)) {
                C::ReadOnly => format!(
                    "{error}; remount the file system read-write (`chmod` cannot help), or move the files to a writable one, then run the command again."
                ),
                C::NoSpace => format!(
                    "{error}: the file system is full; free space on it, then run the command again."
                ),
                C::NoInodes => format!(
                    "{error}: the file system has free bytes but no free inodes, so no new file can be made; remove files you no longer need from it, then run the command again."
                ),
                C::Quota => format!(
                    "{error}: this user is over its disk quota; remove files you no longer need, or ask for a larger quota, then run the command again."
                ),
                _ => format!(
                    "{error}; check the path and that this user can read or write it, then run the command again."
                ),
            },
        };
        Self::Io {
            path: path.to_path_buf(),
            message,
        }
    }
}

/// The last resort for a ledger that no backup copy can replace.
///
/// [`Error::last_resort`] picks it by why the ledger cannot be used. The
/// message of the error, `hallpass doctor` and the `last-resort` advice of `hallpass
/// ledger backups` all name this one, so a reader is sent the same way by
/// each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LastResort {
    /// The ledger verifies as a chain, but does not hold the line the
    /// witness recorded ([`Error::LedgerChanged`], such as an older backup
    /// put back): adopt it where it is. The adoption keeps its entries as
    /// receipts and carries what the witness recorded beyond them.
    AdoptInPlace,
    /// The ledger cannot be read as a chain ([`Error::LedgerCorrupt`]):
    /// move it aside (keep it), then adopt the pass as ledger-missing. The
    /// new ledger carries the witness totals, and the receipts in the
    /// moved ledger are not in its chain.
    MoveAside,
    /// The last line is cut short and the witness counted it, and the
    /// complete lines before it verify: remove the cut-short line with
    /// `hallpass ledger repair --drop-torn-tail --counted` (a copy is kept), then
    /// adopt the ledger in place. The adoption keeps the complete lines as
    /// receipts and carries the counted line from the witness.
    /// [`last_resort_for`](crate::last_resort_for) picks it; [`Error::last_resort`]
    /// cannot, because it does not read the witness.
    DropCountedTail,
}

impl LastResort {
    /// What the last resort does to the receipts, in one sentence.
    /// `entries` is the number of verified entries in the ledger, when it
    /// is known.
    #[must_use]
    pub fn receipts(self, entries: Option<u64>) -> String {
        match (self, entries) {
            (Self::AdoptInPlace | Self::DropCountedTail, None) => {
                "The adoption keeps the verified entries of this ledger as receipts.".to_owned()
            }
            (Self::AdoptInPlace | Self::DropCountedTail, Some(0)) => {
                "This ledger holds no entries, so the adoption keeps no receipts.".to_owned()
            }
            (Self::AdoptInPlace | Self::DropCountedTail, Some(1)) => {
                "The adoption keeps the 1 verified entry of this ledger as a receipt.".to_owned()
            }
            (Self::AdoptInPlace | Self::DropCountedTail, Some(n)) => {
                format!("The adoption keeps the {n} verified entries of this ledger as receipts.")
            }
            (Self::MoveAside, _) => {
                "The receipts in the moved ledger are not in the new chain.".to_owned()
            }
        }
    }

    /// The steps of the last resort for a reader with no backup copy, with
    /// a leading space. `pass`, `ledger` and `aside` (the new name for a
    /// ledger moved aside) are as a shell needs them typed; `entries` is as
    /// for [`LastResort::receipts`].
    #[must_use]
    pub fn steps(self, pass: &str, ledger: &str, aside: &str, entries: Option<u64>) -> String {
        match self {
            Self::AdoptInPlace => format!(
                " If no backup copy exists, the last resort is to adopt this ledger where it is: `hallpass ledger adopt --pass {pass} --preview` shows what the adoption carries from the witness and prints its token, and `hallpass ledger adopt --pass {pass} --reason \"...\" --token TOKEN` records it. {}",
                self.receipts(entries)
            ),
            Self::MoveAside => format!(
                " If no backup copy exists, the last resort is to move this ledger aside (keep it) with `mv -n {ledger} {aside}`, then run doctor again: it names the adoption (`hallpass ledger adopt --pass {pass} --preview` shows it first), and `hallpass ledger adopt --pass {pass} --reason \"...\"` with the token starts a new ledger that carries the witness totals. {}",
                self.receipts(entries)
            ),
            Self::DropCountedTail => format!(
                " If no backup copy exists, the last resort is to keep the complete lines: `hallpass ledger repair --pass {pass} --drop-torn-tail --counted --preview` prints the token to remove the cut-short line the witness counted (a copy of it is kept), and then `hallpass ledger adopt --pass {pass} --preview` shows an adoption in place that carries that line from the witness. {}",
                self.receipts(entries)
            ),
        }
    }
}

/// An error for text output, from [`Error::summary`]: a short headline,
/// the next step, and the full message as detail lines.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Summary {
    /// One short sentence that says what is wrong, without a path.
    pub headline: String,
    /// The one next step (a command or an action), when there is one.
    pub next: Option<String>,
    /// The full message, as lines: nothing in it is dropped.
    pub detail: Vec<String>,
}

/// Whether `path` names a ledger (`PASS.ledger`, or a rehearsal ledger
/// `PASS.ledger.rehearsal`), as the ledger files are named.
fn is_ledger_name(path: &std::path::Path) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    name.ends_with(".ledger") || name.contains(".ledger.")
}

/// The message for a path that is not a regular file. The advice follows
/// the kind of file the path names: a ledger is restored from a backup, and
/// any other path is a pass or other input, so it is pointed at the real
/// file.
fn not_regular_text(path: &std::path::Path) -> String {
    let shown = shell_path(path);
    let what = "(it is a directory, pipe, device or other special file). hallpass reads only regular files.";
    if is_ledger_name(path) {
        format!(
            "{shown} is not a regular file {what} For a ledger, check the path and restore the ledger file from a backup."
        )
    } else {
        format!(
            "{shown} is not a regular file {what} For a pass, give the path of the real pass file, a regular TOML file. For any other input, save it to a regular file and give that path."
        )
    }
}

/// The pass file of a ledger (`PASS.ledger`), or `PASS` when the name does
/// not end in `.ledger`.
fn pass_of(ledger: &std::path::Path) -> PathBuf {
    let name = ledger.file_name().unwrap_or_default().to_string_lossy();
    name.strip_suffix(".ledger")
        .map_or_else(|| PathBuf::from("PASS"), |pass| ledger.with_file_name(pass))
}

/// A word as a shell would need it typed: the one quoting helper for every
/// command and path a message shows. A word with a control or disguising
/// character is shown in the escaped double-quoted form instead, so it cannot
/// forge terminal output; such a word is not copyable.
pub fn shell_word(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./=:@%+,".contains(c));
    if plain {
        word.to_owned()
    } else if word.chars().any(crate::ledger::needs_escape) {
        crate::display_quoted(word)
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// How many hexadecimal digits of a derived pass id human text shows.
///
/// 16 digits are 64 bits. By chance, two of ten thousand passes on one
/// machine share them with a probability near 3e-12. On purpose, a look-alike
/// needs about 2^64 hashes of a made-up owner and reference, which is out of
/// reach; 12 digits (48 bits) would need about 2^48, which one GPU does in
/// hours. The short form is for reading: the full id is in every JSON reply,
/// in the ledger, in `pass id`, and in `--verbose` text.
pub const SHORT_ID_DIGITS: usize = 16;

static SHORT_IDS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Show a derived pass id in its short form in human text ([`short_id`]).
/// Off unless the command line turns it on, so a library caller always gets
/// the full id.
pub fn set_short_ids(on: bool) {
    SHORT_IDS.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// A pass id for human text: a derived id (`hp1-` and 52 hexadecimal
/// digits) is cut to `hp1-` and its first [`SHORT_ID_DIGITS`] digits when the
/// command shows short ids; an id the owner chose, and every id in JSON or
/// with `--verbose`, is shown in full.
pub fn short_id(id: &str) -> std::borrow::Cow<'_, str> {
    let derived = id.strip_prefix("hp1-").is_some_and(|hex| {
        hex.len() == 52 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    });
    if derived && SHORT_IDS.load(std::sync::atomic::Ordering::Relaxed) {
        std::borrow::Cow::Borrowed(&id[..4 + SHORT_ID_DIGITS])
    } else {
        std::borrow::Cow::Borrowed(id)
    }
}

/// A path as a shell would need it typed ([`shell_word`]), for a path in
/// prose and for a path in a command alike.
pub fn shell_path(path: impl AsRef<Path>) -> String {
    shell_word(&path.as_ref().display().to_string())
}

/// The details of [`Error::LedgerMissing`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct MissingLedger {
    /// The ledger file that is missing.
    pub path: PathBuf,
    /// The pass file.
    pub pass: PathBuf,
    /// The pass id.
    pub pass_id: String,
    /// The witness file.
    pub witness: PathBuf,
    /// The last sequence number the witness recorded.
    pub seq: u64,
    /// Where the ledger was when the witness was written.
    pub last_seen: String,
    /// The totals the witness recorded.
    pub totals: std::collections::BTreeMap<String, u64>,
    /// When the witness was written.
    pub updated: String,
    /// True when the witness marks a rehearsal (its `test_clock`)
    /// and the command uses the real clock.
    pub rehearsal: bool,
}

impl std::fmt::Display for MissingLedger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the ledger {} for pass `{}` is missing, but the witness {} says its last logical ledger sequence was {} (spent: {}); the ledger was last seen at {} on {}. hallpass will not count from zero. Put the ledger back beside the pass (move it from there, or restore it from a backup); {}. {} If this pass is a different approval that reused the id, give it its own id",
            shell_path(&self.path),
            short_id(&self.pass_id),
            shell_path(&self.witness),
            self.seq,
            crate::witness::totals_text(&self.totals),
            shell_word(&self.last_seen),
            self.updated,
            if self.rehearsal {
                format!(
                    "if it is really lost, run `hallpass ledger adopt --pass {} --preview --carry-rehearsal`, which carries those totals: the witness marks them as a rehearsal's. If it is a rehearsal ledger you moved aside, use `--drop-rehearsal FILE` with that file instead: hallpass checks it, then carries nothing",
                    shell_path(&self.pass)
                )
            } else {
                format!(
                    "if it is really lost, run `hallpass ledger adopt --pass {0} --preview`, review what it carries, then `hallpass ledger adopt --pass {0} --reason \"...\" --token TOKEN`, which starts a new ledger that carries those totals",
                    shell_path(&self.pass)
                )
            },
            MOVED_ON_PURPOSE
        )
    }
}

/// The details of [`Error::LedgerElsewhere`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ElsewhereLedger {
    /// The ledger file that would be beside this pass. It is missing, or
    /// (see `expected_exists`) it is not the history the witness recorded.
    pub path: PathBuf,
    /// The pass file.
    pub pass: PathBuf,
    /// The pass id.
    pub pass_id: String,
    /// The witness file.
    pub witness: PathBuf,
    /// The intact ledger's last logical sequence number: `witness_seq`, or
    /// later when the ledger has grown past the witness.
    pub seq: u64,
    /// The intact ledger, where the witness last saw it.
    pub live: PathBuf,
    /// The pass file beside the intact ledger, when there is one.
    pub live_pass: Option<PathBuf>,
    /// The intact ledger's verified totals now.
    pub totals: std::collections::BTreeMap<String, u64>,
    /// When the witness was written.
    pub updated: String,
    /// The last logical sequence number the witness recorded.
    pub witness_seq: u64,
    /// Whether a ledger is at `path` (one that does not hold the line the
    /// witness recorded).
    pub expected_exists: bool,
    /// The last sequence of the ledger at `path` when it is an older copy
    /// of the live ledger: it verifies, and the live ledger holds its last
    /// line at that sequence. `None` when it is missing, or another history.
    pub stale_seq: Option<u64>,
}

impl ElsewhereLedger {
    /// The message as lines: what was found (each path once), then the
    /// steps. The read-only form never mentions adopting.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn lines(&self, read_only: bool) -> Vec<String> {
        let (pass, expected, live) = (
            shell_path(&self.pass),
            shell_path(&self.path),
            shell_path(&self.live),
        );
        let mut out = vec![
            if self.stale_seq.is_some() && self.expected_exists {
                format!(
                    "the ledger beside this pass file is an older copy of the ledger hallpass recorded for pass `{}`, which is intact elsewhere, and hallpass will not start a second count.",
                    short_id(&self.pass_id)
                )
            } else if self.expected_exists {
                format!(
                    "the ledger hallpass recorded for pass `{}` is not beside this pass file, but it is intact elsewhere, and hallpass will not start a second count.",
                    short_id(&self.pass_id)
                )
            } else {
                format!(
                    "the ledger for pass `{}` is not beside this pass file, but an intact one exists elsewhere, and hallpass will not count from zero.",
                    short_id(&self.pass_id)
                )
            },
            format!("This pass file: {pass}."),
            if self.expected_exists {
                self.stale_seq.map_or_else(
                    || {
                        format!(
                            "Expected ledger: {expected} (it does not hold the line the witness recorded: an older copy, or another history)."
                        )
                    },
                    |n| {
                        format!(
                            "Expected ledger: {expected}, an older copy (sequence {n}) of the live ledger {live}: it holds only the first {n} sequences of it."
                        )
                    },
                )
            } else {
                format!("Expected ledger: {expected} (does not exist).")
            },
            if self.seq > self.witness_seq {
                format!(
                    "Live ledger: {live}, intact (last logical sequence {}, spent: {}); it holds the line the witness recorded on {} at sequence {}, and {} later {}.",
                    self.seq,
                    crate::witness::totals_text(&self.totals),
                    self.updated,
                    self.witness_seq,
                    self.seq - self.witness_seq,
                    if self.seq - self.witness_seq == 1 {
                        "entry"
                    } else {
                        "entries"
                    },
                )
            } else {
                format!(
                    "Live ledger: {live}, intact, as last recorded on {} (last logical sequence {}, spent: {}).",
                    self.updated,
                    self.seq,
                    crate::witness::totals_text(&self.totals),
                )
            },
        ];
        out.push(self.live_pass.as_ref().map_or_else(
            || "No pass file is beside the live ledger, so this pass file may be that pass, moved without its ledger.".to_owned(),
            |lp| format!("Pass file beside the live ledger: {}, so this pass file is a second pass file with the same id.", shell_path(lp)),
        ));
        if read_only {
            out.push("This command only reads and changed nothing; run `hallpass status` on the pass to see how to recover.".to_owned());
            out.push(
                "If this pass file is a different approval that reused the id, give it its own id."
                    .to_owned(),
            );
            return out;
        }
        if let Some(n) = self.stale_seq.filter(|_| self.expected_exists)
            && self.live_pass.is_some()
        {
            out.push(format!(
                "If the live pass file is being retired, move the older copy aside first (keep it): `{}`.",
                aside_command(&self.path, n)
            ));
        }
        if self.live_pass.is_some() {
            out.push("If this pass file revises that approval, copy it beside the live pass file, `mv` the copy over that file and spend from it: the count carries on.".to_owned());
            out.push("If the live pass file is being retired instead, move the live ledger to the expected ledger path.".to_owned());
        } else if let Some(n) = self.stale_seq.filter(|_| self.expected_exists) {
            out.push(format!(
                "Move the older copy aside (keep it): `{}`. Then move the live ledger to the expected ledger path, and the count carries on.",
                aside_command(&self.path, n)
            ));
        } else if self.expected_exists {
            out.push("Move the expected ledger aside (keep it), then move the live ledger to the expected ledger path, and the count carries on.".to_owned());
        } else {
            out.push(
                "Move the live ledger to the expected ledger path, and the count carries on."
                    .to_owned(),
            );
        }
        out.push(
            "If this pass file is a different approval that reused the id, give it its own id."
                .to_owned(),
        );
        out.push("Do not run `hallpass ledger adopt` on this pass file: the ledger is not lost, and adopting would fork it into a second ledger for this id.".to_owned());
        out
    }
}

/// The command that moves a stale older copy of a ledger aside without
/// replacing anything.
fn aside_command(path: &Path, seq: u64) -> String {
    let aside = aside_path(path, seq);
    format!("mv -n {} {}", shell_path(path), shell_path(&aside))
}

/// Where a stale older copy of the ledger at `path` goes: beside it, named
/// for its sequence.
#[must_use]
pub fn aside_path(path: &Path, seq: u64) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".older-seq{seq}"));
    path.with_file_name(name)
}

impl std::fmt::Display for ElsewhereLedger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.lines(false).join(" "))
    }
}

/// The next step for a `witness-unavailable` cause. A cause that names its own
/// next step in its detail (a damaged, over-sized or world-readable witness,
/// a state directory with the wrong mode, an adoption whose witness was not
/// updated, a full disk) gets nothing more; a read-only file system or a
/// quota gets its own fix; every other cause is a state directory that is
/// missing, not writable or not usable, whose step is the directory.
fn witness_advice(detail: &str) -> &'static str {
    const OWN_STEP: [&str; 12] = [
        "No space left",
        "remount it read-write",
        "no free inodes",
        "ask for a larger quota",
        "is a symbolic link; hallpass does not follow",
        "--carry-noted-totals",
        "move it aside and run `hallpass ledger adopt`",
        "to record a new witness from it, keeping the notes",
        "run `chmod ",
        "ask the approval owner",
        "run `hallpass ledger adopt` again",
        "was recorded in the ledger",
    ];
    if OWN_STEP.iter().any(|marker| detail.contains(marker)) {
        return "";
    }
    match crate::WriteCause::of_text(detail, std::path::Path::new(".")) {
        Some(crate::WriteCause::ReadOnly) => {
            " The file system that holds it is mounted read-only, so `chmod` cannot help: remount it read-write, or set XDG_STATE_HOME to an absolute directory on a writable file system, then run the command again."
        }
        Some(crate::WriteCause::Quota) => {
            " This user is over its disk quota there: remove files you no longer need, or ask for a larger quota, then run the command again."
        }
        _ => " Make that directory exist and be writable by this user, then run the command again.",
    }
}

/// The next step for a ledger write refused for no free inodes or for a
/// quota, or by a read-only file system; None for anything else (a full
/// disk keeps its own step).
fn room_step(detail: &str, ledger: &std::path::Path) -> Option<String> {
    let dir = ledger
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let cause = crate::WriteCause::of_text(detail, dir)?;
    if cause == crate::WriteCause::NoSpace {
        return None;
    }
    crate::write_step(
        cause,
        dir,
        crate::MOVE_LEDGER,
        &format!(
            "run `hallpass doctor --pass {}`",
            shell_path(pass_of(ledger))
        ),
    )
}

/// A detail that is joined into a sentence by a full stop of its own: the
/// join, not the detail, owns the stop, so a detail that ends in one (such as
/// the message of [`Error::Symlink`]) is not followed by a second.
fn without_stop(detail: &str) -> &str {
    detail.strip_suffix('.').unwrap_or(detail)
}

/// The detail of [`Error::LedgerCorrupt`] for a last line with no line end.
pub const CUT_SHORT: &str = "the last line is cut short (no line end)";

/// The detail of [`Error::LedgerCorrupt`] for a line that is empty or only
/// white space.
pub const BLANK_LINE: &str = "the line is blank (empty, or only white space)";
/// The detail for a line made only of NUL bytes (and white space): what a
/// crash leaves when a file grew but its data never reached the disk.
pub const NUL_LINE: &str = "the line holds only NUL bytes";
/// The detail for a line that ends in CRLF while the chain says it should
/// not: the line endings were converted (a copy in text mode, or an editor
/// that saved the file with Windows line ends).
pub const CRLF_LINE: &str = "the line ends in CRLF, so the line endings were converted from LF";

/// The advice to restore a backup for a last line that may be cut short,
/// in lower case: the last resort for a line the witness counted keeps the
/// complete lines (see [`LastResort::DropCountedTail`]), before the one that
/// moves the ledger aside. The read-only message drops both, from
/// " With no backup, the last resort" to "are not in the new chain.".
fn counted_backup(pass: &str, backup: &str) -> String {
    let backup = backup.replacen('R', "r", 1);
    let with = " With no backup, the last resort is";
    backup.replacen(
        with,
        &format!(
            "{with}, when the witness counted the cut-short line (the repair refuses it as torn-line-counted), `hallpass ledger repair --pass {pass} --drop-torn-tail --counted --preview`, then an adoption in place from `hallpass ledger adopt --pass {pass} --preview`, which keeps the complete lines as receipts. Otherwise it is"
        ),
        1,
    )
}

/// What to do about a damaged ledger, by where the damage is.
fn corrupt_advice(
    path: &std::path::Path,
    line: usize,
    detail: &str,
    last: bool,
    complete: bool,
) -> String {
    let pass = shell_path(pass_of(path));
    let backup = format!(
        "Restore the ledger from a backup: `hallpass ledger backups` shows which copy is the good one. With no backup, the last resort is to move the ledger aside (keep it) and run `hallpass ledger adopt --pass {pass} --preview`, then `hallpass ledger adopt --pass {pass} --reason \"...\" --token TOKEN`: the pass is then ledger-missing, and the adoption starts a new ledger that carries the witness totals, but the receipts in the moved ledger are not in the new chain."
    );
    let backup = backup.as_str();
    if complete {
        format!(
            "the line is complete, not cut short, so do not remove it or edit it by hand. {backup}"
        )
    } else if detail == BLANK_LINE && line > 1 {
        format!(
            "a blank line is not a line hallpass wrote (for example `echo >> ledger` adds one). Do not edit the ledger by hand: if everything from that line on is blank and the line before it is the one the witness recorded, `hallpass ledger repair --pass {pass} --drop-blank-tail --preview` removes the blank lines and changes nothing else. If it refuses, {}",
            backup.replacen('R', "r", 1)
        )
    } else if last && line > 1 && detail == NUL_LINE {
        format!(
            "a crash can leave NUL bytes where a line was being written (the file grew but its data never reached the disk). Do not edit the ledger by hand: `hallpass ledger repair --pass {pass} --drop-torn-tail --preview` checks that the witness proves the line was never counted, and then the repair removes the NUL bytes and keeps a copy. If it refuses, {}",
            counted_backup(&pass, backup)
        )
    } else if last && line > 1 && detail == CUT_SHORT {
        format!(
            "if a write failed while it recorded that line (for example on a full disk), the line was never confirmed. Do not edit the ledger by hand: `hallpass ledger repair --pass {pass} --drop-torn-tail --preview` checks that the witness proves the line was never counted, and then the repair removes it and keeps a copy. If the line is whole and only its line end is missing, and the witness recorded that line, `hallpass ledger repair --pass {pass} --restore-final-newline --preview` adds the line end and drops nothing. If both refuse, {}",
            counted_backup(&pass, backup)
        )
    } else if last {
        format!("do not edit lines by hand. {backup}")
    } else {
        format!("the damage is before the end of the file, so do not edit lines by hand. {backup}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_messages_never_advise_adopt() {
        let changed = Error::LedgerChanged {
            path: "p.ledger".into(),
            pass: "p.toml".into(),
            witness: "w".into(),
            detail: "x".into(),
        };
        assert!(changed.to_string().contains("hallpass ledger adopt"));
        assert!(!changed.read_only_message().contains("adopt"));
        let unwitnessed = Error::LedgerUnwitnessed {
            path: "p.toml.ledger".into(),
            pass: "p.toml".into(),
            pass_id: "a".into(),
            seq: 3,
        };
        assert!(unwitnessed.to_string().contains("hallpass ledger adopt"));
        let text = unwitnessed.read_only_message();
        assert!(!text.contains("hallpass ledger adopt"), "{text}");
        assert!(text.contains(COPY_IN_USE), "{text}");
        let damaged = Error::WitnessUnavailable {
            pass_id: "a".into(),
            dir: None,
            detail:
                "w is damaged; move it aside and run `hallpass ledger adopt` to record a new one"
                    .into(),
        };
        assert!(!damaged.read_only_message().contains("adopt"));
    }

    /// No message ends with a doubled full stop, where a detail that ends in
    /// one is joined into a sentence (bn-110).
    #[test]
    fn no_message_has_a_doubled_stop() {
        for error in samples() {
            for text in [error.to_string(), error.read_only_message()] {
                assert!(!text.contains(".. ") && !text.ends_with(".."), "{text}");
            }
        }
    }

    #[test]
    fn headlines_are_short_and_keep_the_whole_message() {
        let mut own = std::collections::BTreeSet::new();
        for error in samples() {
            for read_only in [false, true] {
                let summary = error.summary(read_only);
                let lines = error.message_lines(read_only);
                assert!(!summary.headline.contains('\n'), "{}", summary.headline);
                if summary.detail.len() == lines.len() {
                    // A headline of its own: short, with no path, and the
                    // whole message after it.
                    own.insert(error.code());
                    assert_eq!(summary.detail, lines);
                    assert!(summary.headline.len() < 100, "{}", summary.headline);
                    assert!(!summary.headline.contains("p.toml"), "{}", summary.headline);
                } else {
                    assert_eq!(summary.headline, lines[0]);
                    assert_eq!(summary.detail, lines[1..]);
                }
                if let Some(next) = &summary.next {
                    assert!(next.len() < 140, "{next}");
                    // Only a ledger that arrived without its witness names
                    // the adoption preview, which records nothing, and only
                    // in a command that writes.
                    if read_only || error.code() != "ledger-unwitnessed" {
                        assert!(!next.contains("adopt"), "{next}");
                    } else {
                        assert!(next.contains("--preview`, which records nothing"), "{next}");
                    }
                }
            }
        }
        for code in [
            "ledger-unwitnessed",
            "ledger-clock-mix",
            "ledger-changed",
            "ledger-missing",
            "ledger-elsewhere",
            "ledger-corrupt",
            "witness-unavailable",
            "lock-timeout",
            "insecure-permissions",
            "shared-directory",
            "invalid-pass",
            "symlink",
            "exists",
        ] {
            assert!(own.contains(code), "{code} has no headline");
        }
    }

    #[test]
    fn a_next_command_quotes_a_path_for_the_shell() {
        let error = Error::LockTimeout {
            path: "my dir/p.toml.ledger".into(),
        };
        let next = error.summary(false).next.unwrap_or_default();
        assert!(next.ends_with("`fuser 'my dir/p.toml.ledger'`"), "{next}");
    }

    #[allow(clippy::too_many_lines)] // One error of each kind and shape.
    fn samples() -> Vec<Error> {
        let path = std::path::PathBuf::from("p.toml");
        let symlink = Error::Symlink { path: path.clone() }.to_string();
        let details = [
            symlink,
            "it is damaged".to_owned(),
            "it is damaged.".to_owned(),
        ];
        let mut messages = Vec::new();
        for detail in details {
            for last in [false, true] {
                for complete in [false, true] {
                    messages.push(Error::LedgerCorrupt {
                        path: path.clone(),
                        line: 2,
                        detail: detail.clone(),
                        last,
                        complete,
                    });
                }
            }
            for dir in [None, Some(std::path::PathBuf::from("/state"))] {
                let unavailable = Error::WitnessUnavailable {
                    pass_id: "a".into(),
                    dir,
                    detail: detail.clone(),
                };
                messages.push(unavailable);
            }
            messages.push(Error::LedgerChanged {
                path: path.clone(),
                pass: path.clone(),
                witness: path.clone(),
                detail: detail.clone(),
            });
            messages.push(Error::WitnessNotUpdated {
                path: path.clone(),
                seq: 1,
                detail: detail.clone(),
            });
            messages.push(Error::AppendUncertain {
                path: path.clone(),
                event: "spend".into(),
                detail: detail.clone(),
            });
            messages.push(Error::AppendRolledBack {
                path: path.clone(),
                event: "spend".into(),
                detail: detail.clone(),
            });
            messages.push(Error::Io {
                path: path.clone(),
                message: detail.clone(),
            });
            messages.push(Error::Usage(detail.clone()));
            messages.push(Error::TornLineCounted(detail));
            messages.push(Error::CheckpointEmpty { path: path.clone() });
        }
        messages.extend([
            Error::Symlink { path: path.clone() },
            Error::NotRegular { path: path.clone() },
            Error::TooLarge {
                path: path.clone(),
                limit: 5,
            },
            Error::SharedDirectory {
                path: path.clone(),
                mode: 0o777,
            },
            Error::LockTimeout { path: path.clone() },
            Error::Exists { path: path.clone() },
            Error::LedgerForeign {
                path: path.clone(),
                ledger_id: "a".into(),
                pass_id: "b".into(),
            },
            Error::Insecure {
                path: path.clone(),
                mode: 0o644,
                who: "other users can read or change it",
                fix: "600",
                advice: "run the command again",
            },
            Error::Invalid {
                path: path.clone(),
                problems: Vec::new(),
            },
            Error::LedgerUnwitnessed {
                path: "p.toml.ledger".into(),
                pass: path.clone(),
                pass_id: "a".into(),
                seq: 3,
            },
            Error::LedgerClockMix {
                path: "p.toml.ledger".into(),
                seq: 1,
                rehearsal: true,
            },
            Error::LedgerClockMix {
                path: "p.toml.ledger".into(),
                seq: 1,
                rehearsal: false,
            },
            Error::LedgerMissing(Box::new(MissingLedger {
                path: "p.toml.ledger".into(),
                pass: path.clone(),
                pass_id: "a".into(),
                witness: "w".into(),
                seq: 1,
                last_seen: "/x/p.toml.ledger".into(),
                totals: std::collections::BTreeMap::new(),
                updated: "now".into(),
                rehearsal: false,
            })),
        ]);
        for (live_pass, expected_exists) in
            [(None, false), (None, true), (Some(path.clone()), false)]
        {
            messages.push(Error::LedgerElsewhere(Box::new(ElsewhereLedger {
                path: "p.toml.ledger".into(),
                pass: path.clone(),
                pass_id: "a".into(),
                witness: "w".into(),
                seq: 1,
                live: "/x/p.toml.ledger".into(),
                live_pass,
                totals: std::collections::BTreeMap::new(),
                updated: "now".into(),
                witness_seq: 1,
                expected_exists,
                stale_seq: expected_exists.then_some(1),
            })));
        }
        messages
    }
}
