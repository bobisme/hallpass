//! `hallpass doctor`: diagnose a pass, its ledger, its witness and its state,
//! and name the one next step.
//!
//! Doctor runs the library's own checks (`load`, `read_summary`, the torn
//! tail and adoption previews, the window and the archive) and reads their
//! errors and statuses, so it says what the other commands say. It reads
//! only: its state directory is [`StateDir::read_only`], so it writes no
//! note, no witness and no lock file, and never creates the directory. Its
//! one write is a probe, a new temporary file created and removed at once,
//! to learn by the real error whether a spend can write a directory.
//!
//! Every `next` it names changes something, so following `next` never
//! runs the same command twice: a repair or an adoption is named with the
//! token of the preview doctor computed, and `<TEXT>` for the reason. A
//! read-only command (`check`, `pass diff`, `ledger backups`) is named only
//! in the step. Where only the operator knows the answer (whether a copy
//! of the ledger is still spent elsewhere, which pass file is in use),
//! `next` is null and the step says what to decide, with the stop
//! conditions first.
//!
//! It never names `adopt` as `next` while a ledger for the pass may be
//! intact elsewhere: the library classifies such a ledger as
//! `ledger-elsewhere`, and a `ledger-missing` or `ledger-unwitnessed`
//! ledger is the operator's decision, unless the operator moved the damaged
//! ledger or state file aside here.

use crate::error::{shell_path, shell_word};
use std::fmt::Write as _;
use std::path::Path;

use crate::LastResort;
use crate::time::Duration;
use crate::{Error, LedgerView, LoadedPass, RehearsalTotals::Drop, StateDir, WitnessStatus};
use serde_json::{Value, json};

use super::{Clock, OK, Output, REFUSED, cli_short, error_output, readable, safe_message};

#[path = "cli_doctor/checkpoint.rs"]
mod checkpoint;

/// The command name, as in the replies.
const NAME: &str = "doctor";

/// One problem: its code, what is wrong (in lines), and the next step.
struct Issue {
    code: String,
    /// A short first line; without one, the first of `lines` is it.
    headline: Option<String>,
    lines: Vec<String>,
    next: Option<Vec<String>>,
    step: String,
}

/// One secondary finding.
struct Finding {
    code: String,
    message: String,
}

/// What doctor found: the first problem that blocks a spend, the first
/// that needs action without blocking one, and everything else.
#[derive(Default)]
struct Diagnosis {
    pass_id: Option<String>,
    blocked: Option<Issue>,
    action: Option<Issue>,
    findings: Vec<Finding>,
    /// For a healthy verdict: what the ledger and witness are.
    ledger: String,
    /// For a healthy verdict: the counters at or over their ceiling.
    at_ceiling: Vec<String>,
    /// A write check was refused for lack of room, so the space finding
    /// would say it again.
    space_blocked: bool,
}

impl Diagnosis {
    fn find(&mut self, code: &str, message: impl Into<String>) {
        self.findings.push(Finding {
            code: code.to_owned(),
            message: message.into(),
        });
    }

    fn demote(&mut self, issue: &Issue) {
        self.find(&issue.code, issue.lines.join(" "));
    }

    /// A problem that blocks a spend. The first one is the verdict.
    fn block(&mut self, issue: Issue) {
        if self.blocked.is_some() {
            self.demote(&issue);
        } else {
            self.blocked = Some(issue);
        }
    }

    /// A problem that needs action but does not block a spend.
    fn act(&mut self, issue: Issue) {
        if self.action.is_some() {
            self.demote(&issue);
        } else {
            self.action = Some(issue);
        }
    }
}

fn argv<I, S>(words: I) -> Option<Vec<String>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    Some(
        words
            .into_iter()
            .map(|w| w.as_ref().to_string_lossy().into_owned())
            .collect(),
    )
}

/// A path as a word of a command (`argv`): as it is.
fn raw(path: &Path) -> String {
    path.display().to_string()
}

/// A path in prose or in a command written out: shell-quoted.
fn shown(path: &Path) -> String {
    shell_path(path)
}

/// `hallpass doctor --pass FILE [--archive DIR] [--checkpoint CHECKPOINT]`.
pub fn doctor(
    file: &Path,
    archive: Option<&Path>,
    checkpoint: Option<&Path>,
    clock: &Clock,
) -> Output {
    let state = StateDir::from_env().read_only();
    match diagnose(file, (archive, checkpoint), clock, &state) {
        Ok(diagnosis) => render(file, diagnosis, clock.test),
        Err(e) => error_output(NAME, Some(file), &e),
    }
}

/// Block when the pass file is the old approval put back after a revocation.
fn revoked_earlier(d: &mut Diagnosis, state: &StateDir, loaded: &mut crate::LoadedPass) {
    state.observe_revision(loaded);
    if let Some(earlier) = &loaded.earlier_revocation {
        d.block(Issue {
            code: "revoked-earlier".to_owned(),
            headline: Some("this pass file is the old approval put back after a revocation".to_owned()),
            lines: vec![format!("{}.", earlier.refusal().message)],
            next: None,
            step: "Do not spend under it. Ask the owner for a new signed revision and replace this file with it.".to_owned(),
        });
    }
}

/// The diagnosis. An error is doctor's own: a pass path, an archive
/// directory or a checkpoint file it cannot read at all.
fn diagnose(
    file: &Path,
    (archive, checkpoint): (Option<&Path>, Option<&Path>),
    clock: &Clock,
    state: &StateDir,
) -> Result<Diagnosis, Error> {
    let mut d = Diagnosis::default();
    let mut loaded = match crate::load(file) {
        Ok(loaded) => loaded,
        Err(e @ (Error::Io { .. } | Error::NotRegular { .. })) => return Err(e),
        Err(e) => {
            d.block(error_issue(file, state, &e));
            return Ok(d);
        }
    };
    d.pass_id = Some(loaded.pass.id.clone());
    let archived = archive
        .map(|dir| crate::archive_provenance(dir, loaded.digest).map(|p| (dir, p)))
        .transpose()?;
    let checkpoint = checkpoint
        .map(|path| crate::read_checkpoint(path).map(|cp| (path, cp)))
        .transpose()?;
    let directory_refused = crate::refuse_world_writable_directory(file).err();
    if let Some(e) = &directory_refused {
        d.block(error_issue(file, state, e));
    }
    let now = clock.sample();
    let held = held_locks(file, &loaded, state);
    let ledger_busy = held.iter().any(|h| h.ledger);
    if !held.is_empty() {
        d.act(held_issue(file, &held));
    }
    if ledger_busy {
        // A read would wait for the holder; doctor answers without that.
        d.find("ledger-not-read", NOT_READ);
    } else {
        match crate::read_summary(&loaded, state) {
            Ok(view) => {
                ledger_findings(
                    &mut d,
                    file,
                    &loaded,
                    &view,
                    state,
                    now,
                    directory_refused.is_some(),
                );
                if let Some((path, cp)) = &checkpoint {
                    checkpoint::findings(&mut d, file, &loaded, path, cp, state);
                }
            }
            Err(Error::LockTimeout { path }) => busy(&mut d, file, &path),
            Err(e) => d.block(error_issue(file, state, &e)),
        }
    }
    space_issue(&mut d, file, &loaded, state);
    revoked_earlier(&mut d, state, &mut loaded);
    if let Some(warning) = state.observe_pass_file(&loaded) {
        d.find("pass-edited-in-place", warning);
    }
    old_state_files(&mut d, state, &loaded);
    leftover_temp_files(&mut d, state, &loaded);
    if let Err(refusal) = loaded.pass.check_window(now, Duration::ZERO) {
        let step = if refusal.code == crate::RefusalCode::NotYetValid {
            "Wait for the window to open; nothing needs changing.".to_owned()
        } else {
            format!(
                "Ask the owner for a new written approval, then review it against this pass with `hallpass pass diff --pass NEW --against {}` before it replaces this file.",
                shown(file)
            )
        };
        d.block(Issue {
            code: refusal.code.as_str().to_owned(),
            headline: None,
            lines: vec![format!("{}.", refusal.message)],
            next: None,
            step,
        });
    }
    for warning in crate::review::window_warnings(&loaded.pass, Some(now)) {
        d.find(warning.code, warning.message);
    }
    match archived {
        Some((dir, crate::Provenance::Missing)) => d.act(Issue {
            code: "not-archived".to_owned(),
            headline: Some("the archive does not hold this revision of the pass".to_owned()),
            lines: vec![format!(
                "the archive {} does not hold this revision of the pass ({}), so an audit cannot replay its decisions.",
                shown(dir),
                loaded.digest
            )],
            next: argv(["hallpass", "pass", "archive", "--pass", &raw(file), "--archive", &raw(dir)]),
            step: "This keeps the exact pass bytes in the archive. For a signed approval, use `hallpass pass verify --archive` instead, which also keeps the signature.".to_owned(),
        }),
        Some((_, crate::Provenance::Unsigned)) => d.find(
            "archived-unsigned",
            "the archive holds this revision without a signature record; `hallpass pass verify --archive` records one",
        ),
        _ => {}
    }
    Ok(d)
}

/// Files an earlier hallpass kept for this pass in the state directory,
/// named once so they can be removed: hallpass no longer reads them.
fn old_state_files(d: &mut Diagnosis, state: &StateDir, loaded: &LoadedPass) {
    let old = state.old_state_files(&loaded.pass.id);
    if !old.is_empty() {
        let paths: Vec<_> = old.iter().map(|p| shown(p)).collect();
        d.find(
            "old-state-files",
            format!(
                "old state files from an earlier hallpass version: {}. hallpass now keeps everything for this pass in {} and does not read them; remove them",
                paths.join(", "),
                state
                    .state_path(&loaded.pass.id)
                    .map_or_else(|_| "its state file".to_owned(), |p| shown(&p))
            ),
        );
    }
}

/// The temporary files a writer of this pass's state file left in the state
/// directory when it was stopped before it renamed or removed them
/// (`.<id>.state.<pid>.<n>.tmp`, `.<id>.probe.<pid>.<n>.tmp`), named so they
/// can be removed. Only files whose process is no longer running are named:
/// a running writer's file is never one of them.
fn leftover_temp_files(d: &mut Diagnosis, state: &StateDir, loaded: &LoadedPass) {
    let Ok(dir) = state.path() else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut left: Vec<std::path::PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|t| t.is_file()))
        .filter(|entry| dead_writer(&entry.file_name().to_string_lossy(), &loaded.pass.id))
        .map(|entry| entry.path())
        .collect();
    if left.is_empty() {
        return;
    }
    left.sort();
    let paths: Vec<String> = left.iter().map(|p| shown(p)).collect();
    d.find(
        "leftover-temp-files",
        format!(
            "temporary files left by hallpass processes that stopped before they finished writing the state file: {}. No process that made them is running and nothing reads them; remove them (`rm -- {}`)",
            paths.join(", "),
            paths.join(" ")
        ),
    );
}

/// Whether `name` is a temporary file of a state file writer for `id`
/// (`.<id>.state.<pid>.<n>.tmp` or `.<id>.probe.<pid>.<n>.tmp`) whose process
/// is not running.
fn dead_writer(name: &str, id: &str) -> bool {
    let Some(rest) = name
        .strip_prefix('.')
        .and_then(|n| n.strip_prefix(id))
        .and_then(|n| {
            n.strip_prefix(".state.")
                .or_else(|| n.strip_prefix(".probe."))
        })
        .and_then(|n| n.strip_suffix(".tmp"))
    else {
        return false;
    };
    let Some((pid, n)) = rest.split_once('.') else {
        return false;
    };
    let all_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !all_digits(pid) || !all_digits(n) {
        return false;
    }
    let Some(pid) = pid
        .parse::<i32>()
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    else {
        return false;
    };
    // ESRCH: no such process. Any other answer (it runs, or it is another
    // user's) leaves the file alone.
    pid != rustix::process::getpid()
        && rustix::process::test_kill_process(pid) == Err(rustix::io::Errno::SRCH)
}

/// Free space below which doctor reports a file system as low: about one
/// witness, a ledger line with a long note, and room for the temporary file.
const LOW_SPACE_BYTES: u64 = 64 * 1024;

/// The bytes this user can still write on the file system that holds
/// `path` (or its nearest existing parent). None when it cannot be read.
fn free_bytes(path: &Path) -> Option<u64> {
    let mut existing = path;
    while std::fs::symlink_metadata(existing).is_err() {
        match existing.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => existing = parent,
            _ => {
                existing = Path::new(".");
                break;
            }
        }
    }
    let stat = rustix::fs::statvfs(existing).ok()?;
    Some(stat.f_bavail.saturating_mul(stat.f_frsize))
}

/// A ledger or state file system with no room (or little): a spend then
/// fails `ledger-append-failed`, or records the debit and fails
/// `witness-not-updated`. A finding that needs action, not a block: a spend
/// may still work while there is a little room.
fn space_issue(d: &mut Diagnosis, file: &Path, loaded: &LoadedPass, state: &StateDir) {
    if d.space_blocked {
        return;
    }
    let ledger = crate::ledger_path(file);
    let witness = state.state_path(&loaded.pass.id).ok();
    let mut spots = vec![("the ledger", ledger)];
    if let Some(w) = witness {
        spots.push(("the witness", w));
    }
    let no_inodes: Vec<_> = spots
        .iter()
        .filter(|(_, path)| crate::no_free_inodes(path))
        .map(|(what, path)| format!("{what} ({})", shown(path)))
        .collect();
    if !no_inodes.is_empty() {
        d.act(Issue {
            code: "no-free-inodes".to_owned(),
            headline: Some("a file system hallpass writes to has no free inodes".to_owned()),
            lines: vec![format!(
                "the file system of {} has free bytes but no free inodes, so no new file can be made there: a spend that cannot make the witness's temporary file fails witness-unavailable, and a first spend cannot create the ledger.",
                no_inodes.join(" and ")
            )],
            next: None,
            step: format!(
                "Remove files you no longer need from that file system (each file uses an inode; keep the pass, its ledger and its witness), then run `hallpass doctor --pass {}` again.",
                shown(file)
            ),
        });
        return;
    }
    let spots: Vec<_> = spots
        .into_iter()
        .map(|(what, path)| (what, shown(&path), free_bytes(&path)))
        .collect();
    let low: Vec<_> = spots
        .iter()
        .filter_map(|(what, path, free)| {
            free.filter(|f| *f < LOW_SPACE_BYTES)
                .map(|f| (what, path, f))
        })
        .collect();
    let Some(least) = low.iter().map(|(_, _, f)| *f).min() else {
        return;
    };
    let full = least == 0;
    let places = low
        .iter()
        .map(|(what, path, free)| format!("{what} ({path}, {free} bytes free)"))
        .collect::<Vec<_>>()
        .join(" and ");
    d.act(Issue {
        code: if full { "disk-full" } else { "low-space" }.to_owned(),
        headline: Some(
            if full {
                "a file system hallpass writes to is full"
            } else {
                "a file system hallpass writes to is almost full"
            }
            .to_owned(),
        ),
        lines: vec![format!(
            "the file system of {places} {} room for a spend: a spend that cannot write the ledger is refused as ledger-append-failed, and one that cannot write the witness is recorded in the ledger but fails witness-not-updated (treat it as NOT permitted).",
            if full { "has no" } else { "has little" }
        )],
        next: None,
        step: format!(
            "Free space on that file system (remove files you no longer need; keep the pass, its ledger and its witness), then run `hallpass doctor --pass {}` again. A spend that failed witness-not-updated is caught up by the next spend once there is room.",
            shown(file)
        ),
    });
}

/// A lock another process holds right now.
struct HeldLock {
    path: std::path::PathBuf,
    /// True for the ledger's lock, false for the writer (witness) lock.
    ledger: bool,
    holder: Option<u32>,
}

/// Try each lock once without waiting: the writer lock for the pass id, and
/// the ledger's. A probe that takes a lock lets go of it at once (the file is
/// dropped). Nothing is created, so a lock file that is not there is free.
fn held_locks(file: &Path, loaded: &LoadedPass, state: &StateDir) -> Vec<HeldLock> {
    let mut held = Vec::new();
    let mut probe = |path: std::path::PathBuf, ledger: bool, shared: bool| {
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            return;
        };
        if !meta.file_type().is_file() {
            return;
        }
        let Ok(lock) = std::fs::File::open(&path) else {
            return;
        };
        let attempt = if shared {
            lock.try_lock_shared()
        } else {
            lock.try_lock()
        };
        if matches!(attempt, Err(std::fs::TryLockError::WouldBlock)) {
            let holder = crate::lock_holder_pid(&path);
            held.push(HeldLock {
                path,
                ledger,
                holder,
            });
        }
    };
    if let Ok(dir) = state.path() {
        probe(dir.join(format!("{}.lock", loaded.pass.id)), false, false);
    }
    // A read takes the ledger shared, so only a writer blocks it.
    probe(crate::ledger_path(file), true, true);
    held
}

/// The issue for locks held now. A spend waits for the writer lock and times
/// out at its limit, so this needs action, but a lock is held for moments in
/// a healthy run, so it does not block: run doctor again if it clears.
fn held_issue(file: &Path, held: &[HeldLock]) -> Issue {
    let describe = |h: &HeldLock| {
        let which = if h.ledger { "ledger" } else { "writer" };
        let who = h.holder.map_or_else(
            || "another process holds it".to_owned(),
            |pid| format!("process {pid} holds it"),
        );
        format!("the {which} lock {}: {who}", shown(&h.path))
    };
    let first = &held[0];
    let inspect = first.holder.map_or_else(
        || {
            format!(
                "Find the process that holds it with `fuser {}`",
                shown(&first.path)
            )
        },
        |pid| format!("Find out what process {pid} is doing (`ps -p {pid}`)"),
    );
    let mut lines = vec![format!(
        "{}. A spend or another command that writes waits for it, and times out if it is held too long. Doctor changed nothing.",
        held.iter().map(describe).collect::<Vec<_>>().join("; ")
    )];
    if held.iter().any(|h| h.ledger) {
        lines.push("Doctor did not read the ledger, so this report does not cover it.".to_owned());
    }
    Issue {
        code: "lock-held".to_owned(),
        headline: Some(format!("another process holds {}", shown(&first.path))),
        lines,
        next: None,
        step: format!(
            "{inspect}. If it is a spend in progress, wait for it to finish. If it is hung, stop it: the lock is released when its holder exits, and a stopped writer leaves the ledger and witness intact. Then run `hallpass doctor --pass {}` again.",
            shown(file)
        ),
    }
}

/// A lock that a read waited for and did not get (another process took it
/// after [`held_locks`] found it free): the same `lock-held` problem, and
/// the ledger was not read.
fn busy(d: &mut Diagnosis, file: &Path, path: &Path) {
    let ledger = path == crate::ledger_path(file);
    d.act(held_issue(
        file,
        &[HeldLock {
            path: path.to_path_buf(),
            ledger,
            holder: crate::lock_holder_pid(path),
        }],
    ));
    d.find("ledger-not-read", NOT_READ);
}

/// The finding for a ledger doctor did not read because its lock is held.
const NOT_READ: &str = "the ledger is held by another process, so doctor did not read it; run doctor again once the lock is free";

/// What a ledger that reads without an error still says.
fn ledger_findings(
    d: &mut Diagnosis,
    file: &Path,
    loaded: &LoadedPass,
    view: &LedgerView,
    state: &StateDir,
    now: crate::time::OffsetDateTime,
    directory_refused: bool,
) {
    let shared = crate::shared_directory_warning(file);
    let future = crate::future_mtime_warning(file);
    for warning in &view.warnings {
        let code = if future.as_ref() == Some(warning) {
            "pass-mtime-in-future"
        } else if shared.as_ref() == Some(warning) {
            // Advisory, as check says: spend still records here. The warning
            // names the same `chmod go-w` that check gives. A directory any
            // user can write is already a block (directory_refused).
            if !directory_refused {
                d.find("shared-directory", warning.clone());
            }
            continue;
        } else if warning.starts_with("the witness last saw this ledger at") {
            "ledger-moved"
        } else {
            match &view.witness {
                // The problem below says it.
                WitnessStatus::Missing if last_seq(view) > 0 => continue,
                WitnessStatus::Missing => "no-witness",
                WitnessStatus::Extended { .. } => "witness-behind",
                // The problem below says it.
                WitnessStatus::NotChecked { .. } => continue,
                _ => "ledger",
            }
        };
        d.find(code, warning.clone());
    }
    if let WitnessStatus::NotChecked { reason } = &view.witness {
        d.block(witness_issue(file, loaded, view, state, reason));
    } else {
        write_access(d, file, loaded, view, state);
    }
    if let Err(e) = view.check_clock_kind() {
        d.block(error_issue(file, state, &e));
    }
    if let Some(warning) = view.clock_warning(now) {
        d.find("clock-behind-ledger", warning);
    }
    ceiling_findings(d, file, loaded, view);
    if let Some(seq) = view.unreconciled_adoption {
        d.act(Issue {
            code: "reference-inconclusive".to_owned(),
            headline: Some(format!("adoption {seq} may have lost caller references, so a guarded spend is refused")),
            lines: vec![format!(
                "adoption {seq} may have lost lines, and so caller references: a spend with --require-new-ref is refused as reference-inconclusive until the references that may be in those lines are reconciled."
            )],
            next: argv([
                "hallpass".to_owned(),
                "ledger".to_owned(),
                "references".to_owned(),
                "--pass".to_owned(),
                file.display().to_string(),
                "--adoption".to_owned(),
                seq.to_string(),
                "--references".to_owned(),
                "REFERENCES.json".to_owned(),
                "--reason".to_owned(),
                REASON.to_owned(),
            ]),
            step: format!(
                "Write REFERENCES.json from your run records first: {{\"version\": 1, \"pass_id\": \"{id}\", \"references\": [...]}}, listing every caller reference your runs used on this pass that may be in the lost lines. A reference left off is accepted as new. Then run the command with {REASON} replaced by where the list came from. Only you can supply the list, so doctor cannot fill it in. The reference caller's `caller.py reconcile-references` builds this list from its journals.",
                id = loaded.pass.id
            ),
        });
    }
    if view.witness == WitnessStatus::Missing && last_seq(view) > 0 {
        d.block(no_witness_issue(file, loaded, view, state));
    }
}

/// The counters at or over their ceiling: `blocked` when that is every
/// one, since every spend is then refused, else findings.
fn ceiling_findings(d: &mut Diagnosis, file: &Path, loaded: &LoadedPass, view: &LedgerView) {
    let mut reached = Vec::new();
    let mut required_reached = Vec::new();
    for (name, total) in &loaded.pass.ceilings {
        if view.tally.spent(name) >= *total && loaded.pass.required_counters.contains(name) {
            required_reached.push(name.clone());
        }
        let spent = view.tally.spent(name);
        if spent > *total {
            reached.push((
                "over-ceiling",
                format!(
                    "{name}: {spent} spent of {total}, over by {}; nothing more can be spent on it",
                    spent - total
                ),
            ));
        } else if spent == *total {
            reached.push((
                "ceiling-reached",
                format!("{name}: {spent} spent of {total}; nothing more can be spent on it"),
            ));
        }
    }
    d.at_ceiling = loaded
        .pass
        .ceilings
        .iter()
        .filter(|(name, total)| view.tally.spent(name) >= **total)
        .map(|(name, _)| name.clone())
        .collect();
    d.ledger = match (&view.witness, view.exists) {
        (_, false) => "there is no ledger yet (the first spend creates it)".to_owned(),
        (WitnessStatus::Matches, true) => "its ledger and witness agree".to_owned(),
        (WitnessStatus::Extended { .. }, true) => {
            "its ledger verifies and extends the witness (the next spend catches the witness up)"
                .to_owned()
        }
        _ => "its ledger verifies and has no entries yet".to_owned(),
    };
    if !reached.is_empty() && reached.len() == loaded.pass.ceilings.len() {
        d.block(Issue {
            code: crate::RefusalCode::CeilingReached.as_str().to_owned(),
            headline: Some("every ceiling of the pass is reached, so every spend is refused".to_owned()),
            lines: std::iter::once(
                "every ceiling of the pass is reached, so every spend is refused:".to_owned(),
            )
            .chain(reached.into_iter().map(|(_, line)| format!("{line}.")))
            .collect(),
            next: None,
            step: format!(
                "Stop. To spend more, ask the owner for a new written approval with higher ceilings, then review it against this pass with `hallpass pass diff --pass NEW --against {}` before it replaces this file.",
                shown(file)
            ),
        });
    } else if let Some(first) = required_reached.first() {
        d.block(Issue {
            code: crate::RefusalCode::CeilingReached.as_str().to_owned(),
            headline: Some(format!(
                "required counter {first} is at its ceiling, so every spend is refused"
            )),
            lines: std::iter::once(format!(
                "required_counters_v1 makes every spend charge {}, and {} at its ceiling, so every spend is refused even though other counters have budget left:",
                required_reached.join(", "),
                if required_reached.len() == 1 { "that counter is" } else { "those counters are" }
            ))
            .chain(
                reached
                    .into_iter()
                    .filter(|(_, line)| required_reached.iter().any(|n| line.starts_with(&format!("{n}: "))))
                    .map(|(_, line)| format!("{line}.")),
            )
            .collect(),
            next: None,
            step: format!(
                "Stop. To spend more, ask the owner for a new written approval with a higher ceiling for {} (or without it in required_counters_v1), then review it against this pass with `hallpass pass diff --pass NEW --against {}` before it replaces this file.",
                required_reached.join(", "),
                shown(file)
            ),
        });
    } else {
        for (code, line) in reached {
            d.find(code, line);
        }
    }
}

/// The sequence number of the ledger's last logical entry (0: none).
fn last_seq(view: &LedgerView) -> u64 {
    view.tip.as_ref().map_or(0, |tip| tip.seq)
}

/// A ledger with entries and no witness: every spend is refused as
/// `ledger-unwitnessed` until an adoption records its arrival, and the
/// step is the adoption preview.
fn no_witness_issue(
    file: &Path,
    loaded: &LoadedPass,
    view: &LedgerView,
    state: &StateDir,
) -> Issue {
    let again = format!("Then run `hallpass doctor --pass {}` again.", shown(file));
    let adoption = Adoption::of(file, state);
    let moved = state
        .state_path(&loaded.pass.id)
        .map_or_else(|_| Vec::new(), |w| moved_aside(&w));
    let (next, step) = match adoption {
        Err(e) => (None, refused_adoption(&e, &again)),
        // The state file was moved aside here because it did not read:
        // this ledger was beside the pass all along.
        Ok(adoption) if !moved.is_empty() => (
            Some(adoption.argv.clone()),
            format!(
                "You moved the state file that did not read aside ({}), so this ledger was here all along. This records a new witness from it. {} {} {again}",
                moved.join(", "),
                adoption.totals(),
                reason_text("state file did not read; ledger beside the pass")
            ),
        ),
        // Only the operator knows whether the ledger is the whole history
        // and whether a copy of it is still spent on elsewhere.
        Ok(adoption) => (
            None,
            format!(
                "You must decide: only you know whether this ledger is the whole history. {} {} If you are sure, adopt it: `{}`. {} {} Otherwise restore the complete ledger from a backup. {again}",
                crate::COPY_IN_USE,
                crate::MOVED_ON_PURPOSE,
                adoption.command(),
                adoption.totals(),
                reason_text("state directory lost; this is the only copy")
            ),
        ),
    };
    Issue {
        code: "ledger-unwitnessed".to_owned(),
        headline: Some(
            "the ledger has entries but no witness here, so spends are refused until it is adopted"
                .to_owned(),
        ),
        lines: vec![
            format!(
                "there is no witness for pass `{}` in this state directory, but its ledger's last logical sequence is {}: it was copied or moved here, and hallpass cannot tell whether it is the whole history.",
                crate::error::short_id(&loaded.pass.id),
                last_seq(view)
            ),
            "Every spend, and spend --dry-run, permits and capacity, refuses it as ledger-unwitnessed until an adoption records its arrival.".to_owned(),
        ],
        next,
        step,
    }
}

/// The word that stands for the reason in an adoption doctor names, as in
/// the usage line (`--reason <TEXT>`): the operator replaces it with one
/// line that says why. It is the only word of a `next` argv that is not
/// meant to be run as it is.
pub(super) const REASON: &str = "<TEXT>";

/// An adoption doctor can name: the command that records it, with the
/// token of the preview doctor computed (it reads only) and [`REASON`],
/// and that preview.
struct Adoption {
    argv: Vec<String>,
    preview: crate::AdoptPreview,
}

impl Adoption {
    /// The adoption of the ledger beside the pass, as `adopt --preview`
    /// would show it: plain, with `--carry-noted-totals`, or with
    /// `--drop-rehearsal` and a rehearsal ledger moved aside beside it that
    /// proves the rehearsal, when the library refuses it without. The error
    /// is the plain preview's: why there is no adoption to name.
    fn of(file: &Path, state: &StateDir) -> Result<Self, Error> {
        let plain = match crate::preview_adopt_with(file, state, false) {
            Ok(preview) => return Ok(Self::with(file, &[], preview)),
            Err(e) => e,
        };
        if let Ok(preview) = crate::preview_adopt_with(file, state, true) {
            return Ok(Self::with(file, &["--carry-noted-totals"], preview));
        }
        for proof in rehearsal_asides(&crate::ledger_path(file)) {
            if let Ok(preview) =
                crate::preview_adopt_rehearsal(file, state, false, Drop((&proof).into()))
            {
                return Ok(Self::with(file, &["--drop-rehearsal", &proof], preview));
            }
        }
        Err(plain)
    }

    /// The adoption `adopt --checkpoint CHECKPOINT` records.
    fn checkpoint(file: &Path, state: &StateDir, checkpoint: &Path) -> Result<Self, Error> {
        let preview = crate::preview_adopt_checkpoint(
            file,
            state,
            false,
            crate::RehearsalTotals::Refuse,
            checkpoint,
        )?;
        Ok(Self::with(
            file,
            &["--checkpoint", &raw(checkpoint)],
            preview,
        ))
    }

    fn with(file: &Path, flags: &[&str], preview: crate::AdoptPreview) -> Self {
        let pass = raw(file);
        let mut words = argv([
            "hallpass",
            "ledger",
            "adopt",
            "--pass",
            &pass,
            "--reason",
            REASON,
            "--token",
            &preview.token,
        ])
        .unwrap_or_default();
        // The flags that shape the preview go before the reason.
        words.splice(5..5, flags.iter().map(|f| (*f).to_owned()));
        Self {
            argv: words,
            preview,
        }
    }

    /// What it records, in one sentence: the totals it leaves, and what it
    /// carries beyond the ledger's entries.
    fn totals(&self) -> String {
        let p = &self.preview;
        let carried = if p.carried.values().all(|n| *n == 0) {
            String::new()
        } else {
            format!(
                ", carrying {} beyond the ledger's entries",
                crate::totals_text(&p.carried)
            )
        };
        format!(
            "The adoption records spent: {}{carried}, so no count goes down.",
            crate::totals_text(&p.totals)
        )
    }

    /// The command written out, for a step that names it without `next`.
    fn command(&self) -> String {
        command_line(&self.argv)
    }
}

/// The step when the library refuses every adoption doctor could name:
/// why, and no command.
fn refused_adoption(error: &Error, again: &str) -> String {
    format!(
        "An adoption is refused here: {} {again}",
        sentence(&error.read_only_message())
    )
}

/// `text` as one sentence: trimmed, ending in a full stop.
fn sentence(text: &str) -> String {
    let text = text.trim_end();
    if text.ends_with('.') {
        text.to_owned()
    } else {
        format!("{text}.")
    }
}

/// How to fill in [`REASON`], in one sentence.
fn reason_text(example: &str) -> String {
    format!(
        "Replace {REASON} with one line that says why (for example \"{example}\"): it is recorded in the ledger."
    )
}

/// The adoption preview, with `--carry-noted-totals`, or with
/// `--drop-rehearsal` and a rehearsal ledger beside the pass that proves
/// the rehearsal, when the library refuses it without.
fn adopt_preview(file: &Path, state: &StateDir) -> Option<Vec<String>> {
    let pass = raw(file);
    let mut words = vec![
        "hallpass".to_owned(),
        "ledger".to_owned(),
        "adopt".to_owned(),
        "--pass".to_owned(),
        pass,
        "--preview".to_owned(),
    ];
    if crate::preview_adopt_with(file, state, false).is_err() {
        if crate::preview_adopt_with(file, state, true).is_ok() {
            words.push("--carry-noted-totals".to_owned());
        } else if let Some(proof) = rehearsal_asides(&crate::ledger_path(file))
            .into_iter()
            .find(|aside| {
                crate::preview_adopt_rehearsal(file, state, false, Drop(aside.into())).is_ok()
            })
        {
            words.extend(["--drop-rehearsal".to_owned(), proof]);
        }
    }
    argv(words)
}

/// The names a rehearsal ledger moved aside from `ledger` is given:
/// `LEDGER.rehearsal`, then `LEDGER.rehearsal-2` and on.
fn rehearsal_asides(ledger: &Path) -> Vec<String> {
    std::iter::once(format!("{}.rehearsal", raw(ledger)))
        .chain((2..10).map(|n| format!("{}.rehearsal-{n}", raw(ledger))))
        .collect()
}

/// The step for a rehearsal ledger on the real clock: when the witness
/// shows the rehearsal, move the ledger aside, then adopt carrying nothing;
/// otherwise a new pass id.
fn rehearsal_step(file: &Path, state: &StateDir, ledger: &Path) -> Step {
    let pass = shown(file);
    if !crate::load(file).is_ok_and(|l| state.witness_shows_rehearsal(&l.pass.id)) {
        return (
            None,
            "The witness does not show that every entry it counts was a rehearsal, so an adoption cannot leave them out: for live work, use a pass with a new id, with no ledger yet.".to_owned(),
        );
    }
    let Some(aside) = rehearsal_asides(ledger)
        .into_iter()
        .find(|aside| std::fs::symlink_metadata(aside).is_err())
    else {
        return (
            None,
            "Move the rehearsal ledger aside to a new name, then run `hallpass ledger adopt --pass PASS --preview --drop-rehearsal FILE` with that file.".to_owned(),
        );
    };
    let aside_shown = shell_word(&aside);
    (
        argv(["mv", "-n", &raw(ledger), &aside]),
        format!(
            "Keep the rehearsal ledger there. Then run `hallpass ledger adopt --pass {pass} --preview --drop-rehearsal {aside_shown}`: it checks that the file is the witnessed ledger and that every entry is a rehearsal, then shows an adoption that starts a live ledger carrying nothing. Adopt with `--reason \"...\" --drop-rehearsal {aside_shown} --token TOKEN`."
        ),
    )
}

/// Whether this user (the effective user id) owns `path`, so that it can
/// change its mode.
fn owned(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata(path).is_ok_and(|meta| meta.uid() == rustix::process::geteuid().as_raw())
}

/// Whether a spend could write `path`, by the real error. A directory is
/// probed: a new temporary file is created in it and removed at once, so a
/// read-only mount, a full disk, no free inodes or a quota show as they
/// would to a spend. A file (the ledger, the lock) is not touched: it is
/// checked with `access(2)` with the effective ids, which also reports a
/// read-only mount.
fn write_error(path: &Path, dir: bool) -> Option<std::io::Error> {
    use rustix::fs::{Access, AtFlags, CWD, accessat};
    if dir {
        let entered = accessat(CWD, path, Access::EXEC_OK, AtFlags::EACCESS)
            .map_err(std::io::Error::from)
            .and_then(|()| crate::probe_directory(path));
        return entered.err();
    }
    accessat(CWD, path, Access::WRITE_OK, AtFlags::EACCESS)
        .err()
        .map(std::io::Error::from)
}

/// The headline for a file or directory that a spend writes and this user
/// cannot.
const UNWRITABLE: &str = "this user cannot write what a spend writes, so every spend fails";

/// The headline for a write refused for `cause`.
const fn unwritable_headline(cause: crate::WriteCause) -> &'static str {
    use crate::WriteCause as C;
    match cause {
        C::Permission => UNWRITABLE,
        C::ReadOnly => "a file system a spend writes to is mounted read-only, so every spend fails",
        C::NoSpace => "a file system a spend writes to is full, so every spend fails",
        C::NoInodes => "a file system a spend writes to has no free inodes, so every spend fails",
        C::Quota => "this user is over its disk quota where a spend writes, so every spend fails",
        _ => "a spend cannot write what it writes, so every spend fails",
    }
}

/// A path a spend writes that cannot be written, for [`unwritable_issue`].
struct Unwritable<'a> {
    /// The code a spend fails with.
    code: &'a str,
    /// What the path is, for the details.
    what: String,
    path: &'a Path,
    /// The `chmod` mode that fixes a refused permission.
    mode: &'a str,
    /// How to move the files to a writable file system.
    elsewhere: &'a str,
}

/// The problem for a path a spend cannot write, by the cause of `error`,
/// and whether the cause is a lack of room.
fn unwritable_issue(u: Unwritable<'_>, error: &std::io::Error, again: &str) -> (Issue, bool) {
    use crate::WriteCause as C;
    let Unwritable {
        code,
        what,
        path,
        mode,
        elsewhere,
    } = u;
    let held_in = if path.is_dir() {
        path
    } else {
        path.parent().unwrap_or(path)
    };
    let cause = C::of(error, held_in);
    let headline = Some(unwritable_headline(cause).to_owned());
    let issue = |lines: String, next, step| Issue {
        code: code.to_owned(),
        headline: headline.clone(),
        lines: vec![lines],
        next,
        step,
    };
    if let (Some(problem), Some(fix)) = (cause.problem(held_in), cause.fix(elsewhere)) {
        let found = issue(
            format!(
                "{what} cannot be written, so every spend fails before it records anything: {problem}."
            ),
            None,
            format!("{}: {fix}. {again}", upper_first(&problem)),
        );
        return (found, cause.is_space());
    }
    let found = if cause == C::Permission {
        let lines = format!(
            "{what} is not writable by this user, so every spend fails before it records anything."
        );
        if owned(path) {
            issue(lines, argv(["chmod", mode, &raw(path)]), again.to_owned())
        } else {
            issue(
                lines,
                None,
                format!(
                    "Another user owns {}, so this user cannot change its mode: have its owner make it writable for this user, or restore it with this user as owner. {again}",
                    shown(path)
                ),
            )
        }
    } else {
        issue(
            format!(
                "{what} cannot be written ({error}), so every spend fails before it records anything."
            ),
            None,
            format!("Fix that error on {}. {again}", shown(path)),
        )
    };
    (found, false)
}

/// `dir`, or its nearest parent that exists.
fn nearest_existing(dir: &Path) -> &Path {
    let mut existing = dir;
    while std::fs::symlink_metadata(existing).is_err() {
        match existing.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => existing = parent,
            _ => break,
        }
    }
    existing
}

/// What a spend writes, checked by the real error: the state directory (or
/// the directory a spend would create it in) and its lock file, then the
/// ledger, or the pass directory that a first spend creates it in. A spend
/// fails `witness-unavailable` for the first two and `io` for the others.
fn write_access(
    d: &mut Diagnosis,
    file: &Path,
    loaded: &LoadedPass,
    view: &LedgerView,
    state: &StateDir,
) {
    let again = format!("Then run `hallpass doctor --pass {}` again.", shown(file));
    let mut blocked = |code: &str,
                       what: String,
                       path: &Path,
                       mode: &str,
                       error: &std::io::Error,
                       elsewhere: &str| {
        let (issue, space) = unwritable_issue(
            Unwritable {
                code,
                what,
                path,
                mode,
                elsewhere,
            },
            error,
            &again,
        );
        d.space_blocked |= space;
        issue
    };
    let mut issues = Vec::new();
    if let Ok(dir) = state.path() {
        let existing = nearest_existing(dir);
        let lock = dir.join(format!("{}.lock", loaded.pass.id));
        if let Some(error) = write_error(existing, true) {
            let what = if existing == dir {
                format!("the state directory {}", shown(dir))
            } else {
                format!(
                    "the state directory {} does not exist yet, and {}, where a spend creates it,",
                    shown(dir),
                    shown(existing)
                )
            };
            let refused = error.kind() == std::io::ErrorKind::PermissionDenied;
            let mut issue = blocked(
                "witness-unavailable",
                what,
                existing,
                "u+w",
                &error,
                crate::MOVE_STATE,
            );
            if refused && existing != dir && !owned(existing) {
                issue.step = format!(
                    "Do not change {}: another user owns it. Set XDG_STATE_HOME to an absolute directory this user can write (hallpass keeps its witnesses in its `hallpass` subdirectory), and use the same value for every command on this pass. {again}",
                    shown(existing)
                );
            }
            issues.push(issue);
        } else if lock.exists()
            && let Some(error) = write_error(&lock, false)
        {
            issues.push(blocked(
                "witness-unavailable",
                format!("the witness lock file {}", shown(&lock)),
                &lock,
                "600",
                &error,
                crate::MOVE_STATE,
            ));
        }
    }
    if view.exists {
        if let Some(error) = write_error(&view.path, false) {
            issues.push(blocked(
                "io",
                format!("the ledger {}", shown(&view.path)),
                &view.path,
                "600",
                &error,
                crate::MOVE_LEDGER,
            ));
        }
    } else {
        let parent = file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if let Some(error) = write_error(parent, true) {
            issues.push(blocked(
                "io",
                format!(
                    "there is no ledger yet: the first spend creates {}, but the directory {}",
                    shown(&view.path),
                    shown(parent)
                ),
                parent,
                "u+w",
                &error,
                crate::MOVE_LEDGER,
            ));
        }
    }
    for issue in issues {
        d.block(issue);
    }
}

/// `text` with its first letter in upper case.
fn upper_first(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .map_or_default(|first| first.to_uppercase().chain(chars).collect())
}

/// A witness that could not be checked: a spend fails `witness-unavailable`.
/// The next step comes from the advice the library gave in `reason`.
fn witness_issue(
    file: &Path,
    loaded: &LoadedPass,
    view: &LedgerView,
    state: &StateDir,
    reason: &str,
) -> Issue {
    let witness = state.state_path(&loaded.pass.id).ok();
    let again = format!("Then run `hallpass doctor --pass {}` again.", shown(file));
    let (next, step) = match (&witness, state.path()) {
        (Some(w), _)
            if reason.contains("is damaged (not a hallpass state file")
                && view.exists =>
        {
            (
                argv(["mv", "-n", &raw(w), &aside(w)]),
                format!(
                    "The state file does not read, so its witness and its notes are lost: move it aside (keep it). Then doctor names the adoption of the ledger beside the pass, which records a new witness. {}. Until then a spend with --require-new-ref is refused as reference-inconclusive. {again}",
                    crate::witness::UNREADABLE_LOSS
                ),
            )
        }
        (Some(_), _) if reason.contains("is damaged (") && view.exists => {
            match Adoption::of(file, state) {
                Ok(adoption) => (
                    Some(adoption.argv.clone()),
                    format!(
                        "The ledger beside the pass verifies, so it, not the damaged witness, holds the count. This records a new witness from the ledger and keeps the revocation, revision and fork notes of the state file. {} {} Until then a spend with --require-new-ref is refused as reference-inconclusive. {again}",
                        adoption.totals(),
                        reason_text("witness damaged; the ledger beside the pass verifies")
                    ),
                ),
                Err(e) => (None, refused_adoption(&e, &again)),
            }
        }
        (Some(_), _) if reason.contains("is damaged (") => (
            None,
            "Do not move the witness aside: the ledger is not beside the pass, and the witness is the record of its count. Put the ledger back beside the pass (restore it from a backup), then run doctor again.".to_owned(),
        ),
        (_, Ok(dir)) if reason.contains("run `chmod 700") => (
            argv(["chmod", "700", &raw(dir)]),
            again,
        ),
        (Some(w), _) if reason.contains("run `chmod 600` on it") => {
            (argv(["chmod", "600", &raw(w)]), again)
        }
        (Some(w), _) if reason.contains("is a symbolic link; hallpass does not follow") => {
            symlink_step(file, w).unwrap_or_else(|| {
                (
                    None,
                    format!(
                        "{} is a link that names no regular file, so there is no file to move into place. Restore the real witness there from a backup of the state directory; if there is none, move the link aside (keep it) and adopt the ledger. {again}",
                        shown(w)
                    ),
                )
            })
        }
        _ => (None, advice_step(&[reason.to_owned()], &again)),
    };
    Issue {
        code: "witness-unavailable".to_owned(),
        headline: Some("the witness cannot be checked, so a spend is refused".to_owned()),
        lines: vec![format!(
            "the witness cannot be used, so a spend is refused: {reason}"
        )],
        next,
        step,
    }
}

/// A new name beside `path` for a file moved aside.
fn aside(path: &Path) -> String {
    let mut n = 1;
    loop {
        let name = if n == 1 {
            format!("{}.damaged", raw(path))
        } else {
            format!("{}.damaged-{n}", raw(path))
        };
        if std::fs::symlink_metadata(&name).is_err() {
            return name;
        }
        n += 1;
    }
}

/// The issue for an error that a spend would fail with.
fn error_issue(file: &Path, state: &StateDir, error: &Error) -> Issue {
    let pass = raw(file);
    let again = format!("Then run `hallpass doctor --pass {}` again.", shown(file));
    // A damaged ledger's message ends in a last resort that adopts; doctor
    // names the step itself, so it shows the form without it.
    let read_only = matches!(error, Error::LedgerCorrupt { .. });
    let mut lines = error.message_lines(read_only);
    // An error with a headline of its own keeps every line as detail.
    let summary = error.summary(read_only);
    let headline = (summary.detail.len() == lines.len()).then_some(summary.headline);
    let (next, step) = match error {
        Error::Insecure { path, fix, .. } => (argv(["chmod", fix, &raw(path)]), again),
        Error::SharedDirectory { path, .. } => (
            argv(["chmod", "go-w", &raw(path)]),
            format!(
                "Or `chmod +t {}` if the directory must stay shared. {again}",
                shown(path)
            ),
        ),
        // `check` reads only, so it is named in the step, not as `next`.
        Error::Invalid { .. } => (
            None,
            format!(
                "Fix the pass file: `hallpass check --pass {}` lists every problem with what to do. {again}",
                shown(file)
            ),
        ),
        Error::LedgerCorrupt { path, detail, .. } if detail == crate::CRLF_LINE => {
            crlf_step(file, path)
        }
        Error::LedgerCorrupt {
            path,
            last,
            complete,
            ..
        } => {
            let which = crate::last_resort_for(error, file, state);
            corrupt_step(file, state, path, *last && !*complete, which, &mut lines)
        }
        Error::LedgerMissing(missing) => missing_step(file, state, missing, &mut lines),
        Error::LedgerElsewhere(elsewhere) => elsewhere_step(&pass, elsewhere),
        Error::LedgerChanged { path, .. } => changed_step(file, state, path),
        Error::LedgerClockMix {
            path,
            rehearsal: true,
            ..
        } => rehearsal_step(file, state, path),
        Error::Symlink { path } if is_ledger_of(path, file) => {
            symlink_step(file, path).unwrap_or_else(|| (None, advice_step(&lines, &again)))
        }
        _ => (None, advice_step(&lines, &again)),
    };
    Issue {
        code: error.code().to_owned(),
        headline,
        lines,
        next,
        step,
    }
}

type Step = (Option<Vec<String>>, String);

/// The step of an error that names no command: the advice its message
/// gives after the fact (its first sentence, which the headline states),
/// then doctor again.
fn advice_step(lines: &[String], again: &str) -> String {
    let all = lines.join(" ");
    let steps = readable::steps(&all);
    if steps.len() > 1 {
        format!("{} {again}", steps[1..].join(" "))
    } else {
        again.to_owned()
    }
}

/// Whether `path` is the ledger of the pass `file`: the pass path with
/// `.ledger` added, beside it.
fn is_ledger_of(path: &Path, file: &Path) -> bool {
    path.to_string_lossy() == format!("{}.ledger", file.display())
}

/// The step for a ledger or witness that is a symbolic link: remove the link (the
/// file it names is kept), then move that file into its place with `mv -n`,
/// which never replaces a file. None when the link names no regular file.
fn symlink_step(file: &Path, ledger: &Path) -> Option<Step> {
    let target = std::fs::read_link(ledger).ok()?;
    let real = ledger
        .parent()
        .unwrap_or_else(|| Path::new(""))
        .join(target);
    if !std::fs::symlink_metadata(&real).ok()?.file_type().is_file() {
        return None;
    }
    Some((
        argv(["rm", &raw(ledger)]),
        format!(
            "This removes only the link. Then `mv -n {} {}` moves the file it named into place, so the file is a regular file. Then run `hallpass doctor --pass {}` again.",
            shown(&real),
            shown(ledger),
            shown(file)
        ),
    ))
}

/// The step for a changed ledger. With another ledger for this pass id
/// where the witness last saw it, the operator decides which copy is live.
/// Otherwise it is the last resort, the adoption in place, named only with
/// what to do instead when a backup copy exists.
fn changed_step(file: &Path, state: &StateDir, ledger: &Path) -> Step {
    other_ledger(file, state, ledger).map_or_else(
        || last_resort_step(file, state, LastResort::AdoptInPlace, ledger),
        |seen| {
            (
                None,
                format!(
                "You must decide which copy is live: the witness last saw the ledger at {}, another ledger for this pass id, and spends from that copy moved the witness on. `hallpass ledger backups --pass {} {} {}` shows which ledger holds the line the witness recorded: spend from that copy only. Give a second pass file its own id, or move this copy away. Do not adopt.",
                shown(&seen),
                shown(file),
                shown(ledger),
                shown(&seen)
                ),
            )
        },
    )
}

/// The last resort for a changed or damaged ledger, as doctor's step: its
/// first command, ready to run, under the condition that no backup copy
/// exists, and what to do instead when one does.
fn last_resort_step(file: &Path, state: &StateDir, which: LastResort, ledger: &Path) -> Step {
    let again = format!("Then run `hallpass doctor --pass {}` again.", shown(file));
    let instead = format!(
        "If you have a backup copy, run `hallpass ledger backups --pass {} {} BACKUP...` instead, and restore the copy it names.",
        shown(file),
        shown(ledger)
    );
    match which {
        LastResort::AdoptInPlace => match Adoption::of(file, state) {
            Ok(adoption) => (
                Some(adoption.argv.clone()),
                format!(
                    "Only if no backup copy of the ledger exists, run this: it adopts the ledger where it is. {instead} {} {} {}",
                    which.receipts(Some(adoption.preview.seq)),
                    adoption.totals(),
                    reason_text("ledger rolled back; no backup copy exists")
                ),
            ),
            Err(e) => (None, refused_adoption(&e, &again)),
        },
        LastResort::DropCountedTail => match crate::preview_drop_counted_torn_tail(file, state) {
            Ok(torn) => (
                argv([
                    "hallpass",
                    "ledger",
                    "repair",
                    "--pass",
                    &raw(file),
                    "--drop-torn-tail",
                    "--counted",
                    "--token",
                    &torn.token,
                ]),
                format!(
                    "Only if no backup copy of the ledger exists, run this: it removes the cut-short last line the witness counted (a copy is kept), and doctor then names the adoption in place, which carries that line. {instead} {}",
                    which.receipts(Some(torn.seq))
                ),
            ),
            Err(e) => (
                None,
                format!(
                    "The repair is refused here: {} {again}",
                    sentence(&e.read_only_message())
                ),
            ),
        },
        _ => (
            argv(["mv", "-n", &raw(ledger), &aside(ledger)]),
            format!(
                "Only if no backup copy of the ledger exists, run this: it moves the damaged ledger aside (keep it), and doctor then names the adoption that starts a new ledger. {instead} {}",
                which.receipts(None)
            ),
        ),
    }
}

/// The step for a ledger whose lines were saved with CRLF ends: keep a copy,
/// then convert the ends back to LF, which the chain was written with. Each
/// line then verifies as it did, so doctor reads the ledger again.
fn crlf_step(file: &Path, ledger: &Path) -> Step {
    (
        argv(["sed", "-i", r"s/\r$//", &raw(ledger)]),
        format!(
            "Keep a copy first: `cp -p {} {}.crlf`. Then the sed command removes the carriage returns and changes nothing else; then run `hallpass doctor --pass {}` again.",
            shown(ledger),
            shell_word(&format!("{}.crlf", raw(ledger))),
            shown(file)
        ),
    )
}

/// The step for a damaged ledger: the repair of a cut-short last line or a
/// blank tail it accepts, ready to run with the token of the preview
/// doctor computed; else, with another ledger for this pass id in sight,
/// the operator's decision; else the last resort.
fn corrupt_step(
    file: &Path,
    state: &StateDir,
    ledger: &Path,
    cut_short: bool,
    which: Option<LastResort>,
    lines: &mut Vec<String>,
) -> Step {
    let pass = raw(file);
    let preview = format!(
        "To see it first, run the same command with --preview in place of --token and its token. Then run `hallpass doctor --pass {}` again.",
        shown(file)
    );
    if let Ok(blank) = crate::preview_drop_blank_tail(file, state) {
        return (
            argv([
                "hallpass",
                "ledger",
                "repair",
                "--pass",
                &pass,
                "--drop-blank-tail",
                "--token",
                &blank.token,
            ]),
            format!(
                "Everything after the last line is empty lines or white space, and that last line is the one the witness recorded. This removes the blank tail and changes nothing else. {preview}"
            ),
        );
    }
    if cut_short && let Ok(newline) = crate::preview_restore_final_newline(file, state) {
        return (
            argv([
                "hallpass",
                "ledger",
                "repair",
                "--pass",
                &pass,
                "--restore-final-newline",
                "--token",
                &newline.token,
            ]),
            format!(
                "The last line is whole and the witness recorded it; only its line end is missing. This adds the line end and changes nothing else. {preview}"
            ),
        );
    }
    if cut_short {
        match crate::preview_drop_torn_tail(file, state) {
            Ok(torn) => {
                let what = if torn.nul_only {
                    "The ledger ends with NUL bytes after its last whole line (a file that grew but lost its data), and the witness proves that tail was never counted. This removes it and keeps the removed bytes in a copy."
                } else {
                    "The last line is cut short, and the witness proves it was never counted. This removes it and keeps the removed bytes in a copy."
                };
                return (
                    argv([
                        "hallpass",
                        "ledger",
                        "repair",
                        "--pass",
                        &pass,
                        "--drop-torn-tail",
                        "--token",
                        &torn.token,
                    ]),
                    format!("{what} {preview}"),
                );
            }
            Err(e) => lines.push(format!(
                "The repair of a cut-short last line does not apply: {}",
                e.read_only_message()
            )),
        }
    }
    if let Some(seen) = other_ledger(file, state, ledger) {
        return (
            None,
            format!(
                "You must decide which copy is good: another ledger for this pass id may be intact ({}), so do not adopt. `hallpass ledger backups --pass {} {} {}` shows which copy holds the line the witness recorded (add any backup copies after them). Restore that copy beside the pass. Do not edit the ledger by hand.",
                shown(&seen),
                shown(file),
                shown(ledger),
                shown(&seen)
            ),
        );
    }
    last_resort_step(file, state, which.unwrap_or(LastResort::MoveAside), ledger)
}

/// The file where the witness last saw the ledger, when that is another
/// file that is still there: a ledger for this pass id that may be intact.
fn other_ledger(file: &Path, state: &StateDir, ledger: &Path) -> Option<std::path::PathBuf> {
    crate::load(file).ok().and_then(|loaded| {
        state
            .last_seen_ledger(&loaded.pass.id)
            .filter(|seen| seen.is_absolute() && seen.is_file())
            .filter(|seen| std::fs::canonicalize(ledger).ok().as_ref() != Some(seen))
    })
}

/// The last resort for a damaged or changed ledger with no backup, in
/// words (with a leading space): [`LastResort::steps`], with the number of
/// verified entries an adoption in place keeps. ledger backups gives its
/// first command as advice ([`last_resort`]).
fn last_resort_text(file: &Path, state: &StateDir, which: LastResort, ledger: &Path) -> String {
    let entries = match which {
        LastResort::AdoptInPlace => crate::preview_adopt_with(file, state, false)
            .or_else(|_| crate::preview_adopt_with(file, state, true))
            .ok()
            .map(|preview| preview.seq),
        LastResort::DropCountedTail => crate::preview_drop_counted_torn_tail(file, state)
            .ok()
            .map(|torn| torn.seq),
        _ => None,
    };
    which.steps(
        &shown(file),
        &shown(ledger),
        &shell_word(&aside(ledger)),
        entries,
    )
}

/// The first command of the last resort, as an argv: the adoption preview
/// in place, the preview of `repair --drop-torn-tail --counted` (after which
/// doctor names the adoption in place), or the `mv -n` of the ledger aside,
/// after which doctor names the adoption preview.
fn last_resort_argv(
    file: &Path,
    state: &StateDir,
    which: LastResort,
    ledger: &Path,
) -> Option<Vec<String>> {
    match which {
        LastResort::AdoptInPlace => adopt_preview(file, state),
        LastResort::DropCountedTail => argv([
            "hallpass",
            "ledger",
            "repair",
            "--pass",
            &raw(file),
            "--drop-torn-tail",
            "--counted",
            "--preview",
        ]),
        _ => argv(["mv", "-n", &raw(ledger), &aside(ledger)]),
    }
}

/// The advice `ledger backups` gives when its comparison leaves the
/// operator with no copy to restore: the first command of the last resort
/// ([`crate::last_resort_for`]) in `argv`. For a changed ledger, which verifies
/// as a chain, that is the adoption preview in place, which keeps its
/// entries as receipts; for a damaged one, the `mv -n` of the ledger beside
/// the pass aside, after which doctor names the adoption preview. Given
/// only when all of these hold,
/// so that it is never named while a ledger may be intact elsewhere:
///
/// - a spend fails with `ledger-changed` or `ledger-corrupt` (the witness
///   was read, and is not proved damaged);
/// - the assessment is `no-match`: no candidate holds the witnessed line;
/// - every candidate but the ledger beside the pass was read;
/// - doctor gives no other step: no repair of a cut-short last line
///   applies, and no other ledger for the pass id is where the witness
///   last saw it.
///
/// `None` otherwise.
pub fn last_resort(file: &Path, report: &crate::evidence::BackupReport) -> Option<Value> {
    if report.assessment != "no-match" || report.anchor.is_none() {
        return None;
    }
    let state = StateDir::from_env().read_only();
    let loaded = crate::load(file).ok()?;
    let ledger = crate::ledger_path(file);
    let error = crate::read_summary(&loaded, &state).err()?;
    match &error {
        Error::LedgerChanged { .. } => {}
        &Error::LedgerCorrupt { last, complete, .. } => {
            if crate::preview_drop_blank_tail(file, &state).is_ok()
                || (last
                    && !complete
                    && (crate::preview_restore_final_newline(file, &state).is_ok()
                        || crate::preview_drop_torn_tail(file, &state).is_ok()))
            {
                return None;
            }
        }
        _ => return None,
    }
    let live = std::fs::canonicalize(&ledger).ok()?;
    let unread = report.candidates.iter().any(|row| {
        row.error.is_some() && std::fs::canonicalize(&row.path).ok().as_ref() != Some(&live)
    });
    if unread || other_ledger(file, &state, &ledger).is_some() {
        return None;
    }
    let which = crate::last_resort_for(&error, file, &state)?;
    let first = last_resort_argv(file, &state, which, &ledger)?;
    Some(json!({
        "level": "warn",
        "type": "last-resort",
        "message": format!(
            "No copy given holds the line the witness recorded. Add any other backup copy of the ledger to ledger backups.{}",
            last_resort_text(file, &state, which, &ledger)
        ),
        "argv": first,
    }))
}

/// The advice `ledger backups` gives when a copy holds exactly the line
/// the witness recorded: restore that copy beside the pass (`cp -p COPY
/// LEDGER` in `argv`), then run doctor. Given only when all of these hold,
/// so that it is never given over an intact ledger:
///
/// - the assessment is `preserved` and no candidate extends the witness
///   (an extension would be the better copy, and is not judged here);
/// - a candidate is an exact copy, and it is not the ledger beside the pass;
/// - reading the ledger beside the pass fails as missing, changed or
///   damaged.
///
/// `None` otherwise.
pub fn restore_exact(file: &Path, report: &crate::evidence::BackupReport) -> Option<Value> {
    if report.assessment != "preserved"
        || report.candidates.iter().any(|c| c.relation == "extended")
    {
        return None;
    }
    let state = StateDir::from_env().read_only();
    let loaded = crate::load(file).ok()?;
    let ledger = crate::ledger_path(file);
    if !matches!(
        crate::read_summary(&loaded, &state),
        Err(Error::LedgerMissing(_) | Error::LedgerChanged { .. } | Error::LedgerCorrupt { .. })
    ) {
        return None;
    }
    let live = std::fs::canonicalize(&ledger).ok();
    let copy = report.candidates.iter().find(|row| {
        row.relation == "exact"
            && std::fs::symlink_metadata(&row.path).is_ok_and(|m| m.file_type().is_file())
            && live
                .as_ref()
                .is_none_or(|live| std::fs::canonicalize(&row.path).ok().as_ref() != Some(live))
    })?;
    let cp = argv(["cp", "-p", &copy.path, &raw(&ledger)])?;
    Some(json!({
        "level": "info",
        "type": "restore-backup",
        "message": safe_message(&format!(
            "{} holds the line the witness recorded, and the ledger beside the pass is not usable. Restore that copy with `cp -p {} {}` (keep the damaged ledger first if you want it), then run `hallpass doctor --pass {}`. Do this only because the ledger beside the pass is damaged or missing.",
            shell_word(&copy.path),
            shell_word(&copy.path),
            shown(&ledger),
            shown(file),
        )),
        "argv": cp,
    }))
}

/// The step for a missing ledger. When a file is still where the witness
/// last saw the ledger, it may be that ledger, so the step is
/// `ledger backups` on it, never an adoption. Otherwise it is the adoption
/// preview, with `--carry-noted-totals` when the library refuses it without.
fn missing_step(
    file: &Path,
    state: &StateDir,
    missing: &crate::MissingLedger,
    lines: &mut Vec<String>,
) -> Step {
    let seen = Path::new(&missing.last_seen);
    if seen.is_absolute() && std::fs::symlink_metadata(seen).is_ok() {
        let text = missing.to_string();
        let found = text.find("; if it is really lost").unwrap_or(text.len());
        *lines = vec![
            format!("{}.", &text[..found]),
            format!(
                "A file is where the witness last saw the ledger ({}). It may be this ledger, changed or grown since, so do not adopt.",
                shell_word(&missing.last_seen)
            ),
        ];
        // Only the operator can tell whether that file is this ledger, and
        // moving it here may take it from a pass that spends from it.
        return (
            None,
            format!(
                "You must decide what that file is. `hallpass ledger backups --pass {} {}` shows how it relates to the witness (add any backup copies after it). If it extends the witness and no other pass file spends from it, move it beside the pass ({}), then run doctor again. Do not adopt while it may be this ledger.",
                shown(file),
                shell_word(&missing.last_seen),
                shown(&missing.path)
            ),
        );
    }
    let again = format!("Then run `hallpass doctor --pass {}` again.", shown(file));
    let adoption = match Adoption::of(file, state) {
        Ok(adoption) => adoption,
        Err(_) if crate::load(file).is_ok_and(|l| state.witness_shows_rehearsal(&l.pass.id)) => {
            return (
                None,
                format!(
                    "The witness marks a rehearsal. If you moved the rehearsal ledger aside, run `hallpass ledger adopt --pass {} --preview --drop-rehearsal FILE` with that file: hallpass checks that it is the witnessed ledger and that every entry is a rehearsal, then carries nothing. If there is no such file, put the ledger back, or use a pass with a new id.",
                    shown(file)
                ),
            );
        }
        Err(e) => return (None, refused_adoption(&e, &again)),
    };
    if adoption.argv.iter().any(|w| w == "--drop-rehearsal") {
        return (
            Some(adoption.argv),
            format!(
                "The rehearsal ledger moved aside proves that every entry the witness counts was recorded under a test clock: a rehearsal, which spent nothing real. This starts a live ledger that carries nothing. {}",
                reason_text("rehearsal over; going live")
            ),
        );
    }
    let moved = moved_aside(&missing.path);
    if moved.is_empty() {
        // The ledger may have been moved, or copied, to where it is still
        // spent on: an adoption here would be a second budget.
        return (
            None,
            format!(
                "You must decide: only you know where the ledger went. First put the ledger back beside the pass if a copy exists (restore it from a backup), then run doctor again. {} {} Only if it is really lost and no copy is in use anywhere, adopt: `{}`. {} {}",
                crate::MOVED_ON_PURPOSE,
                crate::COPY_IN_USE,
                adoption.command(),
                adoption.totals(),
                reason_text("ledger lost; no backup copy exists")
            ),
        );
    }
    (
        Some(adoption.argv.clone()),
        format!(
            "You moved the damaged ledger aside ({}), so this starts a new ledger here. If a backup copy turns up, put it beside the pass instead of adopting. {} {} {again}",
            moved.join(", "),
            adoption.totals(),
            reason_text("ledger damaged; no backup copy exists")
        ),
    )
}

/// The files `LEDGER.damaged` and `LEDGER.damaged-N` that are beside the
/// pass: the ledger moved aside by the advised last-resort step.
fn moved_aside(ledger: &Path) -> Vec<String> {
    let name = raw(ledger);
    let mut found = Vec::new();
    for n in 1..=100 {
        let candidate = if n == 1 {
            format!("{name}.damaged")
        } else {
            format!("{name}.damaged-{n}")
        };
        if std::fs::symlink_metadata(&candidate).is_ok_and(|m| m.is_file()) {
            found.push(shell_word(&candidate));
        }
    }
    found
}

/// The step for a ledger intact elsewhere: move it here, or, with a pass
/// file beside it, see how this pass file differs from that one.
fn elsewhere_step(pass: &str, elsewhere: &crate::ElsewhereLedger) -> Step {
    let stale = elsewhere
        .stale_seq
        .filter(|_| elsewhere.expected_exists)
        .map(|n| {
            (
                n,
                raw(&crate::aside_path(&elsewhere.path, n)),
                raw(&elsewhere.path),
            )
        });
    elsewhere.live_pass.as_ref().map_or_else(
        || {
            if let Some((n, aside, path)) = &stale {
                return (
                    argv(["mv", "-n", path, aside]),
                    format!(
                        "The ledger beside this pass is an older copy (sequence {n}) of the live ledger {}. Move it aside, keeping it, then move the live ledger to {}: the count carries on. Do not adopt: the ledger is not lost.",
                        shown(&elsewhere.live),
                        shell_word(path)
                    ),
                );
            }
            (
                argv(["mv", "-n", &raw(&elsewhere.live), &raw(&elsewhere.path)]),
                "The count carries on from the live ledger. Do not adopt: the ledger is not lost."
                    .to_owned(),
            )
        },
        |live_pass| {
            let tail = stale.as_ref().map_or_else(
                || {
                    " If that pass file is being retired, move the live ledger beside this one. Do not adopt: the ledger is not lost.".to_owned()
                },
                |(_, aside, path)| {
                    format!(
                        " Do not adopt, because the ledger is not lost; to retire that pass file instead, run `mv -n {} {}`, then move the live ledger there.",
                        shell_word(path),
                        shell_word(aside)
                    )
                },
            );
            // Which pass file is the approval in use is the operator's
            // call: each choice moves a file, and `pass diff` only informs it.
            (
                None,
                format!(
                    "You must decide which pass file is in use: the live ledger is beside the pass file {live}. `hallpass pass diff --pass {} --against {live}` shows whether this pass file revises that one. If it does, copy this pass file over that one and spend from it: the count carries on. If this pass file is a different approval that reused the id, give it its own id.{tail}",
                    shell_word(pass),
                    live = shown(live_pass)
                ),
            )
        },
    )
}

/// A command written out for a shell, with [`REASON`] left as it is so
/// that it reads as the placeholder it is.
fn command_line(words: &[String]) -> String {
    words
        .iter()
        .map(|w| {
            if w == REASON {
                w.clone()
            } else {
                shell_word(w)
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The `Next:` lines of a problem: the command and the step under it, or
/// the step alone. Without --verbose, the step is cut to its first
/// sentences; true when that left something out.
fn next_lines(text: &mut String, next: Option<&[String]>, step: &str) -> bool {
    let short = cli_short::step(step, readable::BULLETS + usize::from(next.is_none()));
    let cut = !readable::verbose() && short.len() < step.len();
    let step = if cut { short.as_str() } else { step };
    if let Some(words) = next {
        let _ = writeln!(text, "Next: {}", safe_message(&command_line(words)));
        text.push_str(&readable::prose(&safe_message(step), "  ", "    "));
    } else {
        text.push_str(&readable::prose(
            &safe_message(step),
            "Next: no command. ",
            "  ",
        ));
    }
    cut
}

/// The counters at their ceiling, in words: `calls reached its ceiling`, or
/// `calls, probes reached their ceilings`.
fn reached_phrase(counters: &[String]) -> String {
    let verb = if counters.len() == 1 {
        "reached its ceiling"
    } else {
        "reached their ceilings"
    };
    format!("{} {verb}", counters.join(", "))
}

/// Where the rest of a short report is: the command that shows it in
/// full, and the codes of the other findings it leaves out.
fn more_line(file: &Path, findings: &[Finding]) -> String {
    let how = format!("`hallpass --verbose doctor --pass {}`", shown(file));
    let what = match findings {
        [] => String::new(),
        [one] => format!(" (also 1 finding: {})", one.code),
        more => {
            // Each code once, with a count when it repeats.
            let mut codes: Vec<(&str, usize)> = Vec::new();
            for f in more {
                match codes.iter_mut().find(|(code, _)| *code == f.code) {
                    Some((_, n)) => *n += 1,
                    None => codes.push((f.code.as_str(), 1)),
                }
            }
            let listed = codes
                .iter()
                .map(|(code, n)| {
                    if *n == 1 {
                        (*code).to_owned()
                    } else {
                        format!("{code} ×{n}")
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            format!(" (also {} findings: {listed})", more.len())
        }
    };
    format!("{how}{what}")
}

/// The `Details:` lines of a problem, only with --verbose, without the
/// sentences that repeat the advice of `Next:`. True when there are any.
fn details(text: &mut String, issue: &Issue, lines: &[String]) -> bool {
    let given = format!(
        "{} {}",
        issue
            .next
            .as_deref()
            .map_or_else(String::new, |n| format!("`{}`", command_line(n))),
        issue.step
    );
    let rest = cli_short::without_repeats(lines, &given);
    if !rest.is_empty() && readable::verbose() {
        text.push_str("Details:\n");
        for line in &rest {
            text.push_str(&readable::prose(&safe_message(line), "  ", "    "));
        }
    }
    !rest.is_empty()
}

#[allow(clippy::too_many_lines)] // One text per verdict kind.
fn render(file: &Path, d: Diagnosis, test_clock: bool) -> Output {
    let Diagnosis {
        pass_id,
        blocked,
        action,
        mut findings,
        ledger,
        at_ceiling,
        space_blocked: _,
    } = d;
    let (result, problem, issue) = match (blocked, action) {
        (Some(blocked), action) => {
            if let Some(a) = action {
                findings.insert(
                    0,
                    Finding {
                        code: a.code,
                        message: a.lines.join(" "),
                    },
                );
            }
            ("blocked", Some(blocked.code.clone()), Some(blocked))
        }
        (None, Some(action)) => ("needs-action", Some(action.code.clone()), Some(action)),
        (None, None) => ("healthy", None, None),
    };
    let mut text = String::new();
    let mut cut = false;
    let (headline, message, next, step) = if let Some(issue) = &issue {
        let label = if result == "blocked" {
            "BLOCKED"
        } else {
            "NEEDS ACTION"
        };
        // The headline, then `Next:`, then the explanation.
        let mut lines = issue.lines.iter();
        let headline = issue
            .headline
            .as_deref()
            .or_else(|| lines.next().map(String::as_str))
            .unwrap_or_default();
        let _ = writeln!(text, "{label}: {}: {}", issue.code, safe_message(headline));
        cut = next_lines(&mut text, issue.next.as_deref(), &issue.step);
        cut |= details(&mut text, issue, &lines.cloned().collect::<Vec<_>>());
        (
            headline.to_owned(),
            issue.lines.join(" "),
            issue.next.clone(),
            issue.step.clone(),
        )
    } else {
        let id = pass_id.as_deref().unwrap_or_default();
        let head = if at_ceiling.is_empty() {
            format!(
                "nothing blocks a spend under pass `{id_s}`",
                id_s = crate::error::short_id(id)
            )
        } else {
            format!(
                "nothing blocks a spend under pass `{id_s}` that charges only counters below their ceiling ({})",
                reached_phrase(&at_ceiling),
                id_s = crate::error::short_id(id)
            )
        };
        let message = format!(
            "{head}: the pass validates, its window is open, {ledger}, and the state directory and the ledger (or the directory it goes in) are writable"
        );
        let _ = writeln!(text, "HEALTHY: {}.", safe_message(&message));
        text.push_str("Next: nothing to do.\n");
        (head, message, None, "Nothing to do.".to_owned())
    };
    let code = issue.as_ref().map(|i| i.code.as_str());
    if readable::verbose() {
        if !findings.is_empty() {
            text.push_str("Also:\n");
            for f in &findings {
                let line = format!("{}: {}", f.code, safe_message(&f.message));
                text.push_str(&readable::prose(&line, "  - ", "    "));
            }
        }
        text.push_str(&super::cli_topics::more(None, code));
    } else {
        let how = (cut || !findings.is_empty()).then(|| more_line(file, &findings));
        super::cli_topics::end_with_more(&mut text, how.as_deref(), code);
    }
    let findings: Vec<Value> = findings
        .iter()
        .map(|f| json!({"code": f.code, "message": f.message}))
        .collect();
    Output {
        code: if issue.is_some() { REFUSED } else { OK },
        json: json!({
            "command": NAME,
            "test_clock": test_clock,
            "result": result,
            "file": raw(file),
            "pass_id": pass_id,
            "problem": problem,
            "headline": headline,
            "message": message,
            "next": next,
            "next_step": step,
            "findings": findings,
        }),
        text,
    }
}
