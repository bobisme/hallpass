//! The witness: a small record of each ledger's tail, kept outside the pass
//! directory, so that a lost, replaced or rewound ledger is noticed.
//!
//! The ledger beside the pass detects damage inside the file (its hash
//! chain), but not the loss of the whole file, a ledger swapped for an older
//! copy, or an edited last line (nothing follows it to check its hash). The
//! witness closes those gaps for accidents: after every recorded spend,
//! hallpass writes the ledger's last sequence number, the hash of its last
//! line, the totals and where the ledger was, to
//! `$XDG_STATE_HOME/hallpass/<pass id>.state` (default
//! `~/.local/state/hallpass/`). The next command checks that the ledger still
//! contains exactly that line at that position.
//!
//! The state file holds everything hallpass keeps about one pass id: the
//! witness and the notes beside it (see below). Every change replaces the
//! whole file atomically, so the witness and its notes never disagree. The
//! lock, `<pass id>.lock`, is a separate file that is never replaced, since
//! `flock` locks one inode.
//!
//! The operator owns both files, so a determined operator can still delete
//! the witness too. The witness catches accidents and casual edits, not a
//! deliberate cheat.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::Error;

/// A path as one quoted value in a message, escaped once.
pub fn quote_path(path: impl AsRef<Path>) -> String {
    crate::display_quoted(&path.as_ref().display().to_string())
}
use crate::files::{Digest, open_no_follow};
use crate::pass::{MAX_CEILING, is_counter_name};

/// The state file format version.
const STATE_VERSION: u32 = 1;
/// The largest witness hallpass writes: the state file with no notes.
// This limit leaves room for a last valid batch and accommodates many
// revisions of a pass's counter set.
const MAX_WITNESS_BYTES: usize = 1024 * 1024;
/// The largest state file hallpass reads: a witness at its limit, and each
/// note at its own (`MAX_NOTE_BYTES`), with room to spare.
const MAX_STATE_BYTES: usize = MAX_WITNESS_BYTES + 8 * MAX_NOTE_BYTES;

/// Where hallpass keeps its witnesses: `$XDG_STATE_HOME/hallpass`, or
/// `$HOME/.local/state/hallpass` when `XDG_STATE_HOME` is unset, empty or
/// not absolute.
///
/// A `StateDir` that could not be determined still exists as a value; every
/// use of it then reports why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateDir {
    path: Result<PathBuf, String>,
    /// Set by [`StateDir::read_only`]: nothing is created or written.
    read_only: bool,
}

impl StateDir {
    /// The given directory, used as it is: it is the `hallpass` state
    /// directory itself, not its parent. The witnesses are kept directly in
    /// it.
    ///
    /// A caller that holds an `XDG_STATE_HOME` value and wants the same
    /// witness as the `hallpass` command line must not pass it here: the
    /// command line keeps witnesses in `$XDG_STATE_HOME/hallpass`. Use
    /// [`StateDir::from_xdg_state_home`], or [`StateDir::from_env`] to read
    /// the environment as the command line does.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: Ok(path.into()),
            read_only: false,
        }
    }

    /// The same directory, for a command that must not write anything
    /// (`hallpass doctor`): it reads witnesses and notes as before, but never
    /// writes a note, and refuses to create the directory, take the witness
    /// lock or write a witness.
    #[must_use]
    pub(crate) const fn read_only(mut self) -> Self {
        self.read_only = true;
        self
    }

    /// The state directory for an `XDG_STATE_HOME` value: `hallpass` inside
    /// `xdg_state_home`, as the command line and [`StateDir::from_env`] do.
    /// A caller that passes the same value as the command line's
    /// `XDG_STATE_HOME` gets the same witnesses. To use a directory as it
    /// is, see [`StateDir::new`].
    ///
    /// The path is not checked here. A relative path is used as given; the
    /// command line ignores a relative `XDG_STATE_HOME` and uses
    /// `$HOME/.local/state/hallpass` instead, so pass an absolute path.
    #[must_use]
    pub fn from_xdg_state_home(xdg_state_home: impl AsRef<Path>) -> Self {
        Self::new(xdg_state_home.as_ref().join("hallpass"))
    }

    /// The state directory named by the environment (`XDG_STATE_HOME`, else
    /// `HOME`): the one the command line uses. See
    /// [`StateDir::from_xdg_state_home`] and [`StateDir::new`] for naming
    /// one directly.
    #[must_use]
    pub fn from_env() -> Self {
        Self {
            path: resolve(std::env::var_os("XDG_STATE_HOME"), std::env::var_os("HOME")),
            read_only: false,
        }
    }

    /// A warning when `XDG_STATE_HOME` is set but not absolute, so the XDG
    /// rules make hallpass ignore it. It names the value and the directory
    /// used instead; a witness kept there is a different one from any kept
    /// under the ignored value.
    #[must_use]
    pub fn ignored_env_warning() -> Option<String> {
        let xdg = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty())?;
        if Path::new(&xdg).is_absolute() {
            return None;
        }
        let shown = crate::display_quoted(&xdg.to_string_lossy());
        let instead = resolve(None, std::env::var_os("HOME")).map_or_else(
            |_| "and HOME is not absolute either, so there is no state directory".to_owned(),
            |dir| format!("using {} instead", quote_path(&dir)),
        );
        Some(format!(
            "XDG_STATE_HOME is set to the relative path {shown}, which is ignored (the XDG rules need an absolute path); {instead}. Witnesses kept under another directory are not seen there, so a lost or rewound ledger is not noticed until one is recorded; set XDG_STATE_HOME to an absolute path or unset it"
        ))
    }

    /// The directory, or why there is none.
    ///
    /// # Errors
    ///
    /// Neither variable names an absolute directory.
    pub fn path(&self) -> Result<&Path, &str> {
        self.path.as_deref().map_err(String::as_str)
    }

    /// The state file for a pass id, `<pass id>.state`, which holds its
    /// witness and notes.
    ///
    /// # Errors
    ///
    /// As [`StateDir::path`].
    pub fn state_path(&self, pass_id: &str) -> Result<PathBuf, &str> {
        Ok(self.path()?.join(format!("{pass_id}.state")))
    }

    fn unavailable(&self, pass_id: &str, detail: String) -> Error {
        Error::WitnessUnavailable {
            pass_id: pass_id.to_owned(),
            dir: self.path().ok().map(Path::to_path_buf),
            detail,
        }
    }

    /// The directory, created (mode 0700) if missing, and checked: not a
    /// link, a directory, private to its owner.
    fn ensure(&self, pass_id: &str) -> Result<&Path, Error> {
        let dir = self
            .path()
            .map_err(|e| self.unavailable(pass_id, e.to_owned()))?;
        if self.read_only {
            return Err(self.unavailable(
                pass_id,
                "this command only reads, so it does not write the state directory".to_owned(),
            ));
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| {
                self.unavailable(
                    pass_id,
                    format!("the state directory cannot be created ({e})"),
                )
            })?;
        self.check_dir(pass_id, dir)?;
        Ok(dir)
    }

    fn check_dir(&self, pass_id: &str, dir: &Path) -> Result<(), Error> {
        let meta = fs::symlink_metadata(dir).map_err(|e| {
            self.unavailable(pass_id, format!("the state directory cannot be read ({e})"))
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(self.unavailable(
                pass_id,
                "the state directory is a symbolic link or not a directory".to_owned(),
            ));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(self.unavailable(
                pass_id,
                format!(
                    "the state directory has mode {:04o}, so other users can read or change the witnesses; run `chmod 700 {}`",
                    meta.mode() & 0o7777,
                    quote_path(dir)
                ),
            ));
        }
        Ok(())
    }

    /// Inspect writability without creating the state directory, probe, or lock.
    pub(crate) fn preview_write_access(&self, pass_id: &str) -> Result<(), Error> {
        let dir = self
            .path()
            .map_err(|s| self.unavailable(pass_id, s.into()))?;
        let mut ancestor = dir;
        loop {
            match fs::metadata(ancestor) {
                Ok(_) => break,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    ancestor = ancestor
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."));
                }
                Err(e) => return Err(self.unavailable(pass_id, e.to_string())),
            }
        }
        crate::files::writable_directory(ancestor)
            .map_err(|e| self.unavailable(pass_id, e.to_string()))?;
        let lock = dir.join(format!("{pass_id}.lock"));
        match fs::symlink_metadata(&lock) {
            Ok(_) => {
                open_no_follow(&lock, OpenOptions::new().write(true))
                    .map_err(|e| self.unavailable(pass_id, e.to_string()))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(self.unavailable(pass_id, e.to_string())),
        }
        Ok(())
    }

    /// Take the exclusive lock that serializes every writer of the state
    /// file for `pass_id` (held until the returned guard is dropped).
    /// Creates the directory and the lock file as needed.
    pub(crate) fn lock(
        &self,
        pass_id: &str,
        wait: crate::files::LockBudget,
    ) -> Result<StateLock, Error> {
        let dir = self.ensure(pass_id)?;
        let path = dir.join(format!("{pass_id}.lock"));
        let file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                open_no_follow(&path, OpenOptions::new().write(true))
                    .map_err(|e| self.unavailable(pass_id, e.to_string()))?
            }
            Err(e) => {
                return Err(self.unavailable(
                    pass_id,
                    format!("{} cannot be created ({e})", quote_path(&path)),
                ));
            }
        };
        wait.exclusive(&file, &path, |e| {
            self.unavailable(
                pass_id,
                format!("{} cannot be locked ({e})", quote_path(&path)),
            )
        })?;
        // The witness is written after the ledger; find out now, before
        // anything is recorded, whether it can be.
        let probe = dir.join(format!(
            ".{pass_id}.probe.{}.{}.tmp",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&probe)
            .and_then(|_| fs::remove_file(&probe))
            .map_err(|e| {
                self.unavailable(
                    pass_id,
                    format!(
                        "the state directory {} is not writable ({e})",
                        quote_path(dir)
                    ),
                )
            })?;
        Ok(StateLock::held(file, path))
    }

    /// Read the witness for `pass_id`: `None` when there is none (no
    /// directory, no state file, or a state file that holds only notes).
    pub(crate) fn read(&self, pass_id: &str) -> Result<Option<Witnessed>, Error> {
        let Some(state) = self.load(pass_id)? else {
            return Ok(None);
        };
        state.witness(pass_id, self)
    }

    /// The state file for `pass_id` as it is on disk: `None` when there is
    /// no directory or no file. A file that cannot be trusted (a link, other
    /// users can read it, over the size limit, not a state file for this
    /// pass id) is an error, as for the witness it holds.
    fn load(&self, pass_id: &str) -> Result<Option<StateFile>, Error> {
        let dir = self
            .path()
            .map_err(|e| self.unavailable(pass_id, e.to_owned()))?;
        match fs::symlink_metadata(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            _ => self.check_dir(pass_id, dir)?,
        }
        let path = dir.join(format!("{pass_id}.state"));
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(self.unavailable(
                    pass_id,
                    format!("{} cannot be read ({e})", quote_path(&path)),
                ));
            }
            Ok(_) => {}
        }
        let file = open_no_follow(&path, OpenOptions::new().read(true))
            .map_err(|e| self.unavailable(pass_id, e.to_string()))?;
        let meta = file
            .metadata()
            .map_err(|e| self.unavailable(pass_id, e.to_string()))?;
        if meta.mode() & 0o077 != 0 {
            return Err(self.unavailable(
                pass_id,
                format!(
                    "{} has mode {:04o}; run `chmod 600` on it",
                    quote_path(&path),
                    meta.mode() & 0o7777
                ),
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_STATE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| self.unavailable(pass_id, format!("{} ({e})", quote_path(&path))))?;
        if bytes.len() > MAX_STATE_BYTES {
            return Err(self.unavailable(pass_id, format!(
                "{} exceeds the {MAX_STATE_BYTES}-byte size limit. Preserve the ledger and the state file and ask the approval owner to issue a new pass ID with ceilings that account for the existing spends",
                quote_path(&path)
            )));
        }
        let state: StateFile =
            serde_json::from_slice(&bytes).map_err(|_| self.unreadable(pass_id))?;
        if state.hallpass_state != STATE_VERSION || state.pass_id != pass_id {
            return Err(self.unreadable(pass_id));
        }
        Ok(Some(state))
    }

    /// The notes for `pass_id`: the state file when it exists in a private
    /// state directory and reads as one, else `None`. Notes are never a
    /// reason to create the directory, and a state file that cannot be read
    /// has no notes.
    fn notes(&self, pass_id: &str) -> Option<StateFile> {
        self.existing_dir(pass_id)?;
        self.load(pass_id).ok().flatten()
    }

    /// Where the witness for `pass_id` last saw its ledger (an absolute
    /// path), or `None` when there is no witness or it cannot be read.
    /// It reads only.
    #[must_use]
    pub(crate) fn last_seen_ledger(&self, pass_id: &str) -> Option<PathBuf> {
        self.read(pass_id)
            .ok()
            .flatten()
            .map(|w| PathBuf::from(w.ledger))
    }

    /// Whether the witness for `pass_id` shows a rehearsal
    /// ([`Witnessed::test_clock`]): every entry it counts was recorded
    /// under a test clock. False when there is none or it cannot be read.
    /// It reads only.
    #[must_use]
    pub(crate) fn witness_shows_rehearsal(&self, pass_id: &str) -> bool {
        self.read(pass_id)
            .ok()
            .flatten()
            .is_some_and(|w| w.test_clock)
    }

    /// A witness that cannot be trusted, and why: the same error, and the
    /// same advice, for a witness that does not parse and for one whose
    /// contents contradict the verified ledger.
    ///
    /// The state file still reads, so its notes are kept: the adoption
    /// replaces only the witness fields.
    pub(crate) fn damaged(&self, pass_id: &str, why: &str) -> Error {
        let path = self.state_path(pass_id).unwrap_or_default();
        self.unavailable(
            pass_id,
            format!("{} is damaged ({why}); {DAMAGED_STEP}", quote_path(&path)),
        )
    }

    /// A state file that does not read as one: its witness and its notes
    /// are both lost, so the step is to move it aside, and the message says
    /// what goes with it.
    fn unreadable(&self, pass_id: &str) -> Error {
        let path = self.state_path(pass_id).unwrap_or_default();
        self.unavailable(
            pass_id,
            format!(
                "{} is damaged (not a hallpass state file for this pass id); move it aside and run `hallpass ledger adopt` to record a new one. {UNREADABLE_LOSS}",
                quote_path(&path)
            ),
        )
    }

    /// Whether `e` is [`StateDir::damaged`]: a witness that cannot be
    /// trusted in a state file that reads, which an adoption may replace
    /// when the ledger is beside the pass.
    pub(crate) fn is_damage(&self, pass_id: &str, e: &Error) -> bool {
        let path = self.state_path(pass_id).unwrap_or_default();
        matches!(e, Error::WitnessUnavailable { detail, .. }
            if detail.starts_with(&format!("{} is damaged (", quote_path(&path)))
                && detail.ends_with(DAMAGED_STEP))
    }

    /// [`StateDir::read`] for an adoption beside a ledger: a witness whose
    /// fields do not read, in a state file that does, is no witness (the
    /// adoption takes the ledger and keeps the notes).
    pub(crate) fn read_for_adoption(&self, pass_id: &str) -> Result<Option<Witnessed>, Error> {
        match self.read(pass_id) {
            Err(e) if self.is_damage(pass_id, &e) => Ok(None),
            other => other,
        }
    }

    /// A witness noted as damaged, refused for an adoption: `why` names the
    /// next step itself (moving the witness aside would lose its count).
    pub(crate) fn noted_as_damaged(&self, pass_id: &str, why: &str) -> Error {
        let path = self.state_path(pass_id).unwrap_or_default();
        self.unavailable(pass_id, format!("{} is damaged: {why}", quote_path(&path)))
    }

    /// Serialize and check the final witness before appending its ledger record.
    pub(crate) fn prepare(
        &self,
        pass_id: &str,
        witness: &Witnessed,
    ) -> Result<PreparedWitness, Error> {
        let mut state = StateFile::empty(pass_id);
        state.set_witness(witness);
        let len = serde_json::to_string(&state)
            .map_err(|e| self.unavailable(pass_id, e.to_string()))?
            .len()
            + 1;
        if len > MAX_WITNESS_BYTES {
            return Err(self.unavailable(pass_id, format!(
                "the witness exceeds the {MAX_WITNESS_BYTES}-byte size limit. Preserve the ledger and witness and ask the approval owner to issue a new pass ID with ceilings that account for the existing spends"
            )));
        }
        Ok(PreparedWitness(witness.clone()))
    }

    /// Prepare and replace a witness for already verified ledger evidence.
    #[cfg(test)]
    pub(crate) fn write(&self, pass_id: &str, witness: &Witnessed) -> Result<(), Error> {
        self.publish(pass_id, &self.prepare(pass_id, witness)?)
    }

    /// Replace the witness in the state file, keeping its notes, by syncing
    /// a temporary file and renaming it. The caller holds the witness lock.
    pub(crate) fn publish(&self, pass_id: &str, witness: &PreparedWitness) -> Result<(), Error> {
        let dir = self.ensure(pass_id)?;
        let path = dir.join(format!("{pass_id}.state"));
        // The notes of a state file that cannot be read are lost with it.
        let mut state = self
            .load(pass_id)
            .ok()
            .flatten()
            .unwrap_or_else(|| StateFile::empty(pass_id));
        state.set_witness(&witness.0);
        state.drop_stale_damage();
        replace(dir, pass_id, &state).map_err(|e| {
            self.unavailable(
                pass_id,
                format!("{} cannot be written ({e})", quote_path(&path)),
            )
        })
    }

    /// Run `change` on the state file for `pass_id` and write the result
    /// when it says the file changed: under the witness lock (taken here,
    /// briefly, unless this thread holds it), from the file as it is under
    /// the lock, and by one atomic replace, so a note never undoes a
    /// witness written meanwhile.
    ///
    /// Best effort: nothing is written when the directory does not exist
    /// (notes never create it), the lock is busy for long, the file cannot
    /// be read as a state file (a damaged witness stays as it is), or this
    /// state directory is read-only and `even_read_only` is false. `change`
    /// still runs, on the notes that could be read (none when the file
    /// cannot be read), so the caller gets its answer.
    fn update<R>(
        &self,
        pass_id: &str,
        even_read_only: bool,
        change: impl FnOnce(&mut StateFile) -> (bool, R),
    ) -> R {
        let writable = !self.read_only || even_read_only;
        let dir = self.existing_dir(pass_id);
        let guard = dir
            .filter(|_| writable)
            .and_then(|dir| NoteLock::take(dir, pass_id, !self.read_only));
        let (mut state, readable) = match self.notes_or_damage(pass_id) {
            Ok(Some(state)) => (state, true),
            Ok(None) => (StateFile::empty(pass_id), true),
            Err(()) => (StateFile::empty(pass_id), false),
        };
        let (changed, answer) = change(&mut state);
        if let (true, true, Some(dir), Some(_)) = (changed, readable, dir, &guard) {
            state.bound_notes();
            let _ = replace(dir, pass_id, &state);
        }
        answer
    }

    /// The state file (`None` when there is none, or no private directory),
    /// or `Err` when one is there but cannot be read as one.
    fn notes_or_damage(&self, pass_id: &str) -> Result<Option<StateFile>, ()> {
        if self.existing_dir(pass_id).is_none() {
            return Ok(None);
        }
        self.load(pass_id).map_err(|_| ())
    }

    /// The files an earlier hallpass kept for `pass_id` in this state
    /// directory, before everything moved into `<pass id>.state`. hallpass
    /// no longer reads them; `doctor` names them so they can be removed.
    #[must_use]
    pub(crate) fn old_state_files(&self, pass_id: &str) -> Vec<PathBuf> {
        let Ok(dir) = self.path() else {
            return Vec::new();
        };
        OLD_STATE_FILES
            .iter()
            .map(|ext| dir.join(format!("{pass_id}.{ext}")))
            .filter(|path| fs::symlink_metadata(path).is_ok())
            .collect()
    }
}

/// The step for a damaged witness in a state file that reads.
pub const DAMAGED_STEP: &str = "the ledger beside the pass holds the count: run `hallpass ledger adopt` (with --preview first) to record a new witness from it, keeping the notes in the state file";

/// What is lost with a state file that does not read.
pub const UNREADABLE_LOSS: &str = "The revocation and revision history it held is lost with it, so hallpass no longer refuses an earlier revision put back: keep the moved file, and keep a revoked pass revoked by hand";

/// The per-pass files of earlier releases, now fields of `<pass id>.state`.
const OLD_STATE_FILES: [&str; 7] = [
    "witness",
    "recorded",
    "revisions",
    "pass-file",
    "revoked",
    "forks",
    "witness-damage",
];

/// How long a note waits for the witness lock before it gives up. Writers
/// hold it for one spend, so this is rarely reached; a reader that holds
/// the ledger lock must not wait for a writer that waits for that ledger.
const NOTE_LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(250);

thread_local! {
    /// The witness locks this thread holds, by lock file path: a note
    /// written under one must not take it again (a second `flock` on another
    /// open file would wait for this thread itself).
    static HELD: std::cell::RefCell<Vec<PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// The exclusive witness lock for one pass id, held until dropped.
pub struct StateLock {
    _file: File,
    path: PathBuf,
}

impl StateLock {
    fn held(file: File, path: PathBuf) -> Self {
        HELD.with(|held| held.borrow_mut().push(path.clone()));
        Self { _file: file, path }
    }
}

impl Drop for StateLock {
    fn drop(&mut self) {
        HELD.with(|held| {
            let mut held = held.borrow_mut();
            if let Some(i) = held.iter().position(|p| *p == self.path) {
                held.remove(i);
            }
        });
    }
}

/// The witness lock for a note: this thread already holds it, or took it
/// here.
enum NoteLock {
    Held,
    /// Held until dropped.
    Taken(#[allow(dead_code, reason = "held for its drop")] StateLock),
}

impl NoteLock {
    /// The lock, or `None` when it cannot be had soon, or there is no lock
    /// file and `create` is false (a read-only command creates none).
    fn take(dir: &Path, pass_id: &str, create: bool) -> Option<Self> {
        let path = dir.join(format!("{pass_id}.lock"));
        if HELD.with(|held| held.borrow().contains(&path)) {
            return Some(Self::Held);
        }
        let created = if create {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
        } else {
            Err(std::io::ErrorKind::AlreadyExists.into())
        };
        let file = match created {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                open_no_follow(&path, OpenOptions::new().write(true)).ok()?
            }
            Err(_) => return None,
        };
        let began = std::time::Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => return Some(Self::Taken(StateLock::held(file, path))),
                Err(fs::TryLockError::WouldBlock) if began.elapsed() < NOTE_LOCK_WAIT => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => return None,
            }
        }
    }
}

/// Replace the state file by writing a private temporary file beside it,
/// syncing it, renaming it over the state file and syncing the directory.
fn replace(dir: &Path, pass_id: &str, state: &StateFile) -> std::io::Result<()> {
    let mut text = serde_json::to_string(state).map_err(std::io::Error::other)?;
    text.push('\n');
    let path = dir.join(format!("{pass_id}.state"));
    let temp = dir.join(format!(
        ".{pass_id}.state.{}.{}.tmp",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        crate::files::write_within_size_limit(&mut file, text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temp, &path)?;
        File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

// The notes in the state file, beside the witness.
//
// They only help hallpass choose its words or add a refusal: they never
// lower a count, so a state file with no notes gives the behaviour of a
// state directory that never saw the pass. Each one is kept within
// `MAX_NOTE_BYTES`; one that would grow past it is dropped.
//
// - `forks`: where an adoption started a new history (the adopted line, and
//   the line before it), so that a ledger from before the adoption is named
//   as a different history, not an older copy.
// - `pass_file`: the identity and digest of the pass file at the last
//   `spend`, `permits` or `status`, so that a pass rewritten in place is
//   noticed. `permits` and `status` write it too, so it does not show that
//   anything was spent here.
// - `witness_damage`: what a command saw when it proved the witness damaged
//   (see `DamageNote`).
// - `revisions` and `revoked`: see `revocation.rs`.

/// The largest note hallpass keeps.
const MAX_NOTE_BYTES: usize = 64 * 1024;
/// The adoptions the forks note keeps (the latest ones).
const MAX_FORKS: usize = 16;

/// An adoption that replaced the history the witness had recorded: the
/// ledger was missing, or it did not hold the witnessed line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fork {
    /// The sequence number of the adoption line.
    pub seq: u64,
    /// The hash of the adoption line.
    pub hash: String,
    /// The hash of the line before it (the adopted ledger's last line).
    pub prev: String,
    /// When the adoption was recorded (UTC).
    pub time: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PassFileNote {
    /// The pass path, its directory resolved as for a ledger.
    path: String,
    dev: u64,
    ino: u64,
    born_ns: Option<u64>,
    digest: String,
}

/// What a command saw when it proved the witness damaged against a present
/// ledger: the digest of the witness (its fields, as `prepare` writes them),
/// and the totals the witness and the verified ledger had at the witnessed
/// sequence. Adoption refuses to carry totals from a witness that matches
/// it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DamageNote {
    witness: String,
    /// The sequence of the line the witness names (its own sequence,
    /// unless that was changed).
    pub seq: u64,
    /// The totals the damaged witness records.
    pub recorded: BTreeMap<String, u64>,
    /// The verified ledger's totals at that sequence.
    pub verified: BTreeMap<String, u64>,
}

/// `<pass id>.state`: the witness and the notes for one pass id, replaced
/// as a whole. The witness fields come first and are all present or all
/// absent (a state file written only for notes has none).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateFile {
    hallpass_state: u32,
    pass_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ledger: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    totals: Option<BTreeMap<String, u64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    updated: Option<String>,
    /// `true` when every entry the witness counts was written under a test
    /// clock; absent otherwise (hallpass never writes `false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    test_clock: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pass_file: Option<PassFileNote>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) revisions: Option<crate::revocation::RevisionsNote>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) revoked: Option<crate::revocation::RevokedNote>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    forks: Vec<Fork>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    witness_damage: Option<DamageNote>,
}

impl StateFile {
    fn empty(pass_id: &str) -> Self {
        Self {
            hallpass_state: STATE_VERSION,
            pass_id: pass_id.to_owned(),
            ledger: None,
            seq: None,
            tail: None,
            totals: None,
            updated: None,
            test_clock: None,
            pass_file: None,
            revisions: None,
            revoked: None,
            forks: Vec::new(),
            witness_damage: None,
        }
    }

    fn set_witness(&mut self, w: &Witnessed) {
        self.ledger = Some(w.ledger.clone());
        self.seq = Some(w.seq);
        self.tail = Some(w.tail.to_string());
        self.totals = Some(w.totals.clone());
        self.updated = Some(w.updated.clone());
        self.test_clock = w.test_clock.then_some(true);
    }

    /// The witness this file holds: `None` when it holds none, an error
    /// when its fields are partly there or do not read as a witness.
    fn witness(self, pass_id: &str, dir: &StateDir) -> Result<Option<Witnessed>, Error> {
        let damaged = || dir.damaged(pass_id, "not a hallpass witness for this pass id");
        match (self.ledger, self.seq, self.tail, self.totals, self.updated) {
            (None, None, None, None, None) if self.test_clock.is_none() => Ok(None),
            (Some(ledger), Some(seq), Some(tail), Some(totals), Some(updated)) => {
                let tail = tail.parse::<Digest>().map_err(|_| damaged())?;
                if !valid_totals(&totals) || self.test_clock == Some(false) {
                    return Err(damaged());
                }
                Ok(Some(Witnessed {
                    ledger,
                    seq,
                    tail,
                    totals,
                    updated,
                    test_clock: self.test_clock == Some(true),
                }))
            }
            _ => Err(damaged()),
        }
    }

    /// The digest of the witness fields as `prepare` writes them: it
    /// changes when the witness does, and not when a note does.
    fn witness_digest(&self) -> String {
        let mut only = Self::empty(&self.pass_id);
        only.ledger.clone_from(&self.ledger);
        only.seq = self.seq;
        only.tail.clone_from(&self.tail);
        only.totals.clone_from(&self.totals);
        only.updated.clone_from(&self.updated);
        only.test_clock = self.test_clock;
        Digest::of(serde_json::to_string(&only).unwrap_or_default().as_bytes()).to_string()
    }

    /// Drop a damage note that names another witness than this one.
    fn drop_stale_damage(&mut self) {
        let digest = self.witness_digest();
        if self
            .witness_damage
            .as_ref()
            .is_some_and(|n| n.witness != digest)
        {
            self.witness_damage = None;
        }
    }

    /// Drop each note that grew past `MAX_NOTE_BYTES`, so the file stays
    /// within `MAX_STATE_BYTES` whatever the notes hold.
    fn bound_notes(&mut self) {
        fn fits<T: Serialize>(note: Option<&T>) -> bool {
            note.is_none_or(|n| {
                serde_json::to_string(n).is_ok_and(|text| text.len() <= MAX_NOTE_BYTES)
            })
        }
        if !fits(self.pass_file.as_ref()) {
            self.pass_file = None;
        }
        if !fits(self.revisions.as_ref()) {
            self.revisions = None;
        }
        if !fits(self.revoked.as_ref()) {
            self.revoked = None;
        }
        if !fits(Some(&self.forks)) {
            self.forks.clear();
        }
        if !fits(self.witness_damage.as_ref()) {
            self.witness_damage = None;
        }
    }
}

impl StateDir {
    /// Note that the witness `w`, still on disk, was proved damaged: at
    /// `seq`, the sequence of the line it names, the verified ledger had
    /// `verified`. Best effort, as the other notes; nothing is noted unless
    /// the file still holds `w`.
    pub(crate) fn record_damage(
        &self,
        pass_id: &str,
        w: &Witnessed,
        seq: u64,
        verified: &BTreeMap<String, u64>,
    ) {
        self.update(pass_id, false, |state| {
            let tail = w.tail.to_string();
            if state.seq != Some(w.seq)
                || state.tail.as_ref() != Some(&tail)
                || state.totals.as_ref() != Some(&w.totals)
            {
                return (false, ());
            }
            let note = DamageNote {
                witness: state.witness_digest(),
                seq,
                recorded: w.totals.clone(),
                verified: verified.clone(),
            };
            if state.witness_damage.as_ref() == Some(&note) {
                return (false, ());
            }
            state.witness_damage = Some(note);
            (true, ())
        });
    }

    /// The damage noted for the witness now on disk: `None` when there is
    /// no note, or the witness is not the one noted.
    pub(crate) fn noted_damage(&self, pass_id: &str) -> Option<DamageNote> {
        let state = self.notes(pass_id)?;
        let note = state.witness_damage.clone()?;
        (note.witness == state.witness_digest() && valid_totals(&note.verified)).then_some(note)
    }

    /// The state directory when it already exists and is private; notes are
    /// never a reason to create it.
    fn existing_dir(&self, pass_id: &str) -> Option<&Path> {
        let dir = self.path().ok()?;
        self.check_dir(pass_id, dir).ok()?;
        Some(dir)
    }

    /// Run `change` on the revocation notes of `pass_id` and keep what it
    /// changed: state-directory metadata, written even when this state
    /// directory is [`StateDir::read_only`] (as `doctor` opens it), because
    /// it changes no ledger, witness or pass file. Best effort, and it
    /// never creates the directory. `change` also gets the digest the
    /// `pass_file` note last saw.
    pub(crate) fn update_revisions<R>(
        &self,
        pass_id: &str,
        change: impl FnOnce(&mut StateFile, Option<String>) -> (bool, R),
    ) -> R {
        self.update(pass_id, true, |state| {
            let last = state.pass_file.as_ref().map(|n| n.digest.clone());
            change(state, last)
        })
    }

    /// The adoptions that started a new history for `pass_id`, oldest
    /// first; none when there is no readable note.
    pub(crate) fn forks(&self, pass_id: &str) -> Vec<Fork> {
        self.notes(pass_id).map_or_else(Vec::new, |n| n.forks)
    }

    /// Note an adoption that started a new history. The caller holds the
    /// witness lock.
    pub(crate) fn record_fork(&self, pass_id: &str, fork: Fork) {
        self.update(pass_id, false, |state| {
            state.forks.retain(|f| f.seq < fork.seq);
            state.forks.push(fork);
            let excess = state.forks.len().saturating_sub(MAX_FORKS);
            state.forks.drain(..excess);
            (true, ())
        });
    }

    /// Note the pass file just read, and return a warning when it is the
    /// same file as at the last read with different contents: it was
    /// rewritten in place, not replaced by a rename, and a command that reads
    /// a pass during such a save can see only part of it. A touch (the
    /// contents unchanged) and a replacement by rename (a new file) are not
    /// reported. `spend`, `permits` and `status` call this.
    ///
    /// Advisory: it writes only the `pass_file` note of the state file in an
    /// existing state directory, never creates the directory, ignores every
    /// failure, and never refuses anything.
    #[must_use]
    pub(crate) fn observe_pass_file(&self, loaded: &crate::LoadedPass) -> Option<String> {
        self.update(&loaded.pass.id, false, |state| pass_file_in(state, loaded))
    }

    /// [`StateDir::observe_pass_file`] without the write: the same warning,
    /// and the note left as it was. A spend asks this before it knows
    /// whether it will record anything.
    #[must_use]
    pub(crate) fn peek_pass_file(&self, loaded: &crate::LoadedPass) -> Option<String> {
        self.peek_notes(&loaded.pass.id, |state, _| pass_file_in(state, loaded).1)
    }

    /// Run `look` on a copy of the notes for `pass_id` (none when they
    /// cannot be read), with the digest the `pass_file` note last saw, and
    /// write nothing.
    pub(crate) fn peek_notes<R>(
        &self,
        pass_id: &str,
        look: impl FnOnce(&mut StateFile, Option<String>) -> R,
    ) -> R {
        let mut state = self
            .notes(pass_id)
            .unwrap_or_else(|| StateFile::empty(pass_id));
        let last = state.pass_file.as_ref().map(|n| n.digest.clone());
        look(&mut state, last)
    }

    /// Record a spend that is going to count, in one atomic replace of the
    /// state file: the revision of the pass and its pass file in the notes
    /// and, when given, the new witness. The caller holds the witness lock.
    /// Without a witness the notes are best effort, as everywhere; with
    /// one, a write that fails is an error, as for [`StateDir::write`].
    pub(crate) fn commit(
        &self,
        loaded: &crate::LoadedPass,
        witness: Option<&Witnessed>,
    ) -> Result<(), Error> {
        let pass_id = &loaded.pass.id;
        let note = |state: &mut StateFile| {
            let last = state.pass_file.as_ref().map(|n| n.digest.clone());
            let (revision, _) = crate::revocation::observe_in(state, last, loaded);
            let (pass_file, _) = pass_file_in(state, loaded);
            revision || pass_file
        };
        let Some(witness) = witness else {
            self.update(pass_id, false, |state| (note(state), ()));
            return Ok(());
        };
        let prepared = self.prepare(pass_id, witness)?;
        let dir = self.ensure(pass_id)?;
        let path = dir.join(format!("{pass_id}.state"));
        let mut state = self
            .load(pass_id)
            .ok()
            .flatten()
            .unwrap_or_else(|| StateFile::empty(pass_id));
        note(&mut state);
        state.bound_notes();
        state.set_witness(&prepared.0);
        state.drop_stale_damage();
        replace(dir, pass_id, &state).map_err(|e| {
            self.unavailable(
                pass_id,
                format!("{} cannot be written ({e})", quote_path(&path)),
            )
        })
    }
}

/// Note the pass file `loaded` was read from in `state`: whether the note
/// changed, and the warning when the same file was rewritten in place.
fn pass_file_in(state: &mut StateFile, loaded: &crate::LoadedPass) -> (bool, Option<String>) {
    let seen = PassFileNote {
        path: ledger_identity(&loaded.path),
        dev: loaded.file.dev,
        ino: loaded.file.ino,
        born_ns: loaded.file.born_ns,
        digest: loaded.digest.to_string(),
    };
    if state.pass_file.as_ref() == Some(&seen) {
        return (false, None);
    }
    let Some(last) = state.pass_file.replace(seen.clone()) else {
        return (true, None);
    };
    let rewritten = last.path == seen.path
        && last.dev == seen.dev
        && last.ino == seen.ino
        && last.born_ns == seen.born_ns
        && last.digest != seen.digest;
    let warning = rewritten.then(|| {
        format!(
            "the pass file {} was changed in place since hallpass last read it: the same file was rewritten, not replaced. A command that reads a pass while it is saved in place can see only part of it, and a part can grant more. Save a pass by writing the new version to a file in the same directory and renaming it over the old one (`mv`), and give callers the approved digest (`--digest`).",
            quote_path(&loaded.path)
        )
    });
    (true, warning)
}

/// A witness checked to fit the size limit, ready to publish.
pub struct PreparedWitness(Witnessed);

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Pick the state directory from the two variables (XDG Base Directory
/// rules: a relative `XDG_STATE_HOME` is ignored).
fn resolve(xdg: Option<OsString>, home: Option<OsString>) -> Result<PathBuf, String> {
    let absolute = |v: Option<OsString>| {
        v.filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    if let Some(base) = absolute(xdg) {
        return Ok(base.join("hallpass"));
    }
    if let Some(home) = absolute(home) {
        return Ok(home.join(".local").join("state").join("hallpass"));
    }
    Err("there is no state directory: neither XDG_STATE_HOME nor HOME is set to an absolute path; set one of them".to_owned())
}

pub fn valid_totals(totals: &BTreeMap<String, u64>) -> bool {
    totals
        .iter()
        .all(|(name, n)| is_counter_name(name) && *n <= MAX_CEILING)
}

/// What the witness recorded about a ledger the last time hallpass wrote
/// it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Witnessed {
    /// Where the ledger was (absolute path, informational).
    pub ledger: String,
    /// The sequence number of its last logical entry (0: only the header).
    pub seq: u64,
    /// The hash of its last line.
    pub tail: Digest,
    /// The total recorded per counter.
    pub totals: BTreeMap<String, u64>,
    /// When it was written (UTC, `YYYY-MM-DDTHH:MM:SSZ`).
    pub updated: String,
    /// True when the witness proves a rehearsal: every entry of the ledger
    /// it records was written under a test clock
    /// ([`crate::with_test_clock`]), and no adoption in it carried an
    /// amount. An adoption on the real clock then refuses to carry its
    /// totals unless told what to do with them
    /// ([`crate::RehearsalTotals`]). A witness from before this marker
    /// reads as false.
    pub test_clock: bool,
}

/// Whether two sets of totals count the same: the same counters with the
/// same amounts. A counter recorded with 0 counts nothing, so it is the same
/// as no entry.
#[must_use]
pub fn same_totals(a: &BTreeMap<String, u64>, b: &BTreeMap<String, u64>) -> bool {
    let counted = |t: &BTreeMap<String, u64>| {
        t.iter()
            .filter(|(_, n)| **n > 0)
            .map(|(k, n)| (k.clone(), *n))
            .collect::<Vec<_>>()
    };
    counted(a) == counted(b)
}

/// The totals in words: `calls 4, requests 30`, or `nothing`.
#[must_use]
pub fn totals_text(totals: &BTreeMap<String, u64>) -> String {
    let parts: Vec<String> = totals
        .iter()
        .filter(|(_, n)| **n > 0)
        .map(|(name, n)| format!("{name} {n}"))
        .collect();
    if parts.is_empty() {
        "nothing".to_owned()
    } else {
        parts.join(", ")
    }
}

/// The path a ledger is recorded under in the witness: its directory
/// resolved (links and `..` removed) plus its file name.
pub fn ledger_identity(path: &Path) -> String {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let resolved = fs::canonicalize(parent)
        .map(|dir| dir.join(path.file_name().unwrap_or_default()))
        .or_else(|_| std::path::absolute(path))
        .unwrap_or_else(|_| path.to_path_buf());
    resolved.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_like_xdg() {
        let os = |s: &str| Some(OsString::from(s));
        assert_eq!(
            resolve(os("/x/state"), os("/home/u")),
            Ok(PathBuf::from("/x/state/hallpass"))
        );
        assert_eq!(
            resolve(os("relative"), os("/home/u")),
            Ok(PathBuf::from("/home/u/.local/state/hallpass"))
        );
        assert_eq!(
            resolve(os(""), os("/home/u")),
            Ok(PathBuf::from("/home/u/.local/state/hallpass"))
        );
        assert!(resolve(None, None).is_err());
        assert!(resolve(os("rel"), os("also-rel")).is_err());
        let none = StateDir {
            path: resolve(None, None),
            read_only: false,
        };
        assert!(matches!(
            none.lock("x", crate::files::LockBudget::default()),
            Err(Error::WitnessUnavailable { .. })
        ));
        assert!(matches!(
            none.read("x"),
            Err(Error::WitnessUnavailable { .. })
        ));
    }

    #[test]
    fn writes_private_files_and_reads_them_back() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = StateDir::new(tmp.path().join("a").join("hallpass"));
        assert_eq!(state.read("p1").expect("read"), None);
        let lock = state
            .lock("p1", crate::files::LockBudget::default())
            .expect("lock");
        let dir = state.path().expect("dir");
        assert_eq!(
            fs::metadata(dir).expect("dir").permissions().mode() & 0o777,
            0o700
        );
        let w = Witnessed {
            ledger: "/x/p.ledger".to_owned(),
            seq: 3,
            tail: Digest::of(b"line"),
            totals: BTreeMap::from([("calls".to_owned(), 3)]),
            updated: "2026-11-20T09:00:00Z".to_owned(),
            test_clock: false,
        };
        state.write("p1", &w).expect("write");
        drop(lock);
        let file = state.state_path("p1").expect("path");
        assert_eq!(
            fs::metadata(&file).expect("file").permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(state.read("p1").expect("read"), Some(w.clone()));
        // Another pass id's witness is not this one's.
        fs::copy(&file, dir.join("p2.state")).expect("copy");
        assert!(matches!(
            state.read("p2"),
            Err(Error::WitnessUnavailable { .. })
        ));
        fs::write(&file, "{}").expect("damage");
        assert!(matches!(
            state.read("p1"),
            Err(Error::WitnessUnavailable { .. })
        ));
        // A witness that would pass the file size limit is refused before
        // anything is written, and the old witness stays.
        let lock = state
            .lock("p1", crate::files::LockBudget::default())
            .expect("lock");
        state.write("p1", &w).expect("rewrite");
        crate::files::size_limit_fault::LIMIT.set(Some(10));
        let refused = state.write("p1", &w);
        crate::files::size_limit_fault::LIMIT.set(None);
        drop(lock);
        let refused = refused.expect_err("limit").to_string();
        assert!(refused.contains("file size limit of 10 bytes"), "{refused}");
        assert_eq!(state.read("p1").expect("read"), Some(w));
        let names: Vec<_> = fs::read_dir(dir)
            .expect("dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .filter(|n| Path::new(n).extension().is_some_and(|e| e == "tmp"))
            .collect();
        assert!(names.is_empty(), "no temporary file is left: {names:?}");
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).expect("chmod");
        assert!(matches!(
            state.lock("p1", crate::files::LockBudget::default()),
            Err(Error::WitnessUnavailable { .. })
        ));
    }
}
