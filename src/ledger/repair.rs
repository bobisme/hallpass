//! `hallpass ledger repair --drop-torn-tail`: remove a final ledger line that a
//! failed write cut short, when the witness proves that line was never
//! counted.
//!
//! The repair removes bytes only when all of these hold:
//!
//! - the ledger does not end with a line end, so its last line is cut short;
//! - every complete line before it verifies, for this pass;
//! - the witness exists and its line is one of those complete lines, so the
//!   witness never counted the cut-short line;
//! - the cut-short bytes start the way hallpass starts the next line, with
//!   the next sequence number (`{"seq":N,` for N one past the last complete
//!   line), or are a shorter start of that.
//!
//! A tail made only of NUL bytes (a file system that grew the file but lost
//! the data), optionally followed by line ends or white space, is also
//! removed, when it follows a complete line; the witness rules are the same.
//!
//! With `--counted` (bn-r5m6), a cut-short last line that the witness did
//! count is removed too, when it is the one line the witness recorded past
//! the complete lines (the witness is exactly one sequence ahead of them),
//! the witness saw this ledger file, and the line is not whole (then
//! `--restore-final-newline` keeps it). The ledger is then behind its
//! witness (`ledger-changed`), so nothing can be spent until an adoption in
//! place (`hallpass ledger adopt --preview`, then `--token`) carries the counted
//! line from the witness. The adoption keeps every complete line as a
//! receipt and never lowers a total.
//!
//! Anything else is refused and nothing is changed. The removed bytes are
//! kept in a new private file beside the ledger before the ledger is cut,
//! and a token from the preview guards the cut: the pass, the ledger and
//! the witness must be as the preview saw them.

use crate::error::shell_path;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read as _, Seek as _, SeekFrom};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

use super::{Parsed, WitnessStatus, check_private, compare, exists, ledger_path, parse_ledger};
use crate::error::Error;
use crate::files::{Digest, LoadedPass, LockBudget, load, lock_shared, open_no_follow};
use crate::witness::{StateDir, Witnessed, ledger_identity};

/// The advice for every refusal that only a backup can fix.
pub(super) const BACKUP: &str =
    "Restore the ledger from a backup: `hallpass ledger backups` shows which copy is the good one";

/// The token prefix: a repair token is never mistaken for an adoption token.
const TOKEN_PREFIX: &str = "tail1:";

/// What `--drop-torn-tail` would remove, or removed.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct TornTail {
    /// The pass id.
    pub pass_id: String,
    /// The ledger file.
    pub ledger: PathBuf,
    /// The sequence number of the last complete line, which is kept.
    pub seq: u64,
    /// The sequence number the witness recorded (at most `seq`).
    pub witness_seq: u64,
    /// The length the ledger is cut back to: everything up to and with the
    /// last line end.
    pub kept_bytes: u64,
    /// How many bytes of the cut-short line are removed.
    pub removed_bytes: u64,
    /// Whether the removed bytes are only NUL bytes and white space.
    pub nul_only: bool,
    /// Whether the witness counted the removed line (`--counted`): the
    /// ledger is then one line behind its witness until it is adopted in
    /// place.
    pub counted: bool,
    /// The guard for the repair, as `--preview` prints it.
    pub token: String,
    /// Where the removed bytes were kept (only after the repair).
    pub copy: Option<PathBuf>,
}

/// Show what `--drop-torn-tail` would remove from the ledger of the pass at
/// `pass_path`, and the token that guards it. Reads only.
///
/// # Errors
///
/// [`Error::Usage`] when there is nothing that may be removed safely (see
/// the module documentation), or any error reading the pass, the ledger or
/// the witness.
pub fn preview_drop_torn_tail(pass_path: &Path, state: &StateDir) -> Result<TornTail, Error> {
    preview(pass_path, state, false)
}

/// As [`preview_drop_torn_tail`], for a cut-short last line that the
/// witness counted (`--counted`, see the module documentation). Reads only.
///
/// # Errors
///
/// As [`preview_drop_torn_tail`]; [`Error::Usage`] also when the witness did
/// not count the line (plain `--drop-torn-tail` applies), when it is more
/// than one line ahead, when it saw another ledger file, or when the line
/// is whole (`--restore-final-newline` applies).
pub fn preview_drop_counted_torn_tail(
    pass_path: &Path,
    state: &StateDir,
) -> Result<TornTail, Error> {
    if super::newline::preview_restore_final_newline(pass_path, state).is_ok() {
        return Err(Error::Usage(format!(
            "the last line of the ledger is whole and is the line the witness recorded; only its line end is missing. Nothing was changed. Run `hallpass ledger repair --pass {} --restore-final-newline --preview`: it adds the line end and keeps the line",
            shell_path(pass_path)
        )));
    }
    preview(pass_path, state, true)
}

fn preview(pass_path: &Path, state: &StateDir, counted: bool) -> Result<TornTail, Error> {
    let loaded = load(pass_path)?;
    let path = ledger_path(pass_path);
    let file = open_ledger(pass_path, &path, false)?;
    lock_shared(&file, &path)?;
    let witness = state.read(&loaded.pass.id)?;
    inspect(
        pass_path,
        &path,
        &file,
        &loaded,
        witness.as_ref(),
        state,
        counted,
    )
}

/// Which last resort keeps the most when no backup copy can replace the
/// ledger of the pass at `pass_path`, which failed with `error`.
///
/// It is [`Error::last_resort`], except that a cut-short last line the witness
/// counted, after complete lines that verify, is
/// [`LastResort::DropCountedTail`](crate::LastResort::DropCountedTail).
/// `hallpass doctor`, `ledger backups` and a refused spend all name this
/// one. Reads only.
#[must_use]
pub fn last_resort_for(
    error: &Error,
    pass_path: &Path,
    state: &StateDir,
) -> Option<crate::LastResort> {
    let which = error.last_resort()?;
    if matches!(
        error,
        Error::LedgerCorrupt {
            last: true,
            complete: false,
            ..
        }
    ) && preview_drop_counted_torn_tail(pass_path, state).is_ok()
    {
        return Some(crate::LastResort::DropCountedTail);
    }
    Some(which)
}

/// Remove the cut-short last line that [`preview_drop_torn_tail`] showed,
/// under both writer locks, after keeping a copy of its bytes beside the
/// ledger. `token` is the token the preview printed.
///
/// # Errors
///
/// As [`preview_drop_torn_tail`]; [`Error::Usage`] for a token that is
/// malformed or stale; [`Error::Io`] when the copy or the cut fails (the
/// ledger is not cut unless its copy was written and synced).
pub fn drop_torn_tail(pass_path: &Path, state: &StateDir, token: &str) -> Result<TornTail, Error> {
    drop_tail(pass_path, state, token, false)
}

/// Remove the cut-short last line that [`preview_drop_counted_torn_tail`]
/// showed, as [`drop_torn_tail`] does.
///
/// The ledger is then one line behind
/// its witness: spends are refused as `ledger-changed` until it is adopted
/// in place.
///
/// # Errors
///
/// As [`drop_torn_tail`] and [`preview_drop_counted_torn_tail`].
pub fn drop_counted_torn_tail(
    pass_path: &Path,
    state: &StateDir,
    token: &str,
) -> Result<TornTail, Error> {
    drop_tail(pass_path, state, token, true)
}

fn drop_tail(
    pass_path: &Path,
    state: &StateDir,
    token: &str,
    counted: bool,
) -> Result<TornTail, Error> {
    check_token_shape(token, pass_path)?;
    crate::files::refuse_world_writable_directory(pass_path)?;
    let id = load(pass_path)?.pass.id;
    let wait = LockBudget::requested(None, None);
    let _witness_lock = state.lock(&id, wait.clone())?;
    let path = ledger_path(pass_path);
    let file = open_ledger(pass_path, &path, true)?;
    wait.exclusive(&file, &path, |e| Error::io(&path, e))?;
    let loaded = load(pass_path)?;
    let witness = state.read(&loaded.pass.id)?;
    let mut torn = inspect(
        pass_path,
        &path,
        &file,
        &loaded,
        witness.as_ref(),
        state,
        counted,
    )?;
    if loaded.pass.id != id || torn.token != token {
        return Err(Error::Usage(format!(
            "the repair token is stale: the pass, the ledger or the witness changed since that preview (or it is the token of the other form, with or without --counted); nothing was changed. Run `hallpass ledger repair --pass {} --drop-torn-tail{} --preview` again and use the new token",
            shell_path(pass_path),
            if counted { " --counted" } else { "" }
        )));
    }
    let mut removed = vec![0; usize::try_from(torn.removed_bytes).unwrap_or(usize::MAX)];
    file.read_exact_at(&mut removed, torn.kept_bytes)
        .map_err(|e| Error::io(&path, &e))?;
    let copy = keep_copy(&path, torn.seq + 1, &removed)?;
    file.set_len(torn.kept_bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| Error::io(&path, &e))?;
    torn.copy = Some(copy);
    Ok(torn)
}

/// Refuse a token that is not shaped like one `--preview` prints, before any
/// lock is taken.
fn check_token_shape(token: &str, pass_path: &Path) -> Result<(), Error> {
    if token
        .strip_prefix(TOKEN_PREFIX)
        .is_some_and(|d| d.parse::<Digest>().is_ok())
    {
        return Ok(());
    }
    Err(Error::Usage(format!(
        "{} is not a repair token (a token looks like {TOKEN_PREFIX}sha256:<64 hex digits>); nothing was changed. Run `hallpass ledger repair --pass {} --drop-torn-tail --preview` and use the token it prints",
        super::display_quoted(token),
        shell_path(pass_path)
    )))
}

/// Open the ledger, refusing a missing one with advice.
pub(super) fn open_ledger(pass_path: &Path, path: &Path, write: bool) -> Result<File, Error> {
    if !exists(path)? {
        return Err(Error::Usage(format!(
            "there is no ledger at {}, so there is no cut-short line to drop; nothing was changed. Run `hallpass status --pass {}` to see the state of the pass",
            shell_path(path),
            shell_path(pass_path)
        )));
    }
    let file = open_no_follow(path, OpenOptions::new().read(true).write(write))?;
    check_private(path, &file)?;
    Ok(file)
}

/// Check everything the module documentation lists, and make the token.
#[allow(clippy::too_many_lines)]
fn inspect(
    pass_path: &Path,
    path: &Path,
    file: &File,
    loaded: &LoadedPass,
    witness: Option<&Witnessed>,
    state: &StateDir,
    counted: bool,
) -> Result<TornTail, Error> {
    let refuse_text = |problem: String, action: &str| {
        format!(
            "{problem}. Nothing was changed: `--drop-torn-tail` removes only a last line that is cut short (it has no line end) and that the witness proves was never counted. {action}"
        )
    };
    let refuse = |problem: String, action: &str| Error::Usage(refuse_text(problem, action));
    let status = format!(
        "Run `hallpass status --pass {}` to see whether the ledger is damaged",
        shell_path(pass_path)
    );
    let len = file.metadata().map_err(|e| Error::io(path, &e))?.len();
    let nul_start = nul_tail_start(file, len).map_err(|e| Error::io(path, &e))?;
    let found = match nul_start {
        Some(start) => Some(start),
        None => last_line_end(file, len).map_err(|e| Error::io(path, &e))?,
    };
    let Some(kept) = found else {
        return Err(refuse(
            format!(
                "the ledger {} has no complete line, not even its header",
                shell_path(path)
            ),
            BACKUP,
        ));
    };
    if kept == len {
        return Err(refuse(
            format!(
                "the last line of the ledger {} ends with a line end, so it is not cut short",
                shell_path(path)
            ),
            &status,
        ));
    }
    let parsed = parse_prefix(path, file, kept, loaded, witness)?;
    let Some(witness) = witness else {
        return Err(refuse(
            format!(
                "there is no witness for pass `{}`, so nothing proves that the cut-short line was never counted",
                crate::error::short_id(&loaded.pass.id)
            ),
            BACKUP,
        ));
    };
    match compare(
        pass_path,
        path,
        Some(&parsed),
        Some(witness),
        state,
        &loaded.pass.id,
    ) {
        Ok((WitnessStatus::Matches | WitnessStatus::Extended { .. }, _)) if counted => {
            return Err(Error::Usage(format!(
                "the witness recorded sequence {}, which the complete lines of the ledger hold, so it never counted the cut-short line. Nothing was changed. Run `hallpass ledger repair --pass {} --drop-torn-tail --preview` without --counted: it removes the line and needs no adoption",
                witness.seq,
                shell_path(pass_path)
            )));
        }
        Ok((WitnessStatus::Matches | WitnessStatus::Extended { .. }, _)) => {}
        Err(Error::LedgerChanged { .. })
            if counted
                && witness.seq == parsed.seq + 1
                && witness.ledger == ledger_identity(path) => {}
        Ok(_) | Err(Error::LedgerChanged { .. }) if counted => {
            return Err(Error::Usage(format!(
                "--counted removes only the one line the witness recorded past the complete lines of the ledger it last saw, but the witness recorded sequence {} of {}, and the complete lines of {} end at sequence {}. Nothing was changed. {BACKUP}",
                witness.seq,
                witness.ledger,
                shell_path(path),
                parsed.seq
            )));
        }
        Ok(_) | Err(Error::LedgerChanged { .. }) if witness.seq > parsed.seq => {
            return Err(Error::TornLineCounted(refuse_text(
                format!(
                    "the witness recorded sequence {}, but the complete lines of the ledger end at sequence {}: the cut-short line was counted, so removing it would lower the count",
                    witness.seq, parsed.seq
                ),
                &if witness.seq == parsed.seq + 1 {
                    format!(
                        "If that line is whole and only its line end is missing, `hallpass ledger repair --pass {0} --restore-final-newline --preview` checks it against the witness and adds the line end. Otherwise: {1}. With no backup, the last resort keeps the {2} complete lines: `hallpass ledger repair --pass {0} --drop-torn-tail --counted --preview` removes the cut-short line (keeping a copy), and then `hallpass ledger adopt --pass {0} --preview` adopts the ledger in place and carries the counted line from the witness",
                        shell_path(pass_path),
                        BACKUP.replacen('R', "r", 1),
                        parsed.seq
                    )
                } else {
                    format!(
                        "If that line is whole and only its line end is missing, `hallpass ledger repair --pass {0} --restore-final-newline --preview` checks it against the witness and adds the line end. Otherwise: {1}. With no backup, the last resort is to move the ledger aside (keep it) and run `hallpass ledger adopt --pass {0} --preview`, then `hallpass ledger adopt --pass {0} --reason \"...\" --token TOKEN`: the pass is then ledger-missing, and the adoption starts a new ledger that carries the witness totals. The receipts in the moved ledger are not in the new chain",
                        shell_path(pass_path),
                        BACKUP.replacen('R', "r", 1)
                    )
                },
            )));
        }
        Ok(_) | Err(Error::LedgerChanged { .. }) => {
            return Err(refuse(
                format!(
                    "the complete lines of the ledger do not hold the line the witness recorded at sequence {}",
                    witness.seq
                ),
                BACKUP,
            ));
        }
        Err(e) => return Err(e),
    }
    let mut torn = vec![0; usize::try_from(len - kept).unwrap_or(usize::MAX)];
    file.read_exact_at(&mut torn, kept)
        .map_err(|e| Error::io(path, &e))?;
    let nul_only = nul_start.is_some();
    if !nul_only {
        check_torn_start(&torn, parsed.seq, witness.seq)
            .map_err(|problem| refuse(problem, BACKUP))?;
    }
    let input = serde_json::json!({
        "version": 1,
        "purpose": if counted { "drop-counted-torn-tail" } else { "drop-torn-tail" },
        "pass_id": loaded.pass.id,
        "pass_digest": loaded.digest.to_string(),
        "ledger": ledger_identity(path),
        "length": len,
        "kept": kept,
        "seq": parsed.seq,
        "tail": parsed.tail().to_string(),
        "torn": Digest::of(&torn).to_string(),
        "witness": {"seq": witness.seq, "tail": witness.tail.to_string()},
    });
    Ok(TornTail {
        pass_id: loaded.pass.id.clone(),
        ledger: path.to_path_buf(),
        seq: parsed.seq,
        witness_seq: witness.seq,
        kept_bytes: kept,
        removed_bytes: len - kept,
        nul_only,
        counted,
        token: format!("{TOKEN_PREFIX}{}", Digest::of(input.to_string().as_bytes())),
        copy: None,
    })
}

/// Verify the complete lines (the first `kept` bytes) as a ledger of this
/// pass.
fn parse_prefix(
    path: &Path,
    file: &File,
    kept: u64,
    loaded: &LoadedPass,
    witness: Option<&Witnessed>,
) -> Result<Parsed, Error> {
    let mut reader = file;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| Error::io(path, &e))?;
    parse_ledger(
        path,
        BufReader::new(reader.take(kept)),
        &loaded.pass.id,
        false,
        witness.map(|w| w.seq),
    )
    .map_err(|e| match e {
        Error::LedgerCorrupt { line, detail, .. } => Error::Usage(format!(
            "the ledger {} is damaged at line {line}, before its cut-short last line: {}. Dropping the last line would not repair it, so nothing was changed. {BACKUP}",
            shell_path(path),
            detail.strip_suffix('.').unwrap_or(&detail)
        )),
        other => other,
    })
}

/// The cut-short bytes must start the next line hallpass would write:
/// `{"seq":N,` with N one past `seq`, or a shorter start of it.
fn check_torn_start(torn: &[u8], seq: u64, witness_seq: u64) -> Result<(), String> {
    let next = seq + 1;
    let expected = format!("{{\"seq\":{next},");
    if torn.starts_with(expected.as_bytes()) || expected.as_bytes().starts_with(torn) {
        return Ok(());
    }
    let written = torn
        .strip_prefix(b"{\"seq\":")
        .map(|rest| {
            rest.iter()
                .take_while(|b| b.is_ascii_digit())
                .map(|b| char::from(*b))
                .collect::<String>()
        })
        .filter(|digits| !digits.is_empty() && torn.len() > 7 + digits.len());
    Err(written.map_or_else(
        || {
            format!(
                "the cut-short line does not start as hallpass starts the line after sequence {seq} ({}), so it is not a line hallpass was writing there",
                super::display_quoted(&expected)
            )
        },
        |digits| {
            format!(
                "the cut-short line has sequence {digits}, but the line after sequence {seq} must have sequence {next} (the witness recorded sequence {witness_seq}): it is not a line hallpass was writing there, so it may have been counted"
            )
        },
    ))
}

/// Where a tail of only NUL bytes starts: the length up to and with the line
/// end of the last complete line. The tail is the longest run at the end of
/// the file of NUL bytes and white space, it holds a NUL byte, and it begins
/// with the line end that closes the line before it. `None` otherwise.
fn nul_tail_start(file: &File, len: u64) -> std::io::Result<Option<u64>> {
    const CHUNK: u64 = 64 * 1024;
    let mut end = len;
    let mut buffer = vec![0; usize::try_from(CHUNK).unwrap_or(usize::MAX)];
    let mut has_nul = false;
    while end > 0 {
        let start = end.saturating_sub(CHUNK);
        let part = &mut buffer[..usize::try_from(end - start).unwrap_or(usize::MAX)];
        file.read_exact_at(part, start)?;
        for (at, byte) in part.iter().enumerate().rev() {
            if *byte == 0 {
                has_nul = true;
            } else if !byte.is_ascii_whitespace() {
                // The run starts after this byte; the line end must be next.
                let run = start + at as u64 + 1;
                if run >= len {
                    return Ok(None);
                }
                let mut next = [0; 1];
                file.read_exact_at(&mut next, run)?;
                return Ok((has_nul && next[0] == b'\n').then_some(run + 1));
            }
        }
        end = start;
    }
    Ok(None)
}

/// The length of the file up to and with its last line end, or `None` when
/// it has none. Reads backwards from the end.
pub(super) fn last_line_end(file: &File, len: u64) -> std::io::Result<Option<u64>> {
    const CHUNK: u64 = 64 * 1024;
    let mut end = len;
    let mut buffer = vec![0; usize::try_from(CHUNK).unwrap_or(usize::MAX)];
    while end > 0 {
        let start = end.saturating_sub(CHUNK);
        let part = &mut buffer[..usize::try_from(end - start).unwrap_or(usize::MAX)];
        file.read_exact_at(part, start)?;
        if let Some(at) = part.iter().rposition(|b| *b == b'\n') {
            return Ok(Some(start + at as u64 + 1));
        }
        end = start;
    }
    Ok(None)
}

/// Keep the removed bytes in a new private file beside the ledger,
/// `LEDGER.torn-N` (or `LEDGER.torn-N.2` and on when that exists), synced
/// with its directory before the ledger is cut.
fn keep_copy(ledger: &Path, next: u64, bytes: &[u8]) -> Result<PathBuf, Error> {
    let mut name = ledger.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".torn-{next}"));
    let first = ledger.with_file_name(&name);
    for n in 1..=100 {
        let copy = if n == 1 {
            first.clone()
        } else {
            let mut numbered = name.clone();
            numbered.push(format!(".{n}"));
            ledger.with_file_name(numbered)
        };
        match crate::template::write_new_private(&copy, bytes) {
            Ok(()) => {
                let dir = match copy.parent() {
                    Some(p) if !p.as_os_str().is_empty() => p,
                    _ => Path::new("."),
                };
                File::open(dir)
                    .and_then(|d| d.sync_all())
                    .map_err(|e| Error::io(dir, &e))?;
                return Ok(copy);
            }
            Err(Error::Exists { .. }) => {}
            Err(e) => return Err(e),
        }
    }
    Err(Error::Usage(format!(
        "{} and 99 numbered copies beside it already exist; nothing was changed. Move the old copies of removed lines elsewhere, then run the command again",
        shell_path(&first)
    )))
}

#[cfg(test)]
mod tests {
    use super::check_torn_start;

    #[test]
    fn the_torn_bytes_must_start_the_next_line() {
        for torn in [
            "{",
            "{\"se",
            "{\"seq\":",
            "{\"seq\":1",
            "{\"seq\":12",
            "{\"seq\":12,",
            "{\"seq\":12,\"time\":\"2026",
        ] {
            assert!(check_torn_start(torn.as_bytes(), 11, 11).is_ok(), "{torn}");
        }
        for torn in ["x", "{\"seq\":13", "{\"seq\":2,\"ti", "{\"seq\":120", "\n"] {
            check_torn_start(torn.as_bytes(), 11, 11).expect_err(torn);
        }
        let refused = check_torn_start(b"{\"seq\":3,\"time", 4, 4).expect_err("old seq");
        assert!(refused.contains("has sequence 3"), "{refused}");
        assert!(refused.contains("witness recorded sequence 4"), "{refused}");
    }
}
