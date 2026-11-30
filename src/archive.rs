//! Explicit retention and retrieval of the exact approved pass bytes, and of
//! the owner signatures that `pass verify --archive` verified over them.
//!
//! An archive directory holds, per pass digest `D`:
//!
//! - `D`: the exact pass bytes (`archive` and `pass verify --archive`);
//! - `D.entry`: a one-line JSON record of when the bytes first entered the
//!   archive (`archive` and `pass verify --archive`; an archive that an
//!   older hallpass wrote may lack it);
//! - `archive.seq`: the count of entry records written, kept under a lock, so
//!   that `D.entry` can say in what order bytes entered even within one
//!   instant;
//! - `D.sig`: the detached signature that verified over them, and
//!   `D.approval`: a one-line JSON record of that verification (only
//!   `pass verify --archive` writes these two).
//!
//! Every file is created once and never replaced, so a later `archive` of the
//! same bytes cannot remove or downgrade a signature record.
use crate::error::shell_path;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize, Serializer};

use crate::error::Error;
use crate::files::{Digest, MAX_PASS_BYTES, open_no_follow, read_pass_bytes};
use crate::pass::Pass;
use crate::time::{OffsetDateTime, format_description::well_known::Rfc3339};

static NEXT: AtomicU64 = AtomicU64::new(0);

/// The SSH signature namespace of an owner's approval of a pass.
pub const APPROVAL_NAMESPACE: &str = "hallpass-approval-v1";

/// The largest detached signature or signature record the archive keeps.
pub const MAX_SIGNATURE_BYTES: u64 = 64 * 1024;

/// The version of a record that names the signing key and when it was
/// written. A version 2 record, written by an older hallpass, has no
/// `archived_at`, and still reads.
const RECORD_VERSION: u32 = 3;

/// The version of a record that names the signing key but not when it was
/// written: an older hallpass wrote it.
const RECORD_VERSION_WITHOUT_TIME: u32 = 2;

/// The version of a record without a `key` or `archived_at`, written by an
/// older hallpass or when ssh-keygen did not name the key.
const RECORD_VERSION_WITHOUT_KEY: u32 = 1;

/// Whether `key` looks like an OpenSSH key fingerprint, such as
/// `SHA256:` and 43 base64 characters: a hash name, a colon and base64.
#[must_use]
pub fn is_key_fingerprint(key: &str) -> bool {
    let Some((hash, value)) = key.split_once(':') else {
        return false;
    };
    key.len() <= 128
        && !hash.is_empty()
        && hash
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        && !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

fn directory(dir: &Path) -> Result<fs::File, Error> {
    let meta = fs::symlink_metadata(dir).map_err(|e| Error::io(dir, &e))?;
    if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
        return Err(Error::Usage(format!(
            "archive {} must be a real directory",
            shell_path(dir)
        )));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(Error::Insecure {
            path: dir.to_path_buf(),
            mode: meta.mode() & 0o7777,
            who: "other users can read or change archived approvals",
            fix: "700",
            advice: "check that nothing in this directory was changed by someone else",
        });
    }
    // Only a directory opens, and not through a link, so a FIFO swapped in
    // since the check cannot block the open.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(
            (rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::NOFOLLOW)
                .bits()
                .cast_signed(),
        )
        .open(dir)
        .map_err(|e| Error::io(dir, &e))?;
    let opened = file.metadata().map_err(|e| Error::io(dir, &e))?;
    if opened.dev() != meta.dev() || opened.ino() != meta.ino() || opened.mode() & 0o077 != 0 {
        return Err(Error::Usage(
            "archive directory changed or is insecure".into(),
        ));
    }
    Ok(file)
}

/// Check that `dir` is an existing real, private archive directory, with the
/// same checks `archive get` and `archive list` make.
///
/// # Errors
/// If the path is missing, is not a directory, or is not private.
pub fn check_directory(dir: &Path) -> Result<(), Error> {
    directory(dir).map(drop)
}

fn destination(dir: &Path, digest: Digest) -> PathBuf {
    dir.join(digest.to_string())
}

/// Where the archive keeps the detached signature of `digest` (`DIGEST.sig`).
fn signature_path(dir: &Path, digest: Digest) -> PathBuf {
    dir.join(format!("{digest}.sig"))
}

fn record_path(dir: &Path, digest: Digest) -> PathBuf {
    dir.join(format!("{digest}.approval"))
}

/// Where the archive keeps when the bytes of `digest` first entered it
/// (`DIGEST.entry`).
fn entry_path(dir: &Path, digest: Digest) -> PathBuf {
    dir.join(format!("{digest}.entry"))
}

/// The version of an entry record.
const ENTRY_VERSION: u32 = 1;

/// The on-disk form of an entry record, one JSON line.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryFile {
    version: u32,
    digest: String,
    /// RFC 3339, UTC, to the nanosecond. An older hallpass wrote it to the
    /// second, without `seq`.
    archived_at: String,
    /// Where this entry stands in the archive's order of entry: 1 for the
    /// first, then one more each time. Absent in an older record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seq: Option<u64>,
}

/// Where the archive keeps its count of entry records (`archive.seq`).
fn seq_path(dir: &Path) -> PathBuf {
    dir.join("archive.seq")
}

/// The highest `seq` in the archive's entry records, for a counter file
/// that is missing or damaged.
fn highest_seq(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name();
            let digest = name
                .to_str()?
                .strip_suffix(".entry")?
                .parse::<Digest>()
                .ok()?;
            entry_time(dir, digest).ok().flatten()?.1
        })
        .max()
        .unwrap_or(0)
}

/// Take the next number in the archive's order of entry, under a lock on
/// `archive.seq`, and call `write` with it before the lock is released.
fn with_next_seq<T>(dir: &Path, write: impl FnOnce(u64) -> Result<T, Error>) -> Result<T, Error> {
    let path = seq_path(dir);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .map_err(|e| Error::io(&path, &e))?;
    file.lock().map_err(|e| Error::io(&path, &e))?;
    let mut text = String::new();
    // A file that cannot be read as a count is rebuilt from the records.
    let _ = (&file).take(64).read_to_string(&mut text);
    // A counter that was rolled back, as by a restore of one file, must not
    // hand out a number an existing entry has.
    let last = text
        .trim()
        .parse::<u64>()
        .unwrap_or(0)
        .max(highest_seq(dir));
    // At the largest number there is no next one. Wrapping would number the
    // entry 0, before every entry the archive holds, so it is refused.
    let seq = last.checked_add(1).ok_or_else(|| {
        Error::ArchiveCorrupt(format!(
            "archive counter {} is at its largest number ({last}), so no entry can be numbered after it; the archive takes no new entries until it is repaired. Restore archive.seq from a copy, or remove it so the count is rebuilt from the entry records, then archive again",
            shell_path(&path)
        ))
    })?;
    // Reserve it first: a crash then wastes a number, and never reuses one.
    file.set_len(0).map_err(|e| Error::io(&path, &e))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|e| Error::io(&path, &e))?;
    file.write_all(format!("{seq}\n").as_bytes())
        .map_err(|e| Error::io(&path, &e))?;
    file.sync_all().map_err(|e| Error::io(&path, &e))?;
    let result = write(seq);
    let _ = file.unlock();
    result
}

/// `time` to the second, earlier when it has a fraction.
fn to_second(time: OffsetDateTime) -> OffsetDateTime {
    time.replace_nanosecond(0).unwrap_or(time)
}

fn modified(path: &Path) -> Result<OffsetDateTime, Error> {
    fs::symlink_metadata(path)
        .and_then(|m| m.modified())
        .map(OffsetDateTime::from)
        .map_err(|e| Error::io(path, &e))
}

/// Record when the bytes of `digest`, already archived, first entered the
/// archive: the modification time of the bytes file, which is written once,
/// or now when that is later, to the nanosecond, and the next number in the
/// archive's order of entry. An entry record is never replaced, so bytes
/// archived again keep the time they first entered.
fn record_entry(dir: &Path, digest: Digest) -> Result<(), Error> {
    let path = entry_path(dir, digest);
    if present(&path)? {
        return Ok(());
    }
    with_next_seq(dir, |seq| {
        // Another run may have written it while this one waited.
        if present(&path)? {
            return Ok(());
        }
        let at = modified(&destination(dir, digest))?.min(OffsetDateTime::now_utc());
        let mut line = serde_json::to_vec(&EntryFile {
            version: ENTRY_VERSION,
            digest: digest.to_string(),
            archived_at: at
                .format(&Rfc3339)
                .map_err(|e| Error::Usage(format!("cannot encode the entry time: {e}")))?,
            seq: Some(seq),
        })
        .map_err(|e| Error::Usage(format!("cannot encode the entry record: {e}")))?;
        line.push(b'\n');
        publish(dir, &path, &line, || Ok(Vec::new()))?;
        Ok(())
    })
}

/// When the archive says the bytes of `digest` first entered it, from
/// `DIGEST.entry`, with its sequence number when it has one. None when there
/// is no entry record, as in an archive an older hallpass wrote.
///
/// # Errors
/// If the record is insecure, unreadable or damaged.
fn entry_time(dir: &Path, digest: Digest) -> Result<Option<(OffsetDateTime, Option<u64>)>, Error> {
    let path = entry_path(dir, digest);
    if !present(&path)? {
        return Ok(None);
    }
    let raw = read_private(
        &path,
        MAX_SIGNATURE_BYTES,
        "check that archive wrote this entry record",
    )?;
    let damaged = |why: &str| {
        Error::ArchiveCorrupt(format!(
            "entry record {} is damaged ({why}); restore it from a copy, or remove it",
            shell_path(&path)
        ))
    };
    let record: EntryFile = serde_json::from_slice(&raw).map_err(|e| damaged(&e.to_string()))?;
    if record.version != ENTRY_VERSION {
        return Err(damaged(&format!("unknown version {}", record.version)));
    }
    if record.digest.parse::<Digest>().ok() != Some(digest) {
        return Err(damaged("it names another digest"));
    }
    OffsetDateTime::parse(&record.archived_at, &Rfc3339)
        .map(|at| Some((at, record.seq)))
        .map_err(|_| damaged("`archived_at` is not an RFC 3339 time"))
}

/// When, and in what order, the bytes of an archived revision first entered
/// the archive.
#[derive(Clone, Copy, Debug)]
pub struct Stamp {
    /// The earliest of the time in `DIGEST.entry`, the modification time of
    /// the bytes, and the `archived_at` of the signature record (or the
    /// modification time of `DIGEST.approval` for an older record without
    /// one). To the nanosecond when `precise`, else to the second.
    pub at: OffsetDateTime,
    /// The entry record's place in the archive's order of entry. None for an
    /// archive an older hallpass wrote.
    pub seq: Option<u64>,
    /// Whether `at` has more than second resolution: the entry record has a
    /// `seq`, so it was written with a time to the nanosecond.
    pub precise: bool,
}

impl Stamp {
    /// Which of the two entered first. None when that cannot be known: both
    /// are to the second only, and fall in the same second.
    #[must_use]
    pub fn order(&self, other: &Self) -> Option<std::cmp::Ordering> {
        if let (Some(a), Some(b)) = (self.seq, other.seq) {
            // The largest number is the end of the counter, not a place in
            // the order: no entry can be numbered after it, so it says
            // nothing about which came first.
            if a == u64::MAX || b == u64::MAX {
                return None;
            }
            // A `seq` that contradicts the times by more than a small skew
            // is not trusted: the archive was restored in parts or edited.
            let by_seq = a.cmp(&b);
            if self.precise && other.precise {
                let skew = crate::time::Duration::SECOND;
                let wrong = match by_seq {
                    std::cmp::Ordering::Less => self.at - other.at > skew,
                    std::cmp::Ordering::Greater => other.at - self.at > skew,
                    std::cmp::Ordering::Equal => false,
                };
                if wrong {
                    return None;
                }
            }
            return (a != b).then_some(by_seq);
        }
        if self.precise && other.precise {
            return (self.at != other.at).then(|| self.at.cmp(&other.at));
        }
        let (a, b) = (to_second(self.at), to_second(other.at));
        (a != b).then(|| a.cmp(&b))
    }
}

/// When the bytes of an archived revision first entered the archive, as far
/// as the archive shows.
pub struct FirstEntry {
    pub stamp: Stamp,
    /// Why `DIGEST.entry` was left out, when it could not be read.
    pub damaged: Option<Error>,
}

/// When the archived bytes of `digest`, with the signature record `record`
/// when they have one, first entered the archive.
///
/// # Errors
/// If a file time cannot be read.
pub fn first_entry(
    dir: &Path,
    digest: Digest,
    record: Option<&SignedApproval>,
) -> Result<FirstEntry, Error> {
    let mut at = modified(&destination(dir, digest))?;
    let (recorded, damaged) = match entry_time(dir, digest) {
        Ok(entry) => (entry, None),
        Err(error) => (None, Some(error)),
    };
    let seq = recorded.and_then(|(_, seq)| seq);
    let precise = seq.is_some();
    if let Some((time, _)) = recorded {
        at = at.min(time);
    }
    // Times of signature records are to the second, so one counts only when
    // it is at least a second before what the entry says.
    let earlier = |at: OffsetDateTime, time: OffsetDateTime| {
        if precise && to_second(time) >= to_second(at) {
            at
        } else {
            at.min(time)
        }
    };
    match record.map(|r| r.archived_at) {
        Some(Some(time)) => at = earlier(at, time),
        Some(None) => at = earlier(at, modified(&record_path(dir, digest))?),
        None => (),
    }
    Ok(FirstEntry {
        stamp: Stamp {
            at: if precise { at } else { to_second(at) },
            seq,
            precise,
        },
        damaged,
    })
}

fn present(path: &Path) -> Result<bool, Error> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(Error::io(path, &e)),
    }
}

/// Read a private regular archive file of at most `limit` bytes, without
/// following a link.
fn read_private(path: &Path, limit: u64, advice: &'static str) -> Result<Vec<u8>, Error> {
    let file = open_no_follow(path, OpenOptions::new().read(true))?;
    let meta = file.metadata().map_err(|e| Error::io(path, &e))?;
    if meta.mode() & 0o077 != 0 {
        return Err(Error::Insecure {
            path: path.to_path_buf(),
            mode: meta.mode() & 0o7777,
            who: "other users can read or change archived approvals",
            fix: "600",
            advice,
        });
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Error::io(path, &e))?;
    if bytes.len() as u64 > limit {
        return Err(Error::TooLarge {
            path: path.to_path_buf(),
            limit,
        });
    }
    Ok(bytes)
}

/// Archive one validated byte snapshot in an existing private directory.
/// Existing entries are accepted only when their exact bytes agree.
///
/// # Errors
/// If the pass or directory is unusable, or a conflicting file exists.
pub fn archive_pass(pass: &Path, dir: &Path) -> Result<Digest, Error> {
    let bytes = read_pass_bytes(pass)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::Usage("pass is not UTF-8".into()))?;
    Pass::parse(text).map_err(|problems| Error::Invalid {
        path: pass.to_path_buf(),
        problems,
    })?;
    publish_bytes(&bytes, dir)
}

/// Archive an already loaded pass snapshot in an existing private directory.
/// The bytes are validated again so callers cannot retain malformed pass data.
///
/// # Errors
///
/// If the bytes do not parse as a pass, the directory is insecure or
/// unavailable, or an existing content-addressed entry conflicts.
pub fn archive_pass_bytes(bytes: &[u8], dir: &Path) -> Result<Digest, Error> {
    if bytes.len() as u64 > MAX_PASS_BYTES {
        return Err(Error::TooLarge {
            path: "<bytes>".into(),
            limit: MAX_PASS_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Usage("pass is not UTF-8".into()))?;
    Pass::parse(text).map_err(|problems| Error::Invalid {
        path: "<bytes>".into(),
        problems,
    })?;
    publish_bytes(bytes, dir)
}

fn publish_bytes(bytes: &[u8], dir: &Path) -> Result<Digest, Error> {
    let digest = Digest::of(bytes);
    if publish(dir, &destination(dir, digest), bytes, || {
        retrieve_pass(dir, digest)
    })? {
        record_entry(dir, digest)?;
        Ok(digest)
    } else {
        Err(Error::Usage(
            "archive entry conflicts with this snapshot".into(),
        ))
    }
}

/// Create `target` with exactly `bytes`, once. Returns false, and leaves the
/// file alone, when it already holds other bytes (as `existing` reads them).
fn publish(
    dir: &Path,
    target: &Path,
    bytes: &[u8],
    existing: impl FnOnce() -> Result<Vec<u8>, Error>,
) -> Result<bool, Error> {
    let directory_file = directory(dir)?;
    let temp = dir.join(format!(
        ".hallpass-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .map_err(|e| Error::io(&temp, &e))?;
    let result = (|| {
        crate::files::write_within_size_limit(&mut file, bytes)
            .map_err(|e| Error::io(&temp, &e))?;
        file.sync_all().map_err(|e| Error::io(&temp, &e))?;
        match fs::hard_link(&temp, target) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(existing()? == bytes),
            Err(e) => Err(Error::io(target, &e)),
        }
    })();
    let _ = fs::remove_file(&temp);
    let same = result?;
    if same {
        directory_file.sync_all().map_err(|e| Error::io(dir, &e))?;
    }
    Ok(same)
}

/// The digests whose bytes `dir` holds, in order: every file named by a full
/// digest. It reads no bytes; [`read_revision`] checks each one.
///
/// # Errors
/// If the directory is missing, insecure or cannot be listed.
pub fn archived_digests(dir: &Path) -> Result<Vec<Digest>, Error> {
    let _directory_file = directory(dir)?;
    let mut digests = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| Error::io(dir, &e))? {
        let entry = entry.map_err(|e| Error::io(dir, &e))?;
        if let Some(digest) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<Digest>().ok())
        {
            digests.push(digest);
        }
    }
    digests.sort_by_key(ToString::to_string);
    Ok(digests)
}

/// Return archived bytes only after checking their full digest and file mode.
///
/// # Errors
/// If the entry is missing, insecure, damaged, or unreadable.
pub fn retrieve_pass(dir: &Path, digest: Digest) -> Result<Vec<u8>, Error> {
    let _directory_file = directory(dir)?;
    let path = destination(dir, digest);
    let bytes = read_private(
        &path,
        MAX_PASS_BYTES,
        "check that its content is the approved pass it was archived from",
    )?;
    if Digest::of(&bytes) != digest {
        return Err(Error::ArchiveCorrupt(format!(
            "archive entry {} does not match its digest",
            shell_path(&path)
        )));
    }
    Ok(bytes)
}

fn digest_text<S: Serializer>(digest: &Digest, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(digest)
}

/// What `pass verify --archive` recorded when an owner's detached SSH
/// signature verified over archived pass bytes.
///
/// The record says that the installed `ssh-keygen -Y verify` accepted
/// `signature` over those bytes for `principal`, under `namespace`, with the
/// trusted signers file whose digest is `allowed_signers`. Reading it does not
/// verify the signature again: anyone who can write the archive can write a
/// record. To check it independently, verify `DIGEST.sig` over the archived
/// bytes with a trusted signers file of your own, as the audits do with
/// `--allowed-signers` (see [`crate::evidence::Reverify`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SignedApproval {
    /// The signer identity that was expected and verified.
    pub principal: String,
    /// The signature namespace, always [`APPROVAL_NAMESPACE`].
    pub namespace: String,
    /// The digest of the trusted signers file the signature verified against.
    #[serde(serialize_with = "digest_text")]
    pub allowed_signers: Digest,
    /// The digest of the detached signature, kept as `DIGEST.sig`.
    #[serde(serialize_with = "digest_text")]
    pub signature: Digest,
    /// The fingerprint of the key that made the signature, such as
    /// `SHA256:...`, as ssh-keygen reported it when the signature verified.
    /// None in a version 1 record, which an older hallpass wrote: the key is
    /// unknown. Like the rest of the record, it is only what the archive
    /// says: the audits report the key from their own verification.
    pub key: Option<String>,
    /// When `pass verify --archive` wrote the record, to the second, as
    /// the archiving host's clock said. None in a version 1 or 2 record,
    /// which an older hallpass wrote. Like the rest of the record, it is only
    /// what the archive says.
    #[serde(serialize_with = "optional_time")]
    pub archived_at: Option<OffsetDateTime>,
}

#[expect(
    clippy::ref_option,
    reason = "serde passes `serialize_with` a reference to the field"
)]
fn optional_time<S: Serializer>(
    time: &Option<OffsetDateTime>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match time.and_then(|t| t.format(&Rfc3339).ok()) {
        Some(text) => serializer.serialize_some(&text),
        None => serializer.serialize_none(),
    }
}

/// The on-disk form of [`SignedApproval`], one JSON line.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordFile {
    version: u32,
    digest: String,
    namespace: String,
    principal: String,
    allowed_signers: String,
    signature: String,
    /// Versions 2 and 3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    /// Version 3 only: RFC 3339, UTC, to the second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    archived_at: Option<String>,
}

/// How the archived bytes of one pass digest got there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Provenance {
    /// The archive holds no bytes for this digest.
    Missing,
    /// The bytes are archived without a signature record: `archive` stored
    /// them, or `pass verify --archive` stopped before it recorded the
    /// signature.
    Unsigned,
    /// The bytes are archived with a signature record and the signature it
    /// names, as `pass verify --archive` keeps them after the signature
    /// verified. Reading the record does not verify the signature again.
    SignatureRecorded(SignedApproval),
}

impl Provenance {
    /// `missing`, `unsigned` or `signature-recorded`.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Unsigned => "unsigned",
            Self::SignatureRecorded(_) => "signature-recorded",
        }
    }

    /// The signature record, for [`Provenance::SignatureRecorded`].
    #[must_use]
    pub const fn approval(&self) -> Option<&SignedApproval> {
        match self {
            Self::SignatureRecorded(approval) => Some(approval),
            Self::Missing | Self::Unsigned => None,
        }
    }
}

fn valid_principal(principal: &str) -> bool {
    !principal.trim().is_empty() && !principal.chars().any(char::is_control)
}

fn damaged_record(path: &Path, why: &str) -> Error {
    Error::ArchiveCorrupt(format!(
        "signature record {} is damaged ({why}); restore it from a copy, or remove it and its .sig and run pass verify --archive again",
        shell_path(path)
    ))
}

/// How the archived bytes of `digest` were retained, after checking the bytes
/// against their digest and any signature record against its signature file.
///
/// # Errors
/// If the directory, the bytes, the record or the signature file is unusable,
/// insecure or damaged.
pub fn archive_provenance(dir: &Path, digest: Digest) -> Result<Provenance, Error> {
    Ok(match read_revision(dir, digest)? {
        None => Provenance::Missing,
        Some(ArchivedRevision { signed: None, .. }) => Provenance::Unsigned,
        Some(ArchivedRevision {
            signed: Some((approval, _)),
            ..
        }) => Provenance::SignatureRecorded(approval),
    })
}

/// One archived revision, as one read of the archive found it.
pub struct ArchivedRevision {
    /// The exact bytes, checked against their digest.
    pub bytes: Vec<u8>,
    /// The signature record and the bytes of the `.sig` file beside it,
    /// checked against the record's `signature` digest. None without a record.
    pub signed: Option<(SignedApproval, Vec<u8>)>,
}

/// Read the archived revision `digest` once.
///
/// It reads its bytes, and its signature record with the signature the
/// record names. None when the archive does not hold the bytes. The audits verify these bytes again, not the files.
///
/// # Errors
/// As [`archive_provenance`].
pub fn read_revision(dir: &Path, digest: Digest) -> Result<Option<ArchivedRevision>, Error> {
    let _directory_file = directory(dir)?;
    if !present(&destination(dir, digest))? {
        return Ok(None);
    }
    let bytes = retrieve_pass(dir, digest)?;
    let path = record_path(dir, digest);
    if !present(&path)? {
        return Ok(Some(ArchivedRevision {
            bytes,
            signed: None,
        }));
    }
    let advice = "check that pass verify wrote this signature record";
    let raw = read_private(&path, MAX_SIGNATURE_BYTES, advice)?;
    let record: RecordFile =
        serde_json::from_slice(&raw).map_err(|e| damaged_record(&path, &e.to_string()))?;
    let digest_field = |text: &str, name: &str| {
        text.parse::<Digest>()
            .map_err(|_| damaged_record(&path, &format!("`{name}` is not a digest")))
    };
    let keyed = |what: &str| match &record.key {
        Some(key) if is_key_fingerprint(key) => Ok(()),
        _ => Err(damaged_record(
            &path,
            &format!("a version {what} record needs `key`, a key fingerprint"),
        )),
    };
    let archived_at = match (record.version, &record.archived_at) {
        (RECORD_VERSION, Some(text)) => {
            keyed("3")?;
            Some(
                OffsetDateTime::parse(text, &Rfc3339)
                    .map_err(|_| damaged_record(&path, "`archived_at` is not an RFC 3339 time"))?,
            )
        }
        (RECORD_VERSION, None) => {
            return Err(damaged_record(
                &path,
                "a version 3 record needs `archived_at`",
            ));
        }
        (RECORD_VERSION_WITHOUT_TIME | RECORD_VERSION_WITHOUT_KEY, Some(_)) => {
            return Err(damaged_record(
                &path,
                &format!("a version {} record has no `archived_at`", record.version),
            ));
        }
        (RECORD_VERSION_WITHOUT_TIME, None) => {
            keyed("2")?;
            None
        }
        (RECORD_VERSION_WITHOUT_KEY, None) if record.key.is_none() => None,
        (RECORD_VERSION_WITHOUT_KEY, None) => {
            return Err(damaged_record(&path, "a version 1 record has no `key`"));
        }
        (version, _) => {
            return Err(damaged_record(&path, &format!("unknown version {version}")));
        }
    };
    if digest_field(&record.digest, "digest")? != digest {
        return Err(damaged_record(&path, "it names another digest"));
    }
    if record.namespace != APPROVAL_NAMESPACE {
        return Err(damaged_record(&path, "unknown namespace"));
    }
    if !valid_principal(&record.principal) {
        return Err(damaged_record(&path, "blank or multi-line principal"));
    }
    let approval = SignedApproval {
        allowed_signers: digest_field(&record.allowed_signers, "allowed_signers")?,
        signature: digest_field(&record.signature, "signature")?,
        principal: record.principal,
        namespace: record.namespace,
        key: record.key,
        archived_at,
    };
    let signature = read_private(&signature_path(dir, digest), MAX_SIGNATURE_BYTES, advice)?;
    if Digest::of(&signature) != approval.signature {
        return Err(damaged_record(
            &path,
            "the .sig file beside it is not the signature it records",
        ));
    }
    Ok(Some(ArchivedRevision {
        bytes,
        signed: Some((approval, signature)),
    }))
}

/// What [`archive_verified_signature`] left in the archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArchivedSignature {
    /// This verification is recorded (now, or by an identical earlier run).
    Recorded(SignedApproval),
    /// An earlier, different signature record for the same bytes was kept
    /// unchanged, and this one was not stored. The bytes keep that record.
    KeptEarlier(SignedApproval),
}

impl ArchivedSignature {
    /// The record now in the archive.
    #[must_use]
    pub const fn approval(&self) -> &SignedApproval {
        match self {
            Self::Recorded(approval) | Self::KeptEarlier(approval) => approval,
        }
    }
}

/// Record that `signature` verified over the archived bytes of `digest` for
/// `principal`, with the trusted signers file whose digest is
/// `allowed_signers`. The bytes must already be archived.
///
/// This function does not verify anything: call it only after the signature
/// verified over exactly those bytes, as `pass verify --archive` does. A
/// record is never replaced, so the first verified signature of a digest stays.
///
/// The record does not name the signing key; `hallpass pass verify` records the signer.
///
/// # Errors
/// If the bytes are not archived, an input is unusable, the archive is
/// insecure or damaged, or an earlier run left a different signature without
/// a record.
pub fn archive_verified_signature(
    dir: &Path,
    digest: Digest,
    signature: &[u8],
    principal: &str,
    allowed_signers: Digest,
) -> Result<ArchivedSignature, Error> {
    archive_signer_record(dir, digest, signature, principal, allowed_signers, None)
}

/// As [`archive_verified_signature`], and record `key`, the fingerprint of
/// the key that ssh-keygen said made the signature, when it named one. A
/// record with a key is version 2; one without is version 1.
///
/// # Errors
/// As [`archive_verified_signature`], and when `key` is not a key
/// fingerprint.
pub fn archive_signer_record(
    dir: &Path,
    digest: Digest,
    signature: &[u8],
    principal: &str,
    allowed_signers: Digest,
    key: Option<&str>,
) -> Result<ArchivedSignature, Error> {
    if key.is_some_and(|key| !is_key_fingerprint(key)) {
        return Err(Error::Usage(
            "the signing key must be a key fingerprint such as SHA256:...".into(),
        ));
    }
    if !valid_principal(principal) {
        return Err(Error::Usage(
            "provide a nonblank single-line signer principal".into(),
        ));
    }
    if signature.len() as u64 > MAX_SIGNATURE_BYTES {
        return Err(Error::TooLarge {
            path: "<signature>".into(),
            limit: MAX_SIGNATURE_BYTES,
        });
    }
    // A record with a key also says when it was written. The time is to the
    // second, as the ledger's times are.
    let archived_at = key.map(|_| {
        let now = OffsetDateTime::now_utc();
        now.replace_nanosecond(0).unwrap_or(now)
    });
    let approval = SignedApproval {
        principal: principal.to_owned(),
        namespace: APPROVAL_NAMESPACE.to_owned(),
        allowed_signers,
        signature: Digest::of(signature),
        key: key.map(str::to_owned),
        archived_at,
    };
    // A record of this same signature is this verification, whenever it was
    // written. One without a key, by an older hallpass, is too: the
    // signature names its key.
    let kept = |existing: SignedApproval| {
        let bare = |a: &SignedApproval| SignedApproval {
            key: None,
            archived_at: None,
            ..a.clone()
        };
        if bare(&existing) == bare(&approval)
            && (existing.key.is_none() || existing.key == approval.key)
        {
            ArchivedSignature::Recorded(existing)
        } else {
            ArchivedSignature::KeptEarlier(existing)
        }
    };
    match archive_provenance(dir, digest)? {
        Provenance::Missing => {
            return Err(Error::Usage(format!(
                "archive the bytes of {digest} before recording their signature"
            )));
        }
        Provenance::SignatureRecorded(existing) => return Ok(kept(existing)),
        Provenance::Unsigned => (),
    }
    let advice = "check that pass verify wrote this signature";
    let sig = signature_path(dir, digest);
    if !publish(dir, &sig, signature, || {
        read_private(&sig, MAX_SIGNATURE_BYTES, advice)
    })? {
        return Err(Error::Usage(format!(
            "{} holds another signature without a record: an earlier verification stopped before it finished. Check that file, remove it, then run pass verify --archive again",
            shell_path(&sig)
        )));
    }
    let mut line = serde_json::to_vec(&RecordFile {
        version: if approval.key.is_some() {
            RECORD_VERSION
        } else {
            RECORD_VERSION_WITHOUT_KEY
        },
        digest: digest.to_string(),
        namespace: approval.namespace.clone(),
        principal: approval.principal.clone(),
        allowed_signers: approval.allowed_signers.to_string(),
        signature: approval.signature.to_string(),
        key: approval.key.clone(),
        archived_at: approval.archived_at.and_then(|t| t.format(&Rfc3339).ok()),
    })
    .map_err(|e| Error::Usage(format!("cannot encode the signature record: {e}")))?;
    line.push(b'\n');
    if line.len() as u64 > MAX_SIGNATURE_BYTES {
        return Err(Error::TooLarge {
            path: "<signature record>".into(),
            limit: MAX_SIGNATURE_BYTES,
        });
    }
    let path = record_path(dir, digest);
    if publish(dir, &path, &line, || {
        read_private(&path, MAX_SIGNATURE_BYTES, advice)
    })? {
        return Ok(ArchivedSignature::Recorded(approval));
    }
    // Another run recorded the same signature with another principal or trust
    // file first. Keep its record.
    match archive_provenance(dir, digest)? {
        Provenance::SignatureRecorded(existing) => Ok(kept(existing)),
        Provenance::Missing | Provenance::Unsigned => Err(damaged_record(&path, "unreadable")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pass::tests::GOOD;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn exact_revisions_and_conflicts() {
        let temp = tempfile::tempdir().expect("directory");
        let archive = temp.path().join("archive");
        fs::create_dir(&archive).expect("archive");
        fs::set_permissions(&archive, fs::Permissions::from_mode(0o700)).expect("mode");
        let pass = temp.path().join("pass");
        fs::write(&pass, GOOD).expect("pass");
        let a = archive_pass(&pass, &archive).expect("archive");
        assert_eq!(archive_pass(&pass, &archive).expect("repeat"), a);
        fs::write(&pass, format!("{GOOD}\n# edited comment\n")).expect("edit");
        let b = archive_pass(&pass, &archive).expect("archive edited");
        assert_ne!(a, b);
        assert_eq!(
            retrieve_pass(&archive, a).expect("original"),
            GOOD.as_bytes()
        );
        fs::write(destination(&archive, b), b"damaged").expect("damage");
        assert!(retrieve_pass(&archive, b).is_err());
        assert!(archive_pass(&pass, &archive).is_err());
    }
    #[test]
    fn concurrent_creators_and_private_path_checks() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().expect("directory");
        let archive = temp.path().join("archive");
        fs::create_dir(&archive).expect("archive");
        fs::set_permissions(&archive, fs::Permissions::from_mode(0o700)).expect("mode");
        let pass = temp.path().join("pass");
        fs::write(&pass, GOOD).expect("pass");
        let (first, second) = std::thread::scope(|scope| {
            let a = scope.spawn(|| archive_pass(&pass, &archive));
            let b = scope.spawn(|| archive_pass(&pass, &archive));
            (a.join().expect("thread"), b.join().expect("thread"))
        });
        let digest = first.expect("first");
        assert_eq!(second.expect("second"), digest);
        assert_eq!(
            retrieve_pass(&archive, digest).expect("retrieve"),
            GOOD.as_bytes()
        );
        let link = temp.path().join("archive-link");
        symlink(&archive, &link).expect("link");
        assert!(archive_pass(&pass, &link).is_err());
        assert!(retrieve_pass(&link, digest).is_err());
        fs::remove_file(destination(&archive, digest)).expect("remove");
        symlink(&pass, destination(&archive, digest)).expect("link");
        assert!(archive_pass(&pass, &archive).is_err());
        assert!(retrieve_pass(&archive, digest).is_err());
        fs::remove_file(destination(&archive, digest)).expect("remove");
        fs::write(destination(&archive, digest), b"conflict").expect("conflict");
        fs::set_permissions(
            destination(&archive, digest),
            fs::Permissions::from_mode(0o600),
        )
        .expect("mode");
        assert!(archive_pass(&pass, &archive).is_err());
        assert_eq!(
            fs::read(destination(&archive, digest)).expect("conflict"),
            b"conflict"
        );
        fs::set_permissions(&archive, fs::Permissions::from_mode(0o755)).expect("mode");
        assert!(archive_pass(&pass, &archive).is_err());
    }

    #[test]
    fn concurrent_input_replacement_yields_one_valid_snapshot_or_error() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let temp = tempfile::tempdir().expect("directory");
        let archive = temp.path().join("archive");
        fs::create_dir(&archive).expect("archive");
        fs::set_permissions(&archive, fs::Permissions::from_mode(0o700)).expect("mode");
        let pass = temp.path().join("pass");
        fs::write(&pass, GOOD).expect("pass");
        let alternate = format!("{GOOD}\n# alternate\n");
        let stop = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let staged = temp.path().join("staged");
                while !stop.load(Ordering::Relaxed) {
                    fs::write(&staged, &alternate).expect("stage");
                    fs::rename(&staged, &pass).expect("replace");
                    fs::write(&staged, GOOD).expect("stage");
                    fs::rename(&staged, &pass).expect("replace");
                }
            });
            for _ in 0..50 {
                if let Ok(digest) = archive_pass(&pass, &archive) {
                    let bytes = retrieve_pass(&archive, digest).expect("retrieve");
                    assert!(bytes == GOOD.as_bytes() || bytes == alternate.as_bytes());
                    assert_eq!(Digest::of(&bytes), digest);
                }
            }
            stop.store(true, Ordering::Relaxed);
        });
    }
}
