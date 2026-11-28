//! Why a directory cannot be written, from the real error.
//!
//! The mode bits do not tell the whole story: a read-only mount, a full
//! disk, a file system with no free inodes or a user over quota all refuse
//! a write that the mode allows. [`probe_directory`] finds out by creating
//! (and removing) a temporary file, and [`WriteCause`] sorts the error so
//! that a next step can name the real fix.

use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::io::Errno;

static PROBE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Why a write was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WriteCause {
    /// The mode or owner refuses it (`EACCES`, `EPERM`): `chmod` fixes it.
    Permission,
    /// The file system is mounted read-only (`EROFS`): `chmod` cannot fix it.
    ReadOnly,
    /// The file system has no free space (`ENOSPC`).
    NoSpace,
    /// `ENOSPC` on a file system that has bytes but no free inodes, so no
    /// file can be created.
    NoInodes,
    /// This user is over its disk quota (`EDQUOT`).
    Quota,
    /// Any other error: show the OS error.
    Other,
}

impl WriteCause {
    /// The cause of `error`, from a write in the directory `dir` (or a file
    /// in it). An `ENOSPC` on a file system with no free inodes is
    /// [`WriteCause::NoInodes`].
    #[must_use]
    pub fn of(error: &io::Error, dir: &Path) -> Self {
        let by_code = error.raw_os_error().map(|code| Self::of_code(code, dir));
        by_code.unwrap_or_else(|| match error.kind() {
            io::ErrorKind::PermissionDenied => Self::Permission,
            io::ErrorKind::ReadOnlyFilesystem => Self::ReadOnly,
            io::ErrorKind::StorageFull => Self::of_code(Errno::NOSPC.raw_os_error(), dir),
            io::ErrorKind::QuotaExceeded => Self::Quota,
            _ => Self::Other,
        })
    }

    /// The cause named in a message that holds an OS error as Rust shows
    /// it (`... (os error 30)`), or by its text; None when it names none.
    #[must_use]
    pub fn of_text(text: &str, dir: &Path) -> Option<Self> {
        let code = text
            .rsplit("(os error ")
            .next()
            .filter(|_| text.contains("(os error "))
            .and_then(|tail| tail.split(')').next())
            .and_then(|n| n.parse::<i32>().ok());
        if let Some(code) = code {
            return Some(Self::of_code(code, dir));
        }
        if text.contains("No space left") {
            Some(Self::of_code(Errno::NOSPC.raw_os_error(), dir))
        } else if text.contains("Read-only file system") {
            Some(Self::ReadOnly)
        } else if text.contains("Disk quota exceeded") {
            Some(Self::Quota)
        } else {
            None
        }
    }

    fn of_code(code: i32, dir: &Path) -> Self {
        let errno = Errno::from_raw_os_error(code);
        if errno == Errno::ACCESS || errno == Errno::PERM {
            Self::Permission
        } else if errno == Errno::ROFS {
            Self::ReadOnly
        } else if errno == Errno::NOSPC {
            if no_free_inodes(dir) {
                Self::NoInodes
            } else {
                Self::NoSpace
            }
        } else if errno == Errno::DQUOT {
            Self::Quota
        } else {
            Self::Other
        }
    }

    /// Whether the cause is a lack of room (space, inodes or quota).
    #[must_use]
    pub const fn is_space(self) -> bool {
        matches!(self, Self::NoSpace | Self::NoInodes | Self::Quota)
    }

    /// What is wrong with the file system that holds `place`, as a clause
    /// that starts in lower case and has no full stop; None for a refused
    /// permission and for other errors, whose message says it.
    #[must_use]
    pub fn problem(self, place: &Path) -> Option<String> {
        let place = crate::display_quoted(&place.display().to_string());
        match self {
            Self::ReadOnly => Some(format!(
                "the file system that holds {place} is mounted read-only"
            )),
            Self::NoSpace => Some(format!("the file system that holds {place} is full")),
            Self::NoInodes => Some(format!(
                "the file system that holds {place} has free bytes but no free inodes, so no new file can be made there"
            )),
            Self::Quota => Some(format!(
                "this user is over its disk quota on the file system that holds {place}"
            )),
            Self::Permission | Self::Other => None,
        }
    }

    /// The fix for the cause, as a clause in lower case with no full stop.
    /// `elsewhere` is how to move the files to another file system instead,
    /// for a read-only one. None for a refused permission and other errors.
    #[must_use]
    pub fn fix(self, elsewhere: &str) -> Option<String> {
        match self {
            Self::ReadOnly => Some(format!(
                "remount it read-write (`chmod` cannot help), or {elsewhere}"
            )),
            Self::NoSpace => Some("free space on it".to_owned()),
            Self::NoInodes => {
                Some("remove files you no longer need from it (each file uses an inode)".to_owned())
            }
            Self::Quota => {
                Some("remove files you no longer need, or ask for a larger quota".to_owned())
            }
            Self::Permission | Self::Other => None,
        }
    }
}

/// How to move the state directory to a writable file system.
pub const MOVE_STATE: &str =
    "set XDG_STATE_HOME to an absolute directory on a writable file system";

/// How to move a pass and its ledger to a writable file system.
pub const MOVE_LEDGER: &str =
    "move the pass (with its ledger, if there is one) to a directory on a writable file system";

/// The next step for a write refused by a full, read-only or over-quota
/// file system that holds `place`, ending with `then`; None for a refused
/// permission and other errors.
#[must_use]
pub fn write_step(cause: WriteCause, place: &Path, elsewhere: &str, then: &str) -> Option<String> {
    let problem = cause.problem(place)?;
    let fix = cause.fix(elsewhere)?;
    Some(format!("{problem}: {fix}, then {then}"))
}

/// Whether the file system that holds `path` (or its nearest existing
/// parent) reports no free inodes. A file system that reports no inode
/// count at all (zero in total, as some do) is not short of them.
#[must_use]
pub fn no_free_inodes(path: &Path) -> bool {
    statvfs_near(path).is_some_and(|s| s.f_files > 0 && s.f_favail == 0)
}

fn statvfs_near(path: &Path) -> Option<rustix::fs::StatVfs> {
    let mut existing = path;
    while fs::symlink_metadata(existing).is_err() {
        match existing.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => existing = parent,
            _ => {
                existing = Path::new(".");
                break;
            }
        }
    }
    rustix::fs::statvfs(existing).ok()
}

/// Find out whether a file can be created in the directory `dir`: create a
/// new, uniquely named temporary file there (never one that exists) and
/// remove it at once. Nothing else in the directory is touched.
///
/// # Errors
///
/// The error of the create (or of the removal), as the OS gave it; sort it
/// with [`WriteCause::of`].
pub fn probe_directory(dir: &Path) -> io::Result<()> {
    let probe = dir.join(format!(
        ".hallpass-probe.{}.{}.tmp",
        std::process::id(),
        PROBE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(&probe)?;
    fs::remove_file(&probe)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn causes_come_from_the_os_error() {
        let here = Path::new(".");
        let of = |e: Errno| WriteCause::of(&io::Error::from_raw_os_error(e.raw_os_error()), here);
        assert_eq!(of(Errno::ACCESS), WriteCause::Permission);
        assert_eq!(of(Errno::PERM), WriteCause::Permission);
        assert_eq!(of(Errno::ROFS), WriteCause::ReadOnly);
        assert_eq!(of(Errno::DQUOT), WriteCause::Quota);
        assert_eq!(of(Errno::IO), WriteCause::Other);
        assert!(of(Errno::NOSPC).is_space());
        assert_eq!(
            WriteCause::of(&io::Error::from(io::ErrorKind::ReadOnlyFilesystem), here),
            WriteCause::ReadOnly
        );
    }

    #[test]
    fn causes_come_from_a_message() {
        let here = Path::new(".");
        assert_eq!(
            WriteCause::of_text("x: Read-only file system (os error 30); check", here),
            Some(WriteCause::ReadOnly)
        );
        assert_eq!(
            WriteCause::of_text("Disk quota exceeded (os error 122)", here),
            Some(WriteCause::Quota)
        );
        assert_eq!(WriteCause::of_text("permission denied; check", here), None);
        assert_eq!(WriteCause::of_text("(os error x)", here), None);
    }

    #[test]
    fn a_probe_leaves_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        probe_directory(dir.path()).expect("probe");
        assert_eq!(fs::read_dir(dir.path()).expect("list").count(), 0);
    }
}
