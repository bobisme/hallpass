//! `--pass` is optional: with none given, the one `*.pass.toml` in the
//! current directory is the pass. No parent search, no environment variable.

use std::{
    ffi::OsString,
    ops::Deref,
    os::unix::ffi::OsStrExt as _,
    path::{Path, PathBuf},
};

use crate::{Error, display_quoted};

/// The file name `init` writes when it is given no FILE.
pub const DEFAULT_PASS_NAME: &str = "engagement.pass.toml";

/// The default of an omitted `--pass`. A NUL cannot come from a command line,
/// so a typed value, even an empty one, is never taken for it.
pub const OMITTED: &str = "\0";

/// How many found names a "several" message lists before it says "and N more".
const LISTED: usize = 10;

/// The value of a `--pass` option: the path, and whether it was found in the
/// current directory instead of being given.
#[derive(Clone, Debug, Default)]
pub struct PassPath {
    path: PathBuf,
    given: bool,
    found: bool,
}

impl PassPath {
    /// The clap parser: a value that was typed is given, even when empty.
    pub fn parse(text: &str) -> Result<Self, String> {
        Ok(Self {
            path: PathBuf::from(text),
            given: text != OMITTED,
            found: false,
        })
    }

    /// Whether the path was found in the current directory.
    pub const fn was_found(&self) -> bool {
        self.found
    }

    /// Fill in an omitted path from the current directory.
    pub fn resolve(&mut self) -> Result<(), Error> {
        if self.given {
            return Ok(());
        }
        let dir = std::env::current_dir().map_err(|e| {
            Error::Usage(format!(
                "--pass was not given and the current directory cannot be read ({e}). Give --pass FILE"
            ))
        })?;
        self.path = discover_in(&dir)?;
        self.found = true;
        Ok(())
    }
}

impl Deref for PassPath {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.path
    }
}

/// The `*.pass.toml` entries of `dir`: regular files and links, sorted by
/// name. A directory or another kind of entry with such a name is not a pass.
fn candidates(dir: &Path) -> Result<Vec<OsString>, Error> {
    let unreadable = |e: std::io::Error| {
        Error::Usage(format!(
            "--pass was not given and the current directory cannot be listed ({e}). Give --pass FILE"
        ))
    };
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(unreadable)? {
        let entry = entry.map_err(unreadable)?;
        let name = entry.file_name();
        let bytes = name.as_bytes();
        if !bytes.ends_with(b".pass.toml") || bytes.len() == b".pass.toml".len() || bytes[0] == b'.'
        {
            continue;
        }
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        // A link is kept: the same open rules as an explicit --pass decide.
        let is_file = kind.is_file()
            || (kind.is_symlink() && !std::fs::metadata(entry.path()).is_ok_and(|m| m.is_dir()));
        if is_file {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// The name of the one `*.pass.toml` in `dir`, as a path relative to `dir`
/// (the same as a relative `--pass` typed there), or a usage error that lists
/// what was found.
pub fn discover_in(dir: &Path) -> Result<PathBuf, Error> {
    let mut names = candidates(dir)?;
    match names.len() {
        0 => Err(Error::Usage(
            "--pass was not given, and there is no *.pass.toml file in this directory. Give --pass FILE, or run in the directory that holds the pass"
                .to_owned(),
        )),
        1 => Ok(PathBuf::from(names.remove(0))),
        total => {
            let shown: Vec<String> = names
                .iter()
                .take(LISTED)
                .map(|n| display_quoted(&n.to_string_lossy()))
                .collect();
            let more = if total > LISTED {
                format!(" and {} more", total - LISTED)
            } else {
                String::new()
            };
            Err(Error::Usage(format!(
                "--pass was not given, and this directory has {total} *.pass.toml files: {}{more}. Hallpass does not guess: give --pass FILE to name one",
                shown.join(", ")
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_at_most_ten_names() {
        let dir = tempfile::tempdir().expect("dir");
        for i in 0..13 {
            std::fs::write(dir.path().join(format!("p{i:02}.pass.toml")), "x").expect("file");
        }
        let Err(Error::Usage(message)) = discover_in(dir.path()) else {
            panic!("expected a usage error");
        };
        assert!(message.contains("13 *.pass.toml files"), "{message}");
        assert!(message.contains("\"p09.pass.toml\", and") || message.contains("and 3 more"));
        assert!(!message.contains("p10.pass.toml"), "{message}");
    }
}
