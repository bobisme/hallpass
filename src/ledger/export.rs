use super::*;

/// A retained commitment to one exact ledger line.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    /// Checkpoint format version.
    pub version: u32,
    /// Pass identity recorded in the ledger header.
    pub pass_id: String,
    /// Sequence of the committed line; zero denotes the header.
    pub seq: u64,
    /// SHA-256 of the original line without its newline.
    pub hash: String,
    /// The totals (spends and carried amounts) per counter through that
    /// line, as the ledger counted them when the checkpoint was exported.
    /// The hash does not cover them: they are what the exporter wrote. A
    /// checkpoint from a hallpass before they were exported has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totals: Option<BTreeMap<String, u64>>,
    /// The latest time on any line through `seq` (RFC 3339, UTC). A
    /// ledger line with a later time is not one of the checkpointed lines,
    /// whatever any clock did. A checkpoint from a hallpass before it was
    /// exported has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest: Option<String>,
    /// The hashes of some earlier lines, by the sequence each line ends at:
    /// the 16 lines just before `seq`, and the lines a power of two after
    /// the header or before `seq`. They show how far a shorter ledger is
    /// the checkpointed history. A checkpoint from a hallpass before they
    /// were exported has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchors: Option<BTreeMap<u64, String>>,
}

/// Result of verifying a complete ledger against a checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckpointStatus {
    /// The ledger ends at the committed line.
    Exact,
    /// The ledger extends the committed line.
    Extended(u64),
    /// The valid ledger differs from the commitment. Exit 2.
    Mismatch,
    /// The valid ledger is of the same pass but ends before the committed
    /// line, as an older copy does. Still a mismatch to a caller.
    Shorter,
    /// The valid ledger belongs to another pass. Still a mismatch to a caller.
    Foreign,
    /// The ledger holds the committed line, but the totals, line hashes or
    /// latest time the checkpoint records there differ from the ledger's
    /// lines. Still a mismatch to a caller (`<part>-mismatch`).
    Contradicted(Contradiction),
}

impl CheckpointStatus {
    /// The relation word shared with `ledger backups`.
    #[must_use]
    pub const fn relation(&self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Extended(_) => "extended",
            Self::Shorter => "shorter",
            Self::Foreign => "foreign",
            Self::Mismatch | Self::Contradicted(_) => "mismatch",
        }
    }
}

/// How the local witness relates to an exported checkpoint, observed under
/// the same lock as the export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WitnessRelation {
    /// The witness records exactly the exported tail.
    Matches,
    /// The witness records a verified older prefix of the exported ledger.
    Lags {
        /// Sequence the witness recorded.
        witnessed: u64,
        /// Sequence of the exported checkpoint.
        exported: u64,
    },
    /// There is no witness for this pass.
    Absent,
}

/// Outcome of a checkpoint export.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckpointExport {
    /// No ledger exists and no witness records a spend: nothing to commit to.
    Empty,
    /// A checkpoint of the verified ledger, with the observed witness relation.
    Exported(Checkpoint, WitnessRelation),
}

/// Export a checkpoint and say whether local witness corroboration exists.
///
/// # Errors
/// If the ledger or local witness is unusable or contradicts the ledger.
#[cfg(test)]
pub fn export_checkpoint(
    loaded: &LoadedPass,
    state: &StateDir,
) -> Result<(Checkpoint, bool), Error> {
    match export_checkpoint_observed(loaded, state)? {
        CheckpointExport::Exported(checkpoint, relation) => {
            Ok((checkpoint, relation != WitnessRelation::Absent))
        }
        CheckpointExport::Empty => Err(Error::io(
            &ledger_path(&loaded.path),
            &std::io::Error::from(std::io::ErrorKind::NotFound),
        )),
    }
}

/// Export a checkpoint and report how the witness relates to it. A pass with
/// no ledger and no witnessed spend exports [`CheckpointExport::Empty`].
///
/// # Errors
/// If the ledger or local witness is unusable or contradicts the ledger.
pub fn export_checkpoint_observed(
    loaded: &LoadedPass,
    state: &StateDir,
) -> Result<CheckpointExport, Error> {
    let path = ledger_path(&loaded.path);
    if matches!(std::fs::symlink_metadata(&path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        let witness = state.read(&loaded.pass.id)?;
        // A ledger another first spend started meanwhile is read below.
        if !appeared_meanwhile(&path, witness.as_ref())? {
            // A witness of recorded spends with no ledger is an error here.
            compare(
                &loaded.path,
                &path,
                None,
                witness.as_ref(),
                state,
                &loaded.pass.id,
            )?;
            return Ok(CheckpointExport::Empty);
        }
    }
    let file = open_no_follow(&path, OpenOptions::new().read(true))?;
    check_private(&path, &file)?;
    lock_shared(&file, &path)?;
    let witness = state.read(&loaded.pass.id)?;
    let parsed = parse_ledger(
        &path,
        BufReader::new(&file),
        &loaded.pass.id,
        false,
        witness.as_ref().map(|w| w.seq),
    )?;
    compare(
        &loaded.path,
        &path,
        Some(&parsed),
        witness.as_ref(),
        state,
        &loaded.pass.id,
    )?;
    let relation = match witness.as_ref() {
        None => WitnessRelation::Absent,
        Some(w) if w.seq == parsed.seq => WitnessRelation::Matches,
        Some(w) => WitnessRelation::Lags {
            witnessed: w.seq,
            exported: parsed.seq,
        },
    };
    // The line hashes a later, shorter ledger is placed by: a second scan
    // under the same lock, once the last sequence is known.
    let wanted = checkpoint::anchor_seqs(parsed.seq);
    let mut found = BTreeMap::new();
    if !wanted.is_empty() {
        std::io::Seek::rewind(&mut &file).map_err(|e| Error::io(&path, &e))?;
        scan_ledger(
            &path,
            BufReader::new(&file),
            false,
            None,
            Some((&wanted, &mut found)),
            &mut |_| Ok(()),
        )?;
    }
    Ok(CheckpointExport::Exported(
        Checkpoint {
            version: 1,
            pass_id: loaded.pass.id.clone(),
            seq: parsed.seq,
            hash: parsed.tail.to_string(),
            totals: Some(parsed.tally.spent),
            latest: parsed.latest.map(|(time, _)| rfc3339(time)),
            anchors: Some(
                found
                    .into_iter()
                    .map(|(seq, hash)| (seq, hash.to_string()))
                    .collect(),
            ),
        },
        relation,
    ))
}

/// Verify every line of a ledger against an independently retained checkpoint.
/// This never reads or writes local witness state.
///
/// # Errors
/// If the checkpoint is malformed or the ledger is unavailable or corrupt.
pub fn verify_checkpoint(path: &Path, checkpoint: &Checkpoint) -> Result<CheckpointStatus, Error> {
    let hash = checkpoint::check(checkpoint)?;
    let wanted = checkpoint::wanted_seqs(checkpoint);
    let (parsed, found) = inspect_candidate_checkpoints(path, Some(checkpoint.seq), &wanted)?;
    if parsed.pass_id != checkpoint.pass_id {
        return Ok(CheckpointStatus::Foreign);
    }
    if parsed.seq < checkpoint.seq {
        return Ok(CheckpointStatus::Shorter);
    }
    if parsed.prefix != Some((checkpoint.seq, hash)) {
        return Ok(CheckpointStatus::Mismatch);
    }
    // The hash does not cover the totals, the latest time or the line hashes
    // the checkpoint records, so the ledger's lines must agree with them.
    if let Some(contradiction) = checkpoint::contradiction(checkpoint, Some(&parsed), &found) {
        return Ok(CheckpointStatus::Contradicted(contradiction));
    }
    if parsed.seq == checkpoint.seq {
        Ok(CheckpointStatus::Exact)
    } else {
        Ok(CheckpointStatus::Extended(parsed.seq - checkpoint.seq))
    }
}

/// Identity comparisons use the result only after verifying the complete suffix.
pub(super) fn inspect_candidate(path: &Path, requested: Option<u64>) -> Result<Parsed, Error> {
    let file = open_no_follow(path, OpenOptions::new().read(true))?;
    check_private(path, &file)?;
    lock_shared(&file, path)?;
    scan_ledger(
        path,
        BufReader::new(&file),
        false,
        requested,
        None,
        &mut |_| Ok(()),
    )
}

pub(super) fn inspect_candidate_checkpoints(
    path: &Path,
    requested: Option<u64>,
    wanted: &std::collections::BTreeSet<u64>,
) -> Result<(Parsed, BTreeMap<u64, Digest>), Error> {
    let file = open_no_follow(path, OpenOptions::new().read(true))?;
    check_private(path, &file)?;
    lock_shared(&file, path)?;
    let mut found = BTreeMap::new();
    let parsed = scan_ledger(
        path,
        BufReader::new(&file),
        false,
        requested,
        Some((wanted, &mut found)),
        &mut |_| Ok(()),
    )?;
    Ok((parsed, found))
}
