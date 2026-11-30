use super::*;

/// `archive` stores bytes only. It never writes a signature record, so it
/// cannot upgrade a digest's provenance, and a record already there stays.
pub(super) fn archive(file: &Path, directory: &Path) -> Output {
    note_revision_of(file);
    let archived = crate::archive_pass(file, directory).and_then(|digest| {
        crate::archive_provenance(directory, digest).map(|provenance| (digest, provenance))
    });
    match archived {
        Ok((digest, provenance)) => {
            let how = provenance.approval().map_or_else(
                || " without a signature record (pass verify --archive records one)".to_owned(),
                |approval| {
                    format!(
                        "; its signature record for principal {} is kept",
                        quoted(&approval.principal)
                    )
                },
            );
            Output {
                code: 0,
                text: format!("Archived: {digest}{how}\n"),
                json: json!({"command": "pass archive", "result": "ok", "digest": digest.to_string(), "provenance": provenance.as_str(), "approval": provenance.approval()}),
            }
        }
        Err(e) => error_output("pass archive", Some(file), &e),
    }
}

/// `archive list`: each revision the archive holds, with its pass id (null
/// when the bytes no longer parse as a pass) and provenance. It reads only.
pub(super) fn archive_list(directory: &Path, pass_id: Option<&str>) -> Output {
    const NAME: &str = "archive list";
    let digests = match crate::archived_digests(directory) {
        Ok(digests) => digests,
        Err(e) => return error_output(NAME, None, &e),
    };
    let mut rows = Vec::new();
    let mut text = String::new();
    for digest in digests {
        let revision = match crate::read_revision(directory, digest) {
            Ok(Some(revision)) => revision,
            Ok(None) => continue,
            Err(e) => return error_output(NAME, None, &e),
        };
        let id = std::str::from_utf8(&revision.bytes)
            .ok()
            .and_then(|text| Pass::parse(text).ok())
            .map(|pass| pass.id);
        if pass_id.is_some_and(|wanted| id.as_deref() != Some(wanted)) {
            continue;
        }
        let principal = revision.signed.as_ref().map(|(a, _)| a.principal.clone());
        let provenance = if principal.is_some() {
            "signature-recorded"
        } else {
            "unsigned"
        };
        let _ = writeln!(
            text,
            "{digest}  {}  {provenance}{}",
            id.as_deref()
                .map_or_else(|| "(not a valid pass)".to_owned(), quoted),
            principal
                .as_deref()
                .map_or_else(String::new, |p| format!(" by {}", quoted(p)))
        );
        rows.push(json!({"digest": digest.to_string(), "pass_id": id, "provenance": provenance, "principal": principal}));
    }
    if rows.is_empty() {
        text.push_str(if pass_id.is_some() {
            "The archive holds no revision of that pass id.\n"
        } else {
            "The archive holds no revision.\n"
        });
    }
    Output {
        code: OK,
        json: json!({"command": NAME, "result": "ok", "archive": directory.display().to_string(), "pass_id": pass_id, "revisions": rows}),
        text,
    }
}

pub(super) fn retrieve(directory: &Path, digest: &str, output: Option<&Path>) -> Output {
    let result = digest
        .parse::<crate::Digest>()
        .map_err(Error::Usage)
        .and_then(|digest| crate::retrieve_pass(directory, digest));
    match result {
        Ok(bytes) => {
            if let Some(path) = output {
                if let Err(e) = crate::write_new_private(path, &bytes) {
                    return error_output("archive get", Some(path), &e);
                }
                return Output {
                    code: 0,
                    json: json!({"command": "archive get", "result": "ok", "digest": digest, "output": path.display().to_string(), "mode": "0600", "length": bytes.len()}),
                    text: format!(
                        "Retrieved {digest} to {} (mode 0600, {} bytes)\n",
                        safe(&path.display().to_string()),
                        bytes.len()
                    ),
                };
            }
            let Ok(text) = String::from_utf8(bytes) else {
                return error_output(
                    "archive get",
                    None,
                    &Error::Usage("archived pass is not UTF-8".into()),
                );
            };
            Output {
                code: 0,
                json: json!({"command": "archive get", "result": "ok", "digest": digest, "bytes": text}),
                text,
            }
        }
        Err(e) => error_output("archive get", None, &e),
    }
}

pub(super) fn checkpoint(file: &Path, output: Option<&Path>) -> Output {
    note_revision_of(file);
    let result = crate::load(file)
        .and_then(|loaded| crate::export_checkpoint_observed(&loaded, &StateDir::from_env()));
    match result {
        Ok(crate::CheckpointExport::Exported(checkpoint, relation)) => {
            let mut value = json!({"version": checkpoint.version, "pass_id": checkpoint.pass_id, "seq": checkpoint.seq, "hash": checkpoint.hash, "totals": checkpoint.totals});
            if let Some(map) = value.as_object_mut() {
                if let Some(latest) = &checkpoint.latest {
                    map.insert("latest".to_owned(), json!(latest));
                }
                map.insert("anchors".to_owned(), json!(checkpoint.anchors));
            }
            let (corroboration, warning) = match relation {
                crate::WitnessRelation::Matches => (
                    json!({"relation": "matches", "witnessed_seq": checkpoint.seq, "exported_seq": checkpoint.seq}),
                    None,
                ),
                crate::WitnessRelation::Lags {
                    witnessed,
                    exported,
                } => (
                    json!({"relation": "lags", "witnessed_seq": witnessed, "exported_seq": exported}),
                    Some(format!(
                        "The witness corroborates only through sequence {witnessed}; the exported checkpoint is at sequence {exported}."
                    )),
                ),
                crate::WitnessRelation::Absent => (
                    json!({"relation": "absent", "witnessed_seq": null, "exported_seq": checkpoint.seq}),
                    Some("There is no local witness corroboration.".to_owned()),
                ),
            };
            let mut text = format!("{value}\n");
            let mut written = None;
            if let Some(path) = output {
                if let Err(e) = crate::write_new_private(path, text.as_bytes()) {
                    return error_output("ledger checkpoint", Some(path), &e);
                }
                written = Some(path.display().to_string());
                text = format!(
                    "Checkpoint at sequence {} written to {} (mode 0600, {} bytes)\n",
                    checkpoint.seq,
                    safe(&path.display().to_string()),
                    text.len()
                );
            }
            let mut json = json!({"command": "ledger checkpoint", "result": "ok", "checkpoint": value, "local_corroboration": relation != crate::WitnessRelation::Absent, "witness": corroboration, "warnings": warning.into_iter().collect::<Vec<_>>()});
            if let (Some(path), Some(map)) = (written, json.as_object_mut()) {
                map.insert("output".to_owned(), json!(path));
                map.insert("mode".to_owned(), json!("0600"));
            }
            Output {
                code: 0,
                text,
                json,
            }
        }
        // Nothing is recorded, so there is no line to commit to. Exit 2 and an
        // empty stdout keep a redirected checkpoint file from looking valid.
        Ok(crate::CheckpointExport::Empty) => Output {
            code: REFUSED,
            text: String::new(),
            json: json!({"command": "ledger checkpoint", "result": "empty", "checkpoint": null, "local_corroboration": false, "witness": {"relation": "absent", "witnessed_seq": null, "exported_seq": null}, "warnings": ["Nothing has been recorded yet: no ledger exists, so there is no checkpoint to export."]}),
        },
        Err(e) => error_output("ledger checkpoint", Some(file), &e),
    }
}

pub(super) fn verify_checkpoint(ledger: &Path, checkpoint: &Path) -> Output {
    let result = crate::read_checkpoint(checkpoint)
        .and_then(|checkpoint| crate::verify_checkpoint(ledger, &checkpoint));
    match result {
        Ok(status) => {
            let (name, added, code) = match &status {
                crate::CheckpointStatus::Exact => ("exact".to_owned(), 0, 0),
                crate::CheckpointStatus::Extended(n) => ("extended".to_owned(), *n, 0),
                crate::CheckpointStatus::Contradicted(c) => {
                    (format!("{}-mismatch", c.part.name()), 0, 2)
                }
                _ => ("mismatch".to_owned(), 0, 2),
            };
            let relation = status.relation();
            let mut value = json!({"command": "ledger verify", "result": name, "relation": relation, "added": added, "trust_input": "supplied-checkpoint"});
            // A mismatch that is not a contradiction says why, in words; the
            // count of later entries means nothing for it.
            let why = match &status {
                crate::CheckpointStatus::Shorter => Some(
                    "The ledger is shorter than the checkpoint: it ends before the checkpoint's last entry, as an older copy does",
                ),
                crate::CheckpointStatus::Foreign => Some("The ledger belongs to another pass"),
                crate::CheckpointStatus::Mismatch => {
                    Some("The ledger does not match the checkpoint")
                }
                _ => None,
            };
            let count_line = || {
                let detail = if relation == name {
                    String::new()
                } else {
                    format!(", relation {relation}")
                };
                let noun = if added == 1 { "entry" } else { "entries" };
                format!(
                    "Checkpoint verification: {name}{detail} ({added} later {noun}). Trust input: supplied checkpoint.\n"
                )
            };
            let mut text = why.map_or_else(count_line, |why| {
                format!(
                    "Checkpoint verification: mismatch. {why}. Trust input: supplied checkpoint.\n"
                )
            });
            if let crate::CheckpointStatus::Contradicted(c) = &status {
                let _ = writeln!(
                    text,
                    "The ledger contradicts the checkpoint: {}. Give the checkpoint exported from this ledger.",
                    c.detail
                );
                value["contradiction"] = json!({"part": c.part.name(), "detail": c.detail});
            }
            Output {
                code,
                text,
                json: value,
            }
        }
        Err(e) => error_output("ledger verify", Some(ledger), &e),
    }
}
