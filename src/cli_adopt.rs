use super::*;

/// The `Next:` line of an adoption preview: the same adoption, with its
/// token, as one command. `flags` are the options that shape the preview
/// (the token depends on them); without a reason, `<TEXT>` stands for the
/// reason that the operator writes, as in the usage line.
pub(super) fn adopt_next(flags: &str, reason: Option<&str>, token: &str) -> String {
    let reason = reason.map_or_else(|| "<TEXT>".to_owned(), cli_short::shell_word);
    format!("hallpass ledger adopt {flags} --reason {reason} --token {token}")
}

pub(super) fn preview_adopt(
    file: &Path,
    carry_noted: bool,
    rehearsal: crate::RehearsalTotals,
    checkpoint: Option<&Path>,
    (flags, reason): (&str, Option<&str>),
) -> Output {
    let state = StateDir::from_env();
    let preview = match checkpoint {
        Some(cp) => crate::preview_adopt_checkpoint(file, &state, carry_noted, rehearsal, cp),
        None => crate::preview_adopt_rehearsal(file, &state, carry_noted, rehearsal),
    };
    match preview {
        Ok(p) => Output {
            code: 0,
            text: readable::prose(
                &format!(
                    "ADOPTION PREVIEW: {} for {} at sequence {}. Present: {}. Carry: {}{}{}{}. Projected: {}. Token: {}",
                    p.case.as_str(),
                    p.pass_id,
                    p.seq,
                    crate::totals_text(&p.present),
                    crate::totals_text(&p.carried),
                    rehearsal_units_text(p.rehearsal.as_ref(), p.previous.as_ref()),
                    p.checkpoint
                        .as_ref()
                        .map_or_else(String::new, |cp| checkpoint_carry_text(
                            cp,
                            p.checkpoint_gap.as_ref()
                        )),
                    if p.from_note.is_empty() {
                        String::new()
                    } else {
                        format!(
                            " (the higher of the witness's and the noted verified totals; from the note: {})",
                            crate::totals_text(&p.from_note)
                        )
                    },
                    crate::totals_text(&p.totals),
                    p.token
                ),
                "",
                "  ",
            ) + &format!("Next: {}\n", adopt_next(flags, reason, &p.token)),
            json: json!({"command":"ledger adopt", "result":"preview", "case":p.case.as_str(), "pass_id":p.pass_id, "seq":p.seq, "present":p.present, "carried":p.carried, "totals":p.totals, "from_note":p.from_note, "previous":p.previous.as_ref().map(witnessed_json), "rehearsal":rehearsal_json(p.rehearsal.as_ref(), p.previous.as_ref()), "checkpoint":p.checkpoint, "token":p.token, "next": adopt_next(flags, reason, &p.token), "warnings": inconclusive_references(p.makes_references_inconclusive(), "after this adoption,").into_iter().chain(carried_from_witness(&p)).chain(arrival_warning(&p)).chain(p.checkpoint.as_ref().map(|cp| checkpoint_warning(cp, p.checkpoint_gap.as_ref()))).chain(p.checkpoint_gap.as_ref().filter(|g| !g.exact()).map(placement_warning)).chain(crate::shared_directory_warning(file)).collect::<Vec<_>>()}),
        },
        Err(e) => error_output("ledger adopt", Some(file), &e),
    }
}

/// What an adoption carries from a retained checkpoint, after the
/// carried totals; with what the checkpoint shows about the ledger, the
/// ledger entries that count as new on top.
pub(super) fn checkpoint_carry_text(
    cp: &crate::Checkpoint,
    gap: Option<&crate::CheckpointGap>,
) -> String {
    format!(
        " (so that each count reaches at least what the checkpoint at sequence {} records: {}{})",
        cp.seq,
        cp.totals
            .as_ref()
            .map_or_else(|| "nothing".to_owned(), crate::totals_text),
        gap.filter(|g| !g.exact())
            .map_or_else(String::new, |g| format!(
                ", plus what the ledger counts after sequence {}, all of it as new",
                g.shared
            ))
    )
}

/// The warning for a preview whose checkpoint does not prove every ledger
/// line its own: which lines count as new, and why.
pub(super) fn placement_warning(gap: &crate::CheckpointGap) -> String {
    let text = gap.placement();
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_lowercase().chain(chars).collect()
    })
}

/// What an adoption from a retained checkpoint relies on: what the
/// checkpoint proves, and what it cannot.
pub(super) fn checkpoint_warning(
    cp: &crate::Checkpoint,
    gap: Option<&crate::CheckpointGap>,
) -> String {
    format!(
        "the checkpoint shows only that this ledger once reached sequence {}{}: it cannot show what the missing entries were, and its hash does not cover its totals. The carried totals are what the checkpoint file says, so they are only as trustworthy as the place you kept it. Carrying them can only raise a count, never lower one. Compare them with your run records before you adopt, and put back a copy of the ledger that holds sequence {} instead if you have one: it keeps the receipts.",
        cp.seq,
        if gap.is_some_and(crate::CheckpointGap::reaches) {
            " with another line there than it holds now"
        } else {
            ""
        },
        cp.seq
    )
}

/// The stop condition for a missing ledger: a move to another account.
use crate::MOVED_ON_PURPOSE;

/// The warning for an adoption that carries totals the ledger cannot
/// confirm: they come from the witness alone.
pub(super) fn carried_from_witness(p: &crate::AdoptPreview) -> Option<String> {
    let why = match p.case {
        crate::AdoptCase::LedgerMissing => "the ledger is missing",
        crate::AdoptCase::LedgerChanged => "the ledger does not hold the line the witness recorded",
        _ => return None,
    };
    let behind = p.last_seen_unchecked.as_ref().map(|(at, why)| format!(
        " The witness last saw the ledger at {}, and a file is there that hallpass could not check ({why}): the witness may be behind that ledger, so the count there may be higher. Check that file, and put it back if it is the ledger, before you adopt.",
        at.display()
    ));
    if p.carried.is_empty() {
        return behind.map(|b| b.trim_start().to_owned());
    }
    let source = if p.from_note.is_empty() {
        "come from the witness alone".to_owned()
    } else {
        format!(
            "are, per counter, the higher of the witness's total and the verified total noted when the witness was found damaged (from the note: {})",
            crate::totals_text(&p.from_note)
        )
    };
    Some(format!(
        "the carried totals ({}) {source}: {why}, so hallpass cannot check them. Compare them with your run records before you adopt. If the ledger hallpass last wrote can be found, put it back instead.{}{}",
        crate::totals_text(&p.carried),
        if p.case == crate::AdoptCase::LedgerMissing {
            format!(" {MOVED_ON_PURPOSE}")
        } else {
            String::new()
        },
        behind.unwrap_or_default()
    ))
}

/// The warning for an adoption of a ledger that has entries and no witness
/// (`no-witness`): it records the ledger's arrival and trusts it as the
/// whole history, so a copy still in use elsewhere would be a second budget.
pub(super) fn arrival_warning(p: &crate::AdoptPreview) -> Option<String> {
    (p.case == crate::AdoptCase::NoWitness && p.seq > 0).then(|| {
        format!(
            "{} {MOVED_ON_PURPOSE} This adoption records the ledger's arrival here, and trusts it (last logical sequence {}) as the whole history of the pass.",
            crate::COPY_IN_USE,
            p.seq
        )
    })
}

/// What an adoption does with the rehearsal units of a witness that shows
/// a rehearsal, after the carried totals; empty when it shows none.
pub(super) fn rehearsal_units_text(
    rehearsal: Option<&crate::RehearsalTotals>,
    previous: Option<&crate::Witnessed>,
) -> String {
    let units = previous.map_or_else(String::new, |w| crate::totals_text(&w.totals));
    match rehearsal {
        Some(crate::RehearsalTotals::Drop(file)) => format!(
            " (the witness's {units} are rehearsal units: {} proves that every entry was recorded under a test clock, so --drop-rehearsal carries none of them)",
            quoted(&file.display().to_string())
        ),
        Some(crate::RehearsalTotals::Carry) => format!(
            " (rehearsal units: the witness's {units} were recorded under a test clock, and they count against the ceilings)"
        ),
        _ => String::new(),
    }
}

/// `rehearsal` in the adoption replies: null when the witness shows no
/// rehearsal, else its units and whether they were carried.
pub(super) fn rehearsal_json(
    rehearsal: Option<&crate::RehearsalTotals>,
    previous: Option<&crate::Witnessed>,
) -> Value {
    match (rehearsal, previous) {
        (Some(choice), Some(w)) => json!({
            "units": w.totals,
            "carried": *choice == crate::RehearsalTotals::Carry,
            "proof": match choice {
                crate::RehearsalTotals::Drop(file) => Some(file.display().to_string()),
                _ => None,
            },
        }),
        _ => Value::Null,
    }
}

/// Where carried totals came from, for the adoption lines.
pub(super) fn carried_source(from_note: &std::collections::BTreeMap<String, u64>) -> String {
    if from_note.is_empty() {
        "Carried from the witness".to_owned()
    } else {
        format!(
            "Carried, per counter, the higher of the witness's total and the verified total noted when the witness was found damaged (from the note: {})",
            crate::totals_text(from_note)
        )
    }
}

/// The warning for an adoption after which guarded spends cannot show that
/// a reference is new (see `reference-inconclusive`), or none.
pub(super) fn inconclusive_references(applies: bool, when: &str) -> Vec<String> {
    applies
        .then(|| format!(
            "{when} guarded spends (--require-new-ref) on this ledger are refused as reference-inconclusive until the references that may be in lost lines are reconciled. The adopted ledger may lack lines hallpass had recorded, so a guarded spend cannot show that a caller reference is new. List those references from your run records and record them with `hallpass ledger references` (see hallpass help ledger references). Check each reference against your run record."
        ))
        .into_iter()
        .collect()
}

/// An adoption that carries an amount or may lose lines (the kind that makes
/// guarded spends `reference-inconclusive`) is recorded only with the token
/// of a preview the caller reviewed. A plain adoption, with nothing carried
/// and nothing lost, needs none. `None` when no token is needed or the
/// preview itself fails (the adoption then reports that same error).
pub(super) fn lossy_without_token(
    file: &Path,
    state: &StateDir,
    (carry_noted, rehearsal, checkpoint): (bool, &crate::RehearsalTotals, Option<&Path>),
) -> Option<Error> {
    let preview = checkpoint
        .map_or_else(
            || crate::preview_adopt_rehearsal(file, state, carry_noted, rehearsal.clone()),
            |cp| crate::preview_adopt_checkpoint(file, state, carry_noted, rehearsal.clone(), cp),
        )
        .ok()?;
    if !preview.makes_references_inconclusive() {
        return None;
    }
    let mut command = format!(
        "hallpass ledger adopt --pass {} --preview",
        shell_arg(&file.display().to_string())
    );
    if carry_noted {
        command.push_str(" --carry-noted-totals");
    }
    match rehearsal {
        crate::RehearsalTotals::Carry => command.push_str(" --carry-rehearsal"),
        crate::RehearsalTotals::Drop(proof) => {
            command.push_str(" --drop-rehearsal ");
            command.push_str(&shell_arg(&proof.display().to_string()));
        }
        _ => {}
    }
    if let Some(cp) = checkpoint {
        command.push_str(" --checkpoint ");
        command.push_str(&shell_arg(&cp.display().to_string()));
    }
    let what = if preview.carried.is_empty() {
        "may lose ledger lines that hallpass recorded"
    } else {
        "carries totals from the witness and may lose ledger lines that hallpass recorded"
    };
    Some(Error::Usage(format!(
        "this adoption {what}, so it needs the token of a preview you reviewed (carry: {}); nothing was recorded. Run `{command}`, check what it carries, then run this command again with `--token` and the token it prints",
        crate::totals_text(&preview.carried)
    )))
}

/// A shell-safe spelling of one argument, in single quotes when needed.
pub(super) fn shell_arg(word: &str) -> String {
    if !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./=:@%+,".contains(&b))
    {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

pub(super) fn adopt(
    file: &Path,
    reason: &str,
    token: Option<&str>,
    (carry_noted, rehearsal, checkpoint): (bool, crate::RehearsalTotals, Option<&Path>),
    clock: &Clock,
) -> Output {
    let state = StateDir::from_env();
    if token.is_none()
        && crate::check_adoption_reason(reason).is_ok()
        && let Some(refusal) =
            lossy_without_token(file, &state, (carry_noted, &rehearsal, checkpoint))
    {
        return error_output("ledger adopt", Some(file), &refusal);
    }
    let adopted = match checkpoint {
        Some(cp) => crate::adopt_guarded_checkpoint(
            file,
            reason,
            clock.now,
            &state,
            token,
            carry_noted,
            rehearsal,
            cp,
        ),
        None => crate::adopt_guarded_rehearsal(
            file,
            reason,
            clock.now,
            &state,
            token,
            carry_noted,
            rehearsal,
        ),
    };
    let outcome = match adopted {
        Ok(o) => o,
        Err(e) => return error_output("ledger adopt", Some(file), &e),
    };
    let what = match outcome.case {
        crate::AdoptCase::LedgerMissing => "the ledger was missing; a new one was started",
        crate::AdoptCase::LedgerChanged => "the ledger did not match its witness",
        crate::AdoptCase::NoWitness => "the ledger had no witness",
        crate::AdoptCase::CheckpointBehind => {
            "the ledger did not hold the line a retained checkpoint commits to"
        }
    };
    let a = &outcome.adoption;
    let text = readable::prose(
        &format!(
            "ADOPTED: {} for pass {} ({what}). Recorded as ledger entry {} with the reason {}. {}: {}{}{}. Spent now: {}.",
            safe(&outcome.ledger.display().to_string()),
            outcome.pass_id,
            a.seq,
            quoted(&a.reason),
            if a.checkpoint.is_some() && outcome.case == crate::AdoptCase::CheckpointBehind {
                "Carried".to_owned()
            } else {
                carried_source(&outcome.from_note)
            },
            crate::totals_text(&a.carried),
            rehearsal_units_text(outcome.rehearsal.as_ref(), a.previous.as_ref()),
            a.checkpoint
                .as_ref()
                .map_or_else(String::new, |cp| checkpoint_carry_text(cp, None)),
            crate::totals_text(&outcome.totals),
        ),
        "",
        "  ",
    );
    Output {
        code: OK,
        json: json!({
            "command": "ledger adopt",
            "result": "ok",
            "file": file.display().to_string(),
            "ledger": outcome.ledger.display().to_string(),
            "pass_id": outcome.pass_id,
            "digest": a.digest.to_string(),
            "now": stamp(clock.now),
            "test_clock": clock.test,
            "case": outcome.case.as_str(),
            "created": outcome.created,
            "seq": a.seq,
            "reason": a.reason,
            "carried": a.carried,
            "from_note": outcome.from_note,
            "previous": a.previous.as_ref().map(witnessed_json),
            "rehearsal": rehearsal_json(outcome.rehearsal.as_ref(), a.previous.as_ref()),
            "checkpoint": a.checkpoint,
            "totals": outcome.totals,
            "warnings": inconclusive_references(a.makes_references_inconclusive(), "from this adoption on,").into_iter().chain(crate::shared_directory_warning(file)).collect::<Vec<_>>(),
        }),
        text,
    }
}

pub(super) fn reconcile_references(
    file: &Path,
    adoption: u64,
    list: &Path,
    reason: &str,
    clock: &Clock,
) -> Output {
    let state = StateDir::from_env();
    let outcome = match crate::load(file)
        .and_then(|loaded| crate::read_reference_list(list, &loaded.pass.id))
        .and_then(|references| {
            crate::reconcile_references(file, adoption, &references, reason, clock.now, &state)
        }) {
        Ok(o) => o,
        Err(e) => return error_output("ledger references", Some(file), &e),
    };
    let r = &outcome.reconciliation;
    let text = readable::prose(
        &format!(
            "RECONCILED: {} caller reference(s) for the adoption at sequence {} of pass {}, recorded in {} as entry {} with the reason {}. From here on a guarded spend (--require-new-ref) refuses a listed reference as duplicate-reference, and the adoption at sequence {} no longer makes other references inconclusive.",
            r.references.len(),
            r.adoption,
            outcome.pass_id,
            safe(&outcome.ledger.display().to_string()),
            r.seq,
            quoted(&r.reason),
            r.adoption,
        ),
        "",
        "  ",
    );
    Output {
        code: OK,
        json: json!({
            "command": "ledger references",
            "result": "ok",
            "file": file.display().to_string(),
            "ledger": outcome.ledger.display().to_string(),
            "pass_id": outcome.pass_id,
            "digest": r.digest.to_string(),
            "now": stamp(clock.now),
            "test_clock": clock.test,
            "seq": r.seq,
            "adoption": r.adoption,
            "reason": r.reason,
            "references": r.references,
            "warnings": outcome.warnings,
        }),
        text,
    }
}
