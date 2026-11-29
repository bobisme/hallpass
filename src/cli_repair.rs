//! `hallpass ledger repair --drop-torn-tail`: the preview and the guarded repair.

use std::path::Path;

use crate::{StateDir, TornTail};
use serde_json::{Value, json};

use super::{OK, Output, error_output, safe};

/// `kinds` is (`--restore-final-newline`, `--drop-blank-tail`,
/// `--counted`).
pub fn repair(
    file: &Path,
    kinds: (bool, bool, bool),
    preview: bool,
    token: Option<&str>,
) -> Output {
    let state = StateDir::from_env();
    if kinds.0 {
        return restore_newline(file, &state, preview, token);
    }
    if kinds.1 {
        return drop_blank(file, &state, preview, token);
    }
    let result = match (token, kinds.2) {
        (Some(token), false) if !preview => crate::drop_torn_tail(file, &state, token),
        (Some(token), true) if !preview => crate::drop_counted_torn_tail(file, &state, token),
        (_, false) => crate::preview_drop_torn_tail(file, &state),
        (_, true) => crate::preview_drop_counted_torn_tail(file, &state),
    };
    let torn = match result {
        Ok(torn) => torn,
        Err(e) => return error_output("ledger repair", Some(file), &e),
    };
    if torn.counted {
        return Output {
            code: OK,
            json: reply(file, &torn),
            text: counted_text(file, &torn),
        };
    }
    let ledger = safe(&torn.ledger.display().to_string()).into_owned();
    let text = torn.copy.as_ref().map_or_else(
        || {
            super::readable::prose(&format!(
                "TORN LINE PREVIEW: the ledger {ledger} ends with {} bytes of {} after sequence {}. The witness recorded sequence {}, so that line was never counted. To remove those bytes and keep a copy of them beside the ledger, run `hallpass ledger repair --pass {} --drop-torn-tail --token TOKEN` with this token. Token: {}",
                torn.removed_bytes,
                if torn.nul_only { "NUL bytes" } else { "a line cut short" },
                torn.seq,
                torn.witness_seq,
                safe(&file.display().to_string()),
                torn.token
            ), "", "  ") + &preview_next(file, "--drop-torn-tail", &torn.token)
        },
        |copy| {
            super::readable::prose(&format!(
                "REPAIRED: removed {} bytes of {} after sequence {} from {ledger}. A copy of them is in {}. The ledger now ends at sequence {}; nothing was recorded or permitted.",
                torn.removed_bytes,
                if torn.nul_only { "NUL bytes" } else { "a line cut short" },
                torn.seq,
                safe(&copy.display().to_string()),
                torn.seq
            ), "", "  ")
        },
    );
    Output {
        code: OK,
        json: reply(file, &torn),
        text,
    }
}

/// The text of `--drop-torn-tail --counted`: what is removed, that the
/// ledger is then behind its witness, and the adoption in place that comes
/// next.
fn counted_text(file: &Path, torn: &TornTail) -> String {
    let ledger = safe(&torn.ledger.display().to_string()).into_owned();
    let pass = super::cli_short::shell_word(&safe(&file.display().to_string()));
    let what = if torn.nul_only {
        "NUL bytes"
    } else {
        "a line cut short"
    };
    let receipts = crate::LastResort::DropCountedTail.receipts(Some(torn.seq));
    let adopt = format!(
        "an adoption in place (`hallpass ledger adopt --pass {pass} --preview`, then its token) carries the counted line from the witness. {receipts}"
    );
    let text = torn.copy.as_ref().map_or_else(
        || {
            format!(
                "COUNTED TORN LINE PREVIEW: the ledger {ledger} ends with {} bytes of {what} after sequence {}; the witness counted it (sequence {}). To remove them and keep a copy, run `hallpass ledger repair --pass {pass} --drop-torn-tail --counted --token TOKEN`. Spends are then refused until {adopt} Token: {}",
                torn.removed_bytes, torn.seq, torn.witness_seq, torn.token
            )
        },
        |copy| {
            format!(
                "REPAIRED: removed {} bytes of {what} after sequence {} from {ledger}; a copy is in {}. The witness counted that line, so spends are refused until {adopt}",
                torn.removed_bytes,
                torn.seq,
                safe(&copy.display().to_string())
            )
        },
    );
    let mut out = super::readable::prose(&text, "", "  ");
    if torn.copy.is_none() {
        out.push_str(&preview_next(
            file,
            "--drop-torn-tail --counted",
            &torn.token,
        ));
    }
    out
}

/// The `Next:` line of a repair preview: the same repair, with its token, as
/// one command to copy. A repair that is not a preview never gets one.
fn preview_next(file: &Path, flags: &str, token: &str) -> String {
    format!(
        "Next: hallpass ledger repair --pass {} {flags} --token {token}\n",
        super::cli_short::shell_word(&safe(&file.display().to_string()))
    )
}

fn reply(file: &Path, torn: &TornTail) -> Value {
    json!({
        "command": "ledger repair",
        "result": if torn.copy.is_some() { "repaired" } else { "preview" },
        "file": file.display().to_string(),
        "ledger": torn.ledger.display().to_string(),
        "pass_id": torn.pass_id,
        "seq": torn.seq,
        "witness_seq": torn.witness_seq,
        "kept_bytes": torn.kept_bytes,
        "removed_bytes": torn.removed_bytes,
        "nul_only": torn.nul_only,
        "counted": torn.counted,
        "token": torn.token,
        "copy": torn.copy.as_ref().map(|c| c.display().to_string()),
    })
}

/// `--restore-final-newline`: the preview and the guarded repair.
fn restore_newline(file: &Path, state: &StateDir, preview: bool, token: Option<&str>) -> Output {
    let result = match token {
        Some(token) if !preview => crate::restore_final_newline(file, state, token),
        _ => crate::preview_restore_final_newline(file, state),
    };
    let done = match result {
        Ok(done) => done,
        Err(e) => return error_output("ledger repair", Some(file), &e),
    };
    let ledger = safe(&done.ledger.display().to_string()).into_owned();
    let text = if done.restored {
        super::readable::prose(
            &format!(
                "REPAIRED: added the missing line end after sequence {} of {ledger}. No line was changed or removed; nothing was recorded or permitted.",
                done.seq
            ),
            "",
            "  ",
        )
    } else {
        super::readable::prose(
            &format!(
                "NEWLINE PREVIEW: the last line of the ledger {ledger} (sequence {}) is whole and is the line the witness recorded, but it has no line end. To add the line end, and nothing else, run `hallpass ledger repair --pass {} --restore-final-newline --token TOKEN` with this token. Token: {}",
                done.seq,
                safe(&file.display().to_string()),
                done.token
            ),
            "",
            "  ",
        ) + &preview_next(file, "--restore-final-newline", &done.token)
    };
    Output {
        code: OK,
        json: json!({
            "command": "ledger repair",
            "repair": "restore-final-newline",
            "result": if done.restored { "repaired" } else { "preview" },
            "file": file.display().to_string(),
            "ledger": done.ledger.display().to_string(),
            "pass_id": done.pass_id,
            "seq": done.seq,
            "witness_seq": done.seq,
            "length": done.length,
            "token": done.token,
        }),
        text,
    }
}

/// `--drop-blank-tail`: the preview and the guarded repair.
fn drop_blank(file: &Path, state: &StateDir, preview: bool, token: Option<&str>) -> Output {
    let result = match token {
        Some(token) if !preview => crate::drop_blank_tail(file, state, token),
        _ => crate::preview_drop_blank_tail(file, state),
    };
    let done = match result {
        Ok(done) => done,
        Err(e) => return error_output("ledger repair", Some(file), &e),
    };
    let ledger = safe(&done.ledger.display().to_string()).into_owned();
    // Without a witness here, the ledger stays unwitnessed: adopt is the next step.
    let unwitnessed = if done.witness_seq.is_none() {
        format!(
            "The ledger has no witness here, so nothing is recorded until it is adopted: run `hallpass ledger adopt --pass {} --preview`, then adopt with a reason and its token.",
            safe(&file.display().to_string())
        )
    } else {
        String::new()
    };
    let text = if done.repaired {
        super::readable::prose(
            &format!(
                "REPAIRED: removed {} bytes of blank lines after sequence {} of {ledger}. No line hallpass wrote was changed; nothing was recorded or permitted. {unwitnessed}",
                done.removed_bytes, done.seq
            ),
            "",
            "  ",
        )
    } else {
        let line = if done.witness_seq.is_some() {
            "which is the line the witness recorded"
        } else {
            "with no witness here to check that line against"
        };
        super::readable::prose(
            &format!(
                "BLANK TAIL PREVIEW: the ledger {ledger} ends with {} bytes of empty lines or white space after sequence {}, {line}. To remove those bytes, and nothing else, run `hallpass ledger repair --pass {} --drop-blank-tail --token TOKEN` with this token. {unwitnessed} Token: {}",
                done.removed_bytes,
                done.seq,
                safe(&file.display().to_string()),
                done.token
            ),
            "",
            "  ",
        ) + &preview_next(file, "--drop-blank-tail", &done.token)
    };
    Output {
        code: OK,
        json: json!({
            "command": "ledger repair",
            "repair": "drop-blank-tail",
            "result": if done.repaired { "repaired" } else { "preview" },
            "file": file.display().to_string(),
            "ledger": done.ledger.display().to_string(),
            "pass_id": done.pass_id,
            "seq": done.seq,
            "witness_seq": done.witness_seq,
            "kept_bytes": done.kept_bytes,
            "removed_bytes": done.removed_bytes,
            "token": done.token,
        }),
        text,
    }
}
