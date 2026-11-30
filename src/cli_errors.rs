use super::*;

pub(super) fn refusal_json(refusal: &Refusal) -> Value {
    json!({ "code": refusal.code.as_str(), "message": refusal.message })
}

pub(super) fn problems_json(problems: &[Problem]) -> Value {
    json!(problems)
}

/// Commands that never append to a ledger, so any failure of one left it as
/// it was.
pub(super) const READ_ONLY_COMMANDS: &[&str] = &[
    "help",
    "tldr",
    "version",
    "init",
    "check",
    "status",
    "pass rehearse",
    "pass capacity",
    "permits",
    "pass digest",
    "doctor",
    "ledger show",
    "pass archive",
    "archive get",
    "archive list",
    "ledger receipt",
    "audit receipts",
    "audit charges",
    "audit manifest",
    "ledger backups",
    "ledger checkpoint",
    "ledger verify",
    "pass verify",
    "pass diff",
    "pass coverage",
];

/// What a failed command left in the ledger, as `error.recording`: `recorded`
/// or `uncertain` where the error says so, and `not-recorded` where hallpass
/// knows nothing was appended: a usage error (arguments are checked before any
/// write), a lock timeout, any error of a command that never appends, and any
/// error that stopped the pass from being read (a missing, unreadable or
/// invalid pass, which every append reads before it takes a lock). It is null
/// for another error of a command that can append, such as an `io` error on
/// the ledger from `spend`, because the write may or may not have happened.
pub(super) fn recording(command: &str, file: Option<&Path>, error: &Error) -> Option<&'static str> {
    match error {
        Error::WitnessNotUpdated { .. } => Some("recorded"),
        Error::AppendUncertain { .. } => Some("uncertain"),
        Error::LockTimeout { .. }
        | Error::AppendRolledBack { .. }
        | Error::Usage(_)
        | Error::ArchiveCorrupt(_)
        | Error::SharedDirectory { .. }
        | Error::LedgerClockMix { .. }
        | Error::LedgerUnwitnessed { .. } => Some("not-recorded"),
        Error::WitnessUnavailable { detail, .. }
            if !detail.contains("was recorded in the ledger") =>
        {
            Some("not-recorded")
        }
        // `repair` removes only bytes that are not an entry: it never records.
        _ if READ_ONLY_COMMANDS.contains(&command) || command == "ledger repair" => {
            Some("not-recorded")
        }
        _ if pass_unread(file, error) => Some("not-recorded"),
        _ => None,
    }
}

/// True when `error` says the pass itself could not be read or used, so the
/// command stopped before it took a lock or appended anything.
pub(super) fn pass_unread(file: Option<&Path>, error: &Error) -> bool {
    let Some(file) = file else {
        return false;
    };
    match error {
        Error::Io { path, .. }
        | Error::Symlink { path }
        | Error::NotRegular { path }
        | Error::TooLarge { path, .. }
        | Error::Insecure { path, .. }
        | Error::UntrustedOwner { path, .. }
        | Error::Invalid { path, .. } => path == file,
        _ => false,
    }
}

/// Where the full text of a short error is. A command that can write is
/// never run again for it: doctor, which only reads, explains the error.
pub(super) fn more_how(command: &str, file: Option<&Path>) -> String {
    match file {
        Some(file)
            if matches!(
                command,
                "spend" | "ledger adopt" | "ledger references" | "ledger repair"
            ) =>
        {
            format!(
                "`hallpass --verbose doctor --pass {}`",
                cli_short::shell_word(&file.display().to_string())
            )
        }
        _ => "add --verbose for the full text".to_owned(),
    }
}

/// The next step for a witness that is a symbolic link: doctor names the
/// steps that fix it. A spend cannot, so it points there.
pub(super) fn witness_link_next(
    command: &str,
    file: Option<&Path>,
    error: &Error,
) -> Option<String> {
    match (error, file) {
        (Error::WitnessUnavailable { detail, .. }, Some(file))
            if command != "doctor"
                && detail.contains("is a symbolic link; hallpass does not follow") =>
        {
            Some(format!(
                "run `hallpass doctor --pass {}` for the steps that fix the link",
                cli_short::shell_word(&file.display().to_string())
            ))
        }
        (Error::WitnessUnavailable { detail, dir, .. }, Some(file)) if command != "doctor" => {
            let doctor = format!(
                "run `hallpass doctor --pass {}`",
                cli_short::shell_word(&file.display().to_string())
            );
            let dir = dir.as_deref().unwrap_or_else(|| Path::new("."));
            match crate::WriteCause::of_text(detail, dir)? {
                crate::WriteCause::NoSpace => {
                    Some(format!("the disk is full: free space, then {doctor}"))
                }
                cause if cause.is_space() => {
                    crate::write_step(cause, dir, crate::MOVE_STATE, &doctor)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// The last resort that keeps the most, when it depends on the witness (a
/// cut-short last line it counted): doctor and ledger backups name the
/// same one.
pub(super) fn witnessed_resort(file: Option<&Path>, error: &Error) -> Option<crate::LastResort> {
    match (error, file) {
        (Error::LedgerCorrupt { .. }, Some(file)) => {
            crate::last_resort_for(error, file, &StateDir::from_env().read_only())
        }
        _ => None,
    }
}

/// Ends a short error with where the rest is and the topic that explains
/// it. When the next step or the rest is doctor's report, that report names
/// the topic.
pub(super) fn end_error_text(
    text: &mut String,
    (command, file, error): (&str, Option<&Path>, &Error),
    dropped: bool,
    to_doctor: bool,
) {
    let how = (dropped && !to_doctor).then(|| more_how(command, file));
    let to_doctor = to_doctor || how.as_deref().is_some_and(|h| h.contains(" doctor "));
    let topic = (!to_doctor).then(|| error.code());
    cli_topics::end_with_more(text, how.as_deref(), topic);
}

pub(super) fn error_output(command: &str, file: Option<&Path>, error: &Error) -> Output {
    error_output_with(command, file, error, None)
}

/// [`error_output`] with the next step replaced by `next` when it is given.
pub(super) fn error_output_with(
    command: &str,
    file: Option<&Path>,
    error: &Error,
    next: Option<String>,
) -> Output {
    let problems: &[Problem] = match error {
        Error::Invalid { problems, .. } => problems,
        _ => &[],
    };
    // Only the commands that write may advise a recovery that writes.
    let message = if matches!(
        command,
        "spend" | "ledger adopt" | "ledger references" | "status"
    ) {
        error.to_string()
    } else {
        error.read_only_message()
    };
    // The code and a short headline after the prefix, the next step, then
    // the full message indented; each line is made safe on its own, so
    // nothing in a path can add a line.
    let read_only = !matches!(command, "spend" | "ledger adopt" | "status");
    let summary = error.summary(read_only);
    let next = next
        .or_else(|| witness_link_next(command, file, error))
        .or_else(|| summary.next.clone());
    let mut text = format!(
        "hallpass {command}: error: {}: {}\n",
        error.code(),
        safe_message(&summary.headline)
    );
    // A short reply whose next step is doctor says there to add --verbose.
    let to_doctor = !readable::verbose()
        && next
            .as_deref()
            .is_some_and(|n| n.starts_with("run `hallpass doctor "));
    if let Some(next) = &next {
        let _ = writeln!(
            text,
            "Next: {}{}",
            safe_message(next),
            if to_doctor {
                " (add --verbose for the full text)"
            } else {
                ""
            }
        );
    }
    // Without --verbose: at most three bullets (a pass's problems are the
    // reply's data and are all listed), then where the full text is.
    let short = (!readable::verbose()).then(|| {
        let resort = witnessed_resort(file, error);
        cli_short::error(error, read_only, next.as_deref(), &summary.detail, resort)
    });
    // A pass's problems are listed below, one each: the count is in the
    // headline, and the step in Next, so the message that repeats both is
    // not printed again.
    let problems_follow = matches!(error, Error::Invalid { .. }) && !problems.is_empty();
    if let Some(short) = short.as_ref().filter(|_| !problems_follow) {
        for line in &short.bullets {
            text.push_str(&readable::prose(&safe_message(line), "  - ", "    "));
        }
    } else if short.is_none() && !problems_follow {
        for line in &summary.detail {
            text.push_str(&readable::prose(&safe_message(line), "  ", "    "));
        }
    }
    for p in problems {
        let _ = writeln!(text, "  - {}", safe_message(&p.to_string()));
    }
    text.push_str(match error {
        Error::WitnessNotUpdated { .. } => {
            "Nothing was permitted. The spend was recorded and counts against the ceiling.\n"
        }
        Error::AppendUncertain { .. } => {
            "Do not proceed or retry automatically. Inspect the ledger.\n"
        }
        // Only commands that decide whether something is permitted say so.
        _ if matches!(
            command,
            "spend" | "permits" | "check" | "pass rehearse" | "pass capacity" | "status"
        ) =>
        {
            "Nothing was permitted.\n"
        }
        _ => "",
    });
    let dropped = short.is_some_and(|s| s.dropped);
    end_error_text(&mut text, (command, file, error), dropped, to_doctor);
    Output {
        code: ERROR,
        json: json!({
            "command": command,
            "result": "error",
            "file": file.map(|f| f.display().to_string()),
            "error": {
                "code": error.code(),
                "recording": recording(command, file, error),
                "seq": match error { Error::WitnessNotUpdated{seq,..}=>Some(seq), _=>None },
                "ledger": match error { Error::WitnessNotUpdated{path,..}|Error::AppendUncertain{path,..}|Error::AppendRolledBack{path,..}=>Some(path), _=>None },
                "message": message,
                "headline": summary.headline,
                "next": next,
                "line": match error {
                    Error::LedgerCorrupt { line, .. } => Some(*line),
                    _ => None,
                },
                "last_line": match error {
                    Error::LedgerCorrupt { last, .. } => Some(*last),
                    _ => None,
                },
            },
            "problems": problems_json(problems),
        }),
        text,
    }
}
