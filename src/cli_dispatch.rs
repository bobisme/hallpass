use super::*;

/// The commands that read the clock, and so honour the test clock. The
/// "Test clock" section of `docs/spec.md` lists the same names, which
/// `tests/doc_lists.rs` checks: keep each name on a line of its own.
pub(super) const CLOCK_COMMANDS: &[&str] = &[
    "status",
    "doctor",
    "check",
    "permits",
    "spend",
    "pass capacity",
    "ledger adopt",
    "ledger references",
    "pass lint",
];

pub(super) fn command_clock(command: &Command) -> Result<Clock, Error> {
    if CLOCK_COMMANDS.contains(&command.name()) {
        clock()
    } else {
        Ok(Clock {
            now: OffsetDateTime::now_utc(),
            test: false,
        })
    }
}

/// How long `doctor` waits for a lock when no `--lock-timeout-ms` is given.
pub(super) const DOCTOR_LOCK_WAIT_MS: u64 = 3000;

/// Run the command. A command that takes the ledger lock waits for it as long
/// as its `--lock-timeout-ms` allows, and says on stderr when it has waited a
/// while.
pub(super) fn run(cli: &Cli, format: Format) -> Output {
    // Doctor is the command to run first, so it never waits without end.
    let default_ms = matches!(cli.command, Command::Doctor { .. }).then_some(DOCTOR_LOCK_WAIT_MS);
    let limit = cli
        .command
        .lock_timeout_ms()
        .or(default_ms)
        .map(std::time::Duration::from_millis);
    crate::with_lock_wait(limit, Some(announce_lock_wait), || dispatch(cli, format))
}

#[allow(clippy::too_many_lines)] // One exhaustive dispatch keeps the command mapping reviewable.
pub(super) fn dispatch(cli: &Cli, format: Format) -> Output {
    let name = cli.command.name();
    let clock = match command_clock(&cli.command) {
        Ok(clock) => clock,
        Err(e) => return error_output(name, None, &e),
    };
    // Under the test clock, every ledger line the command writes is marked.
    let run = || match &cli.command {
        Command::Help { topic } => {
            let topic = topic.join(" ");
            cli_help::help((!topic.is_empty()).then_some(topic.as_str()), format)
        }
        Command::Tldr => cli_help::tldr(),
        Command::Version => cli_help::version(),
        Command::Init { file } => init(file),
        Command::Check { pass } => check(&pass.file, &clock),
        Command::Status { pass, .. } => status(&pass.file, &clock),
        Command::Permits {
            pass,
            to,
            name,
            duration,
            digest,
            ..
        } => permits(
            &pass.file,
            to,
            name.as_deref(),
            digest.as_deref(),
            *duration,
            &clock,
        ),
        Command::Spend {
            unit,
            lock_timeout_ms,
            caller_ref,
            require_new_ref,
            dry_run,
            note,
            batch,
        } => spend(
            &SpendArgs {
                batch: batch.as_deref(),
                unit,
                lock_timeout_ms: *lock_timeout_ms,
                caller_ref: caller_ref.as_deref(),
                require_new_ref: *require_new_ref,
                dry_run: *dry_run,
                note: note.as_deref(),
            },
            &clock,
        ),
        Command::Doctor {
            pass,
            archive,
            checkpoint,
            ..
        } => cli_doctor::doctor(
            &pass.file,
            archive.as_deref(),
            checkpoint.as_deref(),
            &clock,
        ),
        Command::Pass { verb: Some(verb) } => dispatch_pass(verb, &clock),
        Command::Ledger { verb: Some(verb) } => dispatch_ledger(verb, &clock),
        Command::Audit { verb: Some(verb) } => match verb {
            AuditVerb::Receipts {
                pass,
                archive,
                signatures,
                ..
            } => cli_evidence::audit(&pass.file, archive, signatures),
            AuditVerb::Charges {
                pass,
                archive,
                signatures,
                ..
            } => cli_evidence::audit_charges(&pass.file, archive, signatures),
            AuditVerb::Manifest {
                pass,
                manifest,
                complete,
                ..
            } => cli_evidence::reconcile(&pass.file, manifest, *complete),
        },
        Command::Archive { verb: Some(verb) } => match verb {
            ArchiveVerb::Get {
                archive,
                digest,
                output,
            } => retrieve(archive, digest, output.as_deref()),
            ArchiveVerb::List { archive, pass_id } => archive_list(archive, pass_id.as_deref()),
        },
        // A noun alone lists its verbs.
        Command::Pass { verb: None }
        | Command::Ledger { verb: None }
        | Command::Audit { verb: None }
        | Command::Archive { verb: None } => cli_help::help(Some(name), format),
    };
    if clock.test {
        crate::with_test_clock(run)
    } else {
        run()
    }
}

pub(super) fn dispatch_pass(verb: &PassVerb, clock: &Clock) -> Output {
    match verb {
        PassVerb::Digest { pass } => digest(&pass.file),
        PassVerb::Id { owner, reference } => approval_id(owner, reference),
        PassVerb::Lint { pass, strict } => review_lint(&pass.file, clock, *strict),
        PassVerb::Capacity { unit, .. } => cli_debit::run_capacity(unit, clock),
        PassVerb::Diff(args) => cli_diff::review_diff(args),
        PassVerb::Test {
            pass,
            suite,
            strength,
        } => review_cases(&pass.file, suite, *strength),
        PassVerb::Rehearse { pass, scenario, .. } => rehearse(&pass.file, scenario),
        PassVerb::Coverage { pass, can } => consumer_coverage(&pass.file, can),
        PassVerb::Verify {
            pass,
            signature,
            allowed_signers,
            principal,
            archive,
            at,
            key,
        } => cli_verify::verify_approval(
            &pass.file,
            signature,
            allowed_signers,
            principal,
            archive.as_deref(),
            at.as_deref(),
            key,
        ),
        PassVerb::Archive { pass, archive: dir } => archive(&pass.file, dir),
    }
}

/// The options that shape an adoption preview, as the words of its `Next:`
/// command (the token depends on them).
pub(super) fn adopt_preview_flags(
    file: &Path,
    carry_noted: bool,
    drop_rehearsal: Option<&Path>,
    carry_rehearsal: bool,
    checkpoint: Option<&Path>,
) -> String {
    let word = |p: &Path| cli_short::shell_word(&p.display().to_string());
    let mut flags = format!("--pass {}", word(file));
    if carry_noted {
        flags.push_str(" --carry-noted-totals");
    }
    if let Some(proof) = drop_rehearsal {
        let _ = write!(flags, " --drop-rehearsal {}", word(proof));
    }
    if carry_rehearsal {
        flags.push_str(" --carry-rehearsal");
    }
    if let Some(cp) = checkpoint {
        let _ = write!(flags, " --checkpoint {}", word(cp));
    }
    flags
}

pub(super) fn dispatch_ledger(verb: &LedgerVerb, clock: &Clock) -> Output {
    match verb {
        LedgerVerb::Show {
            pass,
            counter,
            tail,
            since,
            ..
        } => ledger(&pass.file, counter.as_deref(), *tail, *since),
        LedgerVerb::Receipt {
            pass, caller_ref, ..
        } => cli_evidence::receipt(&pass.file, caller_ref),
        LedgerVerb::Backups {
            pass,
            candidates,
            ancestry,
            ..
        } => cli_evidence::backups(&pass.file, candidates, *ancestry),
        LedgerVerb::Checkpoint { pass, output, .. } => checkpoint(&pass.file, output.as_deref()),
        LedgerVerb::Verify {
            pass,
            checkpoint,
            ledger,
            ..
        } => {
            let beside = crate::ledger_path(&pass.file);
            verify_checkpoint(ledger.as_deref().unwrap_or(&beside), checkpoint)
        }
        LedgerVerb::Adopt {
            pass,
            reason,
            preview,
            token,
            carry_noted_totals,
            drop_rehearsal,
            carry_rehearsal,
            checkpoint,
            ..
        } => {
            let file = &pass.file;
            let rehearsal = drop_rehearsal.as_ref().map_or(
                if *carry_rehearsal {
                    crate::RehearsalTotals::Carry
                } else {
                    crate::RehearsalTotals::Refuse
                },
                |proof| crate::RehearsalTotals::Drop(proof.clone()),
            );
            if *preview {
                let flags = adopt_preview_flags(
                    file,
                    *carry_noted_totals,
                    drop_rehearsal.as_deref(),
                    *carry_rehearsal,
                    checkpoint.as_deref(),
                );
                preview_adopt(
                    file,
                    *carry_noted_totals,
                    rehearsal,
                    checkpoint.as_deref(),
                    (&flags, reason.as_deref()),
                )
            } else {
                adopt(
                    file,
                    reason.as_deref().unwrap_or_default(),
                    token.as_deref(),
                    (*carry_noted_totals, rehearsal, checkpoint.as_deref()),
                    clock,
                )
            }
        }
        LedgerVerb::Repair {
            pass,
            restore_final_newline,
            drop_blank_tail,
            counted,
            preview,
            token,
            ..
        } => cli_repair::repair(
            &pass.file,
            (*restore_final_newline, *drop_blank_tail, *counted),
            *preview,
            token.as_deref(),
        ),
        LedgerVerb::References {
            pass,
            adoption,
            references,
            reason,
            ..
        } => reconcile_references(&pass.file, *adoption, references, reason, clock),
    }
}

/// Help, version and usage errors can exit clap before it returns parsed
/// options. Remember the requested output and the top-level command for those
/// paths. Leave argument order, non-UTF-8 paths and everything after -- intact.
pub(super) struct Invocation {
    pub(super) args: Vec<OsString>,
    pub(super) json: bool,
    pub(super) topic: Option<OsString>,
    /// A `HALLPASS_FORMAT` value that is not a format.
    pub(super) env_error: Option<String>,
    /// Set when the ignored `FORMAT` variable is present.
    pub(super) env_warning: Vec<String>,
    /// `--json` together with `--format` set to something else.
    pub(super) flag_conflict: Option<String>,
}

impl Invocation {
    pub(super) fn read() -> Self {
        let mut args: Vec<_> = std::env::args_os().collect();
        let mut requested_format = None;
        let mut expects_format = false;
        let mut topic = None;
        let mut looking_for_command = true;
        let mut looking_for_verb = false;
        let mut json_flag = false;
        let mut json_count = 0;
        let mut format_count = 0;
        let mut other_format: Option<String> = None;
        for arg in args.iter_mut().skip(1).take_while(|arg| *arg != "--") {
            if arg == "--format" || arg.to_str().is_some_and(|s| s.starts_with("--format=")) {
                format_count += 1;
            }
            if arg == "--json" {
                json_count += 1;
                json_flag = true;
                *arg = "--format=json".into();
            } else if let Some(value) = arg.to_str().and_then(|s| s.strip_prefix("--format=")) {
                if value != "json" {
                    other_format.get_or_insert_with(|| format!("--format={value}"));
                }
            } else if expects_format && arg != "json" {
                other_format.get_or_insert_with(|| format!("--format {}", arg.to_string_lossy()));
            }
            if let Some(value) = arg.to_str().and_then(|s| s.strip_prefix("--format=")) {
                requested_format = Some(OsString::from(value));
                expects_format = false;
            } else if arg == "--format" {
                requested_format = Some(OsString::new());
                expects_format = true;
            } else if expects_format {
                requested_format = Some(arg.clone());
                expects_format = false;
            } else if looking_for_command {
                looking_for_command = false;
                if !arg.as_encoded_bytes().starts_with(b"-") {
                    looking_for_verb = arg.to_str().is_some_and(|word| NOUNS.contains(&word));
                    topic = Some(arg.clone());
                }
            } else if looking_for_verb {
                looking_for_verb = false;
                if let (Some(noun), Some(verb)) =
                    (topic.as_ref().and_then(|t| t.to_str()), arg.to_str())
                    && !verb.starts_with('-')
                {
                    topic = Some(format!("{noun} {verb}").into());
                }
            }
        }
        // Feed the environment default to the same value parser as an explicit
        // flag, only when neither spelling appeared on the command line.
        let mut env_error = None;
        let mut env_warning = Vec::new();
        if requested_format.is_none()
            && let Some(value) = std::env::var_os(FORMAT_VAR)
        {
            match value
                .to_str()
                .filter(|v| Format::from_str(v, false).is_ok())
            {
                Some(valid) => {
                    args.insert(1, format!("--format={valid}").into());
                    requested_format = Some(value);
                }
                None => {
                    env_error = Some(format!(
                        "{FORMAT_VAR}: invalid value `{}`; use text, pretty or json",
                        safe_message(&value.to_string_lossy())
                    ));
                }
            }
        }
        if std::env::var_os("FORMAT").is_some() && std::env::var_os(FORMAT_VAR).is_none() {
            env_warning.push(format!(
                "the FORMAT environment variable is ignored; set {FORMAT_VAR} to choose the output format"
            ));
        }
        env_warning.extend(ignored_clock_warning());
        let flag_conflict = if json_count > 1 {
            Some("`--json` is given more than once; give it once".to_string())
        } else if format_count > 1 {
            Some(
                "`--format` is given more than once; give one format, for example `--format json`"
                    .to_string(),
            )
        } else {
            other_format.filter(|_| json_flag).map(|format| {
                format!(
                    "`{format}` conflicts with `--json`, which means `--format json`; use one of them"
                )
            })
        };
        let json = json_flag || requested_format.as_deref() == Some(OsStr::new("json"));
        Self {
            args,
            json,
            topic,
            env_error,
            env_warning,
            flag_conflict,
        }
    }
}
