use super::*;

/// The commands whose text output is messages about files, where a path
/// under the current directory is shown relative to it.
pub(super) const SHORT_PATHS: &[&str] = &[
    "spend",
    "permits",
    "check",
    "pass capacity",
    "pass rehearse",
    "status",
    "doctor",
    "ledger adopt",
    "ledger references",
    "ledger repair",
    "ledger backups",
    "pass archive",
    "ledger checkpoint",
    "ledger verify",
    "init",
];

pub(super) fn emit(mut output: Output, format: Format) -> ExitCode {
    if output.json.get("warnings").is_none() {
        output.json["warnings"] = json!([]);
    }
    dedupe_warnings(&mut output.json);
    let mut stdout_text = String::new();
    match format {
        Format::Json => {
            let mut advice = output.json["advice"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            for warning in output.json["warnings"].as_array().into_iter().flatten() {
                advice.push(json!({"level":"warn","type":"warning","message":warning}));
            }
            if matches!(
                output.json["error"]["recording"].as_str(),
                Some("recorded" | "uncertain")
            ) {
                advice.push(json!({"level":"warn","type":"reconcile-ledger","message":"Inspect the ledger and reconcile this operation before considering a retry."}));
            } else if output.json["error"]["code"] == "usage" && advice.is_empty() {
                advice.push(help_advice(output.json["command"].as_str()));
            } else if output.json["command"] == "init" && output.code == OK {
                advice.push(json!({"level":"info","type":"check-pass","message":"Fill in the owner's written approval, then run hallpass check on the new file."}));
            }
            output.json["advice"] = Value::Array(advice);
            stdout_text = format!("{}\n", output.json);
        }
        Format::Text | Format::Pretty => {
            // An adoption preview is short by default: the preview, and at
            // most three warning sentences that keep every stop condition.
            let short_warnings = !readable::verbose()
                && output.json["command"] == "ledger adopt"
                && output.json["result"] == "preview";
            if short_warnings {
                let all: Vec<String> = output.json["warnings"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|w| safe_message(w.as_str().unwrap_or_default()))
                    .collect();
                let short = cli_short::warnings(&all);
                for w in &short.bullets {
                    stderr_text(&readable::prose(w, "hallpass: warning: ", "  "));
                }
                if short.dropped {
                    stderr_text(&readable::more("add --verbose for the full warnings"));
                }
            }
            for w in output.json["warnings"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|_| !short_warnings)
            {
                let w = safe_message(w.as_str().unwrap_or_default());
                // A reply that already prints a warning in its own text
                // (an evidence report, or diff's name-restriction overlaps)
                // does not print it again on stderr.
                if output.text.lines().any(|l| {
                    l.strip_prefix("Warning: ")
                        .or_else(|| l.strip_prefix("WARNING: "))
                        == Some(w.as_str())
                }) {
                    continue;
                }
                stderr_text(&readable::prose(&w, "hallpass: warning: ", "  "));
            }
            // Paths under the current directory are shown relative to it,
            // except in a reply whose text is data (pass bytes, a diff, a
            // listing of ledger entries), which is shown as it is.
            let text = if output.json["result"] == "error"
                || output.json["command"]
                    .as_str()
                    .is_some_and(|c| SHORT_PATHS.contains(&c))
            {
                readable::paths(&output.text)
            } else {
                std::mem::take(&mut output.text)
            };
            if output.code == ERROR {
                stderr_text(&text);
            } else {
                stdout_text = text;
            }
        }
    }
    if let Err(error) = write_stdout(&stdout_text) {
        return unwritten_reply(&output, &error);
    }
    ExitCode::from(output.code)
}

pub(super) fn stderr_text(text: &str) {
    use std::io::Write as _;
    // There is nowhere left to report a failure to write the error stream.
    // A file past `ulimit -f` would kill the process, so skip that write.
    if crate::check_stream_write(std::io::stderr(), text.as_bytes()).is_ok() {
        let _ = std::io::stderr().write_all(text.as_bytes());
    }
}

pub(super) fn stderr_line(line: &str) {
    stderr_text(&format!("{line}\n"));
}

pub(super) fn write_stdout(text: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    crate::check_stream_write(std::io::stdout(), text.as_bytes())?;
    out.write_all(text.as_bytes())?;
    out.flush()
}

/// What a command that finished leaves behind that the caller must know of,
/// phrased for "... IS recorded". `None` when the reply held nothing durable.
pub(super) fn durable_effect(json: &Value) -> Option<String> {
    let seq = json["seq"].as_u64();
    let reference = json["receipt"]["caller_ref"]
        .as_str()
        .map(|r| format!(" (caller reference {})", crate::display_quoted(r)));
    let command = json["command"].as_str()?;
    if json["result"] == "error" {
        let seq = json["error"]["seq"].as_u64();
        return match json["error"]["recording"].as_str()? {
            "recorded" => Some(format!(
                "the {command} IS recorded{}",
                seq.map_or_else(String::new, |n| format!(" as ledger entry {n}"))
            )),
            "uncertain" => Some(format!("the {command} MAY be recorded; inspect the ledger")),
            _ => None,
        };
    }
    let entry = |what: &str| {
        Some(format!(
            "the {what} IS recorded{}{}",
            seq.map_or_else(String::new, |n| format!(" as ledger entry {n}")),
            reference.clone().unwrap_or_default()
        ))
    };
    match (command, json["result"].as_str()?) {
        ("spend", "allowed") => entry("debit"),
        ("ledger adopt", "ok") => entry("adoption"),
        ("ledger references", "ok") => entry("reference reconciliation"),
        ("ledger repair", "repaired") => Some("the repair IS done".to_string()),
        ("pass archive", "ok") => Some("the pass IS archived".to_string()),
        ("pass verify", "verified") if !json["archive"].is_null() => {
            Some("the signature record IS archived".to_string())
        }
        ("archive get" | "ledger checkpoint", "ok") if json.get("output").is_some() => {
            Some("the output file IS written".to_string())
        }
        ("init", "ok") => Some("the pass file IS created".to_string()),
        _ => None,
    }
}

/// The reply could not be written to standard output. Nothing is lost for a
/// command that only reads: a closed pipe is quiet, and any other failure is
/// said on standard error. After a command recorded something, standard error
/// says what is recorded and the status is 1, so a caller reconciles instead
/// of reading the empty reply as "nothing happened". A reply that said an
/// error (1) or a refusal (2) keeps that status; a success becomes 1.
pub(super) fn unwritten_reply(output: &Output, error: &std::io::Error) -> ExitCode {
    let effect = durable_effect(&output.json);
    let broken_pipe = error.kind() == std::io::ErrorKind::BrokenPipe;
    if let Some(effect) = &effect {
        stderr_line(&format!(
            "hallpass {}: error: the reply could not be written ({error}); {effect}: reconcile before retrying.",
            output.json["command"].as_str().unwrap_or("hallpass")
        ));
        return ExitCode::from(ERROR);
    }
    if broken_pipe {
        return ExitCode::from(output.code);
    }
    stderr_line(&format!(
        "hallpass {}: error: the reply could not be written ({error}); nothing was recorded.",
        output.json["command"].as_str().unwrap_or("hallpass")
    ));
    ExitCode::from(if output.code == OK {
        ERROR
    } else {
        output.code
    })
}

/// Only a command name from clap's definition is passed here.
pub(super) fn help_advice(topic: Option<&str>) -> Value {
    let mut argv = vec!["hallpass", "help"];
    argv.extend(topic.into_iter().flat_map(|t| t.split(' ')));
    argv.extend(["--format", "json"]);
    json!({"level":"info","type":"command-help","message":format!("Run {} for usage and examples.", argv.join(" ")), "argv":argv})
}

/// A usage error that happened before any command ran. `command` is null when
/// the subcommand was not recognized.
pub(super) fn parse_error(command: Option<&str>, message: &str) -> Output {
    let mut output = error_output(
        command.unwrap_or("hallpass"),
        None,
        &Error::Usage(message.to_string()),
    );
    if command.is_none() {
        output.text = output.text.replacen("hallpass hallpass: ", "hallpass: ", 1);
    }
    output.json["command"] = command.map_or(Value::Null, Value::from);
    output.json["error"]["recording"] = json!("not-recorded");
    output
}

/// The lines of a clap error in hallpass's usage shape: the first line is the
/// headline (clap's `error: ` prefix dropped), and clap's other lines follow as
/// detail, without blank lines or its help pointer. A value that starts with
/// `-` is clap's unknown argument; it gets a sentence of its own, because clap's
/// tip for it would make the value a file.
pub(super) fn clap_usage_lines(
    error: &clap::Error,
    definition: &clap::Command,
    topic: Option<&str>,
    args: &[OsString],
) -> Vec<String> {
    let command = topic
        .and_then(|name| cli_help::find(definition, name))
        .unwrap_or(definition);
    if error.kind() == ErrorKind::UnknownArgument
        && let Some(sentence) = leading_dash_value_sentence(error, command, args)
    {
        return vec![sentence];
    }
    if error.kind() == ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand {
        return vec!["no command was given; run `hallpass help` for the commands".to_owned()];
    }
    let rendered = error.render().to_string();
    let mut lines = rendered
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("For more information"));
    let first = lines.next().unwrap_or_default();
    let headline = first
        .strip_prefix("error: ")
        .unwrap_or(first)
        .trim_end_matches(':');
    let hint = (error.kind() == ErrorKind::UnknownArgument)
        .then(|| {
            option_after_double_dash_hint(error, args).or_else(|| pass_option_hint(command, args))
        })
        .flatten()
        .or_else(|| {
            (error.kind() == ErrorKind::MissingRequiredArgument)
                .then(|| pass_option_hint(command, args))
                .flatten()
        });
    std::iter::once(headline.to_owned())
        .chain(hint)
        .chain(lines.map(str::to_owned))
        .collect()
}

/// The hint for a pass file given as a plain argument, as before the pass
/// was named with `--pass`: the first plain argument after the command.
pub(super) fn pass_option_hint(command: &clap::Command, args: &[OsString]) -> Option<String> {
    let words: Vec<&str> = args.iter().skip(1).filter_map(|a| a.to_str()).collect();
    if words
        .iter()
        .any(|a| *a == "--pass" || a.starts_with("--pass="))
        || !command
            .get_arguments()
            .any(|a| a.get_long() == Some("pass"))
    {
        return None;
    }
    let takes_value = |word: &str| {
        word.strip_prefix("--").is_some_and(|long| {
            !long.contains('=')
                && (long == "format"
                    || command
                        .get_arguments()
                        .any(|a| a.get_long() == Some(long) && a.get_action().takes_values()))
        })
    };
    let name = command.get_name();
    let mut after = words.iter().skip_while(|w| **w != name).skip(1);
    let mut plain = None;
    while let Some(word) = after.next() {
        if *word == "--" {
            plain = after.next();
            break;
        }
        if takes_value(word) {
            after.next();
        } else if !word.starts_with('-') {
            plain = Some(word);
            break;
        }
    }
    plain.map(|file| {
        format!(
            "give the pass file with `--pass {}`",
            cli_short::shell_word(file)
        )
    })
}

/// The hint for an unexpected argument that starts with `-` and stands after
/// a `--`: from there on every word is a FILE, so an option must go before it.
pub(super) fn option_after_double_dash_hint(
    error: &clap::Error,
    args: &[OsString],
) -> Option<String> {
    let ContextValue::String(value) = error.get(ContextKind::InvalidArg)? else {
        return None;
    };
    let name = value.split('=').next().unwrap_or(value);
    let stop = args.iter().position(|a| a.to_str() == Some("--"))?;
    (name.starts_with('-')
        && args[stop + 1..].iter().any(|a| {
            a.to_str()
                .is_some_and(|a| a.split('=').next() == Some(name))
        }))
    .then(|| {
        "options go before `--`; everything after `--` is a FILE, so move the option in front of it"
            .to_owned()
    })
}

/// The sentence for an option whose value starts with `-`, when that option
/// takes a value and the value came straight after it.
pub(super) fn leading_dash_value_sentence(
    error: &clap::Error,
    command: &clap::Command,
    args: &[OsString],
) -> Option<String> {
    let ContextValue::String(value) = error.get(ContextKind::InvalidArg)? else {
        return None;
    };
    let previous = args
        .windows(2)
        .find(|pair| pair[1].to_str() == Some(value.as_str()))?[0]
        .to_str()?;
    let option = command.get_arguments().find(|arg| {
        previous.strip_prefix("--").map_or_else(
            || arg.get_short().is_some_and(|c| previous == format!("-{c}")),
            |long| arg.get_long() == Some(long),
        )
    })?;
    if !option.get_action().takes_values() {
        return None;
    }
    let number = value.strip_prefix('-').is_some_and(|digits| {
        digits.chars().any(|c| c.is_ascii_digit())
            && digits.chars().all(|c| c.is_ascii_digit() || c == '.')
    });
    Some(if number {
        format!("`{previous}` needs a value; a negative value is not allowed")
    } else {
        format!(
            "`{previous}` needs a value; a value that starts with `-` must be written as `{previous}=VALUE`"
        )
    })
}

/// A clap error as a usage error: its first line is the headline, and the
/// other lines are indented detail after it.
pub(super) fn clap_error_output(topic: Option<&str>, lines: &[String]) -> Output {
    let headline = lines.first().map_or("", String::as_str);
    let mut output = parse_error(topic, headline);
    let mut detail = String::new();
    for line in lines.iter().skip(1) {
        let _ = writeln!(detail, "  {}", safe_message(line));
    }
    if let Some(end) = output.text.find('\n') {
        output.text.insert_str(end + 1, &detail);
    }
    output.json["error"]["message"] = json!(lines.join("\n"));
    output
}
