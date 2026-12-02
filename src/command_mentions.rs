//! Every command that hallpass names in a message, a `Next:` step, a help
//! example or an argv array is one the command tree accepts.
//!
//! The sources are scanned, so a message that names a command is checked
//! even when no test reaches it. A command written with its arguments (it
//! has `--pass`, or it is an argv array) must parse with
//! [`Cli::try_parse_from`] once its placeholders are filled in; a bare
//! mention such as `hallpass ledger adopt` must name a command.

use std::path::{Path, PathBuf};

use clap::Parser as _;

use super::{Cli, cli_help};

#[path = "command_mentions_docs.rs"]
mod docs;

/// Every `.rs` file under `src`.
fn sources() -> Vec<(PathBuf, String)> {
    fn walk(dir: &Path, out: &mut Vec<(PathBuf, String)>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .expect("src")
            .map(|e| e.expect("entry").path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).expect("source");
                out.push((path, text));
            }
        }
    }
    let mut out = Vec::new();
    walk(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut out);
    out
}

/// The words of a command written in a message, with Rust escapes undone
/// and quoted groups kept together.
fn words(text: &str) -> Vec<String> {
    let text = text.replace("\\\"", "\"");
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    for c in text.chars() {
        match (quote, c) {
            (None, '"' | '\'') => quote = Some(c),
            (Some(q), _) if c == q => quote = None,
            (None, ' ') => {
                if !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
            }
            _ => word.push(c),
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

/// A placeholder filled in: a format argument, or a word in capitals that
/// stands for a value, becomes a value of the right kind for its option.
fn filled(words: &[String]) -> Vec<String> {
    let numeric = [
        "--lock-timeout-ms",
        "--adoption",
        "--n",
        "--tail",
        "--since",
        "--duration",
    ];
    let mut out: Vec<String> = Vec::new();
    for word in words {
        let word = word.trim_matches(|c| c == '[' || c == ']');
        // A flag that a format argument completes, such as `--drop-torn-tail{}`.
        let word = match word.find('{') {
            Some(at) if word.starts_with("--") && at > 2 => &word[..at],
            _ => word,
        };
        if word.is_empty() {
            continue;
        }
        let placeholder = word.contains('{')
            || word == "..."
            || word.starts_with('<') && word.ends_with('>')
            || word.contains('$')
            || (word.chars().any(|c| c.is_ascii_uppercase())
                && word
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || "._-:=".contains(c)));
        let after = out.last().map(String::as_str);
        out.push(
            if placeholder && after.is_some_and(|a| numeric.contains(&a)) {
                "1".to_owned()
            } else if placeholder && !word.starts_with("--") {
                "x".to_owned()
            } else {
                word.to_owned()
            },
        );
    }
    out
}

/// The commands named in backticks: `hallpass ...`.
fn backtick_commands(text: &str) -> Vec<String> {
    text.split('`')
        .skip(1)
        .step_by(2)
        .filter(|span| span.starts_with("hallpass ") && !span.contains('\n'))
        .map(str::to_owned)
        .collect()
}

/// The help examples and other string literals that are a whole command.
fn literal_commands(text: &str) -> Vec<String> {
    text.split("\"hallpass ")
        .skip(1)
        .filter_map(|rest| {
            let mut end = None;
            let bytes = rest.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                match bytes[i] {
                    b'\\' => i += 1,
                    b'"' => {
                        end = Some(i);
                        break;
                    }
                    b'\n' => break,
                    _ => {}
                }
                i += 1;
            }
            end.map(|end| format!("hallpass {}", &rest[..end]))
        })
        // A headline (`hallpass spend: error: ...`) or a usage line is not a command.
        .filter(|command| !command.contains(": ") && !command.contains("[OPTIONS]"))
        .collect()
}

/// The argv arrays that start with the literal `"hallpass"`: string
/// literals are words, and any other element is a value.
fn argv_arrays(text: &str) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for (at, _) in text.match_indices("\"hallpass\"") {
        let before = text[..at].trim_end();
        if !before.ends_with('[') {
            continue;
        }
        let rest = &text[at..];
        let mut depth = 0_i32;
        let mut element = String::new();
        let mut elements = Vec::new();
        let mut in_string = false;
        let mut escaped = false;
        for c in rest.chars() {
            if in_string {
                element.push(c);
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    in_string = false;
                }
                continue;
            }
            match c {
                '"' => {
                    in_string = true;
                    element.push(c);
                }
                '(' | '[' | '{' => {
                    depth += 1;
                    element.push(c);
                }
                ']' if depth == 0 => break,
                ')' | ']' | '}' => {
                    depth -= 1;
                    element.push(c);
                }
                ',' if depth == 0 => elements.push(std::mem::take(&mut element)),
                _ => element.push(c),
            }
        }
        elements.push(element);
        let words = elements
            .iter()
            .map(|e| e.trim())
            .filter(|e| !e.is_empty())
            .map(|e| {
                let literal = e
                    .strip_suffix(".to_owned()")
                    .or_else(|| e.strip_suffix(".to_string()"))
                    .unwrap_or(e);
                literal
                    .strip_prefix('"')
                    .and_then(|l| l.strip_suffix('"'))
                    .map_or_else(|| "{value}".to_owned(), str::to_owned)
            })
            .collect::<Vec<String>>();
        out.push(filled(&words));
    }
    out
}

/// The command names from before the nouns.
const FORMER: &[&str] = &[
    "rehearse",
    "capacity",
    "digest",
    "retrieve",
    "receipt",
    "audit-receipts",
    "audit-charges",
    "reconcile",
    "compare-backups",
    "checkpoint",
    "verify-checkpoint",
    "adopt",
    "repair",
    "reconcile-references",
    "verify-approval",
    "diff",
    "consumer-coverage",
    "lint",
    "test-pass",
    "cases",
    "approval-id",
];

/// Why `argv` does not run: it does not parse, or it names no command.
fn problem(argv: &[String], runnable: bool) -> Option<String> {
    if runnable {
        return Cli::try_parse_from(argv).err().map(|e| e.to_string());
    }
    // A bare mention names a command, and a noun names one of its verbs.
    let root = cli_help::definition_with(false);
    let mut command = &root;
    let mut skip_value = false;
    let words = argv.iter().skip(1).filter(|w| {
        let skip = skip_value || w.starts_with('-');
        skip_value = *w == "--format";
        !skip
    });
    let mut depth = 0;
    for word in words {
        match command.find_subcommand(word) {
            Some(sub) => {
                command = sub;
                depth += 1;
            }
            None if command.has_subcommands() && depth > 0 => {
                return Some(format!(
                    "`{word}` is not a verb of `{}`",
                    command.get_name()
                ));
            }
            // Prose that starts with "hallpass" is not a command, but a
            // command name from before the reshape is.
            None if depth == 0 => {
                return FORMER
                    .contains(&word.as_str())
                    .then(|| format!("`{word}` is not a command"));
            }
            None => break,
        }
    }
    if command.has_subcommands() && depth > 0 && argv.len() > 2 {
        return Some(format!("`{}` needs a verb", command.get_name()));
    }
    None
}

#[test]
fn every_command_hallpass_names_parses() {
    let mut checked = 0;
    let mut failures = Vec::new();
    for (path, text) in sources() {
        if path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with("command_mentions"))
        {
            continue;
        }
        let mut found: Vec<(String, Vec<String>, bool)> = Vec::new();
        for span in backtick_commands(&text)
            .into_iter()
            .chain(literal_commands(&text))
        {
            let words = words(&span);
            // Shell around the command (a pipe, a redirect) is not its argv.
            let end = words
                .iter()
                .position(|w| ["|", ">", "2>", "&&", ";"].contains(&w.as_str()))
                .unwrap_or(words.len());
            let words = filled(&words[..end]);
            if words.get(1).is_some_and(|w| w == "x") {
                continue;
            }
            let runnable = words
                .iter()
                .any(|w| w == "--pass" || w.starts_with("--pass="))
                || words.iter().any(|w| w == "--archive")
                    && words.get(1).is_some_and(|w| w == "archive");
            found.push((span, words, runnable));
        }
        for argv in argv_arrays(&text) {
            let shown = argv.join(" ");
            found.push((shown, argv, true));
        }
        for (shown, argv, runnable) in found {
            checked += 1;
            if let Some(why) = problem(&argv, runnable) {
                failures.push(format!(
                    "{}: `{shown}`: {}",
                    path.strip_prefix(env!("CARGO_MANIFEST_DIR"))
                        .unwrap_or(&path)
                        .display(),
                    why.lines().next().unwrap_or_default()
                ));
            }
        }
    }
    assert!(checked > 100, "only {checked} commands found");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The command a help line shows: an indented line that is a command, or a
/// `Next:` line whose step ends with one, joined across `\` line ends and
/// without a closing parenthesis of prose.
fn help_commands(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let trimmed = line.trim_start();
        let step = trimmed
            .split_once(". ")
            .filter(|(n, _)| n.chars().all(|c| c.is_ascii_digit()))
            .map_or(trimmed, |(_, rest)| rest);
        let indented = line.starts_with("  ") && !line.contains("[OPTIONS]");
        let command = match line.strip_prefix("Next: ") {
            Some(next) => next.find("hallpass ").map(|at| &next[at..]),
            None if !indented => None,
            None if step.starts_with("hallpass ") => Some(step),
            None => step.find(": hallpass ").map(|at| &step[at + 2..]),
        };
        let Some(command) = command else { continue };
        let mut command = command.to_owned();
        while let Some(head) = command.strip_suffix('\\') {
            command = format!("{head} {}", lines.next().unwrap_or_default().trim());
        }
        let command = command.split("   (").next().unwrap_or_default();
        // A trailing comment, or the arrow of a recovery pattern.
        let command = command.split("  #").next().unwrap_or_default();
        let command = command
            .split(" \u{2192} ")
            .next()
            .unwrap_or_default()
            .trim();
        out.push(command.trim_end_matches('.').to_owned());
    }
    out
}

#[test]
fn every_command_in_help_and_topics_parses() {
    fn walk(command: &mut clap::Command, path: &str, pages: &mut Vec<(String, String)>) {
        pages.push((path.to_owned(), command.render_long_help().to_string()));
        for sub in command.get_subcommands_mut() {
            let name = format!("{path} {}", sub.get_name());
            walk(sub, &name, pages);
        }
    }
    let mut root = cli_help::definition_with(true);
    root.build();
    let mut pages: Vec<(String, String)> = super::cli_topics::TOPICS
        .iter()
        .map(|t| (format!("topic {}", t.name), t.body.to_owned()))
        .collect();
    walk(&mut root, "hallpass", &mut pages);
    let mut checked = 0;
    let mut failures = Vec::new();
    for (page, text) in pages {
        for span in help_commands(&text) {
            let words = words(&span);
            let end = words
                .iter()
                .position(|w| ["|", ">", "2>", "&&", ";"].contains(&w.as_str()))
                .unwrap_or(words.len());
            let argv = filled(&words[..end]);
            let runnable = argv.iter().any(|w| w == "--pass" || w == "--archive");
            checked += 1;
            if let Some(why) = problem(&argv, runnable) {
                failures.push(format!(
                    "{page}: `{span}`: {}",
                    why.lines().next().unwrap_or_default()
                ));
            }
        }
    }
    assert!(checked > 60, "only {checked} commands found");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Every command in the quick reference (`hallpass tldr`, the end of
/// `--help`) parses, with its placeholders filled in.
#[test]
fn every_command_in_the_quick_reference_parses() {
    let mut checked = 0;
    let mut failures = Vec::new();
    let mut lines = cli_help::TLDR.lines();
    while let Some(line) = lines.next() {
        let trimmed = line.trim_start();
        let Some(at) = trimmed
            .find("hallpass ")
            .filter(|_| !trimmed.starts_with('#'))
        else {
            continue;
        };
        let mut command = trimmed[at..].to_owned();
        while let Some(head) = command.strip_suffix('\\') {
            command = format!("{head} {}", lines.next().unwrap_or_default().trim());
        }
        let command = command.split("  #").next().unwrap_or_default();
        let command = command.split(" \u{2192} ").next().unwrap_or_default();
        let argv: Vec<String> = command
            .split_whitespace()
            .map(|w| match w {
                "P" => "engagement.pass.toml",
                "COUNTER" => "calls",
                "TARGET" => "192.0.2.10:5060/udp",
                "RUN/UNIT" => "run-1/unit-1",
                other => other,
            })
            .map(str::to_owned)
            .collect();
        checked += 1;
        let runnable = argv.iter().any(|w| w == "--pass");
        if let Some(why) = problem(&argv, runnable) {
            failures.push(format!(
                "`{command}`: {}",
                why.lines().next().unwrap_or_default()
            ));
        }
    }
    assert!(checked >= 14, "only {checked} commands found");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
