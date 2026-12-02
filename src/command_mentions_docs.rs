//! Every `hallpass` command the docs show parses against the real command
//! line (bn-2i3u).
//!
//! Covered: README.md, every docs/**/*.md except docs/spec.md (its prose is
//! historical), the unreleased part of CHANGELOG.md (the released sections
//! describe the commands of their release), the comments of docs/*.toml and
//! the strings of the two reference callers.
//!
//! What is a command:
//! - in a `sh`, `shell` or `bash` block, a line or a `$( )`, `&&`, `|` or
//!   `if` that starts with `hallpass` or `"$hallpass_bin"`; in a `console`
//!   block, the same after `$ `. Each must parse with its placeholders
//!   (`PASS`, `<TEXT>`, `$token`, `...`) filled in, so a positional pass
//!   (`hallpass status PASS`) or a removed name (`hallpass adopt`) fails.
//!   A bare command path (`hallpass ledger adopt`) must name a command.
//! - an inline code span that starts with `hallpass `, checked the same way.
//! - in a `text` block, a TOML comment or a caller's message, a line or
//!   phrase that starts with `hallpass ` (in a block, also a `Next:` step):
//!   when its next word is a command or it has a `--` flag it must parse;
//!   otherwise it is prose ("hallpass will not count from zero") unless it
//!   names a command from before the reshape. Docstrings are prose.
//! - Fences may be three backticks or three tildes.
//!
//! A mention that is meant not to parse (an example of a wrong command)
//! needs [`MARKER`] on its line or the line before. Each marker must excuse
//! a mention that fails, and the number of markers is [`OPT_OUTS`].

use std::fmt::Write as _;
use std::path::Path;

use clap::Parser as _;
use clap::error::ErrorKind;

use super::super::{Cli, cli_help};
use super::{filled, problem, words};

/// The opt-out marker: `<!-- not-a-command -->` in Markdown,
/// `# not-a-command` in a shell block, TOML or Python.
const MARKER: &str = "not-a-command";

/// How many opt-out markers the covered files hold.
const OPT_OUTS: usize = 1;

/// One command mention: where it is, its text, and whether it is surely a
/// command (a shell line or a code span) or may be prose.
struct Mention {
    file: String,
    line: usize,
    text: String,
    strict: bool,
}

/// How a covered file is read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Markdown,
    Toml,
    Python,
}

/// The covered files, as (path relative to the crate, kind, text).
fn covered() -> Vec<(String, Kind, String)> {
    fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .expect("docs")
            .map(|e| e.expect("entry").path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.push(path);
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut paths = vec![root.join("README.md"), root.join("CHANGELOG.md")];
    walk(&root.join("docs"), &mut paths);
    paths
        .into_iter()
        .filter_map(|path| {
            let name = path
                .strip_prefix(root)
                .expect("under the crate")
                .display()
                .to_string();
            let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            let kind = match extension {
                "md" if name != "docs/spec.md" => Kind::Markdown,
                // docs/*.toml, not the files of a subdirectory.
                "toml" if path.parent() == Some(&root.join("docs")) => Kind::Toml,
                "py" if name == "docs/reference-caller/caller.py"
                    || name == "docs/minimal-caller/minimal_caller.py" =>
                {
                    Kind::Python
                }
                _ => return None,
            };
            let text = std::fs::read_to_string(&path).expect("read doc");
            Some((name, kind, text))
        })
        .collect()
}

/// The part of the changelog above the first released version.
fn unreleased(changelog: &str) -> String {
    changelog
        .lines()
        .take_while(|line| {
            !line
                .strip_prefix("## ")
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The inline code spans of `text`, as (start, end, content): a run of
/// backticks up to the next run of the same length, line ends as spaces.
fn code_spans(text: &str) -> Vec<(usize, usize, String)> {
    let bytes = text.as_bytes();
    let run = |at: usize| bytes[at..].iter().take_while(|&&b| b == b'`').count();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'`' {
            i += 1;
            continue;
        }
        let open = run(i);
        let start = i + open;
        let mut j = start;
        let mut close = None;
        while j < bytes.len() {
            if bytes[j] == b'`' {
                let n = run(j);
                if n == open {
                    close = Some(j);
                    break;
                }
                j += n;
            } else {
                j += 1;
            }
        }
        match close {
            Some(end) => {
                let content = text[start..end].replace('\n', " ");
                let content = match content.strip_prefix(' ').and_then(|c| c.strip_suffix(' ')) {
                    Some(inner) if !inner.trim().is_empty() => inner.to_owned(),
                    _ => content,
                };
                out.push((i, end + open, content));
                i = end + open;
            }
            None => i = start,
        }
    }
    out
}

/// The line number (from 1) of byte `at` of `text`, counted from `first`.
fn line_of(text: &str, at: usize, first: usize) -> usize {
    first + text[..at].matches('\n').count()
}

/// The inline spans of `text` (starting at line `first`) that are commands.
fn span_mentions(file: &str, text: &str, first: usize, out: &mut Vec<Mention>) {
    for (at, _, span) in code_spans(text) {
        if span.starts_with("hallpass ") {
            out.push(Mention {
                file: file.to_owned(),
                line: line_of(text, at, first),
                text: span,
                strict: true,
            });
        }
    }
}

/// The phrases of prose that start with `hallpass `, each up to the end of
/// its sentence, outside code spans.
fn prose_mentions(file: &str, text: &str, first: usize, out: &mut Vec<Mention>) {
    let mut plain = text.to_owned();
    for (at, end, _) in code_spans(text) {
        // Blank out the span, keeping offsets and line ends.
        let blank: String = text[at..end]
            .chars()
            .map(|c| if c == '\n' { '\n' } else { ' ' })
            .collect();
        plain.replace_range(at..end, &blank);
    }
    for (at, _) in plain.match_indices("hallpass ") {
        if plain[..at]
            .chars()
            .next_back()
            .is_some_and(|c| !c.is_whitespace() && c != '(')
        {
            continue;
        }
        let mut phrase = Vec::new();
        for word in plain[at..].split_whitespace() {
            let trimmed = word.trim_end_matches(['.', ',', ';', ':', '?', '!', ')']);
            phrase.push(trimmed);
            if trimmed.len() != word.len() {
                break;
            }
        }
        out.push(Mention {
            file: file.to_owned(),
            line: line_of(&plain, at, first),
            text: phrase.join(" "),
            strict: false,
        });
    }
}

/// The lines of a block joined across `\` line ends, as (line, text).
fn logical_lines(lines: &[(usize, &str)]) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut open = false;
    for &(number, line) in lines {
        let line = line.trim_end();
        let (text, continues) = line
            .strip_suffix('\\')
            .map_or((line, false), |head| (head, true));
        if open {
            let last = out.last_mut().expect("open line");
            last.1.push(' ');
            last.1.push_str(text.trim());
        } else {
            out.push((number, text.to_owned()));
        }
        open = continues;
    }
    out
}

/// The commands of a shell line: each `hallpass` in command position (at
/// the start, after `$(`, `(`, `&&`, `||`, `|`, `;`, `if`, `then`, `!`, or
/// after an environment assignment), up to the end of the line.
fn shell_commands(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    for start in ["hallpass ", "\"$hallpass_bin\" "] {
        for (at, _) in line.match_indices(start) {
            let before = line[..at].trim_end();
            let last = before.rsplit(char::is_whitespace).next().unwrap_or("");
            let assignment = last.split_once('=').is_some_and(|(name, _)| {
                !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            }) && line[..at].ends_with(' ');
            let position = before.is_empty()
                || ["$(", "(", "&&", "||", "|", ";"]
                    .iter()
                    .any(|op| before.ends_with(op))
                || ["if", "then", "!", "do", "exec"].contains(&last)
                || assignment;
            if position {
                let rest = &line[at + start.len()..];
                // Inside `$( )` or `( )`, the command ends at its `)`.
                let rest = if before.ends_with('(') {
                    &rest[..closing(rest)]
                } else {
                    rest
                };
                out.push(format!("hallpass {rest}"));
            }
        }
    }
    out
}

/// The offset of the `)` that closes a group `text` is inside, outside
/// quotes, or the end of `text`.
fn closing(text: &str) -> usize {
    let mut depth = 0_usize;
    let mut quote = None;
    for (at, c) in text.char_indices() {
        match (quote, c) {
            (None, '"' | '\'') => quote = Some(c),
            (Some(q), _) if c == q => quote = None,
            (None, '(') => depth += 1,
            (None, ')') if depth == 0 => return at,
            (None, ')') => depth -= 1,
            _ => {}
        }
    }
    text.len()
}

/// An open fenced block: its fence (three backticks or tildes), its
/// language and its lines.
type Block<'a> = (&'static str, String, Vec<(usize, &'a str)>);

/// The mentions of a Markdown file.
fn markdown_mentions(file: &str, text: &str, out: &mut Vec<Mention>) {
    let mut prose: Vec<(usize, &str)> = Vec::new();
    let mut block: Option<Block> = None;
    let flush_prose = |prose: &mut Vec<(usize, &str)>, out: &mut Vec<Mention>| {
        if let Some(&(first, _)) = prose.first() {
            let joined = prose.iter().map(|(_, l)| *l).collect::<Vec<_>>().join("\n");
            span_mentions(file, &joined, first, out);
        }
        prose.clear();
    };
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let trimmed = line.trim_start();
        let fence = ["```", "~~~"]
            .into_iter()
            .find_map(|f| trimmed.strip_prefix(f).map(|info| (f, info)));
        match (&mut block, fence) {
            (None, Some((fence, info))) => {
                flush_prose(&mut prose, out);
                let lang = info.split([',', ' ']).next().unwrap_or("").to_owned();
                block = Some((fence, lang, Vec::new()));
            }
            (Some((open, lang, lines)), Some((fence, _))) if fence == *open => {
                block_mentions(file, lang, lines, out);
                block = None;
            }
            (Some((_, _, lines)), _) => lines.push((number, line)),
            (None, None) => prose.push((number, line)),
        }
    }
    flush_prose(&mut prose, out);
}

/// The mentions in one fenced block.
fn block_mentions(file: &str, lang: &str, lines: &[(usize, &str)], out: &mut Vec<Mention>) {
    let shell = matches!(lang, "sh" | "shell" | "bash");
    let console = lang == "console";
    if !(shell || console || lang.is_empty() || lang == "text") {
        return;
    }
    for (number, line) in logical_lines(lines) {
        let trimmed = line.trim_start();
        let command = if shell {
            Some(trimmed)
        } else {
            trimmed.strip_prefix("$ ")
        };
        if let Some(command) = command {
            for text in shell_commands(command) {
                out.push(Mention {
                    file: file.to_owned(),
                    line: number,
                    text,
                    strict: true,
                });
            }
            continue;
        }
        // Output or a synopsis: a line or a `Next:` step that is a command.
        let at = if trimmed.starts_with("hallpass ") {
            Some(0)
        } else {
            trimmed
                .find("Next: hallpass ")
                .map(|at| at + "Next: ".len())
        };
        if let Some(at) = at {
            out.push(Mention {
                file: file.to_owned(),
                line: number,
                text: trimmed[at..].to_owned(),
                strict: false,
            });
        }
        span_mentions(file, trimmed, number, out);
    }
}

/// The mentions in the comments of a TOML file.
fn toml_mentions(file: &str, text: &str, out: &mut Vec<Mention>) {
    for (index, line) in text.lines().enumerate() {
        let mut quotes = 0;
        let comment = line.char_indices().find_map(|(at, c)| {
            if c == '"' {
                quotes += 1;
            }
            (c == '#' && quotes % 2 == 0).then(|| &line[at + 1..])
        });
        if let Some(comment) = comment {
            span_mentions(file, comment, index + 1, out);
            prose_mentions(file, comment, index + 1, out);
        }
    }
}

/// The string literals of a Python file, as (line, text, triple-quoted),
/// with literals that Python joins (only space between them) joined.
fn python_strings(text: &str) -> Vec<(usize, String, bool)> {
    let chars: Vec<char> = text.chars().collect();
    let mut out: Vec<(usize, String, bool)> = Vec::new();
    let mut line = 1;
    let mut i = 0;
    let mut joinable = false;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '#' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            '"' | '\'' => {
                let triple = chars.get(i + 1) == Some(&c) && chars.get(i + 2) == Some(&c);
                let start = line;
                let mut literal = String::new();
                i += if triple { 3 } else { 1 };
                while i < chars.len() {
                    if chars[i] == '\\' {
                        literal.push(chars[i]);
                        if let Some(&next) = chars.get(i + 1) {
                            literal.push(next);
                            line += usize::from(next == '\n');
                        }
                        i += 2;
                        continue;
                    }
                    let closes = chars[i] == c
                        && (!triple
                            || chars.get(i + 1) == Some(&c) && chars.get(i + 2) == Some(&c));
                    if closes {
                        i += if triple { 3 } else { 1 };
                        break;
                    }
                    line += usize::from(chars[i] == '\n');
                    literal.push(chars[i]);
                    i += 1;
                }
                match out.last_mut() {
                    Some(last) if joinable && !triple && !last.2 => {
                        // Line ends between joined literals keep line numbers right.
                        let breaks = start - last.0 - last.1.matches('\n').count();
                        last.1.push_str(&"\n".repeat(breaks));
                        last.1.push_str(&literal);
                    }
                    _ => out.push((start, literal, triple)),
                }
                joinable = true;
                continue;
            }
            '\n' => line += 1,
            c if c.is_whitespace() || c == '\\' => {}
            // A string prefix such as `f` stays next to its literal.
            'f' | 'r' | 'b' | 'u' | 'F' | 'R' | 'B'
                if chars.get(i + 1).is_some_and(|&n| n == '"' || n == '\'') => {}
            _ => joinable = false,
        }
        i += 1;
    }
    out
}

/// The mentions in a Python caller's strings: code spans in any string,
/// and prose phrases in the messages (not in docstrings).
fn python_mentions(file: &str, text: &str, out: &mut Vec<Mention>) {
    for (line, literal, triple) in python_strings(text) {
        span_mentions(file, &literal, line, out);
        if !triple {
            prose_mentions(file, &literal, line, out);
        }
    }
}

/// `words` with a placeholder value after each option that takes a value
/// but is shown without one (`ledger show --since`), so that the mention
/// names the option rather than a whole invocation.
fn completed(words: Vec<String>) -> Vec<String> {
    let root = cli_help::definition_with(false);
    let mut command = &root;
    let mut out: Vec<String> = Vec::new();
    let mut words = words.into_iter().peekable();
    while let Some(word) = words.next() {
        if let Some(sub) = command.find_subcommand(&word) {
            command = sub;
        }
        let option = word.strip_prefix("--").filter(|w| !w.contains('='));
        let takes_value = option.is_some_and(|long| {
            command
                .get_arguments()
                .chain(root.get_arguments())
                .find(|a| a.get_long() == Some(long))
                .is_some_and(|a| a.get_action().takes_values())
        });
        let missing = words.peek().is_none_or(|next| next.starts_with("--"));
        out.push(word);
        if takes_value && missing {
            out.push("VALUE".to_owned());
        }
    }
    out
}

/// The argv of a mention: its words up to any shell around it, with
/// placeholders filled in. `None` when the command word is a placeholder.
fn argv(text: &str) -> Option<Vec<String>> {
    let mut kept = Vec::new();
    for word in words(text) {
        let redirect = ["<", ">", "1>", "2>", "&>"]
            .iter()
            .any(|op| word.starts_with(op))
            && !(word.starts_with('<') && word.ends_with('>'));
        let stop = ["|", "||", "&&", ";", ")", "#"].contains(&word.as_str()) || redirect;
        if stop {
            break;
        }
        match word.strip_suffix(';') {
            Some(head) => {
                if !head.is_empty() {
                    kept.push(head.to_owned());
                }
                break;
            }
            None => kept.push(word),
        }
    }
    let argv = filled(&completed(kept));
    (argv.get(1).is_none_or(|w| w != "x")).then_some(argv)
}

/// Whether `argv` is a command path alone, such as `hallpass ledger adopt`.
fn path_alone(argv: &[String]) -> bool {
    let root = cli_help::definition_with(false);
    let mut command = &root;
    argv.iter().skip(1).all(|word| {
        command.find_subcommand(word).is_some_and(|sub| {
            command = sub;
            true
        })
    })
}

/// Why `argv` does not parse, if it does not.
fn doc_problem(argv: &[String], strict: bool) -> Option<String> {
    // Prose such as "hallpass will not count from zero" is not a command;
    // "hallpass status PASS" is, because `status` names one.
    let names_a_command = argv.get(1).is_some_and(|word| {
        cli_help::definition_with(false)
            .find_subcommand(word)
            .is_some()
    });
    if !strict && !names_a_command && !argv.iter().skip(1).any(|w| w.starts_with("--")) {
        return problem(argv, false);
    }
    match Cli::try_parse_from(argv) {
        Ok(_) => None,
        // A mention may leave out what the command needs; it may not name
        // a command, verb or option that does not exist.
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::DisplayHelp
                    | ErrorKind::DisplayVersion
                    | ErrorKind::MissingRequiredArgument
                    | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            ) =>
        {
            None
        }
        Err(_) if path_alone(argv) => problem(argv, false),
        Err(e) => Some(e.to_string().lines().next().unwrap_or_default().to_owned()),
    }
}

#[test]
fn every_command_in_the_docs_parses() {
    let mut mentions = Vec::new();
    let mut markers = Vec::new();
    let mut files = Vec::new();
    for (file, kind, text) in covered() {
        let text = if file == "CHANGELOG.md" {
            unreleased(&text)
        } else {
            text
        };
        for (index, line) in text.lines().enumerate() {
            if line.contains(MARKER) {
                markers.push((file.clone(), index + 1));
            }
        }
        let before = mentions.len();
        match kind {
            Kind::Markdown => markdown_mentions(&file, &text, &mut mentions),
            Kind::Toml => toml_mentions(&file, &text, &mut mentions),
            Kind::Python => python_mentions(&file, &text, &mut mentions),
        }
        files.push((file, mentions.len() - before));
    }
    let mut failures = Vec::new();
    let mut excused = vec![false; markers.len()];
    let mut checked = 0;
    for mention in &mentions {
        let Some(argv) = argv(&mention.text) else {
            continue;
        };
        checked += 1;
        let Some(why) = doc_problem(&argv, mention.strict) else {
            continue;
        };
        let marker = markers.iter().position(|(file, line)| {
            *file == mention.file && (*line == mention.line || *line + 1 == mention.line)
        });
        match marker {
            Some(at) => excused[at] = true,
            None => failures.push(format!(
                "{}:{}: `{}`: {why}",
                mention.file, mention.line, mention.text
            )),
        }
    }
    for ((file, line), used) in markers.iter().zip(&excused) {
        if !used {
            failures.push(format!(
                "{file}:{line}: `{MARKER}` excuses no command that fails to parse; remove it"
            ));
        }
    }
    let mut report = format!("{checked} command mentions checked (");
    for (at, (file, found)) in files.iter().enumerate() {
        let comma = if at == 0 { "" } else { ", " };
        let _ = write!(report, "{comma}{file} {found}");
    }
    let _ = write!(report, "); {} opt-out(s) with `{MARKER}`", markers.len());
    for (file, line) in &markers {
        let _ = write!(report, "\n  {file}:{line}");
    }
    eprintln!("{report}");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(
        markers.len(),
        OPT_OUTS,
        "the number of `{MARKER}` opt-outs changed: update OPT_OUTS"
    );
    // The extraction finds the commands of every doc that has them.
    for (file, found) in &files {
        let expected = [
            "README.md",
            "docs/INTEGRATING.md",
            "docs/EVIDENCE.md",
            "docs/WALKTHROUGH.md",
            "docs/PASS-FORMAT.md",
            "docs/DESIGN.md",
            "docs/reference-caller/README.md",
            "docs/review-suite.toml",
            "docs/reference-caller/caller.py",
            "docs/minimal-caller/minimal_caller.py",
        ]
        .contains(&file.as_str());
        assert!(!expected || *found > 0, "no command found in {file}");
    }
    assert!(checked > 150, "only {checked} commands found");
}

#[test]
fn a_stale_command_fails_with_its_file_and_line() {
    let doc = "Adopt it:\n\n```sh\nhallpass adopt --pass P\n```\n\nThen `hallpass status PASS`.\n\
               \n~~~sh\nleft=$(\"$hallpass_bin\" --json ledger show --tail 3 --pass P)\n\
               x=$(\"$hallpass_bin\" --json status \"$pass\" | jq .)\n~~~\n";
    let mut mentions = Vec::new();
    markdown_mentions("doc.md", doc, &mut mentions);
    let failing: Vec<(usize, String)> = mentions
        .iter()
        .filter_map(|m| {
            let argv = argv(&m.text)?;
            doc_problem(&argv, m.strict).map(|_| (m.line, m.text.clone()))
        })
        .collect();
    assert_eq!(
        failing,
        [
            (4, "hallpass adopt --pass P".to_owned()),
            (7, "hallpass status PASS".to_owned()),
            (11, "hallpass --json status \"$pass\" | jq .".to_owned())
        ]
    );
}
