#![cfg(feature = "cli")]
//! Help is the manual (bn-390w): everything a user needs is in `hallpass
//! help`. No help page, topic or message names a file under docs/; every
//! topic a message or page points at exists; pages stay short; and the
//! README's two-minute example is the real output.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const ROOT: &str = env!("CARGO_MANIFEST_DIR");

fn run(dir: &Path, args: &[&str]) -> (i32, String) {
    let out = Command::new(BIN)
        .args(args)
        .current_dir(dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .env("HOME", dir)
        .env_remove("HALLPASS_FORMAT")
        .env_remove("HALLPASS_UNSAFE_TEST_CLOCK")
        .output()
        .expect("hallpass");
    (
        out.status.code().expect("exit"),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn json(dir: &Path, args: &[&str]) -> Value {
    let mut all = vec!["--json"];
    all.extend_from_slice(args);
    let (code, out) = run(dir, &all);
    assert_eq!(code, 0, "{args:?}: {out}");
    serde_json::from_str(&out).expect("json")
}

fn names(list: &Value) -> Vec<String> {
    list.as_array()
        .expect("list")
        .iter()
        .map(|c| c["name"].as_str().expect("name").to_owned())
        .collect()
}

/// Every command path (`spend`, `ledger adopt`, a noun alone) and topic.
fn pages(dir: &Path) -> (Vec<String>, Vec<String>) {
    let root = json(dir, &["help"]);
    let mut commands = Vec::new();
    for name in names(&root["commands"]) {
        let verbs = names(&json(dir, &["help", &name])["commands"]);
        commands.push(name.clone());
        commands.extend(verbs.into_iter().map(|verb| format!("{name} {verb}")));
    }
    (commands, names(&root["topics"]))
}

/// Every text a user can read in help: each page short and in full, and
/// each topic.
fn help_texts(dir: &Path) -> Vec<(String, String)> {
    let (commands, topics) = pages(dir);
    let mut out = vec![("--help".to_owned(), run(dir, &["--help"]).1)];
    for page in commands.iter().chain(&topics) {
        let words: Vec<&str> = page.split(' ').collect();
        for verbose in [false, true] {
            let mut args = if verbose { vec!["--verbose"] } else { vec![] };
            args.push("help");
            args.extend(&words);
            let (code, text) = run(dir, &args);
            assert_eq!(code, 0, "{args:?}: {text}");
            out.push((args.join(" "), text));
        }
        let mut args = vec!["--json", "help"];
        args.extend(&words);
        out.push((args.join(" "), run(dir, &args).1));
    }
    out
}

/// Whether `text` names a Markdown file: `.md` not followed by a letter.
fn names_markdown(text: &str) -> bool {
    text.match_indices(".md").any(|(at, _)| {
        !text[at + 3..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
    })
}

#[test]
fn no_help_page_or_topic_names_a_docs_file() {
    let dir = tempfile::tempdir().expect("dir");
    for (page, text) in help_texts(dir.path()) {
        assert!(!text.contains("docs/"), "{page} names docs/: {text}");
        assert!(!names_markdown(&text), "{page} names a .md file: {text}");
    }
}

/// The string literals of a source file, roughly: every line that is not a
/// comment and does not include a file, with its text after the first `"`.
fn literal_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines().enumerate().filter_map(|(n, line)| {
        let code = line.trim_start();
        let comment = code.starts_with("//");
        let include = code.contains("include_str!") || code.contains("include_bytes!");
        // A test's fixture path is not a message.
        let fixture = code.contains("CARGO_MANIFEST_DIR");
        (!comment && !include && !fixture)
            .then(|| code.find('"').map(|at| (n + 1, &code[at..])))
            .flatten()
    })
}

#[test]
fn no_message_in_the_source_names_a_docs_file() {
    let mut failures = Vec::new();
    let mut stack = vec![PathBuf::from(ROOT).join("src")];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("src") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            // The test-only command_mentions modules read the docs on purpose.
            let test_only = path
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("command_mentions"));
            if path.extension().is_none_or(|e| e != "rs") || test_only {
                continue;
            }
            let text = fs::read_to_string(&path).expect("source");
            for (n, line) in literal_lines(&text) {
                if line.contains("docs/") || names_markdown(line) {
                    failures.push(format!("{}:{n}: {line}", path.display()));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Every `hallpass help WORDS` a text names, up to the end of its words.
fn help_mentions(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (at, _) in text.match_indices("hallpass help ") {
        let words: Vec<&str> = text[at + "hallpass help ".len()..]
            .split(|c: char| !(c.is_ascii_lowercase() || c == '-' || c == ' '))
            .next()
            .unwrap_or_default()
            .split(' ')
            .take_while(|w| !w.is_empty() && w.chars().all(|c| c.is_ascii_lowercase() || c == '-'))
            .collect();
        if !words.is_empty() {
            out.insert(words.join(" "));
        }
    }
    out
}

/// A mention names a page when some prefix of its words is a command or a
/// topic (`hallpass help witness, ...` or `hallpass help spend for ...`).
fn names_a_page(mention: &str, commands: &[String], topics: &[String]) -> bool {
    let words: Vec<&str> = mention.split(' ').collect();
    // `topics` lists the topics; it is a page of `help`, not a topic itself.
    words[0] == "topics"
        || (1..=words.len()).any(|n| {
            let page = words[..n].join(" ");
            commands.contains(&page) || topics.contains(&page)
        })
}

#[test]
fn every_topic_a_page_or_message_points_at_exists() {
    let dir = tempfile::tempdir().expect("dir");
    let (commands, topics) = pages(dir.path());
    assert!(topics.len() >= 10, "{topics:?}");
    let mut mentions = BTreeSet::new();
    for (_, text) in help_texts(dir.path()) {
        mentions.extend(help_mentions(&text));
    }
    // The topic each message's `More:` line names, as the source spells it.
    let source = fs::read_to_string(Path::new(ROOT).join("src/cli_topics.rs")).expect("source");
    let body = source
        .split("pub fn for_code")
        .nth(1)
        .expect("for_code")
        .split("\n}\n")
        .next()
        .expect("body");
    let from_codes: BTreeSet<String> = body
        .split("=> \"")
        .skip(1)
        .map(|rest| rest.split('"').next().expect("topic").to_owned())
        .collect();
    assert!(from_codes.len() >= 10, "{from_codes:?}");
    for topic in &from_codes {
        assert!(
            topics.contains(topic),
            "`More:` names {topic}, which is no topic"
        );
    }
    for mention in &mentions {
        if mention == "command" || mention == "topic" {
            continue;
        }
        assert!(
            names_a_page(mention, &commands, &topics),
            "`hallpass help {mention}` is neither a command nor a topic"
        );
    }
    // Every topic is listed by `hallpass help topics`, which `--help` points at.
    let (_, root) = run(dir.path(), &["help", "topics"]);
    for topic in &topics {
        assert!(
            root.contains(topic.as_str()),
            "`hallpass help topics` does not list {topic}"
        );
    }
}

#[test]
fn a_message_ends_with_the_topic_of_its_code() {
    let dir = tempfile::tempdir().expect("dir");
    let d = dir.path();
    let pass = readme_pass().replace("revoked = false", "revoked = true");
    fs::write(d.join("p.toml"), pass).expect("pass");
    settle(&d.join("p.toml"));
    let (code, out) = run(
        d,
        &["permits", "--pass", "p.toml", "--to", "192.0.2.10:5060/udp"],
    );
    assert_eq!(code, 2, "{out}");
    assert!(
        out.ends_with("More: `hallpass help revocation`.\n"),
        "{out}"
    );
    assert!(out.len() <= 600, "{out}");
    let (code, topic) = run(d, &["help", "revocation"]);
    assert_eq!(code, 0, "{topic}");
    assert!(topic.contains("revoked = true"), "{topic}");
}

#[test]
fn pages_are_short_and_workflows_have_at_most_five_steps() {
    let dir = tempfile::tempdir().expect("dir");
    let d = dir.path();
    let (commands, topics) = pages(d);
    let (_, root) = run(d, &["--help"]);
    assert!(root.len() <= 4600, "{} chars: {root}", root.len());
    for command in &commands {
        let words: Vec<&str> = command.split(' ').collect();
        let mut args = vec!["help"];
        args.extend(&words);
        let page = json(d, &args);
        let steps = page["steps"].as_array().expect("steps");
        assert!((1..=5).contains(&steps.len()), "{command}: {steps:?}");
        assert!(page["examples"][0].is_string(), "{command}");
        assert!(
            !page["next"].as_str().expect("next").is_empty(),
            "{command}"
        );
        let (_, text) = run(d, &args);
        assert!(text.len() <= 3000, "{command}: {} chars", text.len());
        assert_eq!(text.matches("\nExample\n").count(), 1, "{command}: {text}");
    }
    for topic in &topics {
        let (_, text) = run(d, &["help", topic]);
        assert!(text.len() <= 1600, "{topic}: {} chars", text.len());
        assert!(text.lines().count() <= 30, "{topic}: {text}");
    }
    let (code, out) = run(d, &["help", "no-such-topic"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("commands and topics"), "{out}");
}

fn readme() -> String {
    fs::read_to_string(Path::new(ROOT).join("README.md")).expect("README")
}

fn readme_pass() -> String {
    readme()
        .split("```toml\n")
        .nth(1)
        .expect("pass block")
        .split("```")
        .next()
        .expect("pass")
        .to_owned()
}

/// A pass file old enough to be read once, private.
fn settle(path: &Path) {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("mode");
    fs::File::options()
        .write(true)
        .open(path)
        .expect("open")
        .set_modified(SystemTime::now() - Duration::from_secs(60))
        .expect("backdate");
}

/// Whether a real line matches a README line, where `…` stands for any text.
fn matches(expected: &str, real: &str) -> bool {
    let parts: Vec<&str> = expected.split('…').collect();
    let mut rest = real;
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            let Some(after) = rest.strip_prefix(part) else {
                return false;
            };
            rest = after;
        } else if i + 1 == parts.len() {
            return rest.ends_with(part);
        } else {
            let Some(at) = rest.find(part) else {
                return false;
            };
            rest = &rest[at + part.len()..];
        }
    }
    rest.is_empty()
}

/// Whether `real` matches `expected`, where a line `…` alone stands for
/// any number of lines.
fn block_matches(expected: &[&str], real: &[&str]) -> bool {
    match expected.split_first() {
        None => real.is_empty(),
        Some((&"…", rest)) => (0..=real.len()).any(|n| block_matches(rest, &real[n..])),
        Some((line, rest)) => {
            real.first().is_some_and(|r| matches(line, r)) && block_matches(rest, &real[1..])
        }
    }
}

#[test]
fn the_readme_example_is_the_real_output() {
    let dir = tempfile::tempdir().expect("dir");
    let d = dir.path();
    fs::write(d.join("engagement.pass.toml"), readme_pass()).expect("pass");
    settle(&d.join("engagement.pass.toml"));
    let text = readme();
    // The sample is the README's one `console` block.
    let sample = text
        .split("```console\n")
        .nth(1)
        .expect("the README has no ```console block")
        .split("```")
        .next()
        .expect("sample");
    assert!(
        sample.matches("\n$ ").count() >= 4 && sample.starts_with("$ "),
        "the README's console block has too few `$ ` commands to check:\n{sample}"
    );
    let bin = Path::new(BIN).parent().expect("bin dir");
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut failures = Vec::new();
    for step in sample.split("$ ").skip(1) {
        let (command, expected) = step.split_once('\n').expect("command line");
        let out = Command::new("sh")
            .arg("-c")
            .arg(format!("{{ {command}; }} 2>&1"))
            .current_dir(d)
            .env("PATH", &path)
            .env("XDG_STATE_HOME", d.join("state"))
            .env("HOME", d)
            .env("HALLPASS_UNSAFE_TEST_CLOCK", "2026-11-20T09:00:00Z")
            .env_remove("HALLPASS_FORMAT")
            .output()
            .expect("sh");
        let real = String::from_utf8_lossy(&out.stdout);
        let real: Vec<&str> = real
            .lines()
            // The test clock's notes: a release build prints neither.
            .filter(|l| {
                !l.starts_with("hallpass: WARNING: test clock") && !l.starts_with("REHEARSAL: ")
            })
            .collect();
        let expected: Vec<&str> = expected.lines().filter(|l| !l.is_empty()).collect();
        if !block_matches(&expected, &real) {
            failures.push(format!(
                "$ {command}\nREADME:\n{}\nreal:\n{}",
                expected.join("\n"),
                real.join("\n")
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}
