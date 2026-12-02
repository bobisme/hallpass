//! bn-152y: every path and command a message shows a human is shell-quoted
//! by the one helper, and human text shows a short form of a derived pass id.
//!
//! The pass here is `a dir/bob's test.pass.toml`: a space and an apostrophe.
//! A broad set of failure and recovery scenarios runs against it, in text,
//! `--verbose` text and JSON, and the output must show the path only in its
//! POSIX single-quoted form, wherever it appears (a `Next:` line, a prose
//! bullet, a detail line, a `--verbose` doctor step, a JSON message). Every
//! command a message shows must split with a POSIX shell word-splitter into
//! an argv the CLI accepts, with the real path as its path argument, and
//! doctor's `Next:` must do, run through `sh -c` exactly as printed, what the
//! `next` argv of doctor's JSON says.

#![cfg(feature = "cli")]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const NOW: &str = "2026-11-20T09:00:00Z";
const TO: &str = "192.0.2.10:5060/udp";
/// The pass, relative to the working directory.
const PASS: &str = "a dir/bob's test.pass.toml";
/// How the path must appear in a message.
const PASS_QUOTED: &str = "'a dir/bob'\\''s test.pass.toml'";

fn pass_text(id: &str, revoked: bool) -> String {
    format!(
        r#"format = 1
id = "{id}"
name = "Quoting fixture"

[approval]
owner = "Pat Owner, Example Corp"
reference = "email of 2026-11-18"
operator = "Sam Tester"
valid_from = 2026-11-20T08:00:00Z
valid_until = 2026-11-20T17:00:00Z
revoked = {revoked}

[[destination]]
label = "sip-edge"
address = "192.0.2.10"
protocol = "udp"
ports = 5060

[ceilings]
calls = 100
"#
    )
}

struct Out {
    code: i32,
    text: String,
    json: Option<Value>,
}

struct Fx {
    tmp: tempfile::TempDir,
    state: PathBuf,
    argv_log: PathBuf,
}

/// Every run of every scenario, labelled.
type Corpus = Vec<(String, Out)>;

impl Fx {
    fn new() -> Self {
        Self::with(&pass_text("quoting-2026-11", false), "home/state")
    }

    fn with(pass: &str, state: &str) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        fs::create_dir(root.join("a dir")).expect("dir");
        fs::create_dir_all(root.join("home")).expect("home");
        fs::create_dir(root.join("bin")).expect("bin");
        let argv_log = root.join("argv.log");
        // Each command a step may run is wrapped, to record the words the
        // shell gave it before it runs the real one.
        for name in ["hallpass", "chmod", "cp", "rm", "sed", "fuser", "mv"] {
            let real = if name == "hallpass" {
                BIN.to_owned()
            } else {
                ["/usr/bin", "/bin"]
                    .iter()
                    .map(|d| format!("{d}/{name}"))
                    .find(|p| Path::new(p).exists())
                    .unwrap_or_else(|| format!("/usr/bin/{name}"))
            };
            let wrapper = root.join("bin").join(name);
            fs::write(
                &wrapper,
                format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$#\" >> '{log}'\nfor a in \"$@\"; do printf '%s\\0' \"$a\" >> '{log}'; done\nprintf '\\n' >> '{log}'\nexec '{real}' \"$@\"\n",
                    log = argv_log.display()
                ),
            )
            .expect("wrapper");
            fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let fx = Self {
            state: root.join(state),
            tmp,
            argv_log,
        };
        fs::create_dir_all(&fx.state).expect("state");
        fx.write_pass(PASS, pass);
        fx
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root().join(rel)
    }

    fn write_pass(&self, rel: &str, text: &str) {
        let p = self.path(rel);
        if p.exists() {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        fs::write(&p, text).expect("write pass");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).expect("chmod");
        fs::File::options()
            .write(true)
            .open(&p)
            .expect("open")
            .set_modified(SystemTime::now() - Duration::from_secs(3600))
            .expect("backdate");
    }

    fn ledger(&self) -> PathBuf {
        self.path(&format!("{PASS}.ledger"))
    }

    fn command(&self, program: &str, args: &[String]) -> Command {
        let mut c = Command::new(program);
        c.args(args)
            .current_dir(self.root())
            .env_remove("HALLPASS_FORMAT")
            .env("HOME", self.path("home"))
            .env("XDG_STATE_HOME", &self.state)
            .env("HALLPASS_UNSAFE_TEST_CLOCK", NOW)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    self.path("bin").display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            );
        c
    }

    /// Run the real binary, in text, or with `--format json` when `json`.
    fn run(&self, json: bool, args: &[&str]) -> Out {
        let mut all: Vec<String> = Vec::new();
        if json {
            all.extend(["--format".to_owned(), "json".to_owned()]);
        }
        all.extend(args.iter().map(|a| (*a).to_owned()));
        let out = self.command(BIN, &all).output().expect("run hallpass");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        Out {
            code: out.status.code().expect("exit code"),
            json: if json {
                serde_json::from_str(&stdout).ok()
            } else {
                None
            },
            text: format!("{stdout}{stderr}"),
        }
    }

    fn spend(&self, reference: &str) -> Out {
        self.run(
            false,
            &[
                "spend",
                "--pass",
                PASS,
                "calls",
                "--to",
                TO,
                "--caller-ref",
                reference,
            ],
        )
    }

    fn spend_ok(&self, n: usize) {
        for i in 1..=n {
            let out = self.spend(&format!("run-{i}"));
            assert_eq!(out.code, 0, "{}", out.text);
        }
    }

    /// The standard probes, in text, verbose text and JSON.
    fn probes(&self, name: &str, corpus: &mut Corpus) {
        let probes: [&[&str]; 7] = [
            &["doctor", "--pass", PASS],
            &["status", "--pass", PASS],
            &["check", "--pass", PASS],
            &["permits", "--pass", PASS, "--to", TO],
            &["ledger", "show", "--pass", PASS],
            &["pass", "digest", "--pass", PASS],
            &[
                "spend",
                "--pass",
                PASS,
                "calls",
                "--to",
                TO,
                "--caller-ref",
                "probe-ref",
            ],
        ];
        for args in probes {
            for (mode, json) in [("text", false), ("json", true)] {
                for verbose in [false, true] {
                    let mut full: Vec<&str> = Vec::new();
                    if verbose {
                        full.push("--verbose");
                    }
                    full.extend(args);
                    let out = self.run(json, &full);
                    corpus.push((format!("{name}: {mode} {}", full.join(" ")), out));
                }
            }
        }
    }

    /// A step with its own label.
    fn step(&self, name: &str, args: &[&str], corpus: &mut Corpus) -> Out {
        let text = self.run(false, args);
        let json = self.run(true, args);
        let label = format!("{name}: {}", args.join(" "));
        let reply = Out {
            code: json.code,
            text: json.text.clone(),
            json: json.json.clone(),
        };
        corpus.push((format!("{label} (text)"), text));
        corpus.push((format!("{label} (json)"), json));
        reply
    }
}

// ----- the shell word-splitter -----

/// POSIX word splitting of one command line: single quotes, double quotes
/// with backslash escapes of `"`, `\`, `$` and the backtick, and a backslash
/// outside quotes. It stops at a backtick outside quotes. Returns the words,
/// whether the text ended inside a quote, and where it stopped.
fn split_words(text: &str) -> (Vec<String>, bool, usize) {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut has_word = false;
    let mut chars = text.char_indices();
    let mut stop = text.len();
    while let Some((at, c)) = chars.next() {
        match c {
            '`' => {
                stop = at;
                break;
            }
            '\'' => {
                has_word = true;
                loop {
                    match chars.next() {
                        Some((_, '\'')) => break,
                        Some((_, q)) => word.push(q),
                        None => return (words, true, text.len()),
                    }
                }
            }
            '"' => {
                has_word = true;
                loop {
                    match chars.next() {
                        Some((_, '"')) => break,
                        Some((_, '\\')) => match chars.next() {
                            Some((_, e @ ('"' | '\\' | '$' | '`'))) => word.push(e),
                            Some((_, e)) => {
                                word.push('\\');
                                word.push(e);
                            }
                            None => return (words, true, text.len()),
                        },
                        Some((_, q)) => word.push(q),
                        None => return (words, true, text.len()),
                    }
                }
            }
            '\\' => {
                has_word = true;
                if let Some((_, e)) = chars.next() {
                    word.push(e);
                }
            }
            c if c.is_whitespace() => {
                if has_word {
                    words.push(std::mem::take(&mut word));
                    has_word = false;
                }
            }
            c => {
                has_word = true;
                word.push(c);
            }
        }
    }
    if has_word {
        words.push(word);
    }
    (words, false, stop)
}

/// Words of prose that end a command written inside a sentence.
const STOP: &[&str] = &[
    "again", "then", "and", "or", "to", "with", "so", "which", "before", "first", "for", "if",
    "after", "instead", "when", "that", "it", "is", "shows", "adds", "removes", "checks", "starts",
    "records", "keeps", "carries", "names", "prints", "records:", "in", "on", "at", "as", "but",
    "while", "because", "will", "does", "do", "not", "from", "the", "this", "run",
];

/// The commands in `text` that name the pass: from `hallpass`, `mv`,
/// `chmod` or `fuser`, up to the end of the sentence.
fn commands(text: &str) -> Vec<(String, Vec<String>)> {
    let mut found = Vec::new();
    for line in text.lines() {
        for lead in ["hallpass ", "mv -n ", "chmod ", "fuser "] {
            for (at, _) in line.match_indices(lead) {
                let before = line[..at].chars().last();
                if before.is_some_and(|b| b.is_alphanumeric() || b == '-' || b == '/') {
                    continue;
                }
                let rest = &line[at..];
                let (words, open, _) = split_words(rest);
                if open {
                    // A raw path in prose: `unquoted` reports it.
                    continue;
                }
                // Cut at the end of the sentence or at a word of prose.
                let mut kept = Vec::new();
                for (i, w) in words.into_iter().enumerate() {
                    if i > 1 && STOP.contains(&w.as_str()) {
                        break;
                    }
                    let ends = !w.chars().all(|c| c == '.')
                        && w.ends_with(['.', ',', ';', ')', ':'])
                        && i > 0;
                    if ends {
                        kept.push(w.trim_end_matches(['.', ',', ';', ')', ':']).to_owned());
                        break;
                    }
                    kept.push(w);
                }
                if kept.iter().any(|w| w.contains("test.pass.toml")) {
                    found.push((rest.to_owned(), kept));
                }
            }
        }
    }
    found
}

// ----- the checks -----

/// Walk back from `at` over the characters of one unquoted path word, and
/// return the character before it.
fn char_before_word(text: &str, at: usize) -> Option<char> {
    text[..at]
        .chars()
        .rev()
        .find(|c| !(c.is_alphanumeric() || "/._-".contains(*c)))
}

/// Where `text` shows the path in a form a shell would split: nowhere. Each
/// violation is the line that has it.
fn unquoted(text: &str) -> Vec<String> {
    let mut bad = Vec::new();
    for line in text.lines() {
        let mut why = Vec::new();
        if line.contains("bob's") {
            why.push("the raw `bob's`");
        }
        if line
            .match_indices("test.pass.toml")
            .any(|(at, _)| !line[..at].ends_with("'\\''s "))
        {
            why.push("`test.pass.toml` without the quoted `bob'\\''s `");
        }
        if line.match_indices("a dir").any(|(at, _)| {
            !line[at + 5..].starts_with("ect") && char_before_word(line, at) != Some('\'')
        }) {
            why.push("`a dir` outside single quotes");
        }
        if line.contains("o'dd")
            || line
                .match_indices("dd state")
                .any(|(at, _)| !line[..at].ends_with("o'\\''"))
        {
            why.push("the state directory is not quoted");
        }
        if !why.is_empty() {
            bad.push(format!("{} in: {}", why.join(", "), line.trim()));
        }
    }
    bad
}

/// A JSON string that is one path and nothing else (a data field): the path
/// has a space, so it is three words at most.
fn is_bare_path(s: &str) -> bool {
    (s == "a dir" || s.contains("a dir/") || s.contains("o'dd state/"))
        && !s.contains(". ")
        && !s.contains(": ")
        && !s.contains(", ")
        && !s.contains("; ")
}

fn json_strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|v| json_strings(v, out)),
        Value::Object(o) => o.values().for_each(|v| json_strings(v, out)),
        _ => {}
    }
}

/// Run `argv` (a hallpass command with `--help` added) against the real CLI.
fn cli_accepts(fx: &Fx, argv: &[String]) -> Result<(), String> {
    let numeric = [
        "--adoption",
        "--lock-timeout-ms",
        "--n",
        "--tail",
        "--since",
        "--duration",
        "--seq",
    ];
    let mut given: Vec<String> = Vec::new();
    for w in &argv[1..] {
        let placeholder = w == "..."
            || w.starts_with('<')
            || (w.chars().any(|c| c.is_ascii_uppercase())
                && w.chars()
                    .all(|c| c.is_ascii_uppercase() || "._-:=".contains(c)));
        given.push(if placeholder {
            if given.last().is_some_and(|a| numeric.contains(&a.as_str())) {
                "1".to_owned()
            } else {
                "x".to_owned()
            }
        } else {
            w.clone()
        });
    }
    given.push("--help".to_owned());
    let out = fx.command(BIN, &given).output().expect("run");
    if out.status.code() == Some(0) {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr)
            .lines()
            .next()
            .unwrap_or("")
            .to_owned())
    }
}

const TOP: &[&str] = &[
    "init", "check", "status", "permits", "spend", "doctor", "pass", "ledger", "audit", "archive",
];

/// Fail with each distinct violation once, with the first run that showed it.
fn report(failures: Vec<(String, String)>) {
    let mut seen = std::collections::BTreeMap::new();
    for (label, why) in failures {
        seen.entry(why).or_insert(label);
    }
    let lines: Vec<String> = seen
        .iter()
        .map(|(why, label)| format!("[{label}] {why}"))
        .collect();
    assert!(
        lines.is_empty(),
        "{} distinct problems:\n{}",
        lines.len(),
        lines.join("\n")
    );
}

/// Check one corpus: no unquoted path, every command splits to an argv the
/// CLI accepts with the real path.
fn audit(fx: &Fx, corpus: &Corpus) {
    let mut failures: Vec<(String, String)> = Vec::new();
    let mut checked = 0;
    for (label, out) in corpus {
        let mut texts: Vec<String> = Vec::new();
        if let Some(json) = &out.json {
            let mut strings = Vec::new();
            json_strings(json, &mut strings);
            // A data field holds the path as it is, never shell-quoted.
            for s in strings.iter().filter(|s| is_bare_path(s)) {
                if s.starts_with('\'') && s.ends_with('\'') {
                    failures.push((label.clone(), format!("a JSON field is shell-quoted: {s}")));
                }
            }
            texts.extend(strings.into_iter().filter(|s| !is_bare_path(s)));
        } else {
            texts.push(out.text.clone());
        }
        for text in &texts {
            for why in unquoted(text) {
                failures.push((label.clone(), why));
            }
            for (shown, words) in commands(text) {
                checked += 1;
                for w in words.iter().filter(|w| w.contains("test.pass.toml")) {
                    let real = w
                        .strip_prefix(PASS)
                        .or_else(|| w.strip_prefix(&format!("{}/{PASS}", fx.root().display())));
                    let ok = real.is_some_and(|tail| {
                        tail.chars()
                            .all(|c| c.is_alphanumeric() || "._-".contains(c))
                    });
                    if !ok {
                        failures.push((
                            label.clone(),
                            format!("`{shown}` has the path argument {w:?}, not the real path"),
                        ));
                    }
                }
                match words[0].as_str() {
                    "hallpass" if words.get(1).is_some_and(|w| TOP.contains(&w.as_str())) => {
                        if let Err(e) = cli_accepts(fx, &words) {
                            failures.push((
                                label.clone(),
                                format!("`{shown}` ({words:?}) is not accepted: {e}"),
                            ));
                        }
                    }
                    "mv" if words.len() != 4 => {
                        failures.push((
                            label.clone(),
                            format!("`{shown}` is not `mv -n A B`: {words:?}"),
                        ));
                    }
                    "chmod" if words.len() != 3 => {
                        failures.push((
                            label.clone(),
                            format!("`{shown}` is not `chmod MODE PATH`: {words:?}"),
                        ));
                    }
                    _ => {}
                }
            }
        }
    }
    assert!(checked > 0, "no command with the pass was shown");
    report(failures);
}

/// Run doctor's `Next:` exactly as printed through `sh -c`, and check it
/// runs the argv of doctor's JSON `next`, with the same result.
fn next_runs_as_printed(fx: &Fx, name: &str) {
    let json = fx.run(true, &["doctor", "--pass", PASS]);
    let text = fx.run(false, &["doctor", "--pass", PASS]);
    let Some(reply) = &json.json else {
        panic!("{name}: doctor is not JSON: {}", json.text);
    };
    // The reason placeholder `<TEXT>` is the one word the operator fills
    // in, in the argv and in the printed line alike.
    let next: Vec<String> = reply["next"].as_array().map_or_default(|a| {
        a.iter()
            .map(|w| w.as_str().expect("word"))
            .map(|w| if w == "<TEXT>" { "a reason" } else { w }.to_owned())
            .collect()
    });
    if next.is_empty()
        && reply["next_step"]
            .as_str()
            .is_some_and(|s| s.contains("You must decide"))
    {
        // An operator decision: nothing to paste (bn-29vs).
        assert!(
            text.text.contains("Next: no command."),
            "{name}: {}",
            text.text
        );
        return;
    }
    assert!(
        !next.is_empty(),
        "{name}: doctor names no next command: {}",
        json.text
    );
    let line = text
        .text
        .lines()
        .find_map(|l| l.strip_prefix("Next: "))
        .unwrap_or_else(|| panic!("{name}: no Next line in {}", text.text))
        .replace("<TEXT>", "'a reason'");
    let line = line.as_str();
    fs::write(&fx.argv_log, "").expect("reset log");
    let shell = fx
        .command("sh", &["-c".to_owned(), line.to_owned()])
        .output()
        .expect("sh");
    let log = fs::read(&fx.argv_log).expect("log");
    let log = String::from_utf8_lossy(&log);
    let mut lines = log.split('\n');
    let count: usize = lines
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("{name}: `sh -c` ran no wrapped command for {line:?}"));
    let seen: Vec<&str> = lines.next().unwrap_or("").split('\0').take(count).collect();
    assert_eq!(
        seen,
        next[1..].iter().map(String::as_str).collect::<Vec<_>>(),
        "{name}: `sh -c` ran other words than doctor's next {next:?} for the line {line:?}"
    );
    if next[0] == "hallpass" && !next.iter().any(|w| w == "--token") {
        // A read-only command: the same words run directly give the same
        // output and exit code.
        let direct = fx.command(BIN, &next[1..]).output().expect("direct");
        assert_eq!(shell.status.code(), direct.status.code(), "{name}: {line}");
        assert_eq!(
            String::from_utf8_lossy(&shell.stdout),
            String::from_utf8_lossy(&direct.stdout),
            "{name}: {line}"
        );
    } else {
        // A fix: it worked, and doctor has moved on from that problem.
        assert_eq!(shell.status.code(), Some(0), "{name}: {line}");
        let after = fx.run(true, &["doctor", "--pass", PASS]);
        let after = after.json.expect("json");
        assert_ne!(
            after["problem"], reply["problem"],
            "{name}: {line} changed nothing"
        );
    }
}

fn token_of(out: &Out) -> String {
    out.json
        .as_ref()
        .and_then(|j| j["token"].as_str())
        .unwrap_or_else(|| panic!("no token in {}", out.text))
        .to_owned()
}

// ----- the scenarios -----

fn finish(fx: &Fx, _name: &str, corpus: &Corpus) {
    audit(fx, corpus);
}

#[test]
fn a_pass_in_the_wrong_mode_and_a_read_only_ledger() {
    let fx = Fx::new();
    let mut corpus = Vec::new();
    fx.probes("no ledger", &mut corpus);
    fx.spend_ok(2);
    let p = fx.path(PASS);
    fs::set_permissions(&p, fs::Permissions::from_mode(0o666)).expect("chmod");
    fx.probes("pass mode 0666", &mut corpus);
    next_runs_as_printed(&fx, "pass mode");
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).expect("chmod");
    fx.probes("pass mode 0644", &mut corpus);
    finish(&fx, "mode", &corpus);
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).expect("chmod");
    let mut corpus = Vec::new();
    fs::set_permissions(fx.ledger(), fs::Permissions::from_mode(0o400)).expect("chmod");
    fx.probes("read-only ledger", &mut corpus);
    next_runs_as_printed(&fx, "ledger mode");
    fs::set_permissions(fx.ledger(), fs::Permissions::from_mode(0o644)).expect("chmod");
    fx.probes("ledger mode 0644", &mut corpus);
    fs::set_permissions(fx.ledger(), fs::Permissions::from_mode(0o600)).expect("chmod");
    finish(&fx, "ledger mode", &corpus);
}

#[test]
fn an_unwritable_or_shared_directory() {
    let fx = Fx::new();
    let mut corpus = Vec::new();
    let dir = fx.path("a dir");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).expect("chmod");
    fx.probes("read-only directory", &mut corpus);
    next_runs_as_printed(&fx, "read-only directory");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).expect("chmod");
    fx.probes("world-writable directory", &mut corpus);
    next_runs_as_printed(&fx, "shared directory");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
    finish(&fx, "directory", &corpus);
}

#[test]
fn a_torn_tail_and_its_repair() {
    let fx = Fx::new();
    fx.spend_ok(2);
    let mut corpus = Vec::new();
    let mut ledger = fs::read(fx.ledger()).expect("ledger");
    ledger.extend_from_slice(b"{\"seq\":3,\"torn");
    fs::write(fx.ledger(), ledger).expect("tear");
    fx.probes("torn tail", &mut corpus);
    next_runs_as_printed(&fx, "torn tail");
    for flag in ["--drop-torn-tail", "--restore-final-newline"] {
        let preview = fx.step(
            "repair preview",
            &["ledger", "repair", "--pass", PASS, flag, "--preview"],
            &mut corpus,
        );
        if preview.code == 0 {
            let token = token_of(&preview);
            fx.step(
                "repair",
                &["ledger", "repair", "--pass", PASS, flag, "--token", &token],
                &mut corpus,
            );
        }
    }
    fx.probes("after the repair", &mut corpus);
    finish(&fx, "torn", &corpus);
}

#[test]
fn a_missing_ledger_and_its_adoption() {
    let fx = Fx::new();
    fx.spend_ok(2);
    let mut corpus = Vec::new();
    let aside = fx.path("a dir/bob's test.pass.toml.ledger.kept");
    fs::rename(fx.ledger(), &aside).expect("move");
    fx.probes("missing ledger", &mut corpus);
    next_runs_as_printed(&fx, "missing ledger");
    let preview = fx.step(
        "adopt preview",
        &["ledger", "adopt", "--pass", PASS, "--preview"],
        &mut corpus,
    );
    assert_eq!(preview.code, 0, "{}", preview.text);
    let token = token_of(&preview);
    fx.step(
        "adopt",
        &[
            "ledger",
            "adopt",
            "--pass",
            PASS,
            "--reason",
            "the ledger was lost",
            "--token",
            &token,
        ],
        &mut corpus,
    );
    fx.probes("after the adoption", &mut corpus);
    // The adoption left the old ledger's references open.
    fx.step(
        "references",
        &["ledger", "references", "--pass", PASS],
        &mut corpus,
    );
    finish(&fx, "missing", &corpus);
}

#[test]
fn a_changed_and_a_damaged_ledger() {
    let fx = Fx::new();
    fx.spend_ok(3);
    let mut corpus = Vec::new();
    let original = fs::read_to_string(fx.ledger()).expect("ledger");
    fs::write(fx.ledger(), original.replacen("run-2", "run-9", 1)).expect("edit");
    fx.probes("changed ledger", &mut corpus);
    next_runs_as_printed(&fx, "changed ledger");
    fx.step(
        "backups",
        &[
            "ledger",
            "backups",
            "--pass",
            PASS,
            "a dir/bob's test.pass.toml.ledger",
        ],
        &mut corpus,
    );
    fx.step(
        "backups, a missing copy",
        &[
            "ledger",
            "backups",
            "--pass",
            PASS,
            "a dir/bob's no copy.ledger",
        ],
        &mut corpus,
    );
    let preview = fx.step(
        "adopt preview",
        &["ledger", "adopt", "--pass", PASS, "--preview"],
        &mut corpus,
    );
    if preview.code == 0 {
        let token = token_of(&preview);
        fx.step(
            "adopt in place",
            &[
                "ledger",
                "adopt",
                "--pass",
                PASS,
                "--reason",
                "no backup",
                "--token",
                &token,
            ],
            &mut corpus,
        );
    }
    finish(&fx, "changed", &corpus);

    let fx = Fx::new();
    fx.spend_ok(3);
    let mut corpus = Vec::new();
    let original = fs::read_to_string(fx.ledger()).expect("ledger");
    let damaged: String = original
        .split_inclusive('\n')
        .enumerate()
        .map(|(i, l)| {
            if i == 2 {
                "not json\n".to_owned()
            } else {
                l.to_owned()
            }
        })
        .collect();
    fs::write(fx.ledger(), damaged).expect("damage");
    fx.probes("damaged ledger", &mut corpus);
    next_runs_as_printed(&fx, "damaged ledger");
    finish(&fx, "damaged", &corpus);
}

#[test]
fn a_revoked_pass_and_a_changed_id() {
    let fx = Fx::new();
    fx.spend_ok(2);
    let mut corpus = Vec::new();
    fx.write_pass(PASS, &pass_text("quoting-2026-11", true));
    fx.probes("revoked", &mut corpus);
    fx.write_pass(PASS, &pass_text("another-2026-11", false));
    fx.probes("another id", &mut corpus);
    finish(&fx, "revoked", &corpus);
}

#[test]
fn a_lost_witness_a_copied_ledger_and_a_second_pass_file() {
    let fx = Fx::new();
    fx.spend_ok(2);
    let mut corpus = Vec::new();
    fx.write_pass(
        "a dir/bob's copy.pass.toml",
        &pass_text("quoting-2026-11", false),
    );
    fs::copy(fx.ledger(), fx.path("a dir/bob's copy.pass.toml.ledger")).expect("copy");
    let copy = "a dir/bob's copy.pass.toml";
    for args in [
        &["doctor", "--pass", copy][..],
        &["status", "--pass", copy][..],
        &["ledger", "show", "--pass", copy][..],
    ] {
        fx.step("second pass file", args, &mut corpus);
    }
    // The witness is gone: the ledger reads as copied here.
    for entry in fs::read_dir(&fx.state).expect("state") {
        let dir = entry.expect("entry").path();
        for f in fs::read_dir(&dir).expect("dir") {
            let f = f.expect("file").path();
            if f.extension().is_some_and(|e| e == "state") {
                fs::remove_file(f).expect("remove");
            }
        }
    }
    fx.probes("no witness", &mut corpus);
    next_runs_as_printed(&fx, "no witness");
    let preview = fx.step(
        "adopt preview",
        &["ledger", "adopt", "--pass", PASS, "--preview"],
        &mut corpus,
    );
    if preview.code == 0 {
        let token = token_of(&preview);
        fx.step(
            "adopt",
            &[
                "ledger",
                "adopt",
                "--pass",
                PASS,
                "--reason",
                "copied here",
                "--token",
                &token,
            ],
            &mut corpus,
        );
    }
    finish(&fx, "witness", &corpus);
}

#[test]
fn a_checkpoint_and_a_rolled_back_ledger() {
    let fx = Fx::new();
    fx.spend_ok(2);
    let mut corpus = Vec::new();
    let cp = "a dir/bob's checkpoint.json";
    fx.step(
        "checkpoint",
        &["ledger", "checkpoint", "--pass", PASS, "--output", cp],
        &mut corpus,
    );
    fx.step(
        "checkpoint again",
        &["ledger", "checkpoint", "--pass", PASS, "--output", cp],
        &mut corpus,
    );
    fx.spend_ok(0);
    let out = fx.spend("run-3");
    assert_eq!(out.code, 0, "{}", out.text);
    fx.step(
        "verify",
        &["ledger", "verify", "--pass", PASS, "--checkpoint", cp],
        &mut corpus,
    );
    fx.step(
        "doctor with the checkpoint",
        &["doctor", "--pass", PASS, "--checkpoint", cp],
        &mut corpus,
    );
    // Roll the ledger back to two lines.
    let text = fs::read_to_string(fx.ledger()).expect("ledger");
    let kept: String = text.split_inclusive('\n').take(3).collect();
    fs::write(fx.ledger(), kept).expect("roll back");
    fx.step(
        "verify rolled back",
        &["ledger", "verify", "--pass", PASS, "--checkpoint", cp],
        &mut corpus,
    );
    fx.step(
        "doctor rolled back",
        &["doctor", "--pass", PASS, "--checkpoint", cp],
        &mut corpus,
    );
    fx.step(
        "missing checkpoint",
        &[
            "ledger",
            "verify",
            "--pass",
            PASS,
            "--checkpoint",
            "a dir/bob's none.json",
        ],
        &mut corpus,
    );
    fx.probes("rolled back", &mut corpus);
    next_runs_as_printed(&fx, "rolled back");
    finish(&fx, "checkpoint", &corpus);
}

#[test]
fn a_state_directory_that_cannot_be_used() {
    let fx = Fx::with(&pass_text("quoting-2026-11", false), "o'dd state");
    fx.spend_ok(1);
    let mut corpus = Vec::new();
    fx.probes("odd state directory", &mut corpus);
    let dir = fx.state.clone();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).expect("chmod");
    fx.probes("read-only state directory", &mut corpus);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
    for entry in fs::read_dir(&dir).expect("state") {
        let sub = entry.expect("entry").path();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o500)).expect("chmod");
        fx.probes("read-only witness directory", &mut corpus);
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).expect("chmod");
    }
    finish(&fx, "state", &corpus);
}

#[test]
fn a_link_a_directory_and_a_bad_pass() {
    let fx = Fx::new();
    let mut corpus = Vec::new();
    std::os::unix::fs::symlink(fx.path(PASS), fx.path("a dir/bob's link.pass.toml")).expect("link");
    fs::create_dir(fx.path("a dir/bob's folder.pass.toml")).expect("dir");
    fs::write(fx.path("a dir/bob's bad.pass.toml"), "format = 1\n").expect("bad");
    fs::set_permissions(
        fx.path("a dir/bob's bad.pass.toml"),
        fs::Permissions::from_mode(0o600),
    )
    .expect("chmod");
    for pass in [
        "a dir/bob's link.pass.toml",
        "a dir/bob's folder.pass.toml",
        "a dir/bob's bad.pass.toml",
        "a dir/bob's missing.pass.toml",
    ] {
        for args in [
            ["check", "--pass", pass],
            ["status", "--pass", pass],
            ["doctor", "--pass", pass],
        ] {
            fx.step("bad pass", &args, &mut corpus);
        }
    }
    // The messages name other files than PASS: the checks below accept any
    // `bob's` path in the single-quoted form.
    let mut failures: Vec<(String, String)> = Vec::new();
    for (label, out) in &corpus {
        let text = out.json.as_ref().map_or_else(
            || out.text.clone(),
            |j| {
                let mut s = Vec::new();
                json_strings(j, &mut s);
                s.into_iter()
                    .filter(|s| !is_bare_path(s))
                    .collect::<Vec<_>>()
                    .join("\n")
            },
        );
        for why in unquoted(&text) {
            failures.push((label.clone(), why));
        }
    }
    report(failures);
}

#[test]
fn an_absolute_path_is_quoted_whole() {
    let fx = Fx::new();
    fx.spend_ok(1);
    let abs = fx.path(PASS).display().to_string();
    let mut corpus = Vec::new();
    fs::set_permissions(fx.path(PASS), fs::Permissions::from_mode(0o644)).expect("chmod");
    let out = fx.run(false, &["doctor", "--pass", &abs]);
    corpus.push(("absolute, mode".to_owned(), out));
    fs::set_permissions(fx.path(PASS), fs::Permissions::from_mode(0o600)).expect("chmod");
    fs::write(fx.ledger(), "").expect("empty");
    let out = fx.run(false, &["doctor", "--verbose", "--pass", &abs]);
    corpus.push(("absolute, damaged".to_owned(), out));
    audit(&fx, &corpus);
}

#[test]
fn the_path_is_quoted_the_way_the_tests_expect() {
    // The test's own splitter and its expected spelling agree.
    let (words, open, _) = split_words(PASS_QUOTED);
    assert_eq!((words, open), (vec![PASS.to_owned()], false));
    let (words, _, _) =
        split_words("hallpass doctor --pass 'a dir/bob'\\''s test.pass.toml' again");
    assert_eq!(words[3], PASS);
    assert_eq!(
        unquoted("run chmod 600 a dir/bob's test.pass.toml").len(),
        1
    );
    assert_eq!(
        unquoted(&format!("run chmod 600 {PASS_QUOTED}")),
        [] as [std::string::String; 0]
    );
}

// ----- short pass ids -----

/// The id `pass id` derives from the fixture's owner and reference.
fn derived_id() -> String {
    let out = Command::new(BIN)
        .args([
            "pass",
            "id",
            "--owner",
            "Pat Owner, Example Corp",
            "--reference",
            "email of 2026-11-18",
        ])
        .output()
        .expect("pass id");
    let id = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    assert!(id.starts_with("hp1-") && id.len() == 56, "{id}");
    id
}

/// `text` without the places a full id is meant to be copied from: a state
/// or lock file name, and the `restore id = "..."` line that goes in a pass.
fn without_copyable_ids(text: &str, id: &str) -> String {
    text.replace(&format!("/{id}."), "/")
        .replace(&format!("id = \"{id}\""), "")
}

/// Every run of one derived-id scenario shows the short form in text and the
/// full id in JSON, the ledger and `--verbose`.
fn short_id_runs(fx: &Fx, id: &str, corpus: &mut Corpus) {
    let short = &id[..20];
    for args in [
        &["status", "--pass", PASS][..],
        &["doctor", "--pass", PASS][..],
        &["check", "--pass", PASS][..],
        &["permits", "--pass", PASS, "--to", TO][..],
        &["ledger", "show", "--pass", PASS][..],
        &[
            "spend",
            "--pass",
            PASS,
            "calls",
            "--to",
            TO,
            "--caller-ref",
            "probe",
        ][..],
        &["pass", "lint", "--pass", PASS][..],
        &["pass", "coverage", "--pass", PASS][..],
    ] {
        let text = fx.run(false, args);
        let long = fx.run(false, &[&["--verbose"], args].concat());
        let json = fx.run(true, args);
        let label = args.join(" ");
        let bare = without_copyable_ids(&text.text, id);
        assert!(
            !bare.contains(id),
            "{label}: the full id in human text:\n{}",
            text.text
        );
        let shown = !long.text.contains(short) || text.text.contains(short) || {
            // A command that never names the id has nothing to shorten.
            !text.text.contains("hp1-")
        };
        assert!(
            shown,
            "{label}: --verbose names the id but text does not show its short form:\n{}",
            text.text
        );
        // JSON: no message shows the short form alone.
        let strings = {
            let mut v = Vec::new();
            if let Some(j) = &json.json {
                json_strings(j, &mut v);
            }
            v
        };
        for s in &strings {
            for (at, _) in s.match_indices(short) {
                assert!(
                    s[at..].starts_with(id),
                    "{label}: a JSON string has the short id alone: {s}"
                );
            }
        }
        corpus.push((format!("short ids: {label}"), text));
    }
}

#[test]
fn a_derived_pass_id_is_short_in_human_text_and_full_everywhere_it_is_copied() {
    let id = derived_id();
    let fx = Fx::with(&pass_text(&id, false), "home/state");
    let mut corpus = Vec::new();
    // No ledger yet, then spent from.
    short_id_runs(&fx, &id, &mut corpus);
    fx.spend_ok(2);
    short_id_runs(&fx, &id, &mut corpus);
    let status = fx.run(false, &["status", "--pass", PASS]);
    assert!(
        status.text.contains(&format!("Pass {} ", &id[..20])),
        "{}",
        status.text
    );
    // The full id is one command away.
    let verbose = fx.run(false, &["--verbose", "status", "--pass", PASS]);
    assert!(
        verbose.text.contains(&format!("Pass {id} ")),
        "{}",
        verbose.text
    );
    // JSON, the ledger and `pass id` keep it in full.
    for args in [
        &["doctor", "--pass", PASS][..],
        &["permits", "--pass", PASS, "--to", TO][..],
    ] {
        let json = fx.run(true, args);
        assert_eq!(json.json.expect("json")["pass_id"], id.as_str(), "{args:?}");
    }
    let ledger = fs::read_to_string(fx.ledger()).expect("ledger");
    assert!(
        ledger.lines().next().expect("header").contains(&id),
        "{ledger}"
    );
    assert_eq!(derived_id(), id);
    // The state file keeps the full id in its name.
    assert!(fx.state.join(format!("hallpass/{id}.state")).exists());
}

#[test]
fn a_derived_pass_id_is_short_in_failure_and_recovery_text() {
    let id = derived_id();
    let short = &id[..20];
    let mut shown_somewhere = false;
    for scenario in ["missing", "changed", "torn", "no witness", "other id"] {
        let fx = Fx::with(&pass_text(&id, false), "home/state");
        fx.spend_ok(2);
        match scenario {
            "missing" => fs::rename(fx.ledger(), fx.path("a dir/kept.ledger")).expect("move"),
            "changed" => {
                let text = fs::read_to_string(fx.ledger()).expect("ledger");
                fs::write(fx.ledger(), text.replacen("run-2", "run-9", 1)).expect("edit");
            }
            "torn" => {
                let mut bytes = fs::read(fx.ledger()).expect("ledger");
                bytes.extend_from_slice(b"{\"seq\":3,\"torn");
                fs::write(fx.ledger(), bytes).expect("tear");
            }
            "no witness" => fs::remove_dir_all(fx.state.join("hallpass")).expect("witness"),
            _ => fx.write_pass(PASS, &pass_text("other-2026-11", false)),
        }
        let mut corpus = Vec::new();
        fx.probes(scenario, &mut corpus);
        let preview = fx.run(false, &["ledger", "adopt", "--pass", PASS, "--preview"]);
        corpus.push((format!("{scenario}: adopt preview"), preview));
        for (label, out) in &corpus {
            if out.json.is_some() {
                // JSON holds the id in full wherever it is named.
                continue;
            }
            // The text of the `--verbose` runs shows ids in full.
            if label.contains("--verbose") {
                continue;
            }
            let bare = without_copyable_ids(&out.text, &id);
            assert!(
                !bare.contains(&id),
                "{label}: the full id in human text:\n{}",
                out.text
            );
            shown_somewhere |= out.text.contains(short);
        }
    }
    assert!(shown_somewhere, "no scenario showed the short id");
}

#[test]
fn an_id_the_owner_chose_is_shown_in_full() {
    let fx = Fx::new();
    fx.spend_ok(1);
    let status = fx.run(false, &["status", "--pass", PASS]);
    assert!(
        status.text.contains("Pass quoting-2026-11 "),
        "{}",
        status.text
    );
    // Only an id derived by `pass id` is shortened: not one that merely
    // starts with `hp1-`, nor one with the wrong number of digits.
    for odd in [
        "hp1-0123456789abcdef0123456789abcdef0123456789abcdef01234",
        "hp1-0123456789ABCDEF0123456789abcdef0123456789abcdef0123",
        "hp1-0123456789abcdef",
        "hp1-chosen-by-the-owner-with-a-long-name-2026-11",
    ] {
        let fx = Fx::with(&pass_text(odd, false), "home/state");
        let status = fx.run(false, &["status", "--pass", PASS]);
        assert!(
            status.text.contains(&format!("Pass {odd} ")),
            "{odd}: {}",
            status.text
        );
    }
}

#[test]
fn the_short_id_keeps_sixty_four_bits() {
    // 16 digits after `hp1-`: two passes whose ids share them are told apart
    // only in --verbose text and JSON, so they must not exist by chance.
    let a = derived_id();
    let b = Command::new(BIN)
        .args([
            "pass",
            "id",
            "--owner",
            "Pat Owner, Example Corp",
            "--reference",
            "email of 2026-11-19",
        ])
        .output()
        .expect("pass id");
    let b = String::from_utf8_lossy(&b.stdout).trim().to_owned();
    assert_ne!(a[..20], b[..20], "{a} {b}");
    assert_eq!(a[4..20].len(), 16);
}
