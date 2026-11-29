#![cfg(feature = "cli")]
//! `hallpass spend --batch`: one JSON unit per line, all or none, one reply,
//! the same exit codes and caller rule as `spend` (bn-sm8y).

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const NOW: &str = "2026-11-20T09:00:00Z";
const SIP: &str = "192.0.2.10:5060/udp";

const PASS: &str = r#"format = 1
id = "batch-cli"
name = "Batch CLI"

[approval]
owner = "Pat Owner, Example Corp"
reference = "email of 2026-11-18"
operator = "Sam Tester"
valid_from = 2026-11-20T08:00:00Z
valid_until = 2026-11-20T17:00:00Z
revoked = false

[[destination]]
label = "sip-edge"
address = "192.0.2.10"
protocol = "udp"
ports = [5060]

[ceilings]
calls = 6
bytes = 1000
"#;

fn setup() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("dir");
    let pass = dir.path().join("engagement.pass.toml");
    fs::write(&pass, PASS).expect("write");
    fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("mode");
    let earlier = std::time::SystemTime::now() - std::time::Duration::from_secs(5);
    fs::File::options()
        .write(true)
        .open(&pass)
        .and_then(|f| f.set_modified(earlier))
        .expect("backdate");
    dir
}

fn run_in(dir: &Path, stdin: &str, args: &[&str]) -> Output {
    let mut child = Command::new(BIN)
        .env_remove("HALLPASS_FORMAT")
        .env("HOME", dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .env("HALLPASS_UNSAFE_TEST_CLOCK", NOW)
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut input = child.stdin.take().expect("stdin");
    let bytes = stdin.as_bytes().to_vec();
    // A refusal before reading may close the pipe early; that is fine.
    let writer = std::thread::spawn(move || {
        let _ = input.write_all(&bytes);
    });
    let out = child.wait_with_output().expect("wait");
    writer.join().expect("writer");
    out
}

fn roomy(dir: &Path) {
    let pass = dir.join("engagement.pass.toml");
    let text = fs::read_to_string(&pass)
        .expect("pass")
        .replace("calls = 6", "calls = 5000");
    fs::write(&pass, text).expect("write");
    let earlier = std::time::SystemTime::now() - std::time::Duration::from_secs(5);
    fs::File::options()
        .write(true)
        .open(&pass)
        .and_then(|f| f.set_modified(earlier))
        .expect("backdate");
}

fn text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn err(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("json: {e}\n{}", String::from_utf8_lossy(&out.stdout)))
}

fn line(reference: &str, calls: u64) -> String {
    format!(
        "{{\"charges\":[{{\"counter\":\"calls\",\"n\":{calls}}}],\"to\":\"{SIP}\",\"caller_ref\":\"{reference}\"}}\n"
    )
}

fn spent(dir: &Path, counter: &str) -> u64 {
    let out = run_in(dir, "", &["--json", "status"]);
    json(&out)["counters"]
        .as_array()
        .expect("counters")
        .iter()
        .find(|c| c["name"] == counter)
        .and_then(|c| c["spent"].as_u64())
        .expect("counter")
}

#[test]
fn a_batch_is_recorded_with_one_reply_and_a_receipt_per_unit() {
    let dir = setup();
    roomy(dir.path());
    let input = format!(
        "{}{}\n{}",
        line("run/unit-1", 1),
        "{\"charges\":[{\"counter\":\"calls\",\"n\":2},{\"counter\":\"bytes\",\"n\":50}],\"to\":[\"192.0.2.10:5060/udp\"],\"caller_ref\":\"run/unit-2\",\"note\":\"second\"}",
        line("run/unit-3", 1),
    );
    let out = run_in(dir.path(), &input, &["spend", "--batch", "-"]);
    assert_eq!(out.status.code(), Some(0), "{}{}", text(&out), err(&out));
    let shown = text(&out);
    assert!(
        shown.starts_with("RECORDED: 3 units (ledger entries 1 to 3)\n"),
        "{shown}"
    );
    assert!(
        shown.contains("  4 calls (4 spent, 4996 left)\n"),
        "{shown}"
    );
    assert!(
        shown.contains("  50 bytes (50 spent, 950 left)\n"),
        "{shown}"
    );
    assert!(shown.contains("  entry 2: ref \"run/unit-2\""), "{shown}");

    let out = run_in(
        dir.path(),
        &input.replace("run/", "again/"),
        &["--json", "spend", "--batch", "-"],
    );
    assert_eq!(out.status.code(), Some(0));
    let reply = json(&out);
    assert_eq!(reply["command"], "spend");
    assert_eq!(reply["result"], "allowed");
    assert_eq!(reply["refusal"], Value::Null);
    assert_eq!(reply["refused_unit"], Value::Null);
    let units = reply["units"].as_array().expect("units");
    assert_eq!(units.len(), 3);
    assert_eq!(units[0]["caller_ref"], "again/unit-1");
    assert_eq!(units[0]["seq"], 4);
    assert_eq!(units[1]["seq"], 5);
    assert_eq!(units[1]["note"], "second");
    assert_eq!(units[1]["charges"][1]["counter"], "bytes");
    assert_eq!(units[1]["targets"][0]["label"], "sip-edge");
    assert_eq!(units[1]["receipt"]["caller_ref"], "again/unit-2");
    assert_eq!(units[1]["receipt"]["targets"][0]["target"], SIP);
    // The batch totals are per counter.
    let totals = reply["charges"].as_array().expect("charges");
    assert_eq!(totals[0]["counter"], "calls");
    assert_eq!(totals[0]["n"], 4);
    assert_eq!(totals[0]["spent"], 8);

    // Each reference has its own receipt.
    for reference in ["run/unit-3", "again/unit-2"] {
        let out = run_in(
            dir.path(),
            "",
            &["--json", "ledger", "receipt", "--caller-ref", reference],
        );
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
        assert_eq!(json(&out)["match_count"], 1);
    }
}

#[test]
fn a_refusal_names_the_unit_and_records_nothing() {
    let dir = setup();
    let input = format!("{}{}{}", line("r/1", 1), line("r/2", 9), line("r/3", 1));
    let out = run_in(dir.path(), &input, &["spend", "--batch", "-"]);
    assert_eq!(out.status.code(), Some(2), "{}", err(&out));
    let shown = text(&out);
    assert!(shown.starts_with("REFUSED: unit 2 (\"r/2\"): "), "{shown}");
    assert!(shown.contains("ceiling"), "{shown}");
    let out = run_in(dir.path(), &input, &["--json", "spend", "--batch", "-"]);
    assert_eq!(out.status.code(), Some(2));
    let reply = json(&out);
    assert_eq!(reply["result"], "refused");
    assert_eq!(reply["refusal"]["code"], "ceiling-reached");
    assert_eq!(reply["refused_unit"], 1);
    assert_eq!(reply["units"], Value::Array(vec![]));
    // Zero-based: the input's unit at refused_unit is the refused one.
    let lines: Vec<&str> = input.lines().collect();
    let at = usize::try_from(reply["refused_unit"].as_u64().expect("index")).expect("index");
    assert!(lines[at].contains("\"r/2\""), "{}", lines[at]);
    assert_eq!(spent(dir.path(), "calls"), 0);
    // Nothing was recorded, so the references are still new.
    let out = run_in(dir.path(), &line("r/1", 1), &["spend", "--batch", "-"]);
    assert_eq!(out.status.code(), Some(0), "{}", err(&out));
}

#[test]
fn a_duplicate_reference_refuses_the_whole_batch() {
    let dir = setup();
    let first = run_in(dir.path(), &line("d/1", 1), &["spend", "--batch", "-"]);
    assert_eq!(first.status.code(), Some(0));
    // Against the ledger.
    let input = format!("{}{}", line("d/2", 1), line("d/1", 1));
    let out = run_in(dir.path(), &input, &["--json", "spend", "--batch", "-"]);
    assert_eq!(out.status.code(), Some(2));
    let reply = json(&out);
    assert_eq!(reply["refusal"]["code"], "duplicate-reference");
    assert_eq!(reply["refused_unit"], 1);
    assert_eq!(spent(dir.path(), "calls"), 1);
    // Within the batch.
    let input = format!("{}{}", line("d/5", 1), line("d/5", 1));
    let message = bad(dir.path(), &input);
    assert!(
        message.contains("--batch line 2: repeats the caller_ref \"d/5\" of line 1"),
        "{message}"
    );
    assert_eq!(spent(dir.path(), "calls"), 1);
}

#[test]
fn a_file_and_batch_wide_options_work() {
    let dir = setup();
    fs::write(
        dir.path().join("units.jsonl"),
        format!("{}{}", line("f/1", 1), line("f/2", 1)),
    )
    .expect("units");
    let wrong = format!("sha256:{}", "0".repeat(64));
    let out = run_in(
        dir.path(),
        "",
        &[
            "--json",
            "spend",
            "--batch",
            "units.jsonl",
            "--digest",
            &wrong,
        ],
    );
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert_eq!(json(&out)["refusal"]["code"], "pass-changed");
    assert_eq!(spent(dir.path(), "calls"), 0);
    let out = run_in(
        dir.path(),
        "",
        &[
            "--json",
            "spend",
            "--pass",
            "engagement.pass.toml",
            "--batch",
            "units.jsonl",
            "--duration",
            "60",
            "--lock-timeout-ms",
            "1000",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}{}", text(&out), err(&out));
    assert_eq!(spent(dir.path(), "calls"), 2);
    let out = run_in(dir.path(), "", &["spend", "--batch", "missing.jsonl"]);
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn a_duration_longer_than_the_window_refuses_every_unit() {
    let dir = setup();
    let out = run_in(
        dir.path(),
        &line("w/1", 1),
        &["--json", "spend", "--batch", "-", "--duration", "86400"],
    );
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert_eq!(json(&out)["refusal"]["code"], "window-too-short");
}

#[test]
fn the_unit_options_cannot_be_combined_with_a_batch() {
    let dir = setup();
    for extra in [
        vec!["calls"],
        vec!["--charge", "calls=1"],
        vec!["--to", SIP],
        vec!["--caller-ref", "x"],
        vec!["--dry-run"],
        vec!["--note", "x"],
        vec!["--require-new-ref", "--caller-ref", "x"],
    ] {
        let mut args = vec!["spend", "--batch", "-"];
        args.extend(extra.iter());
        let out = run_in(dir.path(), &line("c/1", 1), &args);
        assert_eq!(out.status.code(), Some(1), "{extra:?}");
        assert!(
            err(&out).contains("cannot be used with"),
            "{extra:?}: {}",
            err(&out)
        );
    }
    assert_eq!(spent(dir.path(), "calls"), 0);
}

fn bad(dir: &Path, input: &str) -> String {
    let out = run_in(dir, input, &["spend", "--batch", "-"]);
    assert_eq!(out.status.code(), Some(1), "{input}: {}", text(&out));
    err(&out)
}

#[test]
fn a_bad_line_is_named_and_nothing_is_recorded() {
    let dir = setup();
    let ok = line("b/1", 1);
    let message = bad(
        dir.path(),
        &format!(
            "{ok}{{\"charges\":[{{\"counter\":\"calls\",\"n\":1}}],\"caller_ref\":\"b/2\",\"extra\":1}}\n"
        ),
    );
    assert!(message.contains("--batch line 2: has the unknown key \"extra\". The keys are charges, to, caller_ref, note"), "{message}");
    let message = bad(dir.path(), &format!("{ok}\n{{not json}}\n"));
    assert!(
        message.contains("--batch line 3: is not one JSON object"),
        "{message}"
    );
    let message = bad(
        dir.path(),
        "{\"charges\":[{\"counter\":\"calls\",\"n\":1}]}\n",
    );
    assert!(
        message.contains("--batch line 1: has no \"caller_ref\""),
        "{message}"
    );
    let message = bad(dir.path(), "{\"caller_ref\":\"x\"}\n");
    assert!(
        message.contains("--batch line 1: needs \"charges\""),
        "{message}"
    );
    let message = bad(dir.path(), "{\"charges\":[],\"caller_ref\":\"x\"}\n");
    assert!(
        message.contains("--batch line 1: has no charges"),
        "{message}"
    );
    let message = bad(
        dir.path(),
        "{\"charges\":[{\"counter\":\"calls\",\"n\":0}],\"caller_ref\":\"x\"}\n",
    );
    assert!(message.contains("no valid \"n\""), "{message}");
    let message = bad(
        dir.path(),
        "{\"charges\":[{\"counter\":\"calls\",\"n\":1,\"m\":2}],\"caller_ref\":\"x\"}\n",
    );
    assert!(
        message.contains("unknown key \"m\". The keys are counter, n"),
        "{message}"
    );
    let message = bad(
        dir.path(),
        "{\"charges\":[{\"counter\":\"calls\",\"n\":1}],\"caller_ref\":\"x\",\"to\":\"nonsense\"}\n",
    );
    assert!(
        message.contains("--batch line 1: has a bad target"),
        "{message}"
    );
    let message = bad(dir.path(), "[1]\n");
    assert!(
        message.contains("--batch line 1: is not a JSON object"),
        "{message}"
    );
    let message = bad(dir.path(), "\n  \n");
    assert!(message.contains("has no units"), "{message}");
    assert_eq!(spent(dir.path(), "calls"), 0);
}

#[test]
fn a_repeated_key_and_a_unit_the_library_refuses_name_their_line() {
    let dir = setup();
    let ok = line("k/1", 1);
    let message = bad(
        dir.path(),
        &format!(
            "{ok}{{\"charges\":[{{\"counter\":\"calls\",\"n\":1}}],\"caller_ref\":\"k/2\",\"caller_ref\":\"k/3\"}}\n"
        ),
    );
    assert!(
        message.contains("--batch line 2: repeats the key \"caller_ref\""),
        "{message}"
    );
    let message = bad(
        dir.path(),
        &format!(
            "{ok}{{\"charges\":[{{\"counter\":\"calls\",\"n\":1,\"n\":2}}],\"caller_ref\":\"k/2\"}}\n"
        ),
    );
    assert!(
        message.contains("--batch line 2: repeats the key \"n\""),
        "{message}"
    );
    let twice = "{\"charges\":[{\"counter\":\"calls\",\"n\":1},{\"counter\":\"calls\",\"n\":1}],\"caller_ref\":\"k/2\"}\n";
    let message = bad(dir.path(), &format!("{ok}{twice}"));
    assert!(
        message.contains("--batch line 2: is refused: "),
        "{message}"
    );
    let control = "{\"charges\":[{\"counter\":\"calls\",\"n\":1}],\"caller_ref\":\"a\\tb\"}\n";
    let message = bad(
        dir.path(),
        &format!("{ok}{ok2}{control}", ok2 = line("k/9", 1)),
    );
    assert!(
        message.contains("--batch line 3: is refused: "),
        "{message}"
    );
    assert_eq!(spent(dir.path(), "calls"), 0);
}

#[test]
fn the_input_is_bounded() {
    let dir = setup();
    // Over the unit limit: 1025 units.
    let many: String = (0..1025).map(|i| line(&format!("m/{i}"), 1)).collect();
    let message = bad(dir.path(), &many);
    assert!(
        message.contains("--batch line 1025: is unit 1025, over the limit of 1024 units"),
        "{message}"
    );
    // A long line.
    let long = format!(
        "{{\"charges\":[{{\"counter\":\"calls\",\"n\":1}}],\"caller_ref\":\"x\",\"note\":\"{}\"}}\n",
        "n".repeat(20_000)
    );
    let message = bad(dir.path(), &long);
    assert!(
        message.contains("--batch line 1: is longer than 16384 bytes"),
        "{message}"
    );
    // Too much input in all.
    let big = "\n".repeat(5 * 1024 * 1024);
    let message = bad(dir.path(), &big);
    assert!(message.contains("over 4194304 bytes"), "{message}");
    // Not UTF-8.
    fs::write(dir.path().join("bytes.jsonl"), [0xff, 0xfe, b'\n']).expect("bytes");
    let out = run_in(dir.path(), "", &["spend", "--batch", "bytes.jsonl"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(err(&out).contains("not UTF-8"), "{}", err(&out));
    assert_eq!(spent(dir.path(), "calls"), 0);
}

#[test]
fn a_full_batch_of_the_limit_is_recorded() {
    let dir = setup();
    roomy(dir.path());
    let many: String = (0..1024).map(|i| line(&format!("full/{i}"), 1)).collect();
    let out = run_in(dir.path(), &many, &["spend", "--batch", "-"]);
    assert_eq!(out.status.code(), Some(0), "{}", err(&out));
    assert!(text(&out).starts_with("RECORDED: 1024 units (ledger entries 1 to 1024)"));
}

/// Measured on request: `cargo test --release --test spend_batch_cli -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn measure_one_hundred_single_spends_against_one_batch() {
    let single = setup();
    let batch = setup();
    roomy(single.path());
    roomy(batch.path());
    let start = std::time::Instant::now();
    for i in 0..100 {
        let reference = format!("one/{i}");
        let out = run_in(
            single.path(),
            "",
            &[
                "spend",
                "calls",
                "--to",
                SIP,
                "--caller-ref",
                &reference,
                "--require-new-ref",
            ],
        );
        assert_eq!(out.status.code(), Some(0), "{}", err(&out));
    }
    let singles = start.elapsed();
    let input: String = (0..100).map(|i| line(&format!("many/{i}"), 1)).collect();
    let start = std::time::Instant::now();
    let out = run_in(batch.path(), &input, &["spend", "--batch", "-"]);
    assert_eq!(out.status.code(), Some(0), "{}", err(&out));
    let one = start.elapsed();
    println!("100 single spends: {singles:?}; one 100-unit batch: {one:?}");
}
