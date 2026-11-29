#![cfg(feature = "cli")]
//! The shared `to` and `name` keys of `pass test` cases and `pass rehearse`
//! steps, the complete examples in their help, the JSON error reply on
//! stdout, and `pass lint --strict`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const NOW: &str = "2026-11-20T09:00:00Z";

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .env_remove("HALLPASS_FORMAT")
        .env("HOME", dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .env("HALLPASS_UNSAFE_TEST_CLOCK", NOW)
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run hallpass")
}

/// Like `run`, with no test clock, so stderr holds only real messages.
fn run_quiet(dir: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .env_remove("HALLPASS_FORMAT")
        .env_remove("HALLPASS_UNSAFE_TEST_CLOCK")
        .env("HOME", dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run hallpass")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn write_private(path: &Path, text: &str) {
    fs::write(path, text).expect("write");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("mode");
    // A pass written less than 250 ms ago is read again until it settles.
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(5);
    fs::File::options()
        .write(true)
        .open(path)
        .and_then(|f| f.set_modified(past))
        .expect("backdate");
}

/// The pass of the README's two-minute example.
fn readme_pass() -> String {
    let readme = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("README.md"))
        .expect("README");
    readme
        .split("```toml\n")
        .nth(1)
        .and_then(|rest| rest.split("```").next())
        .expect("the README's toml block")
        .to_owned()
}

/// A pass with the given destination tables after the README's approval.
fn pass_with(destinations: &str) -> String {
    format!(
        "format = 1\nid = \"lint-2026-11\"\nname = \"Lint example\"\n\n[approval]\nowner = \"Pat Owner, Example Corp\"\nreference = \"email of 2026-11-18\"\noperator = \"Sam Tester\"\nvalid_from = 2026-11-20T08:00:00Z\nvalid_until = 2026-11-20T17:00:00Z\nrevoked = false\n\n{destinations}\n[ceilings]\ncalls = 6\n"
    )
}

/// A named rule for one address and an unnamed network that admits the same
/// port: the name restriction can be bypassed.
const SHADOWED: &str = "[[destination]]\nlabel = \"app\"\naddress = \"192.0.2.10\"\nprotocol = \"tcp\"\nports = [443]\nnames = [\"app.example.org\"]\n\n[[destination]]\nlabel = \"lan\"\nnetwork = \"192.0.2.0/28\"\nprotocol = \"tcp\"\nports = [443]\n";

fn setup(pass: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("dir");
    write_private(&dir.path().join("lint.pass.toml"), pass);
    dir
}

fn json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).expect("json on stdout")
}

/// The TOML of the Example section of a non-verbose help page: the lines
/// indented under `Example` up to the first blank line, without the indent.
fn help_example(page: &str) -> String {
    let after = page
        .split("\nExample\n")
        .nth(1)
        .expect("an Example section");
    after
        .lines()
        .take_while(|line| !line.is_empty())
        .map(|line| line.strip_prefix("  ").unwrap_or(line))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

// ---- pass test: one `to` shape ------------------------------------------

#[test]
fn case_to_takes_one_target_or_an_array_checked_in_order() {
    let dir = tempfile::tempdir().expect("dir");
    write_private(&dir.path().join("engagement.pass.toml"), &readme_pass());
    fs::write(
        dir.path().join("suite.toml"),
        "version = 1\n[[case]]\nid = \"one\"\nat = 2026-11-20T09:00:00Z\nto = \"192.0.2.10:5060/udp\"\nexpected = \"allowed\"\n\n[[case]]\nid = \"both\"\nat = 2026-11-20T09:00:00Z\nto = [\"192.0.2.10:5060/udp\", \"192.0.2.10:10000/udp\"]\nexpected = \"allowed\"\n\n[[case]]\nid = \"second-refused\"\nat = 2026-11-20T09:00:00Z\nto = [\"192.0.2.10:5060/udp\", \"192.0.2.11:5060/udp\"]\nexpected = \"address-not-listed\"\n\n[[case]]\nid = \"first-refused\"\nat = 2026-11-20T09:00:00Z\nto = [\"192.0.2.11:5060/udp\", \"192.0.2.10:5060/udp\"]\nexpected = \"address-not-listed\"\n",
    )
    .expect("suite");
    let out = run(
        dir.path(),
        &[
            "--json",
            "pass",
            "test",
            "--pass",
            "engagement.pass.toml",
            "suite.toml",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    let v = json(&out);
    assert_eq!(v["mismatches"], 0, "{v}");
    let actual: Vec<&str> = v["results"]
        .as_array()
        .expect("results")
        .iter()
        .map(|r| r["actual"].as_str().expect("actual"))
        .collect();
    assert_eq!(
        actual,
        [
            "allowed",
            "allowed",
            "address-not-listed",
            "address-not-listed"
        ]
    );
}

#[test]
fn case_to_refuses_bad_shapes_and_names_the_key() {
    let dir = tempfile::tempdir().expect("dir");
    write_private(&dir.path().join("engagement.pass.toml"), &readme_pass());
    let cases = [
        ("to = []", "case.to must name one target or more"),
        (
            "to = 5",
            "case.to must be one target string or an array of them",
        ),
        (
            "to = [\"192.0.2.10:5060/udp\", \"192.0.2.10:10000/udp\"]\nname = \"app.example.org\"",
            "case.name applies to one target",
        ),
        (
            "to = \"192.0.2.10:5060/udp@app.example.com\"\nname = \"app.example.org\"",
            "case.to already names a host",
        ),
    ];
    for (to, message) in cases {
        let suite = format!(
            "version = 1\n[[case]]\nid = \"x\"\nat = 2026-11-20T09:00:00Z\n{to}\nexpected = \"allowed\"\n"
        );
        fs::write(dir.path().join("bad.toml"), suite).expect("suite");
        let out = run(
            dir.path(),
            &["pass", "test", "--pass", "engagement.pass.toml", "bad.toml"],
        );
        assert_eq!(out.status.code(), Some(1), "{to}: {}", stderr(&out));
        assert!(stderr(&out).contains(message), "{to}: {}", stderr(&out));
    }
}

#[test]
fn case_unknown_key_refused_with_the_allowed_keys() {
    let dir = tempfile::tempdir().expect("dir");
    write_private(&dir.path().join("engagement.pass.toml"), &readme_pass());
    fs::write(
        dir.path().join("bad.toml"),
        "version = 1\n[[case]]\nid = \"x\"\nat = 2026-11-20T09:00:00Z\nto = \"192.0.2.10:5060/udp\"\nexpected = \"allowed\"\ntargets = [\"192.0.2.10:5060/udp\"]\n",
    )
    .expect("suite");
    let out = run(
        dir.path(),
        &["pass", "test", "--pass", "engagement.pass.toml", "bad.toml"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains(
            "unknown case key `targets`; the allowed keys are id, at, to, name, duration, expected"
        ),
        "{}",
        stderr(&out)
    );
}

// ---- pass rehearse: the same `to` and `name` ----------------------------

#[test]
fn step_to_and_name_work_as_in_cases() {
    let dir = tempfile::tempdir().expect("dir");
    write_private(&dir.path().join("engagement.pass.toml"), &readme_pass());
    fs::write(
        dir.path().join("scenario.toml"),
        "version = 1\n[[step]]\nid = \"single\"\nat = \"2026-11-20T09:00:00Z\"\nto = \"192.0.2.10:5060/udp\"\nname = \"app.example.org\"\ncharges = [{ counter = \"calls\", n = 1 }]\n\n[[step]]\nid = \"many\"\nat = \"2026-11-20T09:01:00Z\"\nto = [\"192.0.2.10:5060/udp\", \"192.0.2.10:10000/udp\"]\ncharges = [{ counter = \"calls\", n = 1 }]\n",
    )
    .expect("scenario");
    let out = run(
        dir.path(),
        &[
            "--json",
            "pass",
            "rehearse",
            "--pass",
            "engagement.pass.toml",
            "scenario.toml",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
    let v = json(&out);
    assert_eq!(
        v["steps"][0]["targets"],
        serde_json::json!(["192.0.2.10:5060/udp@app.example.org"])
    );
    assert_eq!(
        v["steps"][1]["targets"],
        serde_json::json!(["192.0.2.10:5060/udp", "192.0.2.10:10000/udp"])
    );
    assert_eq!(v["steps"][1]["status"], "would-allow");
}

#[test]
fn step_refuses_targets_and_lists_the_allowed_keys() {
    let dir = tempfile::tempdir().expect("dir");
    write_private(&dir.path().join("engagement.pass.toml"), &readme_pass());
    fs::write(
        dir.path().join("old.toml"),
        "version = 1\n[[step]]\nid = \"a\"\nat = \"2026-11-20T09:00:00Z\"\ntargets = [\"192.0.2.10:5060/udp\"]\ncharges = [{ counter = \"calls\", n = 1 }]\n",
    )
    .expect("scenario");
    let out = run(
        dir.path(),
        &[
            "pass",
            "rehearse",
            "--pass",
            "engagement.pass.toml",
            "old.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("unknown field `targets`"), "{err}");
    for key in ["`id`", "`at`", "`duration`", "`to`", "`name`", "`charges`"] {
        assert!(err.contains(key), "{key} missing: {err}");
    }
    fs::write(
        dir.path().join("multi-name.toml"),
        "version = 1\n[[step]]\nid = \"a\"\nat = \"2026-11-20T09:00:00Z\"\nto = [\"192.0.2.10:5060/udp\", \"192.0.2.10:10000/udp\"]\nname = \"app.example.org\"\ncharges = [{ counter = \"calls\", n = 1 }]\n",
    )
    .expect("scenario");
    let out = run(
        dir.path(),
        &[
            "pass",
            "rehearse",
            "--pass",
            "engagement.pass.toml",
            "multi-name.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("step.name applies to one target"),
        "{}",
        stderr(&out)
    );
}

// ---- the help examples are complete and run as written ------------------

#[test]
fn help_examples_are_complete_toml_that_runs() {
    let dir = tempfile::tempdir().expect("dir");
    write_private(&dir.path().join("engagement.pass.toml"), &readme_pass());

    let test_help = stdout(&run(dir.path(), &["pass", "test", "--help"]));
    let suite = help_example(&test_help);
    assert!(
        suite.contains("[[case]]") && suite.contains("version = 1"),
        "{suite}"
    );
    fs::write(dir.path().join("example-suite.toml"), &suite).expect("write");
    let out = run(
        dir.path(),
        &[
            "pass",
            "test",
            "--pass",
            "engagement.pass.toml",
            "example-suite.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{suite}{}", stderr(&out));

    let rehearse_help = stdout(&run(dir.path(), &["pass", "rehearse", "--help"]));
    let scenario = help_example(&rehearse_help);
    assert!(
        scenario.contains("[[step]]") && scenario.contains("version = 1"),
        "{scenario}"
    );
    fs::write(dir.path().join("example-scenario.toml"), &scenario).expect("write");
    let out = run(
        dir.path(),
        &[
            "pass",
            "rehearse",
            "--pass",
            "engagement.pass.toml",
            "example-scenario.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{scenario}{}", stderr(&out));
}

// ---- JSON errors go to stdout, and stderr is empty ----------------------

#[test]
fn json_error_is_on_stdout_and_stderr_is_empty() {
    let dir = tempfile::tempdir().expect("dir");
    let out = run_quiet(
        dir.path(),
        &["--json", "spend", "--pass", "missing.toml", "calls"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).is_empty(), "{}", stderr(&out));
    let v = json(&out);
    assert_eq!(v["result"], "error");
    assert!(
        v["error"]["recording"].is_string() || v["error"]["recording"].is_null(),
        "{v}"
    );
}

// ---- pass lint --strict -------------------------------------------------

#[test]
fn strict_exits_2_on_a_warning_finding() {
    let dir = setup(&pass_with(SHADOWED));
    let plain = run(dir.path(), &["pass", "lint", "--pass", "lint.pass.toml"]);
    assert_eq!(plain.status.code(), Some(0), "{}", stderr(&plain));
    let out = run(
        dir.path(),
        &[
            "--json",
            "pass",
            "lint",
            "--strict",
            "--pass",
            "lint.pass.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stdout(&out));
    let v = json(&out);
    assert_eq!(v["result"], "findings");
    assert_eq!(v["strict"], true);
    assert_eq!(v["failing_findings"], 1);
    assert_eq!(v["findings"][0]["code"], "name-restriction-overlap");
    assert_eq!(v["findings"][0]["severity"], "warning");
    let text = run(
        dir.path(),
        &["pass", "lint", "--strict", "--pass", "lint.pass.toml"],
    );
    assert_eq!(text.status.code(), Some(2));
    assert!(
        stdout(&text).contains("--strict: 1 finding(s) at severity warning"),
        "{}",
        stdout(&text)
    );
}

#[test]
fn strict_passes_an_acknowledged_overlap_and_wide_grants() {
    let acknowledged = SHADOWED.replace(
        "names = [\"app.example.org\"]",
        "names = [\"app.example.org\"]\noverlap_acknowledged = [\"lan\"]",
    );
    let dir = setup(&pass_with(&acknowledged));
    let out = run(
        dir.path(),
        &[
            "--json",
            "pass",
            "lint",
            "--strict",
            "--pass",
            "lint.pass.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    let v = json(&out);
    assert_eq!(
        (v["result"].as_str(), v["failing_findings"].as_u64()),
        (Some("ok"), Some(0))
    );
    assert_eq!(v["findings"][0]["severity"], "note");

    let wide = pass_with(
        "[[destination]]\nlabel = \"wide\"\naddress = \"192.0.2.10\"\nprotocol = \"tcp\"\nports = [\"1-2000\"]\n",
    );
    let dir = setup(&wide);
    let out = run(
        dir.path(),
        &[
            "--json",
            "pass",
            "lint",
            "--strict",
            "--pass",
            "lint.pass.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    let v = json(&out);
    assert_eq!(v["findings"][0]["code"], "wide-port-grant");
    assert_eq!(v["findings"][0]["severity"], "note");
}

#[test]
fn a_host_on_a_network_edge_is_a_warning() {
    let edge = "[[destination]]\nlabel = \"edge-host\"\naddress = \"192.0.2.0\"\nprotocol = \"tcp\"\nports = [22]\n\n[[destination]]\nlabel = \"lan\"\nnetwork = \"192.0.2.0/28\"\nprotocol = \"tcp\"\nports = [443]\n";
    let dir = setup(&pass_with(edge));
    let out = run(
        dir.path(),
        &[
            "--json",
            "pass",
            "lint",
            "--strict",
            "--pass",
            "lint.pass.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stdout(&out));
    let v = json(&out);
    let edge_finding = v["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .find(|f| f["code"] == "host-on-network-edge")
        .expect("an edge finding");
    assert_eq!(edge_finding["severity"], "warning");
}
