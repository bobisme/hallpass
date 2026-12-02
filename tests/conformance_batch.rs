//! The reference decoder against real `spend --batch` replies: a batch
//! spent under the production clock (no `HALLPASS_UNSAFE_TEST_CLOCK`, a pass
//! window around the real time) must give `proceed` with one callback per
//! unit, a refused batch `stop`, and a batch whose reply could not be written
//! `reconcile`. The replies are piped to `docs/conformance/check.py
//! --stdin-cases`, so the decoder cannot drift from the binary.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");

/// An instant as a pass writes one: UTC, whole seconds, RFC 3339.
fn stamp(at: hallpass::time::OffsetDateTime) -> String {
    at.replace_nanosecond(0)
        .expect("whole second")
        .to_offset(hallpass::time::UtcOffset::UTC)
        .format(&hallpass::time::format_description::well_known::Rfc3339)
        .expect("RFC 3339")
}

fn pass_text() -> String {
    let now = hallpass::time::OffsetDateTime::now_utc();
    let day = hallpass::time::Duration::days(1);
    format!(
        r#"format = 1
id = "example-2026-11"
name = "Example voice edge"

[approval]
owner = "Pat Owner, Example Corp"
reference = "email of 2026-11-18"
operator = "Sam Tester"
valid_from = {}
valid_until = {}
revoked = false

[[destination]]
label = "sip-edge"
address = "192.0.2.10"
protocol = "udp"
ports = 5060
names = ["sip.example.net"]

[[destination]]
label = "web"
network = "2001:db8::/120"
protocol = "tcp"
ports = 443

[ceilings]
calls = 3
bytes = 200
"#,
        stamp(now - day),
        stamp(now + day)
    )
}

struct Run {
    exit: Option<i32>,
    stdout: String,
}

fn batch(dir: &Path, digest: &str, lines: &[Value], stdout_to_full: bool) -> Run {
    let input = dir.join("units.jsonl");
    let body: String = lines.iter().map(|l| l.to_string() + "\n").collect();
    fs::write(&input, body).expect("units");
    let mut command = Command::new(BIN);
    command
        .args(["--json", "spend", "--pass", "review.pass.toml", "--digest"])
        .arg(digest)
        .arg("--batch")
        .arg(&input)
        .current_dir(dir)
        .env("HOME", dir)
        .env("XDG_STATE_HOME", dir.join("state"))
        .env_remove("HALLPASS_UNSAFE_TEST_CLOCK")
        .env_remove("HALLPASS_FORMAT")
        .stderr(Stdio::null());
    if stdout_to_full {
        command.stdout(fs::File::create("/dev/full").expect("/dev/full"));
        let status = command.status().expect("run hallpass");
        return Run {
            exit: status.code(),
            stdout: String::new(),
        };
    }
    let output = command.output().expect("run hallpass");
    Run {
        exit: output.status.code(),
        stdout: String::from_utf8(output.stdout).expect("utf8"),
    }
}

fn unit(reference: &str, charges: &Value, to: &[&str], note: Option<&str>) -> Value {
    let mut line = json!({"charges": charges, "to": to, "caller_ref": reference});
    if let Some(note) = note {
        line["note"] = json!(note);
    }
    line
}

#[test]
fn the_reference_decoder_reads_real_batch_replies() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::create_dir(dir.path().join("state")).expect("state");
    let file = dir.path().join("review.pass.toml");
    fs::write(&file, pass_text()).expect("pass");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).expect("chmod");
    let digest = hallpass::load(&file).expect("load").digest.to_string();
    let expect = |units: Value| json!({"file": "review.pass.toml", "pass_id": "example-2026-11", "digest": digest, "units": units});
    let sip = "192.0.2.10:5060/udp@sip.example.net";
    let sip_row = json!({"target": "192.0.2.10:5060/udp", "name": "sip.example.net"});
    let web_row = json!({"target": "[2001:db8::1]:443/tcp", "name": null});
    let two = json!([{"counter": "calls", "n": 1}, {"counter": "bytes", "n": 100}]);
    let one = json!([{"counter": "calls", "n": 1}]);

    let mut samples = Vec::new();
    let allowed = batch(
        dir.path(),
        &digest,
        &[
            unit("unit-50", &two, &[sip, "[2001:db8::1]:443/tcp"], None),
            unit("unit-51", &one, &[sip], Some("second leg")),
        ],
        false,
    );
    assert_eq!(allowed.exit, Some(0), "{}", allowed.stdout);
    let expected = expect(json!([
        {"caller_ref": "unit-50", "charges": two, "targets": [sip_row, web_row]},
        {"caller_ref": "unit-51", "charges": one, "targets": [sip_row], "note": "second leg"},
    ]));
    samples.push(
        json!({"id": "real allowed batch", "exit": allowed.exit, "stdout": allowed.stdout,
        "expected": expected, "action": "proceed"}),
    );
    let mut other = expected;
    other["units"][1]["caller_ref"] = json!("unit-52");
    samples.push(
        json!({"id": "real allowed batch, other reference", "exit": allowed.exit,
        "stdout": allowed.stdout, "expected": other, "action": "stop"}),
    );
    samples.push(json!({"id": "real allowed batch, single request", "exit": allowed.exit,
        "stdout": allowed.stdout, "expected": {"file": "review.pass.toml", "pass_id": "example-2026-11",
        "digest": digest, "charges": one, "targets": [sip_row], "caller_ref": "unit-51"}, "action": "stop"}));

    // One call is left; two units do not fit, and nothing is recorded.
    let refused = batch(
        dir.path(),
        &digest,
        &[
            unit("unit-52", &one, &[sip], None),
            unit("unit-53", &one, &[sip], None),
        ],
        false,
    );
    assert_eq!(refused.exit, Some(2), "{}", refused.stdout);
    samples.push(
        json!({"id": "real refused batch", "exit": refused.exit, "stdout": refused.stdout,
        "expected": expect(json!([
            {"caller_ref": "unit-52", "charges": one, "targets": [sip_row]},
            {"caller_ref": "unit-53", "charges": one, "targets": [sip_row]},
        ])), "action": "stop"}),
    );

    // The reply cannot be written: the debit is recorded, the caller reconciles.
    let bytes = json!([{"counter": "bytes", "n": 50}]);
    let lost = batch(
        dir.path(),
        &digest,
        &[unit("unit-54", &bytes, &["[2001:db8::1]:443/tcp"], None)],
        true,
    );
    assert_eq!(lost.exit, Some(1));
    samples.push(json!({"id": "real lost batch reply", "exit": lost.exit, "stdout": lost.stdout,
        "expected": expect(json!([{"caller_ref": "unit-54", "charges": bytes, "targets": [web_row]}])),
        "action": "reconcile"}));

    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/conformance/check.py");
    let mut decoder = Command::new("python3")
        .arg("-I")
        .arg("-B")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg(script)
        .arg("--stdin-cases")
        .stdin(Stdio::piped())
        .spawn()
        .expect("reference decoder");
    decoder
        .stdin
        .take()
        .expect("stdin")
        .write_all(&serde_json::to_vec(&samples).expect("serialize"))
        .expect("pipe real replies");
    assert!(decoder.wait().expect("decoder").success());
}
