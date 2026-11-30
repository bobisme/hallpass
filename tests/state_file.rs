//! One state file per pass (bn-3808).
//!
//! hallpass keeps everything it knows about a pass id in its state
//! directory in one file, `<pass id>.state`: the witness and the notes
//! (the pass file last read, the revisions read, a revocation, adoptions
//! that started a new history, damage proved). Every change replaces the
//! whole file atomically, so the witness and its notes never disagree. The
//! lock, `<pass id>.lock`, is a separate file that is never replaced. Files
//! of earlier releases (`<pass id>.witness` and its notes) are not read;
//! doctor names them so they can be removed.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, SystemTime};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const NOW: &str = "2026-11-20T09:00:00Z";
const TO: &str = "192.0.2.10:5060/udp";
const ID: &str = "example-2026-11";

/// The README pass.
const PASS: &str = r#"format = 1
id = "example-2026-11"
name = "Example voice edge"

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
ports = [5060, "10000-10100"]

[ceilings]
calls = 6
"#;

struct Case {
    dir: tempfile::TempDir,
}

impl Case {
    fn new(pass: &str) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir(dir.path().join("home")).expect("mkdir");
        let case = Self { dir };
        case.put(pass);
        case
    }

    fn put(&self, pass: &str) {
        let path = self.path("p.toml");
        fs::write(&path, pass).expect("write pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        File::options()
            .write(true)
            .open(&path)
            .expect("open")
            .set_modified(SystemTime::now() - Duration::from_secs(60))
            .expect("backdate");
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn state(&self) -> PathBuf {
        self.path("home/state/hallpass")
    }

    fn state_file(&self) -> PathBuf {
        self.state().join(format!("{ID}.state"))
    }

    fn names(&self) -> BTreeSet<String> {
        fs::read_dir(self.state())
            .expect("state directory")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect()
    }

    fn state_json(&self) -> Value {
        serde_json::from_slice(&fs::read(self.state_file()).expect("state")).expect("JSON")
    }

    fn run(&self, args: &[&str], input: Option<&str>) -> Output {
        let mut child = Command::new(BIN)
            .args(args)
            .current_dir(self.dir.path())
            .env_remove("FORMAT")
            .env_remove("HALLPASS_FORMAT")
            .env("HOME", self.path("home"))
            .env("XDG_STATE_HOME", self.path("home/state"))
            .env("HALLPASS_UNSAFE_TEST_CLOCK", NOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run hallpass");
        {
            use std::io::Write;
            let mut stdin = child.stdin.take().expect("stdin");
            stdin
                .write_all(input.unwrap_or_default().as_bytes())
                .expect("input");
        }
        child.wait_with_output().expect("output")
    }

    fn json(&self, args: &[&str]) -> (i32, Value) {
        let mut all = vec!["--format", "json"];
        all.extend_from_slice(args);
        let out = self.run(&all, None);
        let reply = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "not JSON ({e}): {} / {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        (out.status.code().expect("exit code"), reply)
    }

    fn spend(&self) -> (i32, Value) {
        self.json(&["spend", "--pass", "p.toml", "calls", "--to", TO])
    }

    fn spent(&self) -> u64 {
        let (rc, v) = self.json(&["status", "--pass", "p.toml"]);
        assert_eq!(rc, 0, "{v}");
        v["counters"][0]["spent"].as_u64().expect("spent")
    }
}

fn names(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn one_spend_makes_exactly_the_state_file_and_the_lock() {
    let case = Case::new(PASS);
    let (rc, v) = case.spend();
    assert_eq!(rc, 0, "{v}");
    assert_eq!(
        case.names(),
        names(&["example-2026-11.lock", "example-2026-11.state"])
    );
    let meta = fs::metadata(case.state_file()).expect("state");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let state = case.state_json();
    assert_eq!(state["hallpass_state"], 1, "{state}");
    assert_eq!(state["pass_id"], ID, "{state}");
    assert_eq!(state["seq"], 1, "{state}");
    assert_eq!(state["totals"]["calls"], 1, "{state}");
    // The notes are in the same file as the witness.
    assert!(state["pass_file"]["digest"].is_string(), "{state}");
    assert_eq!(
        state["revisions"]["digests"].as_array().map(Vec::len),
        Some(1),
        "{state}"
    );
    // The lock is never replaced: the same file after another spend.
    let lock = case.state().join(format!("{ID}.lock"));
    let inode = |p: &PathBuf| std::os::unix::fs::MetadataExt::ino(&fs::metadata(p).expect("lock"));
    let before = inode(&lock);
    assert_eq!(case.spend().0, 0);
    assert_eq!(inode(&lock), before);
    assert_eq!(case.state_json()["seq"], 2);
}

#[test]
fn a_crash_before_the_rename_leaves_the_previous_state() {
    let case = Case::new(PASS);
    assert_eq!(case.spend().0, 0);
    let previous = fs::read(case.state_file()).expect("state");
    // A process killed after writing its temporary file, before renaming
    // it: a torn temporary file is left beside the state file.
    let temp = case.state().join(format!(".{ID}.state.999999.0.tmp"));
    fs::write(
        &temp,
        b"{\"hallpass_state\":1,\"pass_id\":\"example-2026-11\",\"seq\":9",
    )
    .expect("temp");
    fs::set_permissions(&temp, fs::Permissions::from_mode(0o600)).expect("chmod");
    assert_eq!(fs::read(case.state_file()).expect("state"), previous);
    let (rc, v) = case.json(&["status", "--pass", "p.toml"]);
    assert_eq!(rc, 0, "{v}");
    assert_eq!(v["ledger"]["witness"], "matches", "{v}");
    let (rc, v) = case.spend();
    assert_eq!(rc, 0, "{v}");
    assert_eq!(v["seq"], 2, "{v}");
    assert_eq!(case.state_json()["seq"], 2);
    assert_eq!(case.spent(), 2);
}

#[test]
fn a_refused_spend_leaves_the_state_file_as_it_was() {
    let case = Case::new(PASS);
    assert_eq!(case.spend().0, 0);
    let before = fs::read(case.state_file()).expect("state");
    let (rc, v) = case.json(&["spend", "--pass", "p.toml", "calls", "--n", "9", "--to", TO]);
    assert_eq!(rc, 2, "{v}");
    assert_eq!(v["refusal"]["code"], "ceiling-reached", "{v}");
    assert_eq!(fs::read(case.state_file()).expect("state"), before);
}

/// A state directory that only checked the pass (`permits`, `status`) holds
/// a state file with notes and no witness: a ledger with entries there is an
/// arrival, and an adoption records the witness.
#[test]
fn a_state_file_with_only_notes_is_no_witness() {
    let case = Case::new(PASS);
    for _ in 0..2 {
        assert_eq!(case.spend().0, 0);
    }
    fs::rename(case.path("home/state"), case.path("home/elsewhere")).expect("move state");
    // Another account's state directory, which exists but never saw the pass.
    fs::create_dir_all(case.state()).expect("state dir");
    fs::set_permissions(case.state(), fs::Permissions::from_mode(0o700)).expect("chmod");
    let (rc, v) = case.json(&["status", "--pass", "p.toml"]);
    assert_eq!(rc, 0, "{v}");
    let state = case.state_json();
    assert!(state.get("seq").is_none(), "{state}");
    assert!(state["pass_file"].is_object(), "{state}");
    let (rc, v) = case.spend();
    assert_eq!(
        (rc, &v["error"]["code"]),
        (1, &"ledger-unwitnessed".into()),
        "{v}"
    );
    let (rc, v) = case.json(&[
        "ledger",
        "adopt",
        "--pass",
        "p.toml",
        "--reason",
        "another account",
    ]);
    assert_eq!((rc, &v["case"]), (0, &"no-witness".into()), "{v}");
    assert_eq!(case.spend().0, 0);
    assert_eq!(case.state_json()["seq"], 4);
    // The notes the state file had are kept beside the witness.
    assert!(case.state_json()["pass_file"].is_object());
    assert_eq!(case.spent(), 3);
}

/// Losing the state file loses the witness and its notes together: the
/// ledger is then an arrival, as in a state directory that never saw it.
#[test]
fn a_lost_state_file_makes_the_ledger_an_arrival() {
    let case = Case::new(PASS);
    for _ in 0..2 {
        assert_eq!(case.spend().0, 0);
    }
    fs::remove_file(case.state_file()).expect("lose the state file");
    let (rc, v) = case.spend();
    assert_eq!(
        (rc, &v["error"]["code"]),
        (1, &"ledger-unwitnessed".into()),
        "{v}"
    );
    let (rc, v) = case.json(&["ledger", "adopt", "--pass", "p.toml", "--preview"]);
    assert_eq!((rc, &v["case"]), (0, &"no-witness".into()), "{v}");
    assert_eq!(v["carried"], serde_json::json!({}), "{v}");
}

/// The files of earlier releases are not read, and doctor names each one.
#[test]
fn old_state_files_are_ignored_and_named_by_doctor() {
    let case = Case::new(PASS);
    assert_eq!(case.spend().0, 0);
    // An old witness that records more than the ledger holds: read, it would
    // refuse every spend as ledger-changed.
    let old = [
        (
            "witness",
            format!(
                "{{\"hallpass_witness\":1,\"pass_id\":\"{ID}\",\"ledger\":\"/x\",\"seq\":9,\"tail\":\"sha256:{}\",\"totals\":{{\"calls\":6}},\"updated\":\"{NOW}\"}}\n",
                "0".repeat(64)
            ),
        ),
        ("recorded", "{}\n".to_owned()),
        ("revisions", "{}\n".to_owned()),
        ("pass-file", "{}\n".to_owned()),
    ];
    for (ext, text) in &old {
        let path = case.state().join(format!("{ID}.{ext}"));
        fs::write(&path, text).expect("old file");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    let (rc, v) = case.spend();
    assert_eq!(rc, 0, "{v}");
    assert_eq!(case.spent(), 2);
    let (rc, v) = case.json(&["doctor", "--pass", "p.toml"]);
    assert_eq!(rc, 0, "{v}");
    let findings = v["findings"].as_array().expect("findings");
    let found: Vec<_> = findings
        .iter()
        .filter(|f| f["code"] == "old-state-files")
        .collect();
    assert_eq!(found.len(), 1, "{v}");
    let message = found[0]["message"].as_str().expect("message");
    assert!(
        message.starts_with("old state files from an earlier hallpass version: "),
        "{message}"
    );
    for (ext, _) in &old {
        assert!(message.contains(&format!("{ID}.{ext}")), "{ext}: {message}");
    }
    assert!(message.ends_with("remove them"), "{message}");
    // Without them, doctor says nothing of them.
    for (ext, _) in &old {
        fs::remove_file(case.state().join(format!("{ID}.{ext}"))).expect("rm");
    }
    let (_, v) = case.json(&["doctor", "--pass", "p.toml"]);
    assert!(!v.to_string().contains("old-state-files"), "{v}");
}

/// The state file does not grow with the ledger: its size after one spend
/// and after 10,000 (the README pass, its ceiling raised) is the same, give
/// or take the digits of the sequence and the totals.
#[test]
fn the_state_file_does_not_grow_with_the_ledger() {
    let case = Case::new(&PASS.replace("calls = 6", "calls = 20000"));
    assert_eq!(case.spend().0, 0);
    let one = fs::metadata(case.state_file()).expect("state").len();
    // Batches hold at most 1024 units.
    let units: Vec<String> = (0..9_999)
        .map(|i| {
            format!(
                "{{\"charges\":[{{\"counter\":\"calls\",\"n\":1}}],\"to\":\"{TO}\",\"caller_ref\":\"run/unit-{i}\"}}\n"
            )
        })
        .collect();
    for batch in units.chunks(1000) {
        let out = case.run(
            &["spend", "--pass", "p.toml", "--batch", "-"],
            Some(&batch.concat()),
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert_eq!(case.state_json()["seq"], 10_000);
    let many = fs::metadata(case.state_file()).expect("state").len();
    println!("state file: {one} bytes after 1 spend, {many} bytes after 10000");
    // "seq":1 -> "seq":10000 and "calls":1 -> "calls":10000: 8 bytes.
    assert!(many <= one + 8, "{one} -> {many}");
}

/// The revisions note keeps the latest 256 digests, so a pass edited many
/// times does not grow the state file without bound.
#[test]
fn the_revisions_note_is_bounded() {
    let case = Case::new(PASS);
    assert_eq!(case.spend().0, 0);
    for i in 0..300 {
        case.put(&PASS.replace("email of 2026-11-18", &format!("email {i}")));
        let (rc, v) = case.json(&["status", "--pass", "p.toml"]);
        assert_eq!(rc, 0, "{v}");
    }
    let state = case.state_json();
    assert_eq!(
        state["revisions"]["digests"].as_array().map(Vec::len),
        Some(256)
    );
    assert_eq!(
        state["revisions"]["declared"].as_array().map(Vec::len),
        Some(256)
    );
    let size = fs::metadata(case.state_file()).expect("state").len();
    assert!(size < 64 * 1024, "{size}");
}

/// Run the command doctor names as `next`, word for word.
fn follow(case: &Case, doctor: &Value) -> Value {
    let words: Vec<String> = doctor["next"]
        .as_array()
        .unwrap_or_else(|| panic!("no next: {doctor}"))
        .iter()
        .map(|w| w.as_str().expect("word").to_owned())
        .collect();
    assert_eq!(words[0], "hallpass", "{doctor}");
    let mut args = vec!["--format", "json"];
    args.extend(words[1..].iter().map(String::as_str));
    let out = case.run(&args, None);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    serde_json::from_slice(&out.stdout).expect("JSON")
}

/// Recovering from a damaged witness keeps the notes that still read: the
/// revocation survives, and the old approval put back stays refused.
#[test]
fn recovering_a_damaged_witness_keeps_the_revocation() {
    let case = Case::new(PASS);
    assert_eq!(case.spend().0, 0);
    case.put(&PASS.replace("revoked = false", "revoked = true"));
    let (rc, v) = case.spend();
    assert_eq!((rc, &v["refusal"]["code"]), (2, &"revoked".into()), "{v}");
    case.put(PASS);
    let (rc, v) = case.spend();
    assert_eq!(
        (rc, &v["refusal"]["code"]),
        (2, &"revoked-earlier".into()),
        "{v}"
    );
    // The owner approves again with a declared change, and a spend goes.
    let newer = PASS.replace("email of 2026-11-18", "email of 2026-11-22");
    case.put(&newer);
    assert_eq!(case.spend().0, 0);

    // The witness fields are damaged; the notes still read.
    let mut state = case.state_json();
    state["totals"]["calls"] = 9.into();
    fs::write(case.state_file(), format!("{state}\n")).expect("damage");
    let (rc, doctor) = case.json(&["doctor", "--pass", "p.toml"]);
    assert_eq!(rc, 2, "{doctor}");
    assert_eq!(doctor["problem"], "witness-unavailable", "{doctor}");
    let preview = follow(&case, &doctor);
    assert_eq!(preview["case"], "no-witness", "{preview}");
    let token = preview["token"].as_str().expect("token");
    let (rc, v) = case.json(&[
        "ledger",
        "adopt",
        "--pass",
        "p.toml",
        "--reason",
        "witness damaged",
        "--token",
        token,
    ]);
    assert_eq!(rc, 0, "{v}");
    let state = case.state_json();
    assert!(state["revoked"].is_object(), "{state}");
    assert!(state.get("witness_damage").is_none(), "{state}");
    let (rc, doctor) = case.json(&["doctor", "--pass", "p.toml"]);
    assert_eq!((rc, &doctor["result"]), (0, &"healthy".into()), "{doctor}");

    // The old approval put back is still refused.
    case.put(PASS);
    let (rc, v) = case.spend();
    assert_eq!(
        (rc, &v["refusal"]["code"]),
        (2, &"revoked-earlier".into()),
        "{v}"
    );
}

/// A state file that does not read at all can only be moved aside; doctor
/// says that its revocation history goes with it.
#[test]
fn an_unreadable_state_file_says_what_is_lost() {
    let case = Case::new(PASS);
    assert_eq!(case.spend().0, 0);
    fs::write(case.state_file(), "{\"hallpass_state\":1\n").expect("damage");
    let (rc, doctor) = case.json(&["doctor", "--pass", "p.toml"]);
    assert_eq!(rc, 2, "{doctor}");
    assert_eq!(doctor["next"][0], "mv", "{doctor}");
    let step = doctor["next_step"].as_str().expect("step");
    assert!(step.contains("revocation and revision history"), "{step}");
    assert!(
        step.contains("keep a revoked pass revoked by hand"),
        "{step}"
    );
}
