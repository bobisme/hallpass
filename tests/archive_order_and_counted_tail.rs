//! Two fixes of bn-r5m6.
//!
//! - The order gaps of the audits are claimed only when the archive shows
//!   them. A revision that never entered the archive has no place in its
//!   order: its lines are `archive-missing`, never
//!   `superseded-revision-archived` (which named the older revision as the
//!   one that replaced it). A signed revocation in the archive still makes
//!   them `revoked-revision-archived`, in words that do not say the
//!   revision entered the archive.
//! - A cut-short last line that the witness counted has a recovery that
//!   keeps the complete lines: `hallpass ledger repair --drop-torn-tail --counted`
//!   removes it (keeping a copy), and an adoption in place carries the
//!   counted line from the witness. The spend error, doctor and
//!   ledger backups all name it, and none suggests plain
//!   `--drop-torn-tail`, which the witness rules out. Followed mechanically
//!   to `healthy`, it keeps the receipts r1 and r2 and never lowers a total.
//!
//! The audit tests need OpenSSH `ssh-keygen` and return early without it.
#![cfg(feature = "cli")]

mod live_spend;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

use hallpass::time::{OffsetDateTime, format_description::well_known::Rfc3339};
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const OWNER: &str = "owner@example.org";
const WEB: &str = "192.0.2.10:443/tcp@app.example.com";

fn have_ssh_keygen() -> bool {
    Command::new("ssh-keygen")
        .arg("-?")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

/// A temporary directory with a pass, a state directory and an archive.
struct Env {
    dir: tempfile::TempDir,
    /// The test clock, if any.
    clock: Option<&'static str>,
}

impl Env {
    fn new(clock: Option<&'static str>) -> Self {
        let env = Self {
            dir: tempfile::tempdir().expect("tempdir"),
            clock,
        };
        let archive = env.path("arch");
        fs::create_dir(&archive).expect("archive");
        fs::set_permissions(&archive, fs::Permissions::from_mode(0o700)).expect("private");
        env
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Write a private file, dated back so that hallpass reads it at once.
    fn write(&self, name: &str, text: &str) {
        let path = self.path(name);
        if path.exists() {
            fs::remove_file(&path).expect("replace");
        }
        fs::write(&path, text).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("private");
        fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|file| file.set_modified(SystemTime::now() - Duration::from_secs(60)))
            .expect("date the file back");
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .current_dir(self.dir.path())
            .env("HOME", self.dir.path())
            .env("XDG_STATE_HOME", self.path("state"))
            .env_remove("HALLPASS_UNSAFE_TEST_CLOCK")
            .env_remove("FORMAT")
            .env_remove("HALLPASS_FORMAT");
        if let Some(clock) = self.clock {
            command.env("HALLPASS_UNSAFE_TEST_CLOCK", clock);
        }
        command
    }

    fn run(&self, args: &[&str], format: &str) -> (i32, String) {
        let out = self
            .command(BIN)
            .args(["--format", format])
            .args(args)
            .output()
            .expect("run hallpass");
        // Text replies and errors: stdout, then stderr.
        let mut text = String::from_utf8(out.stdout).expect("utf8");
        text.push_str(&String::from_utf8(out.stderr).expect("utf8"));
        (out.status.code().expect("exit code"), text)
    }

    fn json(&self, args: &[&str]) -> (i32, Value) {
        let out = self
            .command(BIN)
            .args(["--format", "json"])
            .args(args)
            .output()
            .expect("run hallpass");
        let code = out.status.code().expect("exit code");
        let out = String::from_utf8(out.stdout).expect("utf8");
        let reply = serde_json::from_str(out.trim())
            .unwrap_or_else(|e| panic!("{args:?}: not one JSON object ({e}): {out}"));
        (code, reply)
    }

    fn keygen(&self, args: &[&str]) {
        let out = Command::new("ssh-keygen")
            .args(args)
            .current_dir(self.dir.path())
            .output()
            .expect("ssh-keygen");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

// ---------------------------------------------------------------------------
// The order gaps.

const NOW: &str = "2026-11-20T09:00:00Z";

/// Revision R1, with six requests.
fn r1() -> String {
    format!(
        "{}[ceilings]\nrequests = 6\n",
        include_str!("../docs/review-approval.toml")
    )
}

/// Revision R2: R1 narrowed to four requests.
fn r2() -> String {
    r1().replace("requests = 6", "requests = 4")
}

impl Env {
    /// A key for `OWNER`, trusted in `trust`.
    fn signer(&self) {
        self.keygen(&["-q", "-t", "ed25519", "-N", "", "-f", "owner"]);
        let public = fs::read_to_string(self.path("owner.pub")).expect("public key");
        self.write("trust", &format!("{OWNER} {public}"));
    }

    /// Sign `text` as the owner, record the signature with
    /// `pass verify --archive`, and say that it entered the archive at
    /// `at`. Returns the digest.
    fn archive_signed(&self, text: &str, at: &str) -> String {
        self.write("signed.toml", text);
        let _ = fs::remove_file(self.path("signed.toml.sig"));
        self.keygen(&[
            "-q",
            "-Y",
            "sign",
            "-f",
            "owner",
            "-n",
            "hallpass-approval-v1",
            "signed.toml",
        ]);
        let (code, reply) = self.json(&[
            "pass",
            "verify",
            "--pass",
            "signed.toml",
            "--signature",
            "signed.toml.sig",
            "--allowed-signers",
            "trust",
            "--principal",
            OWNER,
            "--archive",
            "arch",
        ]);
        assert_eq!(code, 0, "{reply}");
        let digest = reply["digest"].as_str().expect("digest").to_owned();
        let path = self.path(&format!("arch/{digest}.approval"));
        let mut record: Value =
            serde_json::from_str(&fs::read_to_string(&path).expect("record")).expect("JSON");
        record["archived_at"] = json!(at);
        fs::write(&path, format!("{record}\n")).expect("record");
        digest
    }

    fn spend_at(&self, at: &str) -> u64 {
        live_spend::spend(&self.path("p.toml"), &self.path("state"), WEB, 1, at)
    }

    fn audit(&self, command: &str) -> (i32, Value) {
        self.json(&[
            "audit",
            &command["audit ".len()..],
            "--pass",
            "p.toml",
            "--archive",
            "arch",
            "--allowed-signers",
            "trust",
            "--principal",
            OWNER,
        ])
    }

    fn audit_text(&self, command: &str) -> String {
        self.run(
            &[
                "audit",
                &command["audit ".len()..],
                "--pass",
                "p.toml",
                "--archive",
                "arch",
                "--allowed-signers",
                "trust",
                "--principal",
                OWNER,
            ],
            "text",
        )
        .1
    }
}

fn gap_names(audit: &Value) -> Vec<String> {
    audit["gaps"]
        .as_object()
        .expect("gaps")
        .keys()
        .cloned()
        .collect()
}

/// R1 signed and archived, R2 (a narrowing) installed and never archived:
/// the line under R2 is `archive-missing` and `approval-unverified`, and
/// nothing says R1 superseded it or that R2 entered the archive.
#[test]
fn a_revision_never_archived_is_not_superseded_by_an_older_one() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new(Some(NOW));
    env.signer();
    let older = env.archive_signed(&r1(), "2026-11-20T08:30:00Z");
    env.write("p.toml", &r1());
    assert_eq!(env.spend_at("2026-11-20T09:00:00Z"), 1);
    env.write("p.toml", &r2());
    assert_eq!(env.spend_at("2026-11-20T09:10:00Z"), 2);

    for command in ["audit receipts", "audit charges"] {
        let (code, audit) = env.audit(command);
        assert_eq!(code, 2, "{audit}");
        assert_eq!(audit["result"], "incomplete", "{audit}");
        assert_eq!(
            gap_names(&audit),
            ["approval-unverified", "archive-missing"],
            "{audit}"
        );
        assert_eq!(audit["gaps"]["archive-missing"]["sequences"], json!([2]));
        let text = env.audit_text(command);
        assert!(!text.contains("superseded"), "{text}");
        assert!(!text.contains(&format!("Superseded by {older}")), "{text}");
        assert!(!text.contains("entered it before"), "{text}");
    }
}

/// The same revision put in place after the owner's signed revocation
/// entered the archive is still `revoked-revision-archived`, and the gap
/// says only what the archive shows: not that its bytes entered the archive.
#[test]
fn a_revision_never_archived_after_a_revocation_is_revoked_in_true_words() {
    if !have_ssh_keygen() {
        return;
    }
    let env = Env::new(Some(NOW));
    env.signer();
    env.archive_signed(&r1(), "2026-11-20T08:30:00Z");
    env.write("p.toml", &r1());
    assert_eq!(env.spend_at("2026-11-20T09:00:00Z"), 1);
    let revocation = env.archive_signed(
        &r1().replace("revoked = false", "revoked = true"),
        "2026-11-20T09:05:00Z",
    );
    env.write("p.toml", &r2());
    assert_eq!(env.spend_at("2026-11-20T09:10:00Z"), 2);

    let (code, audit) = env.audit("audit charges");
    assert_eq!(code, 2, "{audit}");
    assert_eq!(
        gap_names(&audit),
        [
            "approval-unverified",
            "archive-missing",
            "revoked-revision-archived"
        ],
        "{audit}"
    );
    let gap = &audit["gaps"]["revoked-revision-archived"];
    assert_eq!(gap["sequences"], json!([2]), "{gap}");
    assert_eq!(
        gap["digests"][0]["revoked_by"],
        revocation.as_str(),
        "{gap}"
    );
    let text = env.audit_text("audit charges");
    let line = text
        .lines()
        .find(|l| l.starts_with("Gap revoked-revision-archived"))
        .expect("the gap");
    assert!(line.contains("or are not in the archive"), "{line}");
    assert!(
        !line.contains("whose bytes entered the archive before it"),
        "{line}"
    );
}

// ---------------------------------------------------------------------------
// A cut-short last line that the witness counted.

const ID: &str = "torn-counted";
const TO: &str = "192.0.2.10:443/tcp";
/// The caller references of the run record, one per spend.
const REFS: [&str; 3] = ["r1", "r2", "r3"];

fn stamp(at: OffsetDateTime) -> String {
    at.replace_nanosecond(0)
        .expect("whole second")
        .format(&Rfc3339)
        .expect("RFC 3339")
}

fn torn_pass() -> String {
    let now = OffsetDateTime::now_utc();
    format!(
        r#"format = 1
id = "{ID}"
name = "Counted torn line"

[approval]
owner = "Pat Owner, Example Corp"
reference = "email of 2026-11-27"
operator = "Sam Tester"
valid_from = {}
valid_until = {}
revoked = false

[[destination]]
label = "web"
address = "192.0.2.10"
protocol = "tcp"
ports = 443

[ceilings]
requests = 10
"#,
        stamp(now - hallpass::time::Duration::hours(1)),
        stamp(now + hallpass::time::Duration::days(2)),
    )
}

impl Env {
    fn ledger(&self) -> PathBuf {
        self.path("p.toml.ledger")
    }

    fn spend(&self, reference: &str) {
        let (code, reply) = self.json(&[
            "spend",
            "--pass",
            "p.toml",
            "requests",
            "--to",
            TO,
            "--caller-ref",
            reference,
        ]);
        assert_eq!(code, 0, "{reply}");
    }

    /// Three spends, r1 to r3, then the counted last line loses its last
    /// `cut` bytes. Returns the bytes that are left of that line.
    fn torn(cut: usize) -> (Self, Vec<u8>) {
        let env = Self::new(None);
        env.write("p.toml", &torn_pass());
        for reference in REFS {
            env.spend(reference);
        }
        let bytes = fs::read(env.ledger()).expect("ledger");
        let kept = bytes.len() - cut;
        fs::write(env.ledger(), &bytes[..kept]).expect("cut");
        let start = bytes[..kept]
            .iter()
            .rposition(|b| *b == b'\n')
            .expect("a line end")
            + 1;
        (env, bytes[start..kept].to_vec())
    }

    fn receipts(&self) -> Vec<String> {
        let (code, ledger) = self.json(&["ledger", "show", "--pass", "p.toml"]);
        assert_eq!(code, 0, "{ledger}");
        ledger["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .filter_map(|e| e["receipt"]["caller_ref"].as_str().map(str::to_owned))
            .collect()
    }

    /// What the witness says was spent: it holds the count throughout.
    fn witnessed(&self) -> Value {
        let path = self.path(&format!("state/hallpass/{ID}.state"));
        let witness: Value =
            serde_json::from_str(&fs::read_to_string(path).expect("witness")).expect("JSON");
        witness["totals"]["requests"].clone()
    }
}

fn words(value: &Value) -> Vec<String> {
    value.as_array().map_or_else(Vec::new, |a| {
        a.iter()
            .map(|w| w.as_str().expect("word").to_owned())
            .collect()
    })
}

fn last_resort(reply: &Value) -> Option<&Value> {
    reply["advice"]
        .as_array()?
        .iter()
        .find(|a| a["type"] == "last-resort")
}

/// Run one argv that doctor (or the command doctor named) gave, as a
/// caller would: it adds only the token a preview prints, a reason where
/// the command takes one, and the references of its run record.
fn follow_one(env: &Env, argv: &[String], log: &mut Vec<String>) {
    // Doctor names repairs and adoptions with their token (logged as TOKEN)
    // and `<TEXT>` for the reason the operator writes.
    let mut shown: Vec<&str> = argv.iter().map(String::as_str).collect();
    if let Some(at) = shown.iter().position(|w| *w == "--token") {
        shown[at + 1] = "TOKEN";
    }
    log.push(shown.join(" "));
    assert_eq!(argv[0], "hallpass", "{argv:?}; steps: {log:#?}");
    let given: Vec<&str> = argv
        .iter()
        .skip(1)
        .map(|w| {
            if w == "<TEXT>" {
                "the counted last line was cut short; no backup"
            } else {
                w.as_str()
            }
        })
        .collect();
    if given.starts_with(&["ledger", "references"]) {
        let list = json!({"version": 1, "pass_id": ID, "references": REFS});
        fs::write(env.path("REFERENCES.json"), list.to_string()).expect("references");
        let mut call = given.clone();
        let reason = call.iter().position(|a| *a == "--reason").expect("reason") + 1;
        call[reason] = "every reference of the run record";
        let (code, out) = env.json(&call);
        assert_eq!(code, 0, "{out}; steps: {log:#?}");
        return;
    }
    if let Some(at) = given.iter().position(|w| *w == "--preview") {
        let (code, preview) = env.json(&given);
        assert_eq!(code, 0, "{preview}; steps: {log:#?}");
        let token = preview["token"].as_str().expect("token").to_owned();
        let mut apply = given.clone();
        apply.remove(at);
        apply.extend(["--token", &token]);
        if given.starts_with(&["ledger", "adopt"]) {
            apply.extend(["--reason", "the counted last line was cut short; no backup"]);
        }
        let (code, out) = env.json(&apply);
        assert_eq!(code, 0, "{out}; steps: {log:#?}");
        return;
    }
    let (_, reply) = env.json(&given);
    if let Some(advice) = last_resort(&reply) {
        follow_one(env, &words(&advice["argv"]), log);
    }
}

/// Follow doctor to `healthy`, checking at every step that the witness
/// never holds less than the three spends. Returns the steps.
fn follow(env: &Env) -> Vec<String> {
    let mut log = Vec::new();
    for _ in 0..8 {
        assert_eq!(env.witnessed(), 3, "steps: {log:#?}");
        let (code, reply) = env.json(&["doctor", "--pass", "p.toml"]);
        if reply["result"] == "healthy" {
            assert_eq!(code, 0, "{reply}");
            return log;
        }
        let next = words(&reply["next"]);
        assert!(!next.is_empty(), "no command: {reply}; steps: {log:#?}");
        follow_one(env, &next, &mut log);
    }
    panic!("doctor never reports healthy; steps: {log:#?}");
}

const COUNTED: [&str; 8] = [
    "hallpass",
    "ledger",
    "repair",
    "--pass",
    "p.toml",
    "--drop-torn-tail",
    "--counted",
    "--preview",
];

#[test]
fn a_counted_torn_line_keeps_the_complete_lines_through_an_adoption_in_place() {
    let (env, torn) = Env::torn(5);

    // The spend error names the same last resort, and not plain
    // --drop-torn-tail.
    let (code, text) = env.run(
        &["spend", "--pass", "p.toml", "requests", "--to", TO],
        "text",
    );
    assert_eq!(code, 1, "{text}");
    assert!(
        text.contains(
            "`hallpass ledger repair --pass p.toml --drop-torn-tail --counted --preview`"
        ),
        "{text}"
    );
    assert!(!text.contains("--drop-torn-tail --preview"), "{text}");
    assert!(!text.contains("move it aside"), "{text}");
    let (_, spend) = env.json(&["spend", "--pass", "p.toml", "requests", "--to", TO]);
    let message = spend["error"]["message"].as_str().expect("message");
    assert!(
        message.contains("--drop-torn-tail --counted --preview"),
        "{message}"
    );

    // Plain --drop-torn-tail is refused, and names the counted form.
    let (code, plain) = env.json(&[
        "ledger",
        "repair",
        "--pass",
        "p.toml",
        "--drop-torn-tail",
        "--preview",
    ]);
    assert_eq!(code, 1, "{plain}");
    assert_eq!(plain["error"]["code"], "torn-line-counted", "{plain}");
    let message = plain["error"]["message"].as_str().expect("message");
    assert!(
        message.contains("--drop-torn-tail --counted --preview"),
        "{message}"
    );
    assert!(message.contains("keeps the 2 complete lines"), "{message}");

    // Doctor and ledger backups name it too.
    let (_, doctor) = env.json(&["doctor", "--pass", "p.toml"]);
    assert_eq!(doctor["problem"], "ledger-corrupt", "{doctor}");
    let step = doctor["next_step"].as_str().expect("step");
    assert_eq!(words(&doctor["next"])[..7], COUNTED[..7], "{doctor}");
    assert!(step.starts_with("Only if no backup copy"), "{step}");
    assert!(step.contains("keeps the 2 verified entries"), "{step}");
    assert!(!step.contains("mv -n"), "{step}");
    let (_, compared) = env.json(&["ledger", "backups", "--pass", "p.toml", "p.toml.ledger"]);
    let advice = last_resort(&compared).expect("last-resort advice");
    assert_eq!(words(&advice["argv"]), COUNTED, "{advice}");

    let steps = follow(&env);
    assert_eq!(
        steps,
        [
            "hallpass ledger repair --pass p.toml --drop-torn-tail --counted --token TOKEN",
            "hallpass ledger adopt --pass p.toml --reason <TEXT> --token TOKEN",
            "hallpass ledger references --pass p.toml --adoption 3 --references REFERENCES.json --reason <TEXT>",
        ],
        "{steps:#?}"
    );
    assert_eq!(env.receipts(), ["r1", "r2"], "the complete lines are kept");
    let (_, status) = env.json(&["status", "--pass", "p.toml"]);
    assert_eq!(status["counters"][0]["spent"], 3, "{status}");
    assert_eq!(
        fs::read(env.path("p.toml.ledger.torn-3")).expect("the copy"),
        torn,
        "the removed bytes are kept"
    );
    // A guarded spend refuses a reference of the run record and takes a new one.
    let (code, reply) = env.json(&[
        "spend",
        "--pass",
        "p.toml",
        "requests",
        "--to",
        TO,
        "--caller-ref",
        "r3",
        "--require-new-ref",
    ]);
    assert_eq!(code, 2, "{reply}");
    let (code, reply) = env.json(&[
        "spend",
        "--pass",
        "p.toml",
        "requests",
        "--to",
        TO,
        "--caller-ref",
        "r4",
        "--require-new-ref",
    ]);
    assert_eq!(code, 0, "{reply}");
}

#[test]
fn the_counted_repair_text_is_short_and_says_what_comes_next() {
    let (env, _) = Env::torn(40);
    let (code, preview) = env.run(&COUNTED[1..], "text");
    assert_eq!(code, 0, "{preview}");
    assert!(preview.len() <= 800, "{} chars: {preview}", preview.len());
    assert!(
        preview.contains("Spends are then refused until an adoption in place"),
        "{preview}"
    );
    let (_, reply) = env.json(&COUNTED[1..]);
    assert_eq!(reply["counted"], true, "{reply}");
    let token = reply["token"].as_str().expect("token");
    // A token of the counted form is not one of the plain form.
    let (code, plain) = env.json(&[
        "ledger",
        "repair",
        "--pass",
        "p.toml",
        "--drop-torn-tail",
        "--token",
        token,
    ]);
    assert_eq!(code, 1, "{plain}");
    let (code, done) = env.run(
        &[
            "ledger",
            "repair",
            "--pass",
            "p.toml",
            "--drop-torn-tail",
            "--counted",
            "--token",
            token,
        ],
        "text",
    );
    assert_eq!(code, 0, "{done}");
    assert!(done.len() <= 600, "{} chars: {done}", done.len());
    assert!(
        done.contains("`hallpass ledger adopt --pass p.toml --preview`"),
        "{done}"
    );
    // Until the adoption, the witness holds the count and spends are refused.
    let (code, spend) = env.json(&["spend", "--pass", "p.toml", "requests", "--to", TO]);
    assert_eq!(code, 1, "{spend}");
    assert_eq!(spend["error"]["code"], "ledger-changed", "{spend}");
    assert_eq!(env.witnessed(), 3);
}

#[test]
fn counted_is_refused_where_the_witness_did_not_count_the_line() {
    let env = Env::new(None);
    env.write("p.toml", &torn_pass());
    for reference in REFS {
        env.spend(reference);
    }
    // A line hallpass began after the witnessed one and never finished.
    let mut bytes = fs::read(env.ledger()).expect("ledger");
    bytes.extend_from_slice(b"{\"seq\":4,\"ti");
    fs::write(env.ledger(), &bytes).expect("torn");
    let (code, reply) = env.json(&COUNTED[1..]);
    assert_eq!(code, 1, "{reply}");
    let message = reply["error"]["message"].as_str().expect("message");
    assert!(message.contains("without --counted"), "{message}");
    // The spend error names plain --drop-torn-tail, which applies.
    let (_, text) = env.run(
        &["spend", "--pass", "p.toml", "requests", "--to", TO],
        "text",
    );
    assert!(text.contains("--drop-torn-tail --preview"), "{text}");
    assert!(!text.contains("--counted"), "{text}");
    // --counted needs --drop-torn-tail.
    let (code, _) = env.run(
        &[
            "ledger",
            "repair",
            "--pass",
            "p.toml",
            "--counted",
            "--preview",
        ],
        "text",
    );
    assert_eq!(code, 1);
}

#[test]
fn counted_is_refused_when_the_line_is_whole() {
    // Only the line end is missing: --restore-final-newline keeps the line.
    let (env, _) = Env::torn(1);
    let (code, reply) = env.json(&COUNTED[1..]);
    assert_eq!(code, 1, "{reply}");
    let message = reply["error"]["message"].as_str().expect("message");
    assert!(
        message.contains("--restore-final-newline --preview"),
        "{message}"
    );
}
