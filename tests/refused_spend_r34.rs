//! Round 34 (bn-3nyo): a spend refused before any debit is appended leaves
//! the disk exactly as it was; `spend --dry-run` names a read-only or full
//! file system as a real spend does; `Hallpass::receipt`, `Target`
//! constructors and `SpendRequest::charges`; and four message fixes.
//!
//! The mount cases run in a user namespace (`unshare -rm`) and skip when
//! that is not allowed.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use hallpass::time::macros::datetime;
use hallpass::{Charge, Hallpass, SpendRequest, StateDir, Target};
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_hallpass");
const NOW: &str = "2026-11-20T09:00:00Z";

const PASS: &str = r#"format = 1
id = "refused-2026-11"
name = "Refused fixture"
require_target_v1 = true

[approval]
owner = "Pat Owner, Example Corp"
reference = "email of 2026-11-18"
operator = "Sam Tester"
valid_from = 2026-11-20T08:00:00Z
valid_until = 2026-11-20T17:00:00Z
revoked = false

[[destination]]
label = "web"
address = "192.0.2.10"
protocol = "tcp"
ports = 443

[ceilings]
requests = 3
"#;

struct Case {
    dir: tempfile::TempDir,
}

impl Case {
    fn new() -> Self {
        Self::with_pass(PASS)
    }

    fn with_pass(pass: &str) -> Self {
        let case = Self {
            dir: tempfile::tempdir().expect("tempdir"),
        };
        fs::create_dir(case.path("home")).expect("home");
        let path = case.path("p.toml");
        fs::write(&path, pass).expect("pass");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        fs::File::options()
            .write(true)
            .open(&path)
            .expect("open")
            .set_modified(old)
            .expect("backdate");
        case
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn state(&self) -> PathBuf {
        self.path("home/state")
    }

    fn run_at(&self, clock: &str, args: &[&str]) -> Output {
        Command::new(BIN)
            .current_dir(self.dir.path())
            .env("HOME", self.path("home"))
            .env("XDG_STATE_HOME", self.state())
            .env("HALLPASS_UNSAFE_TEST_CLOCK", clock)
            .env_remove("HALLPASS_FORMAT")
            .args(args)
            .output()
            .expect("run")
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_at(NOW, args)
    }

    /// Every file under the case directory, with its bytes.
    fn snapshot(&self) -> BTreeMap<String, Vec<u8>> {
        fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
            let Ok(entries) = fs::read_dir(dir) else {
                return;
            };
            for entry in entries {
                let path = entry.expect("entry").path();
                let name = path
                    .strip_prefix(root)
                    .expect("inside")
                    .display()
                    .to_string();
                if path.is_dir() {
                    out.insert(format!("{name}/"), Vec::new());
                    walk(root, &path, out);
                } else {
                    out.insert(name, fs::read(&path).expect("read"));
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(self.dir.path(), self.dir.path(), &mut out);
        out
    }
}

fn shown(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Each refusal reachable with no recorded debit: its clock and arguments.
fn refusals() -> Vec<(&'static str, &'static str, Vec<String>)> {
    let zeros = format!("sha256:{}", "0".repeat(64));
    let args = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    vec![
        (
            "target-required",
            NOW,
            args(&["spend", "--pass", "p.toml", "requests"]),
        ),
        (
            "address-not-listed",
            NOW,
            args(&[
                "spend",
                "--pass",
                "p.toml",
                "requests",
                "--to",
                "192.0.2.99:443/tcp",
            ]),
        ),
        (
            "port-not-listed",
            NOW,
            args(&[
                "spend",
                "--pass",
                "p.toml",
                "requests",
                "--to",
                "192.0.2.10:80/tcp",
            ]),
        ),
        (
            "window",
            "2026-11-21T09:00:00Z",
            args(&[
                "spend",
                "--pass",
                "p.toml",
                "requests",
                "--to",
                "192.0.2.10:443/tcp",
            ]),
        ),
        (
            "digest-mismatch",
            NOW,
            vec![
                "spend".into(),
                "--pass".into(),
                "p.toml".into(),
                "requests".into(),
                "--to".into(),
                "192.0.2.10:443/tcp".into(),
                "--digest".into(),
                zeros,
            ],
        ),
        (
            "ceiling",
            NOW,
            args(&[
                "spend",
                "--pass",
                "p.toml",
                "requests",
                "--n",
                "4",
                "--to",
                "192.0.2.10:443/tcp",
            ]),
        ),
        (
            "unknown-counter",
            NOW,
            args(&[
                "spend",
                "--pass",
                "p.toml",
                "nothing",
                "--to",
                "192.0.2.10:443/tcp",
            ]),
        ),
    ]
}

fn refuses(case: &Case, clock: &str, args: &[String], name: &str) {
    let list: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = case.run_at(clock, &list);
    let text = shown(&out);
    assert_eq!(out.status.code(), Some(2), "{name}: {text}");
    assert!(text.contains("REFUSED"), "{name}: {text}");
}

#[test]
fn a_refusal_before_any_debit_leaves_no_ledger_witness_or_notes() {
    for (name, clock, args) in refusals() {
        let case = Case::new();
        let before = case.snapshot();
        refuses(&case, clock, &args, name);
        assert_eq!(case.snapshot(), before, "{name} changed the disk");
        assert!(!case.state().exists(), "{name} made a state directory");
    }
}

#[test]
fn a_refusal_changes_nothing_when_a_ledger_exists() {
    for (name, clock, args) in refusals() {
        let case = Case::new();
        let out = case.run(&[
            "spend",
            "--pass",
            "p.toml",
            "requests",
            "--to",
            "192.0.2.10:443/tcp",
            "--caller-ref",
            "run/1",
        ]);
        assert_eq!(out.status.code(), Some(0), "{}", shown(&out));
        let before = case.snapshot();
        refuses(&case, clock, &args, name);
        assert_eq!(case.snapshot(), before, "{name} changed the disk");
    }
}

#[test]
fn a_duplicate_reference_changes_nothing() {
    let case = Case::new();
    let spend = [
        "spend",
        "--pass",
        "p.toml",
        "requests",
        "--to",
        "192.0.2.10:443/tcp",
        "--caller-ref",
        "run/1",
        "--require-new-ref",
    ];
    assert_eq!(case.run(&spend).status.code(), Some(0));
    let before = case.snapshot();
    let out = case.run(&spend);
    assert_eq!(out.status.code(), Some(2), "{}", shown(&out));
    assert!(shown(&out).contains("already occurs"), "{}", shown(&out));
    assert_eq!(case.snapshot(), before);
}

#[test]
fn a_refused_first_batch_leaves_nothing_and_a_refusal_through_the_library_too() {
    let case = Case::new();
    let before = case.snapshot();
    let handle = Hallpass::open(case.path("p.toml"))
        .state_dir(StateDir::from_xdg_state_home(case.state()))
        .at(datetime!(2026-11-20 09:00 UTC));
    let missing_target = SpendRequest::new(Charge::new("requests", 1)).caller_ref("a");
    let outcome = handle.spend(&missing_target).expect("decision");
    assert!(outcome.refusal.is_some() && !outcome.is_recorded());
    let unit = SpendRequest::new(Charge::new("requests", 1))
        .caller_ref("b")
        .require_new_ref();
    let outcome = handle.spend_batch(&[unit]).expect("decision");
    assert!(outcome.refusal.is_some());
    assert_eq!(case.snapshot(), before);
}

#[test]
fn a_spend_that_is_allowed_still_records_everything() {
    let case = Case::new();
    let out = case.run(&[
        "spend",
        "--pass",
        "p.toml",
        "requests",
        "--to",
        "192.0.2.10:443/tcp",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", shown(&out));
    let names: Vec<String> = case.snapshot().into_keys().collect();
    for wanted in [
        "p.toml.ledger",
        "home/state/hallpass/refused-2026-11.witness",
        "home/state/hallpass/refused-2026-11.lock",
    ] {
        assert!(names.iter().any(|n| n == wanted), "{wanted} in {names:?}");
    }
}

/// Runs `script` with bash in a user namespace; None when it cannot be made.
fn in_namespace(case: &Case, script: &str) -> Option<String> {
    let probe = Command::new("unshare")
        .args(["-rm", "true"])
        .output()
        .ok()?;
    if !probe.status.success() {
        eprintln!("skipped: no user namespace");
        return None;
    }
    let out = Command::new("unshare")
        .args(["-rm", "bash", "-c", script])
        .current_dir(case.dir.path())
        .env("H", BIN)
        .env("HALLPASS_UNSAFE_TEST_CLOCK", NOW)
        .env_remove("HALLPASS_FORMAT")
        .output()
        .ok()?;
    if out.status.code() == Some(77) {
        eprintln!("skipped: no mount");
        return None;
    }
    Some(shown(&out))
}

fn section(text: &str, name: &str) -> String {
    let start = text
        .find(&format!("== {name}\n"))
        .unwrap_or_else(|| panic!("no section {name}: {text}"));
    let rest = &text[start + name.len() + 4..];
    rest.find("\n== ")
        .map_or(rest, |end| &rest[..end])
        .to_owned()
}

const SETUP: &str = r"
set -u
exec 2>&1
export HOME=$PWD/home
T='--to 192.0.2.10:443/tcp'
";

#[test]
fn a_dry_run_on_a_read_only_mount_says_what_a_real_spend_says() {
    let case = Case::new();
    // The mount is read-only and the directory is not this user's to
    // write (mode 0555, no DAC override): access(2) says "permission
    // denied", a write says "Read-only file system".
    let script = format!(
        r#"{SETUP}
mkdir -p st; chmod 555 st; mount --bind st st || exit 77
mount -o remount,ro,bind st st || exit 77
export XDG_STATE_HOME=$PWD/st/state
run() {{ if command -v setpriv >/dev/null; then setpriv --bounding-set=-dac_override,-dac_read_search "$@"; else "$@"; fi; }}
echo "== real"; run $H spend --pass p.toml requests $T
echo "== dry"; run $H spend --dry-run --pass p.toml requests $T
"#
    );
    let Some(text) = in_namespace(&case, &script) else {
        return;
    };
    for part in ["real", "dry"] {
        let s = section(&text, part);
        assert!(s.contains("witness-unavailable"), "{part}: {text}");
        assert!(s.contains("mounted read-only"), "{part}: {text}");
        assert!(s.contains("remount it read-write"), "{part}: {text}");
        assert!(s.contains("XDG_STATE_HOME"), "{part}: {text}");
        assert!(!s.contains("permission denied"), "{part}: {text}");
    }
}

#[test]
fn a_dry_run_on_a_full_file_system_says_it_is_full() {
    let case = Case::new();
    let script = format!(
        r#"{SETUP}
mkdir -p st; mount -t tmpfs -o size=64k tmpfs st || exit 77
dd if=/dev/zero of=st/fill bs=1k count=100 2>/dev/null
export XDG_STATE_HOME=$PWD/st/state
echo "== real"; $H spend --pass p.toml requests $T
echo "== dry"; $H spend --dry-run --pass p.toml requests $T
"#
    );
    let Some(text) = in_namespace(&case, &script) else {
        return;
    };
    for part in ["real", "dry"] {
        let s = section(&text, part);
        assert!(s.contains("witness-unavailable"), "{part}: {text}");
        assert!(s.contains("full"), "{part}: {text}");
        assert!(!s.contains("permission denied"), "{part}: {text}");
    }
}

#[test]
fn target_constructors_refuse_port_zero_and_have_getters() {
    let ip: std::net::IpAddr = "192.0.2.10".parse().expect("ip");
    let udp = Target::udp(ip, 5060).expect("udp");
    assert_eq!(udp.to_string(), "192.0.2.10:5060/udp");
    assert_eq!(udp, "192.0.2.10:5060/udp".parse().expect("parse"));
    assert_eq!(udp.ip(), ip);
    assert_eq!(udp.port(), 5060);
    assert_eq!(udp.protocol(), hallpass::Protocol::Udp);
    let tcp = Target::tcp(std::net::Ipv4Addr::new(192, 0, 2, 10), 443).expect("tcp");
    assert_eq!(tcp.to_string(), "192.0.2.10:443/tcp");
    assert_eq!(
        Target::new(ip, 443, hallpass::Protocol::Tcp).expect("new"),
        tcp
    );
    let err = Target::tcp(ip, 0).expect_err("port 0");
    assert!(err.contains("port 0"), "{err}");
    assert!("192.0.2.10:0/tcp".parse::<Target>().is_err());
}

#[test]
fn charges_builds_a_multi_counter_request_and_refuses_none() {
    let request =
        SpendRequest::charges(vec![Charge::new("a", 1), Charge::new("b", 2)]).expect("two charges");
    assert_eq!(request.charges.len(), 2);
    assert_eq!(request.charges[1], Charge::new("b", 2));
    assert!(request.targets.is_empty() && request.caller_ref.is_none());
    let err = SpendRequest::charges(Vec::new()).expect_err("none");
    assert!(err.contains("at least one charge"), "{err}");
}

#[test]
fn the_handle_finds_a_receipt_by_reference() {
    let case = Case::new();
    let handle = Hallpass::open(case.path("p.toml"))
        .state_dir(StateDir::from_xdg_state_home(case.state()))
        .at(datetime!(2026-11-20 09:00 UTC));
    let target: Target = "192.0.2.10:443/tcp".parse().expect("target");
    let request = SpendRequest::new(Charge::new("requests", 1))
        .to(target)
        .caller_ref("run/7")
        .require_new_ref();
    let outcome = handle.spend(&request).expect("spend");
    assert!(outcome.is_recorded());
    let found = handle.receipt("run/7").expect("lookup");
    assert_eq!(found.match_count, 1);
    assert_eq!(found.matches[0].seq, outcome.seq.expect("seq"));
    assert_eq!(handle.receipt("run/8").expect("lookup").match_count, 0);
    assert!(handle.receipt("").is_err());
}

#[test]
fn permits_on_an_address_no_pass_can_list_says_hallpass_never_permits_it() {
    let case = Case::new();
    for target in [
        "169.254.169.254:80/tcp",
        "224.0.0.1:443/tcp",
        "0.0.0.0:443/tcp",
        "255.255.255.255:443/tcp",
        "[fe80::1]:443/tcp",
    ] {
        let out = case.run(&["permits", "--pass", "p.toml", "--to", target]);
        let text = shown(&out);
        assert_eq!(out.status.code(), Some(2), "{target}: {text}");
        assert!(text.contains("never permits"), "{target}: {text}");
        assert!(!text.contains("add it to the pass"), "{target}: {text}");
    }
    // An address a pass could list keeps its advice.
    let out = case.run(&["permits", "--pass", "p.toml", "--to", "192.0.2.99:443/tcp"]);
    let text = shown(&out);
    assert!(text.contains("add it to the pass"), "{text}");
    assert!(!text.contains("never permits"), "{text}");
}

#[test]
fn check_says_the_problem_count_once() {
    let bad = PASS.replace("[ceilings]", "[bogus]\nx = 1\n\n[ceilings]");
    let case = Case::with_pass(&bad);
    let out = case.run(&["check", "--pass", "p.toml"]);
    let text = shown(&out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("(1 problem)"), "{text}");
    assert!(!text.contains("problem(s)"), "{text}");
    assert_eq!(text.matches("is not a valid pass").count(), 0, "{text}");
    assert!(text.contains("bogus"), "{text}");
}

fn manifest(case: &Case, refs: &[&str]) -> PathBuf {
    let digest = hallpass::load(&case.path("p.toml"))
        .expect("pass")
        .digest
        .to_string();
    let units: Vec<Value> = refs
        .iter()
        .map(|r| json!({"caller_ref": r, "digest": digest, "charges": [{"counter": "requests", "n": 1}]}))
        .collect();
    let path = case.path("manifest.json");
    fs::write(
        &path,
        json!({"version": 1, "pass_id": "refused-2026-11", "units": units}).to_string(),
    )
    .expect("manifest");
    path
}

#[test]
fn manifest_complete_leads_with_the_refusal_and_counts_in_the_singular() {
    let case = Case::new();
    let handle = Hallpass::open(case.path("p.toml"))
        .state_dir(StateDir::from_xdg_state_home(case.state()))
        .at(datetime!(2026-11-20 09:00 UTC));
    let target: Target = "192.0.2.10:443/tcp".parse().expect("target");
    for r in ["a", "b", "c"] {
        let request = SpendRequest::new(Charge::new("requests", 1))
            .to(target)
            .caller_ref(r);
        assert!(handle.spend(&request).expect("spend").is_recorded());
    }
    let file = manifest(&case, &["a", "c"]);
    let file = file.to_str().expect("utf-8");
    let out = case.run(&["audit", "manifest", "--complete", "--pass", "p.toml", file]);
    let text = shown(&out);
    assert_eq!(out.status.code(), Some(2), "{text}");
    let body: Vec<&str> = text
        .lines()
        .filter(|l| !l.starts_with("hallpass: WARNING"))
        .collect();
    assert!(
        body[0].starts_with("REFUSED: manifest-incomplete"),
        "{text}"
    );
    assert!(body[0].contains("1 ledger entry is not"), "{text}");
    assert!(
        body.iter().any(|l| l.starts_with("Reconciliation match")),
        "{text}"
    );
    assert!(
        text.contains("Uncovered: 1 ledger entry is not in the manifest (sequence 2)."),
        "{text}"
    );
    let out = case.run(&[
        "--json",
        "audit",
        "manifest",
        "--complete",
        "--pass",
        "p.toml",
        file,
    ]);
    let json: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert!(
        json["refusal"]["message"]
            .as_str()
            .expect("message")
            .starts_with("1 ledger entry is not covered"),
        "{json}"
    );
}

#[test]
fn rehearse_help_does_not_say_at_must_be_quoted() {
    let case = Case::new();
    let out = case.run(&["pass", "rehearse", "--help"]);
    let text = shown(&out);
    assert!(!text.contains("a quoted RFC 3339"), "{text}");
    assert!(text.contains("TOML datetime"), "{text}");
    // And both spellings really work.
    for at in ["2026-11-20T09:00:00Z", "\"2026-11-20T09:00:00Z\""] {
        fs::write(
            case.path("s.toml"),
            format!(
                "version = 1\n[[step]]\nid = \"one\"\nat = {at}\nto = \"192.0.2.10:443/tcp\"\ncharges = [{{ counter = \"requests\", n = 1 }}]\n"
            ),
        )
        .expect("scenario");
        let out = case.run(&["pass", "rehearse", "--pass", "p.toml", "s.toml"]);
        assert_eq!(out.status.code(), Some(0), "{at}: {}", shown(&out));
    }
}
