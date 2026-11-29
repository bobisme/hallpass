//! `pass rehearse` projects a scenario against the ledger without writing
//! anything, and agrees with live debits made through the library.
#![cfg(feature = "cli")]

use hallpass::{
    Charge, Hallpass, NamedTarget, RefusalCode, SpendOutcome, SpendRequest, StateDir, ledger_path,
    time::{OffsetDateTime, macros::datetime},
};
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    process::Command,
};

const PASS: &str = include_str!("../docs/required-counters.toml");
const SCENARIO: &str = include_str!("../docs/rehearse.toml");
const NOW: OffsetDateTime = datetime!(2026-11-20 09:00 UTC);
const TARGET: &str = "192.0.2.10:443/tcp@app.example.org";
/// The most steps a scenario may have.
const MAX_STEPS: usize = 128;
/// The largest scenario file, in bytes.
const MAX_SCENARIO_BYTES: usize = 256 * 1024;

struct Fixture {
    _temp: tempfile::TempDir,
    pass: PathBuf,
    scenario: PathBuf,
    /// `XDG_STATE_HOME` for the command line.
    home: PathBuf,
    state: StateDir,
}

fn fixture() -> Fixture {
    let temp = tempfile::tempdir().expect("temp");
    let pass = temp.path().join("pass.toml");
    let scenario = temp.path().join("plan.toml");
    let home = temp.path().join("state");
    let state = StateDir::new(home.join("hallpass"));
    fs::write(&pass, PASS).expect("pass");
    fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("mode");
    fs::write(&scenario, SCENARIO).expect("plan");
    Fixture {
        _temp: temp,
        pass,
        scenario,
        home,
        state,
    }
}

impl Fixture {
    /// Run `hallpass --json ARGS` with this fixture's state: the exit code
    /// and the reply.
    fn run(&self, args: &[&str]) -> (i32, Value) {
        let out = Command::new(env!("CARGO_BIN_EXE_hallpass"))
            .arg("--json")
            .args(args)
            .env("XDG_STATE_HOME", &self.home)
            .env_remove("HALLPASS_UNSAFE_TEST_CLOCK")
            .output()
            .expect("cli");
        (
            out.status.code().expect("exit"),
            serde_json::from_slice(&out.stdout).expect("json"),
        )
    }

    /// The `pass rehearse` report, or the error reply.
    fn rehearse(&self) -> Result<Value, Value> {
        let args = [
            "pass",
            "rehearse",
            "--pass",
            self.pass.to_str().expect("pass path"),
            self.scenario.to_str().expect("scenario path"),
        ];
        match self.run(&args) {
            (0 | 2, report) => Ok(report),
            (_, error) => Err(error),
        }
    }

    /// Adopt as the README does: preview, then record with the token.
    fn adopt(&self, reason: &str) -> Value {
        let file = self.pass.to_str().expect("pass path");
        let (code, preview) = self.run(&["ledger", "adopt", "--pass", file, "--preview"]);
        assert_eq!(code, 0, "{preview}");
        let token = preview["token"].as_str().expect("token");
        let args = [
            "ledger", "adopt", "--pass", file, "--reason", reason, "--token", token,
        ];
        let (code, adopted) = self.run(&args);
        assert_eq!(code, 0, "{adopted}");
        adopted
    }
}

fn commit(
    file: &Path,
    state: &StateDir,
    bytes: u64,
    at: OffsetDateTime,
    target: bool,
) -> SpendOutcome {
    let mut request =
        SpendRequest::new(Charge::new("requests", 1)).charge(Charge::new("bytes", bytes));
    if target {
        let named: NamedTarget = TARGET.parse().expect("target");
        request = request
            .to(named)
            .duration(hallpass::time::Duration::seconds(20));
    }
    Hallpass::open(file)
        .state_dir(state.clone())
        .at(at)
        .spend(&request)
        .expect("live decision")
}

#[test]
fn cumulative_projection_matches_live_and_creates_no_evidence() {
    let f = fixture();
    let tail = SCENARIO.split("[[step]]").last().expect("last");
    fs::write(
        &f.scenario,
        format!("{SCENARIO}\n[[step]]{}", tail.replace("third", "fourth")),
    )
    .expect("tail");
    let out = f.rehearse().expect("simulation");
    assert_eq!(out["witness"], "fresh");
    assert_eq!(
        out["digest"],
        hallpass::Digest::of(PASS.as_bytes()).to_string()
    );
    assert!(!ledger_path(&f.pass).exists());
    assert!(!f.state.path().expect("path").exists());
    let steps = out["steps"].as_array().expect("steps");
    assert_eq!(steps.len(), 4);
    assert_eq!(out["starting_spent"]["bytes"], 0);
    assert_eq!(steps[0]["labels"], serde_json::json!(["web"]));
    assert_eq!(steps[1]["balances"][1]["remaining"], 20);
    assert_eq!(out["stopped_at"], "third");
    assert_eq!(steps[2]["balances"][0]["after"], 2);
    assert_eq!(steps[2]["balances"][1]["after"], 80);
    assert_eq!(steps[3]["status"], "unevaluated");
    assert_eq!(steps[3]["balances"], serde_json::json!([]));
    for (i, at) in [
        NOW,
        datetime!(2026-11-20 09:01 UTC),
        datetime!(2026-11-20 09:02 UTC),
    ]
    .into_iter()
    .enumerate()
    {
        let live = commit(&f.pass, &f.state, 40, at, i == 0);
        let simulated = &steps[i];
        assert_eq!(
            live.refusal.as_ref().map(|r| r.code.as_str()),
            simulated["refusal"]["code"].as_str()
        );
        assert_eq!(serde_json::json!(live.labels), simulated["labels"]);
        let balances = simulated["balances"].as_array().expect("balances");
        assert_eq!(live.charges.len(), balances.len());
        for (c, b) in live.charges.iter().zip(balances) {
            assert_eq!(
                (
                    serde_json::json!(c.counter),
                    serde_json::json!(c.spent),
                    serde_json::json!(c.remaining)
                ),
                (
                    b["counter"].clone(),
                    b["after"].clone(),
                    b["remaining"].clone()
                )
            );
        }
    }
    let live = commit(&f.pass, &f.state, 40, NOW, true);
    assert_eq!(
        live.refusal.expect("live sees later spend").code,
        RefusalCode::CeilingReached
    );
}

#[test]
fn historical_and_adopted_balances_are_read_without_modification() {
    let f = fixture();
    let ledger = ledger_path(&f.pass);
    let witness = f.state.witness_path("metered-example").expect("witness");
    assert_eq!(commit(&f.pass, &f.state, 10, NOW, false).seq, Some(1));
    let first = fs::read(&ledger).expect("first commit");
    assert_eq!(commit(&f.pass, &f.state, 15, NOW, false).seq, Some(2));
    fs::write(&ledger, first).expect("restore");
    assert!(f.rehearse().is_err());
    let adopted = f.adopt("restored older journal");
    assert_eq!(adopted["carried"]["bytes"], 15, "{adopted}");
    let before = (
        fs::read(&ledger).expect("ledger"),
        fs::read(&witness).expect("witness"),
    );
    let out = f.rehearse().expect("rehearse");
    assert_eq!(out["witness"], "matches");
    assert_eq!(out["starting_spent"]["bytes"], 25);
    assert_eq!(out["starting_spent"]["requests"], 2);
    assert_eq!(out["projected_spent"]["bytes"], 65);
    assert_eq!(out["projected_spent"]["requests"], 3);
    assert_eq!(out["stopped_at"], "second");
    assert_eq!(
        (
            fs::read(&ledger).expect("ledger"),
            fs::read(&witness).expect("witness")
        ),
        before
    );
    fs::write(&ledger, b"damaged\n").expect("corrupt ledger");
    assert!(f.rehearse().is_err());
    assert_eq!(fs::read(&ledger).expect("damage preserved"), b"damaged\n");
}

#[test]
fn rehearsal_uses_exclusive_expiry_duration_target_and_required_counter_rules() {
    let f = fixture();
    for (scenario, index, code) in [
        (
            SCENARIO.replace("09:02:00", "17:00:00"),
            2,
            RefusalCode::Expired,
        ),
        (
            SCENARIO.replace("duration = 20", "duration = 40000"),
            0,
            RefusalCode::WindowTooShort,
        ),
        (
            SCENARIO.replace("app.example.org", "other.example.org"),
            0,
            RefusalCode::NameNotListed,
        ),
        (
            SCENARIO.replace("{ counter = \"requests\", n = 1 }, ", ""),
            0,
            RefusalCode::RequiredCounterMissing,
        ),
    ] {
        fs::write(&f.scenario, scenario).expect("scenario");
        let out = f.rehearse().expect("rehearse");
        let refusal = &out["steps"][index]["refusal"];
        assert_eq!(refusal["code"], code.as_str(), "{out}");
        if code == RefusalCode::NameNotListed {
            assert_eq!(refusal["target"], 0);
        }
    }
}

#[test]
fn malformed_or_unbounded_scenarios_fail_before_accounting() {
    let f = fixture();
    let template = SCENARIO.split("[[step]]").last().expect("last");
    let mut too_many_steps = String::new();
    for i in 0..=MAX_STEPS {
        too_many_steps.push_str("\n[[step]]");
        too_many_steps.push_str(&template.replace("third", &format!("unit-{i}")));
    }
    let targets = vec![format!("\"{TARGET}\""); hallpass::MAX_TARGETS + 1].join(",");
    for invalid in [
        SCENARIO.replace("version = 1", "version = 2"),
        SCENARIO.replace("09:02:00", "08:00:00"),
        SCENARIO.replace("09:02:00Z", "09:02:00"),
        SCENARIO.replace("third", "first"),
        SCENARIO.replace("third", "bad id"),
        SCENARIO.replace("n = 40", "n = 0"),
        SCENARIO.replace("counter = \"bytes\"", "counter = \"requests\""),
        SCENARIO.replace("duration = 20", "typo = 20"),
        SCENARIO.replace(&format!("\"{TARGET}\""), &targets),
        format!("version = 1{too_many_steps}"),
        " ".repeat(MAX_SCENARIO_BYTES + 1),
    ] {
        fs::write(&f.scenario, invalid).expect("scenario");
        let error = f.rehearse().expect_err("invalid scenario");
        assert_eq!(error["error"]["code"], "usage", "{error}");
    }
    assert!(!ledger_path(&f.pass).exists());
    assert!(!f.state.path().expect("path").exists());
}

#[test]
fn cli_result_is_distinct_from_a_live_spend_and_has_agent_help() {
    let f = fixture();
    let run = |args: &[&str]| f.run(args);
    let (code, help) = run(&["help", "pass", "rehearse"]);
    assert_eq!(code, 0);
    assert!(
        help["examples"][0]
            .as_str()
            .expect("example")
            .contains("rehearse")
    );
    let args = [
        "pass",
        "rehearse",
        "--pass",
        f.pass.to_str().expect("pass path"),
        f.scenario.to_str().expect("scenario path"),
    ];
    let (code, report) = run(&args);
    assert_eq!(code, 2);
    assert_eq!(report["command"], "pass rehearse");
    assert_eq!(report["result"], "simulation-refused");
    assert_eq!(report["steps"][1]["balances"][1]["remaining"], 20);
    assert_eq!(report["stopped_at"], "third");
    assert!(report.get("seq").is_none());
    fs::write(&f.scenario, SCENARIO.replace("n = 40", "n = 20")).expect("fits");
    let (code, report) = run(&args);
    assert_eq!(code, 0);
    assert_eq!(report["result"], "simulated");
}
