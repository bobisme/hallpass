use hallpass::{
    Charge, Digest, Hallpass, Pass, RefusalCode, SpendRequest, StateDir,
    time::{OffsetDateTime, macros::datetime},
};
use std::{fs, os::unix::fs::PermissionsExt};

const METERED: &str = include_str!("../docs/required-counters.toml");
const RULE: &str = "required_counters_v1 = [\"requests\", \"bytes\"]";
const NOW: OffsetDateTime = datetime!(2026-11-20 09:00 UTC);

#[test]
fn required_counters_are_bounded_declared_and_unique() {
    let pass = Pass::parse(METERED).expect("extended pass");
    assert_eq!(pass.required_counters, ["bytes", "requests"]);
    for invalid in [
        "[]".to_owned(),
        "[\"bytes\", \"bytes\"]".into(),
        "[\"other\"]".into(),
        "[8]".into(),
        "1".into(),
        format!(
            "[{}]",
            vec!["\"bytes\""; hallpass::MAX_COUNTERS + 1].join(",")
        ),
    ] {
        assert!(
            Pass::parse(&METERED.replace(RULE, &format!("required_counters_v1 = {invalid}")))
                .expect_err("invalid list")
                .iter()
                .any(|p| p.field.starts_with("required_counters_v1"))
        );
    }
}

#[test]
fn every_debit_shape_obeys_the_current_rule_after_scope_and_before_accounting() {
    let dir = tempfile::tempdir().expect("temp");
    let file = dir.path().join("pass.toml");
    let state = StateDir::new(dir.path().join("state"));
    fs::write(&file, METERED.replace(RULE, "")).expect("legacy");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).expect("mode");
    let at = |now| Hallpass::open(&file).state_dir(state.clone()).at(now);
    let mut scalar = SpendRequest::new(Charge::new("requests", 1));
    assert_eq!(at(NOW).spend(&scalar).expect("legacy spend").seq, Some(1));
    fs::write(&file, METERED).expect("revision");
    let before = fs::read(hallpass::ledger_path(&file)).expect("ledger");
    for out in [
        at(NOW).spend(&scalar.clone().dry_run()),
        at(NOW).spend(&scalar),
    ] {
        let r = out.expect("decision").refusal.expect("missing cost");
        assert_eq!(r.code, RefusalCode::RequiredCounterMissing);
        assert!(r.message.contains("bytes"));
    }
    // With a caller reference the unit is a versioned debit line.
    let mut multi = SpendRequest::new(Charge::new("requests", 1)).caller_ref("unit-1");
    for dry_run in [true, false] {
        multi.dry_run = dry_run;
        let refusal = at(NOW)
            .spend(&multi)
            .expect("decision")
            .refusal
            .expect("missing cost");
        assert_eq!(refusal.code, RefusalCode::RequiredCounterMissing);
    }
    scalar.targets = vec!["192.0.2.12:443/tcp".parse().expect("literal")];
    scalar.digest = Some(Digest::of(b"other"));
    assert_eq!(
        at(NOW)
            .spend(&scalar)
            .expect("digest")
            .refusal
            .expect("refusal")
            .code,
        RefusalCode::PassChanged
    );
    scalar.digest = None;
    assert_eq!(
        at(datetime!(2026-11-20 17:00 UTC))
            .spend(&scalar)
            .expect("window")
            .refusal
            .expect("refusal")
            .code,
        RefusalCode::Expired
    );
    assert_eq!(
        at(NOW)
            .spend(&scalar)
            .expect("scope")
            .refusal
            .expect("refusal")
            .code,
        RefusalCode::AddressNotListed
    );
    assert_eq!(
        fs::read(hallpass::ledger_path(&file)).expect("ledger"),
        before
    );
    let mut req = SpendRequest::new(Charge::new("requests", 1)).charge(Charge::new("bytes", 100));
    req.dry_run = true;
    assert!(at(NOW).spend(&req).expect("preview").refusal.is_none());
    req.dry_run = false;
    assert_eq!(at(NOW).spend(&req).expect("debit").seq, Some(2));
    let view = at(NOW).ledger().expect("view");
    assert_eq!(view.tally.spent("requests"), 2);
    assert_eq!(view.tally.spent("bytes"), 100);
}

#[cfg(feature = "cli")]
#[test]
fn cli_reports_missing_costs_and_reviews_the_rule() {
    let dir = tempfile::tempdir().expect("temp");
    let file = dir.path().join("pass.toml");
    fs::write(&file, METERED).expect("fixture");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).expect("mode");
    let cli = |args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_hallpass"))
            .args(args)
            .env("HALLPASS_FORMAT", "json")
            .env("HALLPASS_UNSAFE_TEST_CLOCK", "2026-11-20T09:00:00Z")
            .env("XDG_STATE_HOME", dir.path().join("cli-state"))
            .output()
            .expect("cli");
        (
            out.status.code().expect("exit"),
            serde_json::from_slice::<serde_json::Value>(&out.stdout).expect("JSON"),
        )
    };
    let path = file.to_str().expect("utf8 path");
    for args in [
        vec!["spend", "--pass", path, "requests", "--dry-run"],
        vec!["spend", "--pass", path, "--charge", "requests=1"],
    ] {
        let (code, response) = cli(&args);
        assert_eq!(code, 2);
        assert_eq!(response["refusal"]["code"], "required-counter-missing");
    }
    let old = dir.path().join("old.toml");
    fs::write(&old, METERED.replace(RULE, "")).expect("legacy");
    fs::set_permissions(&old, fs::Permissions::from_mode(0o600)).expect("mode");
    assert_eq!(
        cli(&["status", "--pass", path]).1["required_counters"],
        serde_json::json!(["bytes", "requests"])
    );
    assert!(
        cli(&[
            "pass",
            "diff",
            "--pass",
            path,
            "--against",
            old.to_str().expect("path")
        ])
        .1["changes"]
            .as_array()
            .expect("changes")
            .iter()
            .any(|c| c["field"] == "required_counters_v1" && c["review_required"] == true)
    );
}

#[cfg(feature = "cli")]
#[test]
fn check_shows_required_counters_in_text_and_json() {
    let dir = tempfile::tempdir().expect("temp");
    let required = dir.path().join("required.toml");
    let optional = dir.path().join("optional.toml");
    let with_target = METERED.replacen(
        "required_counters_v1",
        "require_target_v1 = true\nrequired_counters_v1",
        1,
    );
    fs::write(&required, &with_target).expect("required pass");
    fs::write(&optional, with_target.replace(RULE, "")).expect("optional pass");
    for file in [&required, &optional] {
        fs::set_permissions(file, fs::Permissions::from_mode(0o600)).expect("mode");
    }

    let check = |file: &std::path::Path, format: &str| {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_hallpass"))
            .args([
                "--format",
                format,
                "check",
                "--pass",
                file.to_str().expect("path"),
            ])
            .env("HALLPASS_UNSAFE_TEST_CLOCK", "2026-11-20T09:00:00Z")
            .env("HOME", dir.path())
            .env("XDG_STATE_HOME", dir.path().join("state"))
            .output()
            .expect("check");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("UTF-8")
    };

    let required_text = check(&required, "text");
    let optional_text = check(&optional, "text");
    assert!(required_text.contains("Required on every debit: bytes, requests\n"));
    assert!(optional_text.contains("Required on every debit: none\n"));
    for text in [&required_text, &optional_text] {
        assert!(text.contains("Every debit requires a checked destination.\n"));
    }

    let required_json: serde_json::Value =
        serde_json::from_str(&check(&required, "json")).expect("required JSON");
    let optional_json: serde_json::Value =
        serde_json::from_str(&check(&optional, "json")).expect("optional JSON");
    assert_eq!(
        required_json["required_counters"],
        serde_json::json!(["bytes", "requests"])
    );
    assert_eq!(optional_json["required_counters"], serde_json::json!([]));
    assert_eq!(required_json["require_target"], true);
    assert_eq!(optional_json["require_target"], true);
}

#[test]
fn pure_permits_keeps_its_scope_and_window_semantics() {
    let named = "192.0.2.10:443/tcp@app.example.org"
        .parse::<hallpass::NamedTarget>()
        .expect("target");
    assert!(matches!(
        Pass::parse(METERED).expect("pass").permits_named(
            &named.target,
            named.name.as_ref(),
            NOW,
            hallpass::time::Duration::ZERO
        ),
        hallpass::Decision::Allowed { .. }
    ));
}
