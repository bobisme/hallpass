//! `ledger backups` tells a forked copy from an older copy, marks the
//! branch that holds the witnessed line, and keeps comparing when one
//! candidate is damaged. `ledger-elsewhere` names an older copy of the live
//! ledger that sits beside the pass, and gives the `mv -n` step.
#![cfg(feature = "cli")]

use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const CLOCK: &str = "2026-11-20T09:00:00Z";

struct Account {
    dir: tempfile::TempDir,
}

impl Account {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir(dir.path().join("bk")).expect("bk");
        fs::set_permissions(dir.path().join("bk"), fs::Permissions::from_mode(0o700))
            .expect("chmod");
        let acc = Self { dir };
        acc.place_pass("");
        acc
    }

    fn place_pass(&self, sub: &str) -> PathBuf {
        let dir = self.dir.path().join(sub);
        fs::create_dir_all(&dir).expect("dir");
        let pass = dir.join("approval");
        let body = format!(
            "{}\n[ceilings]\ncalls = 20\n",
            include_str!("../docs/review-approval.toml")
        );
        fs::write(&pass, body).expect("pass");
        fs::set_permissions(&pass, fs::Permissions::from_mode(0o600)).expect("chmod");
        pass
    }

    fn pass(&self) -> PathBuf {
        self.dir.path().join("approval")
    }

    fn bk(&self, name: &str) -> PathBuf {
        self.dir.path().join("bk").join(name)
    }

    fn run(&self, state: &str, args: &[&str]) -> (i32, Value, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_hallpass"))
            .args(args)
            .env("HOME", self.dir.path())
            .env("XDG_STATE_HOME", self.dir.path().join(state))
            .env("HALLPASS_UNSAFE_TEST_CLOCK", CLOCK)
            .output()
            .expect("run");
        let value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        let text = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        (out.status.code().expect("code"), value, text)
    }

    fn spend(&self, state: &str, pass: &Path, n: usize) {
        for i in 0..n {
            let (code, v, text) = self.run(
                state,
                &[
                    "--json",
                    "spend",
                    "--pass",
                    pass.to_str().expect("utf8"),
                    "calls",
                    "--caller-ref",
                    &format!("r{}-{i}", self.dir.path().join(state).display()),
                ],
            );
            assert_eq!(code, 0, "{v} {text}");
        }
    }

    fn save(&self, pass: &Path, name: &str) -> PathBuf {
        let to = self.bk(name);
        let from = format!("{}.ledger", pass.display());
        fs::copy(from, &to).expect("copy");
        fs::set_permissions(&to, fs::Permissions::from_mode(0o600)).expect("chmod");
        to
    }
}

struct Forked {
    acc: Account,
}

/// Three spends (the old copy), two more (the newest copy), a fork of the
/// old copy adopted on another state directory with two spends after it,
/// and one more spend that no copy holds.
fn forked() -> Forked {
    let acc = Account::new();
    let pass = acc.pass();
    acc.spend("state", &pass, 3);
    acc.save(&pass, "old.ledger");
    acc.spend("state", &pass, 2);
    acc.save(&pass, "newest.ledger");
    let fpass = acc.place_pass("f");
    fs::copy(acc.bk("old.ledger"), format!("{}.ledger", fpass.display())).expect("fork");
    fs::set_permissions(
        format!("{}.ledger", fpass.display()),
        fs::Permissions::from_mode(0o600),
    )
    .expect("chmod");
    let f = fpass.to_str().expect("utf8");
    let (code, preview, text) = acc.run(
        "fstate",
        &["--json", "ledger", "adopt", "--pass", f, "--preview"],
    );
    assert_eq!(code, 0, "{preview} {text}");
    let token = preview["token"].as_str().expect("token").to_owned();
    let (code, v, text) = acc.run(
        "fstate",
        &[
            "--json", "ledger", "adopt", "--pass", f, "--reason", "fork", "--token", &token,
        ],
    );
    assert_eq!(code, 0, "{v} {text}");
    acc.spend("fstate", &fpass, 1);
    acc.save(&fpass, "fork.ledger");
    acc.spend("state", &pass, 1);
    Forked { acc }
}

fn rows(v: &Value) -> Vec<(String, Option<u64>)> {
    v["candidates"]
        .as_array()
        .expect("candidates")
        .iter()
        .map(|c| {
            (
                c["relation"].as_str().expect("relation").to_owned(),
                c["diverged_at"].as_u64(),
            )
        })
        .collect()
}

#[test]
fn a_fork_is_diverged_and_an_older_copy_stays_shorter() {
    let f = forked().acc;
    let pass = f.pass();
    fs::remove_file(format!("{}.ledger", pass.display())).expect("lose");
    let paths: Vec<String> = ["old.ledger", "newest.ledger", "fork.ledger"]
        .iter()
        .map(|n| f.bk(n).display().to_string())
        .collect();
    let mut args = vec![
        "--json",
        "ledger",
        "backups",
        "--pass",
        pass.to_str().expect("utf8"),
    ];
    args.extend(paths.iter().map(String::as_str));
    let (code, v, _) = f.run("state", &args);
    assert_eq!(code, 2, "{v}");
    // The older copy is a prefix of both; the two branches split at the
    // adoption, sequence 4, and neither reaches the witness.
    assert_eq!(
        rows(&v),
        vec![
            ("shorter".to_owned(), None),
            ("diverged".to_owned(), Some(4)),
            ("diverged".to_owned(), Some(4)),
        ],
        "{v}"
    );
    assert_eq!(v["candidates"][1]["diverged_from"], 3);
    assert_eq!(v["candidates"][2]["diverged_from"], 2);
    let (_, _, text) = f.run("state", &{
        let mut a = vec!["ledger", "backups", "--pass", pass.to_str().expect("utf8")];
        a.extend(paths.iter().map(String::as_str));
        a
    });
    assert!(text.contains("diverged"), "{text}");
    assert!(text.contains("before sequence 4"), "{text}");
}

#[test]
fn ancestry_marks_the_branch_that_holds_the_witnessed_line() {
    let f = forked().acc;
    let pass = f.pass();
    // A copy at the witness: the live ledger, kept as a candidate.
    let live = f.save(&pass, "live.ledger");
    let paths: Vec<String> = [
        f.bk("old.ledger"),
        f.bk("newest.ledger"),
        f.bk("fork.ledger"),
        live,
    ]
    .iter()
    .map(|p| p.display().to_string())
    .collect();
    let mut args = vec![
        "--json",
        "ledger",
        "backups",
        "--ancestry",
        "--pass",
        pass.to_str().expect("utf8"),
    ];
    args.extend(paths.iter().map(String::as_str));
    let (code, v, _) = f.run("state", &args);
    assert_eq!(code, 0, "{v}");
    assert_eq!(
        rows(&v),
        vec![
            ("shorter".to_owned(), None),
            ("shorter".to_owned(), None),
            ("diverged".to_owned(), Some(4)),
            ("exact".to_owned(), None),
        ],
        "{v}"
    );
    // The fork has an adoption recorded with no witness.
    assert_eq!(v["candidates"][2]["unwitnessed_adoption"], 4, "{v}");
    assert!(v["candidates"][3]["unwitnessed_adoption"].is_null());
    assert_eq!(v["ancestry"]["witnessed_groups"], serde_json::json!([4]));
    let mut text_args = args.clone();
    text_args.remove(0);
    let (_, _, text) = f.run("state", &text_args);
    assert!(
        text.contains("Holds the line the witness recorded: group 4"),
        "{text}"
    );
    assert!(
        text.contains("Candidate 3 holds an adoption at sequence 4 recorded with no witness"),
        "{text}"
    );
}

#[test]
fn ancestry_says_when_the_witnessed_branch_is_not_known() {
    let f = forked().acc;
    let pass = f.pass();
    let paths: Vec<String> = ["old.ledger", "newest.ledger", "fork.ledger"]
        .iter()
        .map(|n| f.bk(n).display().to_string())
        .collect();
    let mut args = vec![
        "ledger",
        "backups",
        "--ancestry",
        "--pass",
        pass.to_str().expect("utf8"),
    ];
    args.extend(paths.iter().map(String::as_str));
    // The live ledger is beside the pass and is not a candidate here.
    let (_, _, text) = f.run("state", &args);
    assert!(
        text.contains("No candidate reaches the witness, so which branch holds the line it recorded is not known."),
        "{text}"
    );
}

#[test]
fn a_damaged_candidate_does_not_stop_the_others_being_compared() {
    let f = forked().acc;
    let pass = f.pass();
    let damaged = f.bk("damaged.ledger");
    let newest = fs::read_to_string(f.bk("newest.ledger")).expect("read");
    fs::write(&damaged, newest.replacen("\"n\":1", "\"n\":0", 1)).expect("write");
    fs::set_permissions(&damaged, fs::Permissions::from_mode(0o600)).expect("chmod");
    let (code, v, text) = f.run(
        "state",
        &[
            "--json",
            "ledger",
            "backups",
            "--pass",
            pass.to_str().expect("utf8"),
            f.bk("old.ledger").to_str().expect("utf8"),
            damaged.to_str().expect("utf8"),
            f.bk("fork.ledger").to_str().expect("utf8"),
        ],
    );
    assert_eq!(code, 1, "{text}");
    assert_eq!(v["result"], "partial-error");
    assert_eq!(v["errors"], 1);
    assert_eq!(v["candidates"][1]["relation"], "error");
    assert_eq!(v["candidates"][1]["error"]["code"], "ledger-corrupt");
    // The others were still compared: the fork shares a prefix with the
    // older copy, so it is not marked diverged from it.
    assert_eq!(v["candidates"][0]["relation"], "shorter", "{v}");
    assert_eq!(v["candidates"][2]["relation"], "shorter", "{v}");
    let (_, _, text) = f.run(
        "state",
        &[
            "ledger",
            "backups",
            "--pass",
            pass.to_str().expect("utf8"),
            f.bk("old.ledger").to_str().expect("utf8"),
            damaged.to_str().expect("utf8"),
        ],
    );
    assert!(
        text.starts_with("Partial error: 1 candidate unreadable; the 1 other was compared;"),
        "{text}"
    );
}

struct Copies {
    acc: Account,
    a: PathBuf,
    b: PathBuf,
}

/// Two directories, one pass and ledger copied, then spent from `b`: the
/// ledger beside `a` is an older copy of the live ledger beside `b`.
fn copies() -> Copies {
    let acc = Account::new();
    let a = acc.place_pass("a");
    acc.spend("state", &a, 2);
    let b = acc.place_pass("b");
    fs::copy(
        format!("{}.ledger", a.display()),
        format!("{}.ledger", b.display()),
    )
    .expect("copy");
    fs::set_permissions(
        format!("{}.ledger", b.display()),
        fs::Permissions::from_mode(0o600),
    )
    .expect("chmod");
    acc.spend("state", &b, 1);
    Copies { acc, a, b }
}

#[test]
fn ledger_elsewhere_names_the_older_copy_beside_the_pass() {
    let c = copies();
    let a = c.a.to_str().expect("utf8");
    let (code, v, text) = c.acc.run(
        "state",
        &[
            "--json",
            "spend",
            "--pass",
            a,
            "calls",
            "--caller-ref",
            "again",
        ],
    );
    assert_eq!(code, 1, "{text}");
    assert_eq!(v["error"]["code"], "ledger-elsewhere", "{v}");
    assert!(text.contains("an older copy (sequence 2)"), "{text}");
    assert!(!text.contains("not beside this pass file"), "{text}");
    let (code, _, text) = c.acc.run("state", &["doctor", "--pass", a]);
    assert_eq!(code, 2, "{text}");
    assert!(
        text.contains(
            "the ledger beside this pass is an older copy (sequence 2) of the live one, intact elsewhere"
        ),
        "{text}"
    );
    let aside = format!("{a}.ledger.older-seq2");
    assert!(
        text.contains(&format!("mv -n {a}.ledger {aside}")),
        "{text}"
    );
    assert!(text.chars().count() < 1200, "{text}");
}

#[test]
fn ledger_elsewhere_gives_an_mv_step_when_no_pass_is_beside_the_live_ledger() {
    let c = copies();
    // Retire the pass file beside the live ledger: only its ledger is left.
    fs::remove_file(&c.b).expect("remove");
    let a = c.a.to_str().expect("utf8");
    let (code, v, text) = c.acc.run("state", &["--json", "doctor", "--pass", a]);
    assert_eq!(code, 2, "{text}");
    let next = v["findings"][0]["next"].to_string() + &v.to_string();
    assert!(
        next.contains(&format!(
            "\"mv\",\"-n\",\"{a}.ledger\",\"{a}.ledger.older-seq2\""
        )),
        "{next}"
    );
}

#[test]
fn another_history_is_not_called_an_older_copy() {
    let c = copies();
    // Replace the ledger beside the pass with one that is not a prefix of
    // the live ledger: a fresh pass id's own history.
    let a = c.a.to_str().expect("utf8");
    let ledger = format!("{a}.ledger");
    let text = fs::read_to_string(&ledger).expect("read");
    fs::write(&ledger, text.replacen("\"n\":1", "\"n\":2", 1)).expect("write");
    let (_, _, text) = c.acc.run("state", &["doctor", "--pass", a]);
    assert!(!text.contains("an older copy (sequence"), "{text}");
}
