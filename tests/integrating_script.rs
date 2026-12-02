//! Runs the multi-charge shell script of `docs/INTEGRATING.md` (its one
//! `~~~sh` block) against the debug binary, so the script cannot drift from
//! the command line. The script sets its own test clock, `HOME` and
//! `XDG_STATE_HOME`; this test gives it a private `TMPDIR` and puts the
//! binary first on `PATH`. It needs `bash` and `jq`.

use std::path::Path;
use std::process::Command;

const DOC: &str = include_str!("../docs/INTEGRATING.md");
const BIN: &str = env!("CARGO_BIN_EXE_hallpass");

/// The body of the one `~~~sh` block.
fn script() -> String {
    let mut found = Vec::new();
    let mut current: Option<String> = None;
    for line in DOC.lines() {
        match current.as_mut() {
            None if line == "~~~sh" => current = Some(String::new()),
            None => {}
            Some(_) if line == "~~~" => found.extend(current.take()),
            Some(body) => {
                body.push_str(line);
                body.push('\n');
            }
        }
    }
    assert!(current.is_none(), "an unclosed ~~~sh block");
    assert_eq!(found.len(), 1, "the document has one shell script");
    found.remove(0)
}

#[test]
fn the_multi_charge_script_runs_as_documented() {
    let jq = Command::new("jq").arg("--version").output();
    assert!(
        jq.is_ok_and(|o| o.status.success()),
        "this test runs the documented script, which needs jq on PATH"
    );
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("multi-charge.sh");
    std::fs::write(&file, script()).expect("write script");
    let bin_dir = Path::new(BIN).parent().expect("binary directory");
    let path = std::env::join_paths(std::iter::once(bin_dir.to_path_buf()).chain(
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
    ))
    .expect("PATH");
    let output = Command::new("bash")
        .arg(&file)
        .env("PATH", path)
        .env("TMPDIR", dir.path())
        .env_remove("HALLPASS_FORMAT")
        .output()
        .expect("run bash");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "the script failed ({:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    // One of the two racing units was recorded, with its reference.
    assert!(stdout.contains("\"ref\": \"run-81/unit-"), "{stdout}");
    // The adoption carried both totals from the witness.
    assert!(
        stdout.contains("Carried from the witness: bytes 100, requests 1."),
        "{stdout}"
    );
    // The script removed its own work directory.
    assert_eq!(
        std::fs::read_dir(dir.path()).expect("list").count(),
        1,
        "only the script is left"
    );
}
