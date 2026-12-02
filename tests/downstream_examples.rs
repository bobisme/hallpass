//! The Rust examples in the rustdoc of `src/lib.rs` and `src/api.rs`
//! compile in a crate whose only dependency is hallpass.
//!
//! A doctest cannot show this. Rustdoc gives a doctest every dependency of
//! hallpass, so an example that names the `time` crate directly (as
//! `time::macros::datetime!` does when it expands) passes as a doctest and
//! fails for a caller. This test puts each example in a binary of a small
//! crate that depends on hallpass alone, without default features, and runs
//! `cargo check --offline` on it. The crate and its target directory are
//! kept under Cargo's `CARGO_TARGET_TMPDIR`, so a later run checks only what
//! changed.

use std::fs;
use std::path::Path;
use std::process::Command;

const SOURCES: [(&str, &str); 2] = [
    ("lib", include_str!("../src/lib.rs")),
    ("api", include_str!("../src/api.rs")),
];

/// The Rust code blocks of the doc comments in `source`, with the lines
/// that rustdoc hides shown.
fn examples(source: &str) -> Vec<String> {
    enum Block {
        Outside,
        Rust(String),
        Other,
    }
    let mut found = Vec::new();
    let mut block = Block::Outside;
    for line in source.lines() {
        let line = line.trim_start();
        let Some(doc) = line
            .strip_prefix("//!")
            .or_else(|| line.strip_prefix("///"))
        else {
            continue;
        };
        let doc = doc.strip_prefix(' ').unwrap_or(doc);
        if let Some(info) = doc.strip_prefix("```") {
            block = match block {
                Block::Outside if is_rust(info) => Block::Rust(String::new()),
                Block::Outside => Block::Other,
                Block::Rust(code) => {
                    found.push(code);
                    Block::Outside
                }
                Block::Other => Block::Outside,
            };
        } else if let Block::Rust(code) = &mut block {
            let shown = if doc == "#" {
                ""
            } else {
                doc.strip_prefix("# ").unwrap_or(doc)
            };
            code.push_str(shown);
            code.push('\n');
        }
    }
    assert!(
        matches!(block, Block::Outside),
        "a code block is not closed"
    );
    found
}

/// Whether a fence's info string marks a Rust example that rustdoc compiles.
fn is_rust(info: &str) -> bool {
    info.split(',')
        .map(str::trim)
        .all(|word| matches!(word, "" | "rust" | "no_run" | "should_panic"))
}

/// `code` as a binary's source: a `main` that returns what the example's
/// last line, `Ok::<(), E>(())`, returns.
fn binary(code: &str) -> String {
    let last = code.lines().rev().find(|l| !l.trim().is_empty());
    let error = last
        .and_then(|l| l.trim().strip_prefix("Ok::<(), "))
        .and_then(|l| l.strip_suffix(">(())"));
    let returns = error.map_or_else(String::new, |error| format!(" -> Result<(), {error}>"));
    format!("fn main(){returns} {{\n{code}}}\n")
}

#[test]
fn public_examples_compile_with_hallpass_alone() {
    let mut bins = Vec::new();
    for (file, source) in SOURCES {
        for (n, code) in examples(source).iter().enumerate() {
            bins.push((format!("{file}_{n}"), binary(code)));
        }
    }
    // The crate example and the two in src/api.rs, at least: an extraction
    // that finds nothing must not pass.
    assert!(bins.len() >= 3, "found only {} examples", bins.len());

    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("downstream-examples");
    let src = root.join("src");
    if src.exists() {
        fs::remove_dir_all(&src).expect("remove the old examples");
    }
    fs::create_dir_all(src.join("bin")).expect("create the crate");
    fs::write(
        root.join("Cargo.toml"),
        format!(
            "[package]\nname = \"downstream\"\nversion = \"0.0.0\"\nedition = \"2024\"\npublish = false\n\n\
             [dependencies]\nhallpass = {{ path = {:?}, default-features = false }}\n\n[workspace]\n",
            manifest.display().to_string()
        ),
    )
    .expect("write Cargo.toml");
    // The same versions that built hallpass, so nothing is fetched.
    fs::copy(manifest.join("Cargo.lock"), root.join("Cargo.lock")).expect("copy Cargo.lock");
    for (name, code) in &bins {
        fs::write(src.join("bin").join(format!("{name}.rs")), code).expect("write an example");
    }

    let output = Command::new(env!("CARGO"))
        .args(["check", "--offline", "--bins", "--quiet", "--manifest-path"])
        .arg(root.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", root.join("target"))
        .output()
        .expect("run cargo");
    assert!(
        output.status.success(),
        "an example does not compile in a crate that depends on hallpass alone (sources in {}):\n{}",
        src.display(),
        String::from_utf8_lossy(&output.stderr)
    );
}
