//! The `hallpass` command line.
//!
//! Exit codes: 0 ok or allowed, 2 refused by the pass, 1 any other error.
//! Every command accepts `--format json` and then prints one JSON object on
//! standard output. The commands live in the library (`src/cli.rs`), where
//! they use the same entry point as any Rust caller.

fn main() -> std::process::ExitCode {
    hallpass::run_cli()
}
