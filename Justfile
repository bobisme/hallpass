set shell := ["bash", "-eu", "-o", "pipefail", "-c"]

# List recipes.
default:
  @just --list

# Install hallpass.
install:
  cargo install --locked --path .

# Run all pre-release checks (same gates as CI release pipeline)
check:
    cargo fmt --all -- --check
    cargo clippy --workspace -- -D warnings
    cargo test --workspace
