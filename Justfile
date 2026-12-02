set shell := ["bash", "-eu", "-o", "pipefail", "-c"]

# List recipes.
default:
  @just --list

# Install hallpass.
install:
  cargo install --locked --path .

# Run the gates CI runs (.github/workflows/ci.yml); keep the two in step.
check:
  cargo fmt --all -- --check
  cargo clippy --all-targets --all-features -- -D warnings
  cargo test --all-features
  python3 docs/conformance/check.py
  @just test-tmpfs

# Run the tests with TMPDIR on a tmpfs (/dev/shm), as CI does.
test-tmpfs:
  dir=$(mktemp -d /dev/shm/hallpass-test.XXXXXX); trap 'rm -r "$dir"' EXIT; TMPDIR="$dir" cargo test --all-features
