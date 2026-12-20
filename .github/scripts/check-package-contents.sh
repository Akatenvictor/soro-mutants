#!/usr/bin/env bash
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cargo package --locked --list > "$tmp/list"
for file in Cargo.toml Cargo.lock README.md LICENSE SECURITY.md docs/operators.md docs/json-output.md docs/performance-tuning.md src/main.rs; do
  grep -Fxq "$file" "$tmp/list" || { echo "missing packaged file: $file" >&2; exit 1; }
done
if grep -Eq '^(fixtures/|fuzz/|docs/json-output\.md jsonout\.md$|docs/performance-tuning\.md perf\.md$)' "$tmp/list"; then
  echo "unexpected packaged fixture or stale documentation" >&2
  exit 1
fi
CARGO_TARGET_DIR="$tmp/target" cargo package --locked
crate=$(find "$tmp/target/package" -maxdepth 1 -name 'cargo-soro-mutants-*.crate' -print -quit)
test -n "$crate"
mkdir "$tmp/source"
tar -xzf "$crate" -C "$tmp/source"
dir=$(find "$tmp/source" -mindepth 1 -maxdepth 1 -type d -print -quit)
CARGO_TARGET_DIR="$tmp/target" cargo install --locked --path "$dir" --root "$tmp/install"
"$tmp/install/bin/cargo-soro-mutants" --version
