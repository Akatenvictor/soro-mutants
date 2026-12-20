#!/usr/bin/env bash
set -euo pipefail
root=$(git rev-parse --show-toplevel)
rev=$(git -C "$root" rev-parse HEAD)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git -C "$root" show -s --format=%ct "$rev")
export CARGO_INCREMENTAL=0
for name in first second; do
  dir="$tmp/$name"
  mkdir -p "$dir"
  git -C "$root" archive "$rev" | tar -x -C "$dir"
  (
    cd "$dir"
    export CARGO_TARGET_DIR="$dir/target"
    export RUSTFLAGS="--remap-path-prefix=$dir=/soro-mutants"
    cargo +1.85.0 build --locked --release
    ./target/release/cargo-soro-mutants --version
  )
done
cmp "$tmp/first/target/release/cargo-soro-mutants" "$tmp/second/target/release/cargo-soro-mutants"
sha256sum "$tmp/first/target/release/cargo-soro-mutants" | awk '{print $1 "  cargo-soro-mutants"}'
