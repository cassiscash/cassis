#!/bin/sh
# Build the browser package into $1 (default: pkg, next to this script).
set -eu
crate=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
out=${1:-"$crate/pkg"}
version=$(sed -n 's/^wasm-bindgen = "=\([^"]*\)"$/\1/p' "$crate/Cargo.toml")
if ! actual=$(wasm-bindgen --version) || [ "$actual" != "wasm-bindgen $version" ]; then
    echo "Expected wasm-bindgen CLI $version on PATH, found ${actual:-nothing}" >&2
    exit 1
fi
cd "$crate/.."
export CC_wasm32_unknown_unknown="${CC_wasm32_unknown_unknown:-clang}"
export CARGO_PROFILE_RELEASE_OPT_LEVEL=z
export CARGO_PROFILE_RELEASE_LTO=true
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
export CARGO_PROFILE_RELEASE_PANIC=abort
cargo build --release --target wasm32-unknown-unknown -p cassis-plugin-wasm
wasm-bindgen --target web --remove-name-section --remove-producers-section --out-dir "$out" \
    "${CARGO_TARGET_DIR:-target}/wasm32-unknown-unknown/release/cassis_plugin_wasm.wasm"
