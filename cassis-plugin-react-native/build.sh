#!/bin/sh
# Build the native libraries, the bindings and the JavaScript of the package.
set -eu
cd -- "$(dirname -- "$0")"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
npx --no-install ubrn build android --release --and-generate
npx --no-install bob build
