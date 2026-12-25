#!/usr/bin/env bash
set -euo pipefail

# Dylint before 6.3 checks out rust-clippy's `master` branch, which was renamed
# to `main`. Alias it for clones of that one repository. Delete this script when
# the lint moves to a Dylint version that uses `main`.
clippy_config="$(mktemp)"
trap 'rm -f -- "$clippy_config"' EXIT
git config --file "$clippy_config" remote.origin.fetch '+refs/heads/main:refs/heads/master'

# Dylint builds its driver in a temporary package with no lockfile, so Cargo
# picks the newest crates. Keep it to ones that support the pinned nightly.
export CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback

config_index="${GIT_CONFIG_COUNT:-0}"
export "GIT_CONFIG_KEY_${config_index}=includeIf.hasconfig:remote.*.url:https://github.com/rust-lang/rust-clippy.path"
export "GIT_CONFIG_VALUE_${config_index}=$clippy_config"
GIT_CONFIG_COUNT="$((config_index + 1))" cargo test "$@"
