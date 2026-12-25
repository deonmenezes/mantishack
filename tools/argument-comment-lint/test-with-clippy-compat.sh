#!/usr/bin/env bash
set -euo pipefail

# Dylint before 6.3 checks out rust-clippy's `master` branch, which was renamed
# to `main`. Alias it for clones of that one repository. Delete this script when
# the lint moves to a Dylint version that uses `main`.
clippy_config="$(mktemp)"
trap 'rm -f -- "$clippy_config"' EXIT
git config --file "$clippy_config" remote.origin.fetch '+refs/heads/main:refs/heads/master'

config_index="${GIT_CONFIG_COUNT:-0}"
export "GIT_CONFIG_KEY_${config_index}=includeIf.hasconfig:remote.*.url:https://github.com/rust-lang/rust-clippy.path"
export "GIT_CONFIG_VALUE_${config_index}=$clippy_config"
GIT_CONFIG_COUNT="$((config_index + 1))" cargo test "$@"
