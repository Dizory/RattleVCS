#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Developer tests only. Never invoke release, deployment or migration scripts.
set -euo pipefail

if [[ $(uname -s) != Linux || $EUID == 0 ]]; then
    echo 'Run as a non-root Linux user. The Git reader rejects root-owned fixtures.' >&2
    exit 2
fi

cd "$(dirname "$(realpath "$0")")/../rust"
scratch=$(mktemp -d /tmp/rv-native-test.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
export RV_GIT_QA_EMPTY_ROOT
RV_GIT_QA_EMPTY_ROOT=$(mktemp -d "$scratch/rv-pure-git-qa.XXXXXXXX")
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES
python3 -I -B ../scripts/native-fixtures.py "$scratch/browser"
export RV_REPO_FACTS_QA_DB="$scratch/browser/auth/auth.sqlite3"
export RV_UI_UNBORN_QA_ROOT="$scratch/browser/unborn.git"
export RV_UI_CODE_QA_ROOT="$scratch/browser/code.git"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$scratch/target}"
export RV_RELEASE_VERSION=0.30.0

# A development build must not advertise a crate version as a server release.
for build in unset 'invalid' "$RV_RELEASE_VERSION"; do
    (
        expected=dev
        case "$build" in
            unset) unset RV_RELEASE_VERSION ;;
            invalid) export RV_RELEASE_VERSION=0.30.0-invalid ;;
            *) expected=$build ;;
        esac
        cargo build --locked --offline --quiet -p rv-cli
        actual=$(RV_RELEASE_VERSION=9.9.9 "$CARGO_TARGET_DIR/debug/rv" --version)
        [[ $actual == "rv $expected (RattleVCS, native Rust)" ]] || {
            echo "Unexpected CLI version for $build build: $actual" >&2
            exit 1
        }
    )
done

cargo test --locked --offline --workspace --all-targets
python3 -IB ../scripts/verify-native-cli.py "$CARGO_TARGET_DIR/debug/rv"
python3 -IB ../scripts/verify-native-import-check.py "$CARGO_TARGET_DIR/debug/rv"

# The release checker is a standalone workspace shipped without a lockfile.
mkdir "$scratch/checker"
cp release-check/{Cargo.toml,main.rs,status.rs,json.rs} "$scratch/checker/"
cargo test --offline --manifest-path "$scratch/checker/Cargo.toml"
echo 'Native tests passed with synthetic legacy and Git data. Images and deployments were not exercised.'
