#!/bin/sh
# SPDX-License-Identifier: MIT
# Synthetic-only regression for all four corrected Smart HTTP variants.
set -eu
test "$#" = 2
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
xp=$(realpath -- "$here/../..")
nm=$(realpath -- "$1")
re=$(realpath -- "$2")
read="$xp/smart-http-readonly"
ff="$xp/smart-http-ff-push"
nr="$xp/smart-http-named-ff"
rv="$xp/smart-http-reusable-ff"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
for d in "$read" "$ff" "$nr" "$rv"; do (cd "$d" && sha256sum --strict --check --status SOURCE-FILES.sha256); done
(cd "$nm/runtime" && sha256sum --strict --check --status "$nr/SOURCE-RESULT.sha256")
for out in "$nm" "$re/ff" "$nm/ff" "$nm/ff/read"; do
 (cd "$out/guests" && sha256sum --strict --check --status ../INPUT-ELF.sha256)
done
mkdir "$tmp/host"
cp -R -- "$read/host/Cargo.toml" "$read/host/Cargo.lock" "$read/host/src" "$tmp/host/"
install -m 0600 -- "$read/auth_witness.rs" "$tmp/auth_witness.rs"
# Do not let an enclosing Git checkout/filter affect this replay.
(
 cd "$tmp/host"
 export GIT_CEILING_DIRECTORIES="$tmp" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
 git -c core.autocrlf=false -c core.safecrlf=true apply --check --whitespace=error "$ff/HOST-OVERLAY.patch"
 git -c core.autocrlf=false -c core.safecrlf=true apply --whitespace=error "$ff/HOST-OVERLAY.patch"
 sha256sum --strict --check --status "$ff/HOST-RESULT.sha256"
)
export RV_CORE_ELF="$nm/ff/read/guests/rv-core"
export RV_WIRE_ELF="$nm/ff/read/guests/rv-upload-read"
export RV_POLICY_ELF="$nm/ff/read/guests/rv-forge-pat-policy"
export RV_X86_AUTH_ELF="$nm/ff/read/guests/rv-forge-check-pat"
echo 'read-only host'
sh "$here/check.sh" "$read/host/src/linux.rs"
export RV_CORE_ELF="$nm/ff/guests/rv-core.x86_64.verified"
export RV_WIRE_ELF="$nm/ff/guests/rv-upload-read.x86_64.verified"
export RV_POLICY_ELF="$nm/ff/guests/rv-forge-pat-policy.x86_64.verified"
export RV_X86_AUTH_ELF="$nm/ff/guests/rv-forge-check-pat.x86_64.verified"
export RV_RECEIVE_ELF="$nm/ff/guests/rv-receive-plan.x86_64.verified"
export RV_INDEX_ELF="$nm/ff/guests/rv-indexpack.x86_64.verified"
export RV_PACK_ELF="$nm/ff/guests/rv-pack.x86_64.verified"
export RV_WRITE_ELF="$nm/ff/guests/rv-forge-write-policy.x86_64.verified"
echo 'single-pair FF host'
sh "$here/check.sh" "$tmp/host/src/linux.rs"
export RV_REBUILT_GUEST_DIRECTORY="$re/ff/guests"
echo 'reusable main FF host'
sh "$here/check.sh" "$rv/host/src/linux.rs"
export RV_REBUILT_GUEST_DIRECTORY="$nm/guests"
echo 'named FF host'
sh "$here/check.sh" "$nm/runtime/host/src/linux.rs"
