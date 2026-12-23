#!/usr/bin/env bash
# Fixture/test harness only. The running host never invokes this or stock Git.
set -euo pipefail
umask 077
host=$(realpath -- "$1")
sealed=$(realpath -- "$2")
runtime=()
if [[ $# -ge 3 ]]; then runtime=("$(realpath -- "$3")"); fi
work=$(mktemp -d)
pid=''
cleanup() {
    if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
root="$work/synthetic.git"
gitdir=(git --git-dir="$root")
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
unset GIT_DIR GIT_WORK_TREE GIT_TEMPLATE_DIR GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS
export GIT_AUTHOR_NAME=Fixture GIT_COMMITTER_NAME=Fixture GIT_AUTHOR_EMAIL=fixture@example.invalid \
       GIT_COMMITTER_EMAIL=fixture@example.invalid GIT_AUTHOR_DATE='2026-01-01T00:00:00Z' \
       GIT_COMMITTER_DATE='2026-01-01T00:00:00Z'
mkdir "$work/no-template"
git init --quiet --bare --object-format=sha1 --ref-format=files --template="$work/no-template" -b main "$root"
printf '%s\n' 'Rattle Rust host synthetic fixture v1' > "$root/.rv-rust-host-fixture"
blob_a=$(printf 'Ordinary synthetic source\n' | "${gitdir[@]}" hash-object -w --stdin)
blob_b=$(printf '#!/bin/sh\nexit 0\n' | "${gitdir[@]}" hash-object -w --stdin)
nested=$(printf '100644 blob %s\tinside.txt\n' "$blob_a" | "${gitdir[@]}" mktree)
tree=$(printf '100644 blob %s\tREADME.md\n040000 tree %s\tdocs\n100755 blob %s\tfixture.sh\n' \
    "$blob_a" "$nested" "$blob_b" | "${gitdir[@]}" mktree)
base=$(printf 'Fixture parent\n' | "${gitdir[@]}" commit-tree "$tree")
tip=$(printf 'Fixture tip\n' | "${gitdir[@]}" commit-tree "$tree" -p "$base")
later=$(printf 'Fixture new tip\n' | "${gitdir[@]}" commit-tree "$tree" -p "$tip")
"${gitdir[@]}" update-ref refs/heads/main "$tip"
"${gitdir[@]}" fsck --strict --no-dangling > /dev/null
cp -- "$sealed" "$work/rv-core"
chmod 0500 "$work/rv-core"
printf '%s  %s\n' "${RV_SOURCE_CORE_SHA:?set SHA from verified local source build}" "$work/rv-core" |
    sha256sum --check --status
python3 - "$root" "$work/expected.json" <<'PY'
import json,subprocess,sys
repo,out=sys.argv[1:]
def git(*args):
    return subprocess.check_output(["git","--git-dir="+repo,*args],encoding="ascii")
commit=git("rev-parse","refs/heads/main").strip()
tree=git("rev-parse","refs/heads/main^{tree}").strip()
parents=git("show","-s","--format=%P","refs/heads/main").split()
rows=[]
for line in git("ls-tree","refs/heads/main").splitlines():
    info,name=line.split("\t")
    mode,_,oid=info.split()
    rows.append(dict(mode=mode.lstrip("0"),name=name,oid=oid))
with open(out,"w",encoding="ascii") as f:
    f.write(json.dumps(dict(commit=commit,tree=tree,parents=parents,entries=rows),separators=(",",":"))+"\n")
PY
runner_args=()
if [[ $# == 4 ]]; then
    cp -- "$4" "$work/qemu-x86-on-arm"
    cp -- "$3" "$work/qemu-arm-wrapper"
    chmod 0500 "$work/qemu-x86-on-arm" "$work/qemu-arm-wrapper"
    printf '%s  %s\n' 9af86352fd463ad9ec25bdd6a4b891ac6b6a7f3d46a7db3da6f23e2c09094a59 "$work/qemu-x86-on-arm" \
        73cc2584f119f9e74c85c0a8549dbb6fd104ae3897a06a7500797f9e5b4d0943 "$work/qemu-arm-wrapper" |
        sha256sum --check --status
    runner_args=(--x86-emulator "$work/qemu-x86-on-arm" --qa-aarch64-wrapper "$work/qemu-arm-wrapper")
fi
args=(--fixture "$root" --guest "$work/rv-core" --expected-tip "$tip" --requests 7 "${runner_args[@]}")
# Runtime sees no Python, shell, Git, PATH, credential config or locale state.
env -i "${runtime[@]}" "$host" "${args[@]}" >"$work/listening" 2>"$work/err" &
pid=$!
for _ in {1..100}; do
    if [[ -s "$work/listening" ]]; then break; fi
    if ! kill -0 "$pid" 2>/dev/null; then echo "Fixture host did not start" >&2; exit 1; fi
    sleep 0.03
done
read -r tag address < "$work/listening"
[[ "$tag" == LISTEN && "$address" =~ ^127\.0\.0\.1:[0-9]+$ ]]
base_url="http://$address"
code() { curl --noproxy '*' --http1.1 --max-time 10 -sS -o /dev/null -w '%{http_code}' "$@"; }
curl --noproxy '*' --http1.1 --fail --max-time 10 -sS "$base_url/v1/main" --output "$work/actual.json"
cmp -- "$work/expected.json" "$work/actual.json"
[[ "$(code "$base_url/v1/main?tree=1")" == 404 ]]
[[ "$(code -X POST "$base_url/v1/main")" == 405 ]]
[[ "$(code -H 'Host: other.invalid' "$base_url/v1/main")" == 400 ]]
[[ "$(code -H 'Cookie: fixture=unused' "$base_url/v1/main")" == 400 ]]
[[ "$(code -H 'Origin: http://other.invalid' "$base_url/v1/main")" == 400 ]]
"${gitdir[@]}" update-ref refs/heads/main "$later"
[[ "$(code "$base_url/v1/main")" == 409 ]]
wait "$pid"; pid=''
"${gitdir[@]}" fsck --strict --no-dangling >/dev/null
[[ "$("${gitdir[@]}" rev-parse main)" == "$later" ]]
ln -s "$root" "$work/repo-link"
if env -i "${runtime[@]}" "$host" --fixture "$work/repo-link" --guest "$work/rv-core" --expected-tip "$later" "${runner_args[@]}" >"$work/link" 2>&1; then
  echo "symlink fixture unexpectedly accepted" >&2; exit 1
fi
cp /bin/true "$work/other-elf"
chmod 0500 "$work/other-elf"
if env -i "${runtime[@]}" "$host" --fixture "$root" --guest "$work/other-elf" --expected-tip "$later" "${runner_args[@]}" >"$work/other" 2>&1; then
  echo "unapproved ELF unexpectedly accepted" >&2; exit 1
fi
rm -- "$root/.rv-rust-host-fixture"
if env -i "${runtime[@]}" "$host" --fixture "$root" --guest "$work/rv-core" --expected-tip "$later" "${runner_args[@]}" >"$work/no-mark" 2>&1; then
  echo "unmarked repository unexpectedly accepted" >&2; exit 1
fi
echo "Stock Git parity, loopback GET, 6 negative requests and strict fixture constraints passed."
