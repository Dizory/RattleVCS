#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# HOST OPERATOR ONLY. Draft derived from passing isolated OCI R5.
# Never run inside a service container or against existing Forge data.
set +x
set +a
set -Eeuo pipefail
set -o noclobber
umask 077
export LC_ALL=C
readonly BIN=/usr/local/bin BASE=/srv/rattlevcs UID_N=65532 ROOT_PARENT=/var/lib/rattlevcs
phase=arguments; cid=; installer=
fail(){ printf 'Bootstrap refused (%s). No data was removed. Inspect only the newly selected instance and containers.\n' "$phase" >&2; [[ -z "$cid" ]] || printf 'Server container: %s\n' "$cid" >&2; [[ -z "$installer" ]] || printf 'Installer container: %s\n' "$installer" >&2; exit 1; }
trap fail ERR
trap 'phase=interrupted; fail' INT TERM
need(){ if ! "$@"; then fail; fi; }
[[ $# == 6 ]] || { printf 'Usage: %s IMAGE_ID RUNTIME_MANIFEST_SHA256 NEW_INSTANCE OWNER SLUG AUTHORITY\n' "$0" >&2; exit 2; }
image=$1; manifest_sha=$2; instance=$3; owner=$4; slug=$5; authority=$6
[[ $EUID == 0 && $image =~ ^sha256:[a-f0-9]{64}$ && $manifest_sha =~ ^[a-f0-9]{64}$ &&
   $instance =~ ^[a-z0-9][a-z0-9-]{0,62}$ && $owner =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$ &&
   $slug =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ &&
   $authority =~ ^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$ && $authority == *.* ]] || fail
case "$authority" in *.invalid|*.localhost|*.local|*.test|*.example|*..*) fail;; esac
for x in docker jq stat sha256sum tar timeout sync awk readlink cmp mv install; do command -v "$x" >/dev/null || fail; done
d(){ timeout 100 env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C docker --host unix:///var/run/docker.sock "$@"; }
hash(){ local h; h=$(sha256sum -- "$1"); printf '%s' "${h%% *}"; }
id(){ stat -Lc '%d %i' -- "$1"; }
colon(){ stat -Lc '%d:%i' -- "$1"; }
admin(){ [[ -d $1 && ! -L $1 && $(stat -c '%u' -- "$1") == 0 ]] || return 1; local m; m=$(stat -c '%a' -- "$1"); [[ $((8#$m & 0022)) == 0 ]]; }
private(){ [[ -d $1 && ! -L $1 && $(stat -c '%u:%g:%a' -- "$1") == 65532:65532:700 ]]; }
for x in / /var /var/lib "$ROOT_PARENT"; do need admin "$x"; done
[[ $(readlink -f -- "$ROOT_PARENT") == "$ROOT_PARENT" ]] || fail
root="$ROOT_PARENT/$instance"
[[ ! -e $root && ! -L $root ]] || fail
# Pin daemon and exact local native image before creating any host data.
phase=image
case "$(uname -m)" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) fail;; esac
d info --format '{{json .SecurityOptions}}' | jq -e 'all(.[]; contains("rootless")|not)' >/dev/null
d image inspect "$image" | jq -e --arg image "$image" --arg arch "$arch" '
 .[0] | .Id==$image and .Architecture==$arch and .Os=="linux" and
 .Config.User=="65532:65532" and .Config.Entrypoint==["/usr/local/bin/rv-owner-supervisor"] and
 .Config.Cmd==["--operator-launch-full-v2"] and (.Config.Volumes//{}|length)==0 and (.Config.ExposedPorts//{}|length)==0' >/dev/null
flags=(--pull never --network none --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges
       --pids-limit 64 --restart no --stop-timeout 240
       --tmpfs /state:size=16m,uid=65532,gid=65532,mode=0700,nosuid,nodev,noexec)
# A spec is source|target|rw or ro, all locally made paths have safe alphabet.
declare -a specs=()
bind_args(){ mount_args=(); local row src dst mode extra; for row in "${specs[@]}"; do IFS='|' read -r src dst mode <<<"$row"; [[ $mode == ro || $mode == rw ]] || fail; extra=; [[ $mode == rw ]] || extra=,readonly; mount_args+=(--mount "type=bind,src=$src,dst=$dst$extra"); done; }
check_container(){
 local c=$1 stdin=$2 want actual
 d inspect "$c" | jq -e --arg image "$image" --argjson open "$stdin" '.[0] | .Image==$image and
 .Config.User=="65532:65532" and .Config.OpenStdin==$open and
 .HostConfig.NetworkMode=="none" and .HostConfig.ReadonlyRootfs and (.HostConfig.Privileged|not) and
 (.HostConfig.PortBindings//{}|length)==0 and (.HostConfig.CapAdd//[]|length)==0 and
 (.HostConfig.CapDrop|index("ALL")!=null) and .HostConfig.RestartPolicy.Name=="no" and
 any(.HostConfig.SecurityOpt[]; .=="no-new-privileges" or .=="no-new-privileges=true" or .=="no-new-privileges:true") and
 all(.Mounts[]; .Type=="bind" or (.Type=="tmpfs" and .Destination=="/state"))' >/dev/null
 want=$(printf '%s\n' "${specs[@]}" | sed '/^$/d' | sort)
 actual=$(d inspect "$c" | jq -r '.[0].Mounts[]|select(.Type=="bind")|[.Source,.Destination,(if .RW then "rw" else "ro" end)]|join("|")' | sort)
 [[ $actual == "$want" ]] || fail
}
create(){ local open=$1; shift; bind_args; local c; c=$(d create "${flags[@]}" "${mount_args[@]}" "$@"); [[ $c =~ ^[a-f0-9]{64}$ ]] || fail; check_container "$c" "$open"; printf '%s' "$c"; }
phase=fresh_root
mkdir -m 700 -- "$root" # exclusive; failure never adopts existing data
for n in birth active journal control reader-trust writer-trust browser-trust pr-trust lfs-copy lfs-enrollment edge-spool; do
 install -d -m 700 -o 65532 -g 65532 -- "$root/$n"; need private "$root/$n"
done
config="$root/operator-config"; mkdir -m 755 -- "$config"; mkdir -m 700 -- "$root/audit"
audit="$root/audit"
# No binaries duplicated on disk: Docker's copy archive streamed to SHA or
# one known manifest file. Verify required ELF executable bytes by exact SHA.
phase=runtime_manifest
specs=()
inspection=$(create false --entrypoint "$BIN/rv" "$image" --help)
d cp "$inspection:/usr/share/doc/rattlevcs/NATIVE-RUNTIME-FILES.sha256" - | tar -xOf - NATIVE-RUNTIME-FILES.sha256 > "$audit/runtime.sha256"
[[ $(hash "$audit/runtime.sha256") == "$manifest_sha" ]] || fail
declare -A pins=()
for n in rv-owner-service rv-owner-supervisor rv-mcp-reader rv-instance-init rv-enroll rv-rust-collab rv-browser rv-edge; do
 pin=$(awk -v path=".$BIN/$n" '$2==path{if(++n!=1)exit 1;p=$1}END{if(n!=1)exit 1;print p}' "$audit/runtime.sha256")
 [[ $pin =~ ^[0-9a-f]{64}$ ]] || fail
 actual=$(d cp "$inspection:$BIN/$n" - | tar -xOf - "$n" | sha256sum); [[ ${actual%% *} == "$pin" ]] || fail
 pins[$n]=$pin
done
d rm "$inspection" >/dev/null
# Native initializer accepts password on stdin; no argument, env, file,
# xtrace, or host log. The operator supplies one private password line.
phase=initialization
specs=("$root/birth|/birth|rw")
installer=$(create true -i --entrypoint "$BIN/rv-instance-init" "$image" --with-readme /birth/instance "$instance" "$owner" "$slug")
unset pass
if [[ -t 0 ]]; then
 printf 'New owner password: ' >&2; IFS= read -rs pass; printf '\n' >&2
else IFS= read -r pass; fi
[[ -n $pass ]] || fail
if printf '%s\n' "$pass" | d start -a -i "$installer" >/dev/null 2>&1; then rc=0; else rc=$?; fi
unset pass
[[ $rc == 0 && $(d inspect --format '{{.State.ExitCode}}' "$installer") == 0 ]] || fail
d rm "$installer" >/dev/null; installer=
for n in forge lfs; do need private "$root/birth/instance/$n"; done
[[ ! -e $root/legacy && ! -e $root/lfs-original ]] || fail
mv -T --no-clobber "$root/birth/instance/forge" "$root/legacy"
mv -T --no-clobber "$root/birth/instance/lfs" "$root/lfs-original"
need private "$root/legacy"; need private "$root/lfs-original"
[[ ! -e $root/birth/instance/forge && ! -e $root/birth/instance/lfs ]] || fail
# Operator-only atomic protected config publication; no replace.
publish(){ local target=$1 raw=$2 tmp="$1.new"; [[ ! -e $target && ! -L $target && ! -e $tmp && ! -L $tmp ]] || fail
 (set -o noclobber; printf '%s' "$raw" > "$tmp"); chmod 444 "$tmp"; sync "$tmp"
 mv -T --no-clobber "$tmp" "$target"; [[ ! -e $tmp && $(stat -c '%u:%a:%h' "$target") == 0:444:1 ]] || fail
 sync "$(dirname "$target")"
}
base_names=(legacy active journal control active-ro reader-trust)
base_sources=("$root/legacy" "$root/active" "$root/journal" "$root/control" "$root/active" "$root/reader-trust")
extra_names=(active-auth-rw writer-trust lfs-original lfs-copy lfs-enrollment pr-trust edge-spool browser-trust)
extra_sources=("$root/active/auth" "$root/writer-trust" "$root/lfs-original" "$root/lfs-copy" "$root/lfs-enrollment" "$root/pr-trust" "$root/edge-spool" "$root/browser-trust")
printf -v grant 'RATTLEVCS-RUST-PAIRED-VOLUMES-V1\nuid 65532\n'
for i in 0 1 2 3; do printf -v grant '%s%s %s\n' "$grant" "${base_names[i]}" "$(id "${base_sources[i]}")"; done
publish "$config/paired-volumes.v1" "$grant"
phase=copy_fresh
base_args=("$BASE/legacy" "$BASE/active" "$BASE/journal" "$BASE/control")
specs=("$root/legacy|$BASE/legacy|ro" "$root/active|$BASE/active|rw" "$root/journal|$BASE/journal|rw" "$root/control|$BASE/control|rw" "$config|/etc/rattlevcs|ro")
installer=$(create false --entrypoint "$BIN/rv-enroll" "$image" copy-fresh "${base_args[@]}" "$slug")
d start -a "$installer" >/dev/null; [[ $(d inspect --format '{{.State.ExitCode}}' "$installer") == 0 ]] || fail
d rm "$installer" >/dev/null; installer=
phase=server_namespace
server_specs=("${specs[@]}" "$root/active|$BASE/active-ro|ro" "$root/active/auth|$BASE/active-auth-rw|rw" "$root/reader-trust|$BASE/reader-trust|ro" "$root/writer-trust|$BASE/writer-trust|ro" "$root/browser-trust|$BASE/browser-trust|ro" "$root/pr-trust|$BASE/pr-trust|ro" "$root/lfs-original|$BASE/lfs-original|ro" "$root/lfs-copy|$BASE/lfs-copy|rw" "$root/lfs-enrollment|$BASE/lfs-enrollment|rw" "$root/edge-spool|$BASE/edge-spool|rw")
specs=("${server_specs[@]}")
cid=$(create false --name "rattlevcs-isolated-$instance" "$image")
d start "$cid" >/dev/null
pid=$(d inspect --format '{{.State.Pid}}' "$cid"); [[ $pid =~ ^[1-9][0-9]+$ ]] || fail
proc="/proc/$pid"; internal="$proc/root"
[[ $(readlink "$internal/proc/1/exe") == "$BIN/rv-owner-supervisor" ]] || fail
[[ $(awk -F: 'NR>2{gsub(/[[:space:]]/,"",$1);print $1}' "$proc/net/dev") == lo ]] || fail
# Exact stable mount IDs and host backing identities. Fixed trust remains RO,
# no writable alias or nested mount even through an unrelated mountpoint.
observed(){
 local row src dst mode mid rootinfo mounts=
 [[ $(d inspect --format '{{.State.Pid}}' "$cid") == "$pid" ]] || fail
 rootinfo="$proc/mountinfo"
 [[ $(wc -c < "$rootinfo") -le 1048576 ]] || fail
 for row in "${server_specs[@]}"; do
  IFS='|' read -r src dst mode <<<"$row"
  mid=$(awk -v p="$dst" -v mode="$mode" '
   function inside(a,b){return a==b||(b=="/"&&substr(a,1,1)=="/")||index(a,b"/")==1}
   function has(opts,k){return index(","opts",",","k",")>0}
   $5==p{if(++n!=1||has($6,mode)!=1||has($6,mode=="ro"?"rw":"ro"))exit 1;id=$1;dev=$3;back=$4}
   $5!=p&&inside($5,p){exit 1}
   {rows[NR]=$0}
   END{if(n!=1||id!~/^[1-9][0-9]*$/||back!~/^\//||back~/\\/)exit 1
    if(p~/\/(reader|writer|browser|pr)-trust$/){for(i=1;i<=NR;i++){split(rows[i],q," ");if(q[3]==dev&&has(q[6],"rw")&&(q[4]~/\\/||inside(q[4],back)||inside(back,q[4])))exit 1}}
    print id
   }' "$rootinfo")
  [[ $mid =~ ^[1-9][0-9]*$ && $(id "$src") == "$(id "$internal$dst")" ]] || fail
  printf '%s %s\n' "$dst" "$mid"
 done
}
snapshot=$(observed)
[[ $(printf '%s\n' "$snapshot" | awk '{print $2}' | sort -u | wc -l) == "${#server_specs[@]}" ]] || fail
declare -A mids=()
while read -r dst mid; do mids[$dst]=$mid; done <<<"$snapshot"
still(){ [[ $(observed) == "$snapshot" ]] || fail; }
x(){ d exec --user 65532:65532 "$cid" "$BIN/rv-enroll" "$@"; }
not_ready(){ local log; log=$(d logs "$cid" 2>&1) || return 1; ! grep -Eq '^(LISTEN |EPOCH READY )' <<<"$log"; }
need not_ready
phase=paired_and_lfs
x pair "${base_args[@]}" "$slug" >/dev/null
x copy-fresh-lfs "${base_args[@]}" "$BASE/lfs-original" "$BASE/lfs-copy" "$slug" >/dev/null
still
# One detached operator install for each emitted record. Only the matching
# trust backing is RW; no DB, Forge, serving socket, or network in this job.
install_record(){
 local role=$1 kind=$2 raw=$3 target="$BASE/$1-trust" backing="$root/$1-trust" approved="$root/approve-$1-$2"
 mkdir -m 755 -- "$approved"
 local h permit prior edge success
 h=$(hash "$raw")
 if [[ $kind == enrollment ]]; then
  printf -v permit 'RATTLEVCS-RUST-INSTALL-EMITTED-V1\nuid 65532\ngid 65532\nrole %s\npath %s\nidentity %s\nslug %s\nrecord-sha256 %s\nedge-key create\n' "$role" "$target" "$(colon "$backing")" "$slug" "$h"
  op=(install-emitted "$target" "$slug")
  success='Installed approved private enrollment and generated an internal edge credential. Its value is not displayed.'
 else
  prior=none; edge=absent
  if [[ $kind != pr ]]; then prior=$(hash "$backing/.rv-collab-rw-enrollment"); edge=preserve; fi
  printf -v permit 'RATTLEVCS-RUST-INSTALL-GRANT-V1\nuid 65532\ngid 65532\nrole %s\nkind %s\npath %s\nidentity %s\nslug %s\nrecord-sha256 %s\nprior-record-sha256 %s\nedge-key %s\n' "$role" "$kind" "$target" "$(colon "$backing")" "$slug" "$h" "$prior" "$edge"
  op=(install-emitted-grant "$kind" "$target" "$slug"); success='Installed approved private grant. No edge credential was generated or changed.'
 fi
 publish "$approved/install-emitted.v1" "$permit"
 specs=("$backing|$target|rw" "$approved|/etc/rattlevcs|ro")
 installer=$(create true -i --entrypoint "$BIN/rv-enroll" "$image" "${op[@]}")
 out=$(d start -a -i "$installer" < "$raw"); [[ $out == "$success" && $(d inspect --format '{{.State.ExitCode}}' "$installer") == 0 ]] || fail
 d rm "$installer" >/dev/null; installer=; still
}
ro="$BASE/active-ro"; rw="$BASE/active-auth-rw"
phase=native_trust
active_host="$root/active"; auth_host="$active_host/auth"; repos_host="$active_host/repos"; repo_host="$repos_host/$slug.git"
reg=$(<"$repo_host/.rv-forge-registration"); [[ $reg =~ ^[a-z0-9-]+:[0-9a-f]{64}$ && $reg == "$slug:"* ]] || fail
for role in reader writer browser; do
 raw="$audit/$role-enrollment"; target="$BASE/$role-trust"
 if [[ $role == reader ]]; then
  x emit-ro "$ro" "$target" "$slug" > "$raw"
  printf -v expected 'RATTLE-FORGE029-RO-ENROLLMENT-V1\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n' "$slug" "$ro" "${mids[$ro]}" "$(colon "$active_host")" "$(colon "$auth_host")" "$(colon "$auth_host/auth.sqlite3")" "$(colon "$repos_host")" "$(colon "$repo_host")" "$reg"
  leaf=.rv-cutover-enrollment
 else
  x emit-rw "$ro" "$rw" "$target" "$slug" > "$raw"
  printf -v expected 'RATTLE-FORGE029-COLLAB-RW-ENROLLMENT-V1\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n' "$slug" "$ro" "$rw" "${mids[$ro]}" "${mids[$rw]}" "$(colon "$active_host")" "$(colon "$auth_host")" "$(colon "$repos_host")" "$(colon "$repo_host")" "$(colon "$auth_host/auth.sqlite3")" "$(colon "$repo_host/.rv-forge-registration")" "$reg"
  leaf=.rv-collab-rw-enrollment
 fi
 cmp -s "$raw" <(printf '%s' "$expected") || fail
 install_record "$role" enrollment "$raw"
 cmp -s "$raw" "$root/$role-trust/$leaf" || fail
done
x emit-roster-writer "${base_args[@]}" "$ro" "$rw" "$BASE/writer-trust" "$slug" 340 340 > "$audit/roster"
printf -v expected 'RATTLE-RUST-COLLAB-WRITER-V1\npaired-anchor\n%s\n340\n340\n' "$reg"
cmp -s "$audit/roster" <(printf '%s' "$expected") || fail
install_record writer roster-writer "$audit/roster"
cmp -s "$audit/roster" "$root/writer-trust/.rv-roster-write-v1" || fail
x emit-pr "${base_args[@]}" "$BASE/pr-trust" "$slug" open-and-ff-merge > "$audit/pr"
mapfile -t pr_lines < "$audit/pr"
[[ ${#pr_lines[@]} == 6 && ${pr_lines[0]} == RV-RUST-REGISTERED-PR-V1 && ${pr_lines[1]} == "$slug" && ${pr_lines[2]} == "$reg" && ${pr_lines[3]} =~ ^[0-9a-f]{64}$ && ${pr_lines[4]} == 1 && ${pr_lines[5]} == 1 ]] || fail
install_record pr pr "$audit/pr"
cmp -s "$audit/pr" "$root/pr-trust/.rv-rust-pr-lane-v1" || fail
x emit-browser-pr-merge-issue "${base_args[@]}" "$ro" "$rw" "$BASE/browser-trust" "$BASE/pr-trust" "$slug" allow-mcp-pr-merge-issuance > "$audit/browser-merge"
printf -v expected 'RATTLE-RUST-BROWSER-PR-MERGE-ISSUE-V1\n%s\n%s\n' "$slug" "$reg"
cmp -s "$audit/browser-merge" <(printf '%s' "$expected") || fail
install_record browser browser-pr-merge-issue "$audit/browser-merge"
cmp -s "$audit/browser-merge" "$root/browser-trust/.rv-browser-pr-merge-issue-v1" || fail
phase=native_lfs_binding
x lfs "${base_args[@]}" "$BASE/lfs-original" "$BASE/lfs-copy" "$BASE/lfs-enrollment" "$slug" >/dev/null
# No credentials read into shell variables; hash only the protected key
# files when constructing the exact native namespace-bound launch permit.
phase=current_namespace_permit
still; need not_ready
boot=$(<"$internal/proc/sys/kernel/random/boot_id")
procstat=$(<"$internal/proc/1/stat"); rest="${procstat##*) }"; read -r -a fields <<<"$rest"; ticks=${fields[19]}
[[ $boot =~ ^[a-f0-9-]{36}$ && $ticks =~ ^[1-9][0-9]*$ ]] || fail
printf -v plan 'RATTLEVCS-RUST-LAUNCH-PLAN-V1\nprofile anchor-minimal-native\nslug %s\n' "$slug"
for i in "${!base_names[@]}"; do printf -v plan '%s%s %s\n' "$plan" "${base_names[i]}" "$(id "${base_sources[i]}")"; done
printf -v plan '%sowner-sha256 %s\nreader-sha256 %s\nbinding-sha256 %s\nauthority %s\nlisten-port 18080\n' "$plan" "${pins[rv-owner-service]}" "${pins[rv-mcp-reader]}" "$(hash "$root/journal/binding")" "$authority"
plan_hash=$(printf '%s' "$plan" | sha256sum); plan_hash=${plan_hash%% *}
printf -v permit 'RATTLEVCS-RUST-LAUNCH-PERMIT-V1\nplan-sha256 %s\nboot-id %s\nmount-namespace %s\npid1-start-ticks %s\n' "$plan_hash" "$boot" "$(id "$proc/ns/mnt")" "$ticks"
for n in "${base_names[@]}"; do printf -v permit '%smount-%s %s\n' "$permit" "$n" "${mids[$BASE/$n]}"; done
printf -v permit '%sreader-enrollment-sha256 %s\n' "$permit" "$(hash "$root/reader-trust/.rv-cutover-enrollment")"
printf -v full_plan 'RATTLEVCS-RUST-FULL-LAUNCH-PLAN-V2\nprofile anchor-full-native\nbase-plan-sha256 %s\n' "$plan_hash"
for i in "${!extra_names[@]}"; do printf -v full_plan '%s%s %s\n' "$full_plan" "${extra_names[i]}" "$(id "${extra_sources[i]}")"; done
printf -v full_plan '%swriter-sha256 %s\nbrowser-sha256 %s\nedge-sha256 %s\nmcp-write-mask 340\napi-write-mask 340\npr-mode open-and-ff-merge\nbrowser-pr-merge-issue 1\nlfs-uploads 1\nedge-bind-ip 127.0.0.1\nedge-peer-ip 127.0.0.1\nedge-port 18081\n' "$full_plan" "${pins[rv-rust-collab]}" "${pins[rv-browser]}" "${pins[rv-edge]}"
p_hash=$(printf '%s' "$permit"|sha256sum);f_hash=$(printf '%s' "$full_plan"|sha256sum)
printf -v full_permit 'RATTLEVCS-RUST-FULL-LAUNCH-PERMIT-V2\nbase-permit-sha256 %s\nfull-plan-sha256 %s\nnetwork-namespace %s\n' "${p_hash%% *}" "${f_hash%% *}" "$(id "$proc/ns/net")"
for n in "${extra_names[@]}"; do printf -v full_permit '%smount-%s %s\n' "$full_permit" "$n" "${mids[$BASE/$n]}"; done
record_paths=("$root/reader-trust/.rv-edge-key" "$root/writer-trust/.rv-collab-rw-enrollment" "$root/writer-trust/.rv-edge-key" "$root/writer-trust/.rv-roster-write-v1" "$root/browser-trust/.rv-collab-rw-enrollment" "$root/browser-trust/.rv-edge-key" "$root/control/.rv-native-catalogue-plan" "$root/lfs-enrollment/binding" "$root/pr-trust/.rv-rust-pr-lane-v1" "$root/reader-trust/.rv-cutover-enrollment" "$root/browser-trust/.rv-browser-pr-merge-issue-v1")
for i in "${!record_paths[@]}"; do f=${record_paths[i]}; [[ -f $f && ! -L $f && $(stat -c '%u:%g:%a:%h' "$f") == 65532:65532:600:1 ]] || fail
 printf -v full_permit '%srecord-%s-sha256 %s\n' "$full_permit" "$i" "$(hash "$f")"
done
publish "$config/launcher-plan.v1" "$plan"
publish "$config/launcher-permit.v1" "$permit"
publish "$config/full-launch-plan.v2" "$full_plan"
still; need not_ready
publish "$config/full-launch-permit.v2" "$full_permit" # final gate, only after every prior proof
phase=ready
deadline=$((SECONDS+120))
while (( SECONDS<deadline )); do
 logs=$(d logs "$cid" 2>&1)
 if grep -Eq '^EPOCH READY 1 [0-9]+$' <<<"$logs"; then
  grep -Fxq 'LISTEN 127.0.0.1:18080' <<<"$logs" || fail
  grep -Eq '^EDGE ' <<<"$logs" || fail
  still; printf 'Fresh isolated RattleVCS ready: %s\nContainer: %s\nNo external network or published ports.\n' "$root" "$cid"; exit 0
 fi
 [[ $(d inspect --format '{{.State.Running}}' "$cid") == true ]] || fail
 sleep 1
done
fail
