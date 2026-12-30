#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Exercise independent, synthetic stores only. No host ports or external routes.
set +x
set -Eeuo pipefail
umask 077
export LC_ALL=C
source "$(dirname "$(realpath "$0")")/docker-native-layout.sh"
[[ $EUID == 0 && $# == 1 ]]
image=$(docker image inspect -f '{{.Id}}' "$1")
[[ $image =~ ^sha256:[0-9a-f]{64}$ ]]
root=$(mktemp -d /var/tmp/rv-native-docker.XXXXXXXX)
prefix="rv-ci-${root##*.}"
prefix=${prefix,,}
app="$root/application"
cfg="$app/operator-config"
slug=sandbox
authority=forge.example.org
bin=/usr/local/bin
base=/srv/rattlevcs
proxy= cid= network= phase=setup
volumes=()
cleanup() {
    local rc=$? name
    set +e
    if ((rc)); then
        printf 'Synthetic check failed during %s\n' "$phase" >&2
        if [[ -n $cid ]]; then docker logs "$cid" 2>&1 | tail -n 8 >&2; fi
    fi
    for name in "$cid" "$proxy"; do
        if [[ -n $name ]]; then docker rm -f "$name" >/dev/null; fi
    done
    if [[ -n $network ]]; then docker network rm "$network" >/dev/null; fi
    for name in "${volumes[@]}"; do docker volume rm "$name" >/dev/null; done
    if [[ $root == /var/tmp/rv-native-docker.???????? && $(realpath -e "$root") == "$root" ]]; then
        rm -rf --one-file-system -- "$root"
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'printf "Failed at line %s\n" "$LINENO" >&2' ERR
mkdir -m 700 "$app"
mkdir -m 755 "$cfg"
for dir in birth active journal control lfs-copy lfs-enrollment edge-spool \
    application/{reader-trust,writer-trust,browser-trust,pr-trust,shutdown}; do
    install -d -m 700 -o 65532 -g 65532 -- "$root/$dir"
done
isolated=(--user 65532:65532 --network none --read-only --cap-drop ALL --security-opt no-new-privileges --no-healthcheck)
phase=initialize
openssl rand -hex 32 > "$root/fixture-login"
docker run --rm -i "${isolated[@]}" --mount "type=bind,src=$root/birth,dst=/birth" \
    --entrypoint "$bin/rv-instance-init" "$image" --with-readme /birth/instance ciinstance owner "$slug" \
    < "$root/fixture-login" >/dev/null
mv -T "$root/birth/instance/forge" "$root/legacy"
mv -T "$root/birth/instance/lfs" "$root/lfs-original"
native_pair "$root" > "$cfg/paired-volumes.v1"
chmod 444 "$cfg/paired-volumes.v1"
native_layout "$root"
mounts=(--mount "type=bind,src=$cfg,dst=/etc/rattlevcs,readonly")
attach() {
    local i=$1 opts=
    if [[ ${rv_modes[$i]} == ro ]]; then opts=,readonly; fi
    mounts+=(--mount "type=bind,src=${rv_sources[$i]},dst=$base/${rv_names[$i]}$opts")
}
for i in 0 1 2 3; do attach "$i"; done
args=("$base/legacy" "$base/active" "$base/journal" "$base/control")
lfs=("$base/lfs-original" "$base/lfs-copy" "$base/lfs-enrollment")
phase=copy
docker run --rm "${isolated[@]}" "${mounts[@]}" --entrypoint "$bin/rv-enroll" "$image" copy-fresh "${args[@]}" "$slug" >/dev/null
for i in {4..13}; do attach "$i"; done
# Hold one namespace while the native issuer checks its grants. All operator
# files are inaccessible for writes from inside the container.
cid=$(docker run -d "${isolated[@]}" "${mounts[@]}" "$image" --operator-launch-full-v2)
enroll() { docker exec "$cid" "$bin/rv-enroll" "$@"; }
save_record() {
    # The issuer first checks that the target is empty. Stage outside its mount.
    cat > "$root/issued"
    [[ -s $root/issued && ! -e $1 ]]
    install -m 600 -o 65532 -g 65532 "$root/issued" "$1"
    rm -- "$root/issued"
}
phase=pair
enroll pair "${args[@]}" "$slug" >/dev/null
enroll copy-fresh-lfs "${args[@]}" "${lfs[@]:0:2}" "$slug" >/dev/null
ro="$base/active-ro"
rw="$base/active-auth-rw"
phase=enrollment
enroll emit-ro "$ro" "$base/reader-trust" "$slug" | save_record "${rv_records[9]}"
for role in writer browser; do
    enroll emit-rw "$ro" "$rw" "$base/$role-trust" "$slug" | save_record "$app/$role-trust/.rv-collab-rw-enrollment"
done
for role in reader writer browser; do
    openssl rand -hex 32 | save_record "$app/$role-trust/.rv-edge-key"
done
enroll emit-roster-writer "${args[@]}" "$ro" "$rw" "$base/writer-trust" "$slug" 340 340 | save_record "${rv_records[3]}"
enroll emit-pr "${args[@]}" "$base/pr-trust" "$slug" open-and-ff-merge | save_record "${rv_records[8]}"
enroll emit-browser-pr-merge-issue "${args[@]}" "$ro" "$rw" "$base/browser-trust" "$base/pr-trust" \
    "$slug" allow-mcp-pr-merge-issuance | save_record "${rv_records[10]}"
enroll lfs "${args[@]}" "${lfs[@]}" "$slug" >/dev/null
phase=verified-bootstrap
# Run the pre-existing full-v2 launcher once on loopback. Only a genuine owner
# startup may issue the LFS READY witness. No pre-fabricated handback record.
proc=/proc/$(docker inspect -f '{{.State.Pid}}' "$cid")
internal="$proc/root"
base_names=("${rv_names[@]:0:6}")
base_sources=("${rv_sources[@]:0:6}")
extra_names=("${rv_names[@]:6:8}")
extra_sources=("${rv_sources[@]:6:8}")
BASE=$base
config=$cfg
declare -A pins=() mids=()
for n in rv-owner-service rv-mcp-reader rv-edge rv-browser rv-rust-collab; do
    pins[$n]=$(native_digest "$internal$bin/$n")
done
while read -r mid _ _ _ path _; do
    if [[ $path == "$base/"* ]]; then mids[$path]=$mid; fi
done < "$proc/mountinfo"
identity() { stat -Lc '%d %i' -- "$1"; }
publish() {
    printf '%s' "$2" > "$1.new"
    chmod 444 "$1.new"
    mv -T -- "$1.new" "$1"
}
boot=$(<"$internal/proc/sys/kernel/random/boot_id")
procstat=$(<"$internal/proc/1/stat"); rest="${procstat##*) }"; read -r -a fields <<<"$rest"; ticks=${fields[19]}
[[ $boot =~ ^[a-f0-9-]{36}$ && $ticks =~ ^[1-9][0-9]*$ ]] || exit 1
printf -v plan 'RATTLEVCS-RUST-LAUNCH-PLAN-V1\nprofile anchor-minimal-native\nslug %s\n' "$slug"
for i in "${!base_names[@]}"; do printf -v plan '%s%s %s\n' "$plan" "${base_names[i]}" "$(identity "${base_sources[i]}")"; done
printf -v plan '%sowner-sha256 %s\nreader-sha256 %s\nbinding-sha256 %s\nauthority %s\nlisten-port 18080\n' "$plan" "${pins[rv-owner-service]}" "${pins[rv-mcp-reader]}" "$(native_digest "$root/journal/binding")" "$authority"
plan_hash=$(printf '%s' "$plan" | sha256sum); plan_hash=${plan_hash%% *}
printf -v permit 'RATTLEVCS-RUST-LAUNCH-PERMIT-V1\nplan-sha256 %s\nboot-id %s\nmount-namespace %s\npid1-start-ticks %s\n' "$plan_hash" "$boot" "$(identity "$proc/ns/mnt")" "$ticks"
for n in "${base_names[@]}"; do printf -v permit '%smount-%s %s\n' "$permit" "$n" "${mids[$BASE/$n]}"; done
printf -v permit '%sreader-enrollment-sha256 %s\n' "$permit" "$(native_digest "$app/reader-trust/.rv-cutover-enrollment")"
printf -v full_plan 'RATTLEVCS-RUST-FULL-LAUNCH-PLAN-V2\nprofile anchor-full-native\nbase-plan-sha256 %s\n' "$plan_hash"
for i in "${!extra_names[@]}"; do printf -v full_plan '%s%s %s\n' "$full_plan" "${extra_names[i]}" "$(identity "${extra_sources[i]}")"; done
printf -v full_plan '%swriter-sha256 %s\nbrowser-sha256 %s\nedge-sha256 %s\nmcp-write-mask 340\napi-write-mask 340\npr-mode open-and-ff-merge\nbrowser-pr-merge-issue 1\nlfs-uploads 1\nedge-bind-ip 127.0.0.1\nedge-peer-ip 127.0.0.1\nedge-port 18081\n' "$full_plan" "${pins[rv-rust-collab]}" "${pins[rv-browser]}" "${pins[rv-edge]}"
p_hash=$(printf '%s' "$permit"|sha256sum);f_hash=$(printf '%s' "$full_plan"|sha256sum)
printf -v full_permit 'RATTLEVCS-RUST-FULL-LAUNCH-PERMIT-V2\nbase-permit-sha256 %s\nfull-plan-sha256 %s\nnetwork-namespace %s\n' "${p_hash%% *}" "${f_hash%% *}" "$(identity "$proc/ns/net")"
for n in "${extra_names[@]}"; do printf -v full_permit '%smount-%s %s\n' "$full_permit" "$n" "${mids[$BASE/$n]}"; done
record_paths=("${rv_records[@]}")
for i in "${!record_paths[@]}"; do f=${record_paths[i]}; [[ -f $f && ! -L $f && $(stat -c '%u:%g:%a:%h' "$f") == 65532:65532:600:1 ]] || exit 1
 printf -v full_permit '%srecord-%s-sha256 %s\n' "$full_permit" "$i" "$(native_digest "$f")"
done
publish "$config/launcher-plan.v1" "$plan"
publish "$config/launcher-permit.v1" "$permit"
publish "$config/full-launch-plan.v2" "$full_plan"
publish "$config/full-launch-permit.v2" "$full_permit" # final gate, only after every prior proof
for attempt in {1..60}; do
    [[ $(docker inspect -f '{{.State.Running}}' "$cid") == true ]]
    if docker logs "$cid" 2>&1 | grep -q '^EPOCH READY '; then break; fi
    sleep 1
done
docker logs "$cid" 2>&1 | grep -q '^EPOCH READY '
docker stop -t 235 "$cid" >/dev/null
[[ $(docker inspect -f '{{.State.ExitCode}}' "$cid") == 0 ]]
docker logs "$cid" 2>&1 | grep -q '^EPOCH VERIFIED STOP '
docker rm "$cid" >/dev/null
for name in launcher-plan.v1 launcher-permit.v1 full-launch-plan.v2 full-launch-permit.v2; do
    mv -T "$cfg/$name" "$root/$name"
done
cid=
phase=offline
mounts=(--mount "type=bind,src=$cfg,dst=/etc/rattlevcs,readonly")
for i in 0 1 2 3 8 9 10; do attach "$i"; done
docker run --rm "${isolated[@]}" "${mounts[@]}" --entrypoint "$bin/rv-enroll" "$image" \
    inspect-stop-state-full "${args[@]}" "${lfs[@]}" "$slug" | save_record "$app/shutdown/ready"
native_seal "$root" "$slug" "$authority"
phase=volumes
mounts=()
volume() {
    local name="$prefix-$1" path=$2 source=$3 mode=$4
    if docker volume inspect "$name" >/dev/null 2>&1; then return 1; fi
    docker volume create --driver local --opt type=none --opt "device=$source" --opt "o=bind,$mode" "$name" >/dev/null
    volumes+=("$name")
    mounts+=(--mount "type=volume,src=$name,dst=$path")
}
for i in "${!rv_names[@]}"; do
    volume "${rv_names[$i]}" "$base/${rv_names[$i]}" "${rv_sources[$i]}" "${rv_modes[$i]}"
done
volume config /etc/rattlevcs "$cfg" ro
network=$(docker network create --internal "$prefix")
proxy=$(docker run -d --network "$network" --network-alias dokploy-traefik --no-healthcheck "$image" --operator-launch-v1)
pid=$(docker inspect -f '{{.State.Pid}}' "$proxy")
[[ $pid =~ ^[1-9][0-9]+$ ]]
start() {
    cid=$(docker run -d --network "$network" -e "RV_PUBLIC_HOST=$1" "${mounts[@]}" "$image")
}
reject() {
    start "$1"
    [[ $(timeout 45 docker wait "$cid") == 1 ]]
    docker rm "$cid" >/dev/null
    cid=
}
phase=wrong-host
reject unexpected.example.org
phase=invalid-receipt
cp -p "$app/shutdown/ready" "$root/saved"
openssl rand -hex 32 > "$app/shutdown/ready"
reject "$authority"
mv -T "$root/saved" "$app/shutdown/ready"
phase=interrupted-handoff
mv -T "$app/shutdown/ready" "$app/shutdown/active"
reject "$authority"
mv -T "$app/shutdown/active" "$app/shutdown/ready"
for epoch in 1 2; do
    phase="start-$epoch"
    start "$authority"
    for i in {1..70}; do
        if [[ $(docker inspect -f '{{.State.Running}}' "$cid") != true ]]; then exit 1; fi
        if [[ $(docker inspect -f '{{.State.Health.Status}}' "$cid") == healthy ]]; then break; fi
        sleep 1
    done
    [[ $(docker inspect -f '{{.State.Health.Status}}' "$cid") == healthy ]]
    [[ -f $app/shutdown/active && ! -e $app/shutdown/ready ]]
    phase="proxy-$epoch"
    ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$cid")
    nsenter -t "$pid" -n curl --noproxy '*' -fsS --max-time 15 -H "Host: $authority" -H 'X-Forwarded-Proto: https' \
        -H 'Sec-Fetch-Mode: navigate' -H 'Sec-Fetch-Dest: document' -H 'Sec-Fetch-Site: none' \
        -H 'Accept: text/html,application/xhtml+xml' "http://$ip:18081/login" -o "$root/page"
    grep -Fq 'id="signin-form"' "$root/page"
    phase="pull-request-$epoch"
    check_pr=()
    if [[ $epoch == 2 ]]; then check_pr+=(--reopen); fi
    nsenter -t "$pid" -n python3 -IB "$(dirname "$(realpath "$0")")/verify-native-pull-open.py" \
        "$ip" "${check_pr[@]}" < "$root/fixture-login"
    phase="repository-lifecycle-$epoch"
    nsenter -t "$pid" -n python3 -IB "$(dirname "$(realpath "$0")")/verify-native-repository-lifecycle.py" \
        "$ip" "${check_pr[@]}" < "$root/fixture-login"
    phase="collaboration-$epoch"
    scripts=$(dirname "$(realpath "$0")")
    member=--member
    if [[ $epoch == 2 ]]; then member=--member-reopen; fi
    nsenter -t "$pid" -n python3 -IB "$scripts/verify-native-collaboration.py" \
        "$ip" "${check_pr[@]}" < "$root/fixture-login"
    nsenter -t "$pid" -n python3 -IB "$scripts/verify-native-collaboration.py" \
        "$ip" "$member" fresh-repo < "$root/fixture-login"
    phase="workspace-$epoch"
    nsenter -t "$pid" -n python3 -IB "$scripts/verify-native-workspace.py" \
        "$ip" "${check_pr[@]}" < "$root/fixture-login"
    phase="release-$epoch"
    nsenter -t "$pid" -n python3 -IB "$scripts/verify-native-release.py" \
        "$ip" "${check_pr[@]}" < "$root/fixture-login"
    phase="organizations-$epoch"
    nsenter -t "$pid" -n python3 -IB "$scripts/verify-native-organizations.py" \
        "$ip" "$root/org-state" "${check_pr[@]}" < "$root/fixture-login"
    phase="pages-$epoch"
    nsenter -t "$pid" -n python3 -IB "$scripts/verify-native-pages.py" \
        "$ip" "${check_pr[@]}" < "$root/fixture-login"
    phase="actions-$epoch"
    nsenter -t "$pid" -n python3 -IB "$scripts/verify-native-actions.py" \
        "$ip" "${check_pr[@]}" < "$root/fixture-login"
    phase="automation-$epoch"
    nsenter -t "$pid" -n python3 -IB "$scripts/verify-native-automation.py" \
        "$ip" "${check_pr[@]}" < "$root/fixture-login"
    phase="environments-$epoch"
    nsenter -t "$pid" -n python3 -IB "$scripts/verify-native-environments.py" \
        "$ip" "${check_pr[@]}" < "$root/fixture-login"
    phase="extensions-$epoch"
    nsenter -t "$pid" -n python3 -IB "$scripts/verify-native-extensions.py" \
        "$ip" "${check_pr[@]}" < "$root/fixture-login"
    phase="account-$epoch"
    nsenter -t "$pid" -n python3 -IB "$scripts/verify-native-account.py" \
        "$ip" "${check_pr[@]}" < "$root/fixture-login"
    phase="repository-catalogue-$epoch"
    nsenter -t "$pid" -n python3 -IB "$scripts/verify-native-catalogue.py" \
        "$ip" "${check_pr[@]}" < "$root/fixture-login"
    phase="authenticator-$epoch"
    nsenter -t "$pid" -n python3 -IB "$scripts/verify-native-two-factor.py" \
        "$ip" "$root/two-factor-fixture" --qr "${check_pr[@]}" < "$root/fixture-login"
    if [[ $epoch == 2 ]]; then
        phase=one-time-password
        nsenter -t "$pid" -n python3 -IB "$(dirname "$(realpath "$0")")/verify-native-login.py" \
            "$ip" "$root" < "$root/fixture-login"
    fi
    phase="stop-$epoch"
    docker stop -t 235 "$cid" >/dev/null
    [[ $(docker inspect -f '{{.State.ExitCode}}' "$cid") == 0 ]]
    docker logs "$cid" > "$root/lifecycle" 2>&1
    grep -Fq 'EPOCH VERIFIED STOP ' "$root/lifecycle"
    grep -Fq 'Docker handoff verified.' "$root/lifecycle"
    [[ -f $app/shutdown/ready && ! -e $app/shutdown/active ]]
    docker rm "$cid" >/dev/null
    cid=
    echo "Verified native Docker replacement $epoch"
done
