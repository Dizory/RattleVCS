#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Offline helpers shared by the synthetic test and an approved clean handoff.
# Call from a root-owned, non-writable parent. No online repair or adoption.

native_layout() {
    local root=$1 app=$1/application
    rv_names=(legacy active journal control active-ro reader-trust active-auth-rw writer-trust
              lfs-original lfs-copy lfs-enrollment pr-trust edge-spool browser-trust shutdown)
    rv_sources=("$root/legacy" "$root/active" "$root/journal" "$root/control" "$root/active"
                "$app/reader-trust" "$root/active/auth" "$app/writer-trust"
                "$root/lfs-original" "$root/lfs-copy" "$root/lfs-enrollment"
                "$app/pr-trust" "$root/edge-spool" "$app/browser-trust" "$app/shutdown")
    rv_modes=(ro rw rw rw ro ro rw ro ro rw rw ro rw ro rw)
    rv_records=("$app/reader-trust/.rv-edge-key" "$app/writer-trust/.rv-collab-rw-enrollment"
                "$app/writer-trust/.rv-edge-key" "$app/writer-trust/.rv-roster-write-v1"
                "$app/browser-trust/.rv-collab-rw-enrollment" "$app/browser-trust/.rv-edge-key"
                "$root/control/.rv-native-catalogue-plan" "$root/lfs-enrollment/binding"
                "$app/pr-trust/.rv-rust-pr-lane-v1" "$app/reader-trust/.rv-cutover-enrollment"
                "$app/browser-trust/.rv-browser-pr-merge-issue-v1")
}
native_pair() {
    local root=$1 d
    printf 'RATTLEVCS-RUST-PAIRED-VOLUMES-V1\nuid 65532\n'
    for d in legacy active journal control; do
        printf '%s ' "$d"
        stat -c '%d %i' -- "$root/$d"
    done
}
native_digest() {
    local value
    value=$(sha256sum -- "$1")
    printf '%s' "${value%% *}"
}
native_seal() {
    local root=$1 slug=$2 authority=$3 app=$1/application cfg=$1/application/operator-config
    local i path src
    [[ $EUID == 0 && $slug =~ ^[a-z0-9][a-z0-9-]{0,62}$ && $authority =~ ^[a-z0-9][a-z0-9.-]{1,252}$ ]]
    [[ -d $root && $(realpath -e -- "$root") == "$root" && $(stat -c '%u:%g:%a' "$root") == 0:0:700 ]]
    [[ -d $app && ! -L $app && $(stat -c '%u:%g:%a' "$app") == 0:0:700 ]]
    [[ -d $cfg && ! -L $cfg && $(stat -c '%u:%g:%a' "$cfg") == 0:0:755 ]]
    [[ ! -e $cfg/docker-application.v1 && ! -L $cfg/docker-application.v1 ]]
    native_layout "$root"
    for src in "${rv_sources[@]}"; do
        [[ ! -L $src && -d $src && $(stat -c '%u:%g:%a' "$src") == 65532:65532:700 ]]
    done
    for path in "${rv_records[@]}" "$app/shutdown/ready"; do
        [[ ! -L $path && -f $path && $(stat -c '%u:%g:%a:%h' "$path") == 65532:65532:600:1 ]]
    done
    cmp -s "$cfg/paired-volumes.v1" <(native_pair "$root")
    cmp -s "$root/journal/binding" "$root/control/.rv-native-registered-binding"
    grep -Eqx '[a-f0-9]{64}' "$app/shutdown/ready"
    # Preserve the approved identity witnesses. Only namespace-local mount IDs
    # are removed in the separately versioned Docker format.
    cmp -s "${rv_records[1]}" "${rv_records[4]}"
    for i in 9 1 4; do
        path=${rv_records[$i]}
        [[ ! -e $path.new && ! -L $path.new ]]
        if [[ $i == 9 ]]; then
            [[ $(head -1 "$path") == RATTLE-FORGE029-RO-ENROLLMENT-V1 && $(wc -l < "$path") == 10 ]]
            sed -e '1cRATTLEVCS-DOCKER-RO-V1' -e '4d' "$path" > "$path.new"
        else
            [[ $(head -1 "$path") == RATTLE-FORGE029-COLLAB-RW-ENROLLMENT-V1 && $(wc -l < "$path") == 13 ]]
            sed -e '1cRATTLEVCS-DOCKER-RW-V1' -e '5,6d' "$path" > "$path.new"
        fi
        chmod 600 "$path.new"
        chown 65532:65532 "$path.new"
        mv -T -- "$path.new" "$path"
    done
    {
        printf 'RATTLEVCS-DOCKER-APPLICATION-V1\nprofile anchor-full-native-340-merge-lfs\n'
        printf 'slug %s\nauthority %s\nproxy dokploy-traefik\n' "$slug" "$authority"
        printf 'binding %s\n' "$(native_digest "$root/journal/binding")"
        for i in "${!rv_sources[@]}"; do
            printf 'mount-%d %s\n' "$i" "$(stat -c '%d:%i' "${rv_sources[$i]}")"
        done
        for i in "${!rv_records[@]}"; do
            printf 'record-%d %s\n' "$i" "$(native_digest "${rv_records[$i]}")"
        done
    } > "$cfg/docker-application.v1"
    chmod 444 "$cfg/docker-application.v1"
    sync -f "$app"
}
