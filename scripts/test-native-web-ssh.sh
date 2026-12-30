#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Stock OpenSSH against a disposable, verified owner in private namespaces.
set -Eeuo pipefail
umask 077
export LC_ALL=C
export PATH=/usr/bin:/bin
[[ $EUID == 0 && $# == 2 ]]
script=$(realpath -e "$0")
source_dir=$(dirname "$(dirname "$script")")
binaries=$(realpath -e "$1")
sshd_program=$(realpath -e "$2")
if [[ ${RV_SSH_FIXTURE_INSIDE:-} != 1 ]]; then
    export PARENT_MNT=$(readlink /proc/self/ns/mnt) PARENT_NET=$(readlink /proc/self/ns/net)
    export RV_SSH_FIXTURE_INSIDE=1
    exec unshare --mount --net --propagation private bash "$script" "$binaries" "$sshd_program"
fi
[[ $(readlink /proc/self/ns/mnt) != "$PARENT_MNT" && $(readlink /proc/self/ns/net) != "$PARENT_NET" ]]
trap 'status=$?; echo "Synthetic SSH fixture failed at line $LINENO" >&2; tail -n 18 /srv/owner.log /srv/sshd.log 2>/dev/null || true; exit "$status"' ERR
for path in "$script" "$binaries" "$sshd_program"; do
    case "$path" in /srv/*|/tmp/*|/etc/*|/run/*|/usr/local/bin/*) exit 2;; esac
done
ip link set lo up
mount -t tmpfs -o mode=755 tmpfs /srv
mount -t tmpfs -o mode=1777 tmpfs /tmp
mount -t tmpfs -o mode=755 tmpfs /run
cp /etc/ssl/openssl.cnf /srv/openssl.cnf
mount -t tmpfs -o mode=755 tmpfs /etc
mount -t tmpfs -o mode=755 tmpfs /usr/local/bin
mkdir -m 755 /etc/ssl /etc/rattlevcs /etc/rattlevcs-git-ssh /run/sshd /srv/rattlevcs /srv/bin /srv/lab /srv/empty
install -d -m711 -o65532 -g65532 /run/rattlevcs-git-ssh
install -m 644 /srv/openssl.cnf /etc/ssl/openssl.cnf
printf '127.0.0.1 localhost\n' >/etc/hosts
cat >/etc/passwd <<'EOF'
root:x:0:0:fixture root:/srv/empty:/bin/false
rv-ssh-lookup:x:65530:65530:fixture key lookup:/srv/empty:/bin/false
git:x:65531:65531:fixture Git:/srv/empty:/usr/local/bin/rv-ssh-git
owner:x:65532:65532:fixture owner:/srv/empty:/bin/false
sshd:x:65533:65533:fixture SSH privilege separation:/srv/empty:/bin/false
EOF
printf 'root:x:0:\nrv-ssh-lookup:x:65530:\ngit:x:65531:\nowner:x:65532:\nsshd:x:65533:\n' >/etc/group
printf 'root:!:20320:0:99999:7:::\nrv-ssh-lookup:!:20320:0:99999:7:::\ngit:x:20320:0:99999:7:::\nowner:!:20320:0:99999:7:::\nsshd:!:20320:0:99999:7:::\n' >/etc/shadow
chmod 600 /etc/shadow
python3 - "$source_dir/scripts/docker-native-layout.sh" <<'PY' >/srv/layout.sh
import sys
with open(sys.argv[1], encoding="utf-8") as source:
    sys.stdout.write(source.read())
PY
source /srv/layout.sh
root=/tmp/qa
app="$root/application"
slug=sandbox
authority=forge.example.org
bin=/srv/bin
base=/srv/rattlevcs
mkdir -m 755 "$root" "$app"
for d in birth active journal control lfs-copy lfs-enrollment edge-spool application/{reader-trust,writer-trust,browser-trust,pr-trust,shutdown}; do
    install -d -m700 -o65532 -g65532 "$root/$d"
done
for name in rv-instance-init rv-enroll rv-mcp-reader rv-owner-supervisor rv-owner-service rv-browser rv-edge rv-rust-collab; do
    install -m755 "$binaries/$name" "$bin/$name"
done
install -m755 "$sshd_program" "$bin/sshd"
install -m755 "$binaries/rv-ssh-git" /usr/local/bin/rv-ssh-git
install -m644 "$source_dir/rust/owner/ssh/sshd_config.registered" /etc/sshd-git-test
machine=(setpriv --reuid=65532 --regid=65532 --clear-groups --no-new-privs)
openssl rand -hex 32 > /srv/login-fixture
"${machine[@]}" "$bin/rv-instance-init" --with-readme "$root/birth/instance" ciinstance owner "$slug" </srv/login-fixture >/dev/null
mv -T "$root/birth/instance/forge" "$root/legacy"
mv -T "$root/birth/instance/lfs" "$root/lfs-original"
native_pair "$root" >/etc/rattlevcs/paired-volumes.v1
chmod 444 /etc/rattlevcs/paired-volumes.v1
native_layout "$root"
attach() {
    local i=$1 dst
    dst="$base/${rv_names[$i]}"
    mkdir "$dst"
    mount --bind "${rv_sources[$i]}" "$dst"
    if [[ ${rv_modes[$i]} == ro ]]; then mount -o remount,bind,ro "$dst"; fi
}
for i in 0 1 2 3; do attach "$i"; done
args=("$base/legacy" "$base/active" "$base/journal" "$base/control")
enroll() { "${machine[@]}" "$bin/rv-enroll" "$@"; }
enroll copy-fresh "${args[@]}" "$slug" >/dev/null
for i in {4..13}; do attach "$i"; done
save_record() {
    cat >/srv/receipt
    [[ -s /srv/receipt && ! -e $1 ]]
    install -m600 -o65532 -g65532 /srv/receipt "$1"
}
enroll pair "${args[@]}" "$slug" >/dev/null
lfs=("$base/lfs-original" "$base/lfs-copy" "$base/lfs-enrollment")
enroll copy-fresh-lfs "${args[@]}" "${lfs[@]:0:2}" "$slug" >/dev/null
ro="$base/active-ro"; rw="$base/active-auth-rw"
enroll emit-ro "$ro" "$base/reader-trust" "$slug" | save_record "${rv_records[9]}"
for role in writer browser; do
    enroll emit-rw "$ro" "$rw" "$base/$role-trust" "$slug" | save_record "$app/$role-trust/.rv-collab-rw-enrollment"
done
for role in reader writer browser; do
    openssl rand -hex 32 | save_record "$app/$role-trust/.rv-edge-key"
done
seal_input() {
    mount -o remount,bind,ro /tmp
    enroll "$@" > /srv/emitted
    mount -o remount,bind,rw /tmp
    cat /srv/emitted
}
seal_input emit-roster-writer "${args[@]}" "$ro" "$rw" "$base/writer-trust" "$slug" 340 340 | save_record "${rv_records[3]}"
seal_input emit-pr "${args[@]}" "$base/pr-trust" "$slug" open-and-ff-merge | save_record "${rv_records[8]}"
seal_input emit-browser-pr-merge-issue "${args[@]}" "$ro" "$rw" "$base/browser-trust" "$base/pr-trust" \
    "$slug" allow-mcp-pr-merge-issuance | save_record "${rv_records[10]}"
enroll lfs "${args[@]}" "${lfs[@]}" "$slug" >/dev/null
mount -o remount,bind,ro /tmp
cd /srv/lab
export HOME=/srv/lab TMPDIR=/srv/lab GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 NO_PROXY='*' no_proxy='*'
start_owner() {
    : >/srv/owner.log
    "${machine[@]}" "$bin/rv-owner-supervisor" --verified-stop --service "$bin/rv-owner-service" --service-sha "$(native_digest "$bin/rv-owner-service")" \
        --port 19081 --edge "$bin/rv-edge" --edge-sha "$(native_digest "$bin/rv-edge")" --edge-bind 127.0.0.1:18081 --edge-peer 127.0.0.1 --edge-spool "$base/edge-spool" -- \
        --source-forge "$base/legacy" --forge-copy "$base/active" --enrollment "$base/journal" --registry "$base/control" --slug "$slug" \
        --reader-trust "$base/reader-trust" --reader-program "$bin/rv-mcp-reader" --reader-sha "$(native_digest "$bin/rv-mcp-reader")" \
        --worker-authority worker.rattlevcs.invalid:8443 --mcp-authority "$authority" --live-repositories 1 \
        --writer-trust "$base/writer-trust" --writer-program "$bin/rv-rust-collab" --writer-sha "$(native_digest "$bin/rv-rust-collab")" --writer-mask 340 --api-mask 340 \
        --browser-trust "$base/browser-trust" --browser-program "$bin/rv-browser" --browser-sha "$(native_digest "$bin/rv-browser")" --browser-authority "$authority" \
        --pr-trust "$base/pr-trust" --pr-open 1 --pr-merge 1 --browser-merge-commit 1 --lfs-original "$base/lfs-original" --lfs-copy "$base/lfs-copy" \
        --lfs-enrollment "$base/lfs-enrollment" --lfs-public-host "$authority" --lfs-public-port 443 --lfs-uploads 1 --requests 192 "$@" >/srv/owner.log 2>&1 &
    owner=$!
    for _ in {1..100}; do
        if ! kill -0 "$owner" || grep -qs '^EPOCH READY ' /srv/owner.log; then break; fi
        sleep .1
    done
    grep '^EPOCH READY ' /srv/owner.log
}
stop_owner() {
    kill -TERM "$owner"
    wait "$owner"
    owner=
    grep '^EPOCH VERIFIED STOP ' /srv/owner.log
    [[ ! -e /run/rattlevcs-git-ssh/broker.sock ]]
}
cleanup() {
    # unshare --fork may keep TERM blocked while waiting for the listener.
    # Address only this fixture's direct listener child, then let its wrapper
    # exit. --kill-child covers an interrupted start before sshd is ready.
    if [[ -n ${daemon:-} ]] && kill -0 "$daemon" 2>/dev/null; then
        local listener=
        read -r listener <"/proc/$daemon/task/$daemon/children" 2>/dev/null || true
        if [[ $listener =~ ^[0-9]+$ ]]; then
            kill -TERM "$listener" 2>/dev/null || true
        fi
        for _ in {1..30}; do
            kill -0 "$daemon" 2>/dev/null || break
            sleep .05
        done
        kill -KILL "$daemon" 2>/dev/null || true
        wait "$daemon" 2>/dev/null || true
    fi
    if [[ -n ${owner:-} ]]; then kill -TERM "$owner" 2>/dev/null || true; wait "$owner" 2>/dev/null || true; fi
}
trap cleanup EXIT
start_owner --ssh-port 2222
ssh-keygen -q -t ed25519 -N '' -f /etc/rattlevcs-git-ssh/host_ed25519
unshare --mount --pid --fork --kill-child --propagation private bash -c '
    set -Eeuo pipefail
    mount --bind /run/rattlevcs-git-ssh /run/rattlevcs-git-ssh
    mount -o remount,bind,ro /run/rattlevcs-git-ssh
    mount -t tmpfs -o mode=000 tmpfs /srv/rattlevcs
    mount -t tmpfs -o mode=000 tmpfs /tmp
    exec setpriv --bounding-set=-all,+setuid,+setgid,+sys_chroot,+kill --no-new-privs /srv/bin/sshd -De -f /etc/sshd-git-test
' >/srv/sshd.log 2>&1 &
daemon=$!
for _ in {1..100}; do
    if grep -qs 'Server listening on' /srv/sshd.log; then break; fi
    kill -0 "$daemon"
    sleep .05
done
grep 'Server listening on' /srv/sshd.log
python3 -IB "$source_dir/scripts/verify-native-web-ssh.py" first /srv/ssh-qa </srv/login-fixture
stop_owner
start_owner --ssh-port 2222
python3 -IB "$source_dir/scripts/verify-native-web-ssh.py" restart /srv/ssh-qa </srv/login-fixture
stop_owner
start_owner
[[ ! -e /run/rattlevcs-git-ssh/broker.sock ]]
python3 -IB "$source_dir/scripts/verify-native-web-ssh.py" disabled /srv/ssh-qa </srv/login-fixture
stop_owner
unshare --mount --propagation private bash -euc '
    for name in active-ro reader-trust active-auth-rw writer-trust pr-trust edge-spool browser-trust; do
        umount "/srv/rattlevcs/$name"
    done
    umount /tmp
    mount -t tmpfs -o mode=1777 tmpfs /tmp
    exec setpriv --reuid=65532 --regid=65532 --clear-groups --no-new-privs "$@"
' bash "$bin/rv-enroll" inspect-stop-state-full "${args[@]}" "${lfs[@]}" "$slug" >/srv/stopped-digest
[[ $(wc -c </srv/stopped-digest) == 65 ]]
printf '%s\n' 'Offline ordinary Git and LFS handback verified.'
