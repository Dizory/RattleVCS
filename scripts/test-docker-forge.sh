#!/usr/bin/env bash
# Test a fresh, isolated Forge and a container replacement on the same volumes.
set -euo pipefail
image=${1:?supply local Docker image}
name="rv-check-$(openssl rand -hex 8)"
volumes=()
args=(--network none -e RV_PUBLIC_HOST=forge-ci.example.org)
cleanup(){
    if [[ -n ${cid:-} ]]; then
        docker stop -t 25 "$cid" >/dev/null || true
        docker rm "$cid" >/dev/null || true
    fi
    if ((${#volumes[@]})); then docker volume rm "${volumes[@]}" >/dev/null; fi
}
trap cleanup EXIT
for path in data forge lfs; do
    volume=$(docker volume create "$name-$path")
    volumes+=("$volume")
    args+=(-v "$volume:/$path")
done
init=(docker run --rm -i "${args[@]}" --entrypoint python3 "$image" /opt/rv/docker_init.py tester)
openssl rand -hex 24 | "${init[@]}"
if openssl rand -hex 24 | "${init[@]}" >/dev/null 2>&1; then
    echo "A second initialization was accepted" >&2
    exit 1
fi
for round in 1 2; do
    cid=$(docker run -d "${args[@]}" --health-interval=3s --health-start-period=30s "$image")
    for i in {1..60}; do
        health=$(docker inspect -f '{{.State.Status}} {{.State.Health.Status}}' "$cid")
        [[ $health == 'running starting' ]] || break
        sleep 1
    done
    if [[ $health != 'running healthy' ]]; then
        docker logs --tail 25 "$cid" >&2
        echo "Container failed health check" >&2
        exit 1
    fi
    docker exec "$cid" python3 -B -c '
from pilot import probe_origin
assert probe_origin("/login")[0] == 200
assert probe_origin("/",host="other.example.org")[0] == 404
assert probe_origin("/",proto="http")[0] == 403
assert probe_origin("/git/readiness.git/info/refs?service=git-upload-pack")[0] == 401
assert probe_origin("/git/readiness.git/info/lfs/objects/" + "0"*64)[0] == 401
'
    # The long-lived instance ID survives while the loopback leaf rotates.
    read -r identity leaf < <(docker exec "$cid" python3 -B -c '
from pathlib import Path
from hashlib import sha256
import private_boot
from pilot import check_edge
cert, = Path("/tmp").glob("rv-pilot-*/loopback/pilot-ca.pem")
check_edge(cert)
persisted = Path("/data")/private_boot.DIR/"pilot-ca.pem"
print(sha256(persisted.read_bytes()).hexdigest(), sha256(cert.read_bytes()).hexdigest())
')
    [[ $identity != "$leaf" ]]
    if [[ $round == 2 ]]; then
        [[ $identity == "$initial" && $leaf != "$previous" ]]
    fi
    initial=$identity
    previous=$leaf
    docker stop -t 25 "$cid" >/dev/null
    [[ $(docker inspect -f '{{.State.ExitCode}}' "$cid") == 0 ]]
    docker rm "$cid" >/dev/null
    cid=
    echo "Private Forge startup and verified shutdown $round OK"
done
