"""Offline v0.15 -> v0.16 flag-off -> delta on -> old rollback -> v0.16.

Real stock Git, Nginx, and shipped guests. Scratch directories stand in for
Docker mounts and the edge listens only on this machine's loopback interface.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import random
import secrets
import sqlite3
import subprocess as sp
import sys
import tempfile
from unittest.mock import patch

import forge_auth
import persist_probe
from test_v09_upgrade import (
    FORGE_URL, Harness, _check_ports, _commit, _db_version, _git, _headers,
    _http, _snapshot, require,
)
from test_v011_upgrade import _auth_demo
from test_v012_upgrade import request
from test_v015_upgrade import (
    BLOB_SIZE, FIRST_TEXT, LARGE, LARGE_ADVERT, LARGE_REPO, LARGE_URL, LEGACY_README,
    LFS_OBJECTS, ORDINARY_BRANCH, _browse, _forms, _large_clone, _large_web, _regular, _token,
)
from test_forge_large_graph import _git as _raw_git


HERE = Path(__file__).resolve().parent
DELTA_TEXT = b"Current 0.16 commit carries a same-push delta pair.\n"
ROLLBACK_TEXT = b"0.15 wrote a full-only fast-forward after the 0.16 delta.\n"
DELTA_DIR = "variants"
SPECS = (DELTA_DIR + "/fixture-first.bin", DELTA_DIR + "/fixture-next.bin")


def _runtime(app, version):
    require(f"RATTLE_FORGE_READY version={version} " in (app / "pilot.py").read_text(),
            f"Use the exact extracted/app tree for {version}")
    messages = {}
    manifest_names = ("rv-core.sha256", "rv-blobstream.sha256")
    for manifest in manifest_names:
        for line in (app / manifest).read_text().splitlines():
            checksum, name = line.split()
            # The QEMU layout puts actual ELF guests under guest/, while the
            # extracted release and native QA use the signed-off guest at root.
            guest = app / "guest" / name
            if not guest.is_file():
                guest = app / name
            with guest.open("rb") as file:
                found = hashlib.file_digest(file, "sha256").hexdigest()
            require(found == checksum, "A shipped Rattle guest differs from its manifest")
            messages[name] = found
    require(set(messages) == {"rv-core", "rv-pack", "rv-indexpack", "rv-blobstream"},
            "Guest manifest roster changed")
    if version == "0.16":
        expected, delta_name = (app / "rv-deltastream.sha256").read_text().split()
        require(delta_name == "rv-deltastream", "Additive delta guest manifest changed name")
        delta = app / "guest" / delta_name
        if not delta.is_file():
            delta = app / delta_name
        with delta.open("rb") as file:
            require(hashlib.file_digest(file, "sha256").hexdigest() == expected,
                    "Additive delta guest differs from its manifest")
    return messages


def _default_push_refused(repo, account):
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("GIT_", "CURL_")) and not key.upper().endswith("_PROXY")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="/bin/false")
    headers = _headers(account)
    env["GIT_CONFIG_COUNT"] = str(len(headers))
    for index, (key, value) in enumerate(headers.items()):
        env[f"GIT_CONFIG_KEY_{index}"] = "http.extraHeader"
        env[f"GIT_CONFIG_VALUE_{index}"] = key + ": " + value
    failed = sp.run(["git", "push", LARGE_URL, "main"], cwd=repo, env=env,
                    capture_output=True, timeout=70)
    require(failed.returncode != 0 and b"pack deltas" in failed.stderr.lower(),
            "Default stock Git push was not refused specifically for a delta with feature off")


def _delta_pair(work, native, base):
    (native / DELTA_DIR).mkdir()
    first = random.Random(3141592616).randbytes(384 * 1024)
    changed = bytearray(first)
    changed[52 * 1024:52 * 1024 + 128] = bytes(range(128))
    second = bytes(changed)
    require(first != second, "Synthetic files have no differences")
    payloads = (first, second)
    for path, data in zip(SPECS, payloads, strict=True):
        (native / path).write_bytes(data)
        _git(native, "add", path)
    new = _commit(native, "docs/note.txt", DELTA_TEXT)
    require(_git(native, "rev-parse", "HEAD^") == base, "Delta commit is not a fast-forward")
    pair_ids = {_git(native, "rev-parse", "HEAD:" + path) for path in SPECS}
    # Prove independently that stock Git's fixture can describe the new commit
    # without any old delta base. No --fix-thin or repo alternates are used.
    proof = work / "fresh-pack-check"
    _git(work, "init", "--bare", "--object-format=sha1", "-q", str(proof))
    with tempfile.TemporaryFile(mode="w+b") as pack:
        _raw_git(native, "pack-objects", "--stdout", "--revs",
                 data=new + b"\n^" + base + b"\n", out=pack)
        pack.seek(0)
        name = _raw_git(proof, "index-pack", "--stdin", source=pack).split()[-1].decode("ascii")
    rows = _git(proof, "verify-pack", "-v", str(proof / "objects" / "pack" / ("pack-" + name + ".idx")))
    require(any(len(row) >= 7 and row[0] in pair_ids and row[6] in pair_ids and row[0] != row[6]
                for row in (line.split() for line in rows.splitlines())),
            "Synthetic stock pack lacks a blob delta whose distinct base comes from this same incoming pair")
    return new, payloads


def _exact_large(work, label, account, tip, digest, text, pair=()):
    _large_clone(work, label, account, tip, digest, text)
    clone = work / label
    for path, data in zip(SPECS if pair else (), pair, strict=True):
        require((clone / path).read_bytes() == data, "Delta-applied ordinary blob is not byte-exact")
        require(_git(clone, "cat-file", "-t", "HEAD:" + path) == b"blob", "Delta object was not stored as a normal Git blob")


def exercise(old, new, nginx):
    _check_ports()
    require(old != new and _runtime(old, "0.15") == _runtime(new, "0.16"),
            "The previous guest set or exact prior image changed")
    owner, reader = (("owner", secrets.token_urlsafe(27)), ("reader", secrets.token_urlsafe(27)))
    payload = b"Unchanged local LFS bytes.\x00\n" * 2048
    lfs_key = hashlib.sha256(payload).hexdigest()
    pointer = f"version https://git-lfs.github.com/spec/v1\noid sha256:{lfs_key}\nsize {len(payload)}\n".encode()

    with tempfile.TemporaryDirectory(prefix="rv-v016-lifecycle-") as directory:
        work = Path(directory)
        h = Harness(work, nginx)
        lfs, standard, native = (work / "lfs", work / "standard", work / "large")
        for root in (lfs, standard, native):
            root.mkdir(mode=0o700)
        for repo in (standard, native):
            _git(repo, "init", "--object-format=sha1", "-b", "main", "-q")

        model = random.Random(31415926).randbytes(BLOB_SIZE)
        digest = hashlib.sha256(model).digest()
        (native / "model.step").write_bytes(model)
        del model
        (native / "docs").mkdir()
        _git(native, "add", "model.step")
        origin_tip = _commit(native, "docs/note.txt", FIRST_TEXT)
        delta_tip, pair = _delta_pair(work, native, origin_tip)
        _git(native, "reset", "--hard", origin_tip.decode("ascii"))
        _commit(standard, "existing.txt", LEGACY_README)
        regular_tip = _commit(standard, "material.step", pointer)
        _git(standard, "branch", ORDINARY_BRANCH)

        volumes = (h.data, h.old, lfs)
        vol_ids = tuple((path.stat().st_dev, path.stat().st_ino) for path in volumes)
        args = dict(domain=True, enabled=True, ro=False, lfs=lfs, stream_enabled=True)
        with patch.object(persist_probe.pilot, "exact_mount",
                          side_effect=lambda path, **_: Path(path) == h.data):
            with h.ready("original-legacy", old, h.old, domain=False, enabled=False):
                fingerprint = persist_probe.probe("seed", data=h.data, app=old)
            with h.ready("original-domain", old, h.old, domain=True, enabled=False):
                require(_http("/").status == 200, "Initial Dokploy origin unavailable")
            with h.ready("original-015", old, h.old, policy="fresh", lfs_policy="fresh", **args):
                bootstrap = sp.run(
                    [sys.executable, "-B", "-c",
                     "import json,sys; from pathlib import Path;"
                     "from forge_auth import Store; Store(Path(sys.argv[1])/'auth').bootstrap(*json.load(sys.stdin))",
                     str(h.old)], cwd=old, input=json.dumps(owner).encode(), capture_output=True, timeout=20)
                require(not bootstrap.returncode, "Original 0.15 owner bootstrap failed")
                auth = _auth_demo(owner, reader)
                oc, ox, rc, rx, pat = auth
                _forms("/repos", oc, ox, slug=LARGE)
                _forms("/stream/enable", oc, ox, slug=LARGE)
                _forms("/access", oc, ox, slug=LARGE, username=reader[0], level="viewer")
                dead, dead_id = _token(forge_auth.Store(h.old / "auth"), reader, rc, rx)
                _git(native, "-c", "pack.window=0", "push", LARGE_URL, "main", account=owner)
                _git(standard, "push", FORGE_URL, "main", account=owner)
                _git(standard, "push", FORGE_URL, ORDINARY_BRANCH, account=owner)
                require(request(LFS_OBJECTS + lfs_key, owner, "PUT", payload, "application/octet-stream")[0]
                        in (200, 201, 204), "Could not seed original LFS bytes")
                _large_web(origin_tip, (), rc, FIRST_TEXT)
                _exact_large(work, "original-large", dead, origin_tip, digest, FIRST_TEXT)
                _regular(work, "original", auth, regular_tip, pointer, payload, lfs_key)
            data_baseline, lfs_baseline = _snapshot(h.data), _snapshot(lfs)
            original_repos = _snapshot(h.old / "repos")
            repo = h.old / "repos" / (LARGE + ".git")
            mode_marker = (repo / "config").read_bytes()
            root_names = {item.name for item in repo.iterdir()}
            _git(native, "reset", "--hard", delta_tip.decode("ascii"))

            with h.ready("stage-016-off", new, h.old, policy="existing", **args):
                _regular(work, "stage-off", auth, regular_tip, pointer, payload, lfs_key)
                _large_web(origin_tip, (), rc, FIRST_TEXT)
                _default_push_refused(native, owner)
                require(_git(work, "ls-remote", LARGE_URL, "refs/heads/main", account=owner)
                        == origin_tip + b"\trefs/heads/main", "Feature-off delta advanced main")
            require(_snapshot(h.old / "repos") == original_repos,
                    "Refused delta altered existing or unpublished repository files")
            print("PASS 0.16 flag absent: same stock default delta push refused, source Git files unchanged", flush=True)

            with h.ready("active-016", new, h.old, policy="existing", delta_enabled=True, **args):
                _git(native, "push", LARGE_URL, "main", account=owner)
                _large_web(delta_tip, (origin_tip,), rc, DELTA_TEXT)
                _exact_large(work, "delta-large", owner, delta_tip, digest, DELTA_TEXT, pair)
                _regular(work, "delta-on", auth, regular_tip, pointer, payload, lfs_key)
                require(_http(_browse("tree", delta_tip), account=dead).status == 403,
                        "Git Basic PAT unexpectedly authorizes private HTML")
                _forms("/tokens/revoke", rc, rx, id=dead_id)
                require(_http(LARGE_ADVERT, account=dead).status == 401, "Unrevoked Large Git PAT")
                _forms("/access", oc, ox, slug=LARGE, username=reader[0], level="none")
                require(_http(_browse("file", delta_tip, path="docs/note.txt"), cookie=rc).status == 404,
                        "Revoked repo ACL still permits file preview")
            require(_db_version(h.old) == 4 and (repo / "config").read_bytes() == mode_marker
                    and {item.name for item in repo.iterdir()} == root_names,
                    "Delta support introduced a new schema, config marker or persistent repo entry")
            after_delta = _snapshot(h.old / "repos")
            print("PASS 0.16 enabled: same stock default delta push accepted, full clone exact", flush=True)

            with h.ready("rollback-015", old, h.old, policy="existing", **args):
                _regular(work, "rollback", auth, regular_tip, pointer, payload, lfs_key)
                require(_http(LARGE_ADVERT, account=dead).status == 401
                        and _http(LARGE_REPO, cookie=rc).status == 404,
                        "Revoked PAT or ACL returned after rollback")
                _large_web(delta_tip, (origin_tip,), oc, DELTA_TEXT)
                _exact_large(work, "rollback-large", owner, delta_tip, digest, DELTA_TEXT, pair)
                require(_snapshot(h.old / "repos") == after_delta, "Old read altered delta-published bare bytes")
                rollback_tip = _commit(native, "docs/note.txt", ROLLBACK_TEXT)
                _git(native, "-c", "pack.window=0", "push", LARGE_URL, "main", account=owner)
                require(_git(work, "ls-remote", LARGE_URL, "refs/heads/main", account=owner)
                        == rollback_tip + b"\trefs/heads/main", "0.15 did not accept a later full-only fast-forward")
                _exact_large(work, "rollback-write-large", owner, rollback_tip, digest, ROLLBACK_TEXT, pair)
                persist_probe.probe("verify", fingerprint, data=h.data, app=old)
            repos_after_rollback = _snapshot(h.old / "repos")

            with h.ready("return-016-off", new, h.old, policy="existing", **args):
                _regular(work, "return", auth, regular_tip, pointer, payload, lfs_key)
                _large_web(rollback_tip, (delta_tip, origin_tip), oc, ROLLBACK_TEXT)
                _exact_large(work, "return-large", owner, rollback_tip, digest, ROLLBACK_TEXT, pair)
                require(_http(_browse("tree", delta_tip), cookie=oc).status == 409, "Returned version accepted a stale pin")
                require(_http(_browse("history", rollback_tip), cookie=rc).status == 404
                        and _http(LARGE_ADVERT, account=dead).status == 401,
                        "Revoked browser or Git access unexpectedly returned")
                persist_probe.probe("verify", fingerprint, data=h.data, app=new)
            require(_snapshot(h.old / "repos") == repos_after_rollback, "Return on unchanged repos mutated Git storage")

        require(_snapshot(h.data) == data_baseline and _snapshot(lfs) == lfs_baseline,
                "Version switches altered legacy /data or LFS bytes/metadata")
        require(tuple((path.stat().st_dev, path.stat().st_ino) for path in volumes) == vol_ids
                and not any(h.new.iterdir()), "Version switches created or replaced a persistent volume")
        require(_db_version(h.old) == 4 and (repo / "config").read_bytes() == mode_marker
                and {item.name for item in repo.iterdir()} == root_names, "Schema or repository format changed")
        db_path = h.old / "auth" / "auth.sqlite3"
        with contextlib.closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
            require(db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
                    and db.execute("PRAGMA foreign_key_check").fetchone() is None, "SQLite integrity failure")
        for index, version, enabled in ((2, "0.15", False), (3, "0.16", False), (4, "0.16", True),
                                        (5, "0.15", False), (6, "0.16", False)):
            log = h.logs[index].read_bytes()
            require(f"version={version} accounts=local schema=4".encode() in log
                    and b"RATTLE_STREAM014_READY" in log and b"RATTLE_LFS_READY" in log
                    and (b"RATTLE_DELTA016_READY" in log) == enabled
                    and (not enabled or b"RATTLE_DELTA016_READY in_pack=yes thin=no selfcheck=pass" in log),
                    "Unexpected executable startup markers")
            require(all(secret not in log for secret in (
                owner[1].encode(), reader[1].encode(), pat[1].encode(), dead[1].encode(),
                oc.split("=", 1)[1].encode(), rc.split("=", 1)[1].encode(),
            )), "Credentials leaked into a local service log")
    print("PASS: active 0.15 -> 0.16 off/on -> exact 0.15 -> 0.16 off; standard loose Git bytes/ref/full-FF, "
          "same 3 volumes and schema4, guest parity, retained sessions, revoked ACL/PAT, legacy TLS, LFS and ZIP")


if __name__ == "__main__":
    exercise(Path(os.environ.get("RV_TEST_V015_APP", HERE / "fixtures" / "releases" / "0.15")).resolve(),
             Path(os.environ.get("RV_TEST_NEW_APP", HERE)).resolve(),
             Path(os.environ.get("RV_TEST_NGINX", "/usr/sbin/nginx")).resolve())
