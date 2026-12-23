"""Offline stock Git/Nginx exact 0.23 -> 0.24 fetch -> 0.23 -> 0.24."""

import contextlib
import hashlib
import os
from pathlib import Path
import runpy
import secrets
import sqlite3
import struct
import subprocess as sp
import tempfile
from urllib.parse import urlencode
from unittest.mock import patch

import forge_auth
import persist_probe
from test_v09_upgrade import Harness, FORGE_URL, PROJECT, _check_ports, _commit, _db_version, _git, _headers, _http, _snapshot, require
from test_v011_upgrade import _auth_demo
from test_v012_upgrade import request
from test_v015_upgrade import LEGACY_README, LFS_OBJECTS, ORDINARY_BRANCH, _forms, _regular
from test_v016_upgrade import _runtime
from test_v018_upgrade import _seed_owner
from test_v019_upgrade import _download_headers, _transfer
from test_v020_upgrade import HISTORY, HISTORY_PATH, HISTORY_URL, HISTORY_PAGE, PROFILE_FORM
from test_v021_upgrade import REGULAR_PR_BRANCH, ORDINARY_COMMENT, _comment, _number, _ordinary_pr, _token
from test_v022_upgrade import _remote, ACTIVATE, TAG, TAG_REF, TAG_READY
from test_v023_upgrade import EXPECTED_COUNT, MODEL, _seed_import

HERE = Path(__file__).resolve().parent
PREFLIGHT = runpy.run_path(str(HERE / "preflight-downgrade024.py"))
MAIN = "refs/heads/main"
NESTED = "fixtures/fetch/verified"
BRANCH = "refs/heads/" + NESTED
MARKER = b"RATTLE_FETCH024_READY"
MIB = 1024 * 1024
AHEAD = b"The next ordinary Large Git commit was fetched incrementally.\n"
ROLLBACK = b"Stock Git append while the old version serves the same history.\n"


def _guest_parity(old, new):
    require(_runtime(old, "0.23") == _runtime(new, "0.24"), "Prior native executables changed")
    old_manifest = (old / "rv-deltastream.sha256").read_bytes()
    require(old_manifest == (new / "rv-deltastream.sha256").read_bytes(), "Delta guest manifest changed")
    expected, name = old_manifest.decode("ascii").split()
    for app in (old, new):
        guest = app / "guest" / name
        if not guest.is_file():
            guest = app / name
        with guest.open("rb") as file:
            require(hashlib.file_digest(file, "sha256").hexdigest() == expected,
                    "Old or new delta guest differs from the declared identity")


def _preflight(root):
    before = _snapshot(root)
    PREFLIGHT["check"](root, uid=os.geteuid(), verify_mount=lambda path: require(path == root, "Unexpected mount"))
    require(_snapshot(root) == before, "Downgrade gate touched existing working volumes")


def _fetch(work, client, account, label, old, new, *, incremental):
    # These are actual client wire bytes from stock Git, not repacks or an
    # estimate based on checked-out files. Packet tracing excludes credentials.
    packet, pack_path = (work / f"{label}.{ext}" for ext in ("pkt", "pack"))
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("GIT_", "CURL_")) and not key.upper().endswith("_PROXY")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="/bin/false",
               GIT_TRACE_PACKET=str(packet), GIT_TRACE_PACKFILE=str(pack_path))
    headers = _headers(account)
    env["GIT_CONFIG_COUNT"] = str(len(headers))
    for index, (name, value) in enumerate(headers.items()):
        env[f"GIT_CONFIG_KEY_{index}"] = "http.extraHeader"
        env[f"GIT_CONFIG_VALUE_{index}"] = name + ": " + value
    previous = _git(client, "rev-parse", "refs/remotes/origin/main")
    require(previous == old, "Client isn't pinned to the same previous remote ref")
    pack_dir = client / ".git" / "objects" / "pack"
    installed_before = set(pack_dir.glob("*.pack"))
    result = sp.run(["git", "-c", "protocol.version=0", "-c", "transfer.unpackLimit=1",
                     "-c", "maintenance.auto=false", "-c", "gc.auto=0", "fetch", "--no-tags", "origin",
                     "refs/heads/main:refs/remotes/origin/main"],
                    cwd=client, env=env, capture_output=True, timeout=100)
    require(result.returncode == 0, "Stock Git incremental fetch did not complete")
    require(_git(client, "rev-parse", "refs/remotes/origin/main") == new,
            "Stock fetch did not update to the exact authorized advertised tip")
    require(_git(client, "merge-base", "--is-ancestor", old.decode(), new.decode()) == b"",
            "Fetched project did not descend from the verified old pin")
    if not pack_path.is_file() or pack_path.stat().st_size == 0:
        installed = set(pack_dir.glob("*.pack")) - installed_before
        require(len(installed) == 1, "Could not identify exact stock received PACK without a trace")
        # No thin packs or auto-maintenance are negotiated, so there is no
        # on-disk rewriting/packing pass when Git installs this received PACK.
        pack_path, = installed
    require(packet.is_file(), "Stock Git did not trace protocol packets")
    with pack_path.open("rb") as stream:
        magic, version, records = struct.unpack("!4sII", stream.read(12))
        require((magic, version) == (b"PACK", 2), "Wire capture was not a standard Git PACK v2")
        stream.seek(0, os.SEEK_END)
        size = stream.tell()
    trace = packet.read_bytes()
    require(b"> have " + old in trace, "Stock client did not send its proven previous commit")
    if incremental:
        require(b"< ACK " + old in trace and records == 3 and size < MIB // 4,
                f"Expected verified single common commit and 3-record PACK; got {records} records/{size} bytes")
    else:
        require(b"< ACK " not in trace and b"< NAK" in trace and records >= EXPECTED_COUNT + 3 and size >= 8 * MIB,
                f"Expected NAK plus full old-style PACK; got {records} records/{size} bytes")
    _git(client, "fsck", "--strict")
    return size, records


def _check_pack_contents(client, tip, tag_tip, model_digest, text, patchfile, expected_count):
    require(_git(client, "rev-parse", TAG_REF) == tag_tip and _git(client, "cat-file", "-t", TAG_REF) == b"commit",
            "Previously shipped immutable ancestor tag changed")
    require(_git(client, "show", tip.decode() + ":" + patchfile) == text.strip(),
            "Downloaded increment lost stock Git file content")
    ids = {row.split()[0] for row in _git(client, "rev-list", "--objects", "--all").splitlines()}
    require(len(ids) == expected_count, "Stock Git destination has wrong reachable object inventory")
    # Inspect the latest Git blob without reading the full pack into memory.
    with tempfile.TemporaryFile(mode="w+b") as output:
        from test_forge_large_graph import _git as raw_git
        raw_git(client, "cat-file", "blob", tip.decode() + ":" + MODEL, out=output)
        require(output.seek(0, os.SEEK_END) == 8 * MIB, "Already-known blob size changed")
        output.seek(0)
        require(hashlib.file_digest(output, "sha256").digest() == model_digest, "Already-known Git model changed")


def exercise(old, new, nginx):
    _check_ports()
    require(old != new, "Release and candidate must be different local trees")
    _guest_parity(old, new)
    owner, reader = (("owner", secrets.token_urlsafe(27)), ("reader", secrets.token_urlsafe(27)))
    payload = b"Established independent rollback LFS object.\x00\n" * 2048
    lfs_key = hashlib.sha256(payload).hexdigest()
    pointer = f"version https://git-lfs.github.com/spec/v1\noid sha256:{lfs_key}\nsize {len(payload)}\n".encode()

    parent = os.environ.get("RV_TEST_FETCH_WORKDIR")
    with tempfile.TemporaryDirectory(prefix="rv-v024-lifecycle-", dir=parent) as directory:
        work = Path(directory)
        h = Harness(work, nginx)
        lfs, standard, native = (work / n for n in ("lfs", "standard", "native"))
        for path in (lfs, standard, native):
            path.mkdir(mode=0o700)
        a, _, model_digest = _seed_import(native)
        _git(standard, "init", "--object-format=sha1", "-b", "main", "-q")
        _commit(standard, "existing.txt", LEGACY_README)
        regular_tip = _commit(standard, "material.step", pointer)
        _git(standard, "branch", ORDINARY_BRANCH)
        _git(standard, "switch", "-c", REGULAR_PR_BRANCH)
        _commit(standard, "proposal.txt", b"Retained ordinary PR and its comment.\n")
        volumes = (h.data, h.old, lfs)
        vol_ids = tuple((path.stat().st_dev, path.stat().st_ino) for path in volumes)
        args = dict(domain=True, enabled=True, ro=False, lfs=lfs, stream_enabled=True,
                    delta_enabled=True, branch_enabled=True, thin_enabled=True,
                    history_enabled=True, large_pr_enabled=True, large_tags_enabled=True, import_enabled=True)
        repo = h.old / "repos" / (HISTORY + ".git")
        full_client, inc_client = (work / label for label in ("old-wire-client", "incremental-client"))
        with patch.object(persist_probe.pilot, "exact_mount",
                          side_effect=lambda path, **_: Path(path) == h.data):
            with h.ready("original-legacy", old, h.old, domain=False, enabled=False):
                fingerprint = persist_probe.probe("seed", data=h.data, app=old)
            with h.ready("original-domain", old, h.old, domain=True, enabled=False):
                require(_http("/").status == 200, "Initial Dokploy origin unavailable")
            with h.ready("original-023", old, h.old, policy="fresh", lfs_policy="fresh", **args):
                _seed_owner(old, h.old, owner)
                auth = _auth_demo(owner, reader)
                oc, ox, rc, rx, pat = auth
                _forms("/repos", oc, ox, slug=HISTORY)
                _forms("/stream/enable", oc, ox, slug=HISTORY)
                _forms("/access", oc, ox, slug=HISTORY, username=reader[0], level="viewer")
                _forms(PROFILE_FORM, oc, ox, slug=HISTORY, confirm="extended")
                _forms(ACTIVATE, oc, ox, slug=HISTORY, confirm="tags")
                for branch in ("main", ORDINARY_BRANCH, REGULAR_PR_BRANCH):
                    _git(standard, "push", FORGE_URL, branch, account=owner)
                require(request(LFS_OBJECTS + lfs_key, owner, "PUT", payload, "application/octet-stream")[0]
                        in (200, 201, 204), "Could not seed original LFS bytes")
                reg = _number(PROJECT, oc, ox, REGULAR_PR_BRANCH, "Old ordinary PR")
                _comment(PROJECT, reg, rc, rx, ORDINARY_COMMENT)
                dead, dead_id = _token(forge_auth.Store(h.old / "auth"), reader, rc, rx)
                _git(native, "-c", "pack.window=0", "push", HISTORY_URL, "main", account=owner)
                _git(native, "tag", TAG, a.decode())
                _git(native, "push", HISTORY_URL, TAG_REF, account=owner)
                _remote(work, HISTORY_URL, dead, {MAIN: a, TAG_REF: a})
                for worktree in (full_client, inc_client):
                    _git(work, "-c", "protocol.version=0", "clone", "-q", HISTORY_URL, str(worktree), account=owner)
                _regular(work, "old", auth, regular_tip, pointer, payload, lfs_key)
                _ordinary_pr(reg, rc)
                _forms("/tokens/revoke", rc, rx, id=dead_id)
                _forms("/access", oc, ox, slug=HISTORY, username=reader[0], level="none")
            baseline = (_snapshot(h.data), _snapshot(lfs))
            expected_profile = (repo / "config").read_bytes()
            _preflight(h.old)
            with h.ready("stage-024-off", new, h.old, policy="existing", **args):
                b = _commit(native, "fetch-note.txt", AHEAD)
                _git(native, "push", HISTORY_URL, "main", account=owner)
                before = (_snapshot(repo), _snapshot(h.old / "auth"))
                disabled = _fetch(work, full_client, owner, "flag-off-B", a, b, incremental=False)
                _check_pack_contents(full_client, b, a, model_digest, AHEAD, "fetch-note.txt", EXPECTED_COUNT + 3)
                require((_snapshot(repo), _snapshot(h.old / "auth")) == before,
                        "Disabled fetch mode changed working Git or SQLite state")
            with h.ready("active-024", new, h.old, policy="existing", fetch_enabled=True, **args):
                before = (_snapshot(repo), _snapshot(h.old / "auth"))
                enabled = _fetch(work, inc_client, owner, "flag-on-B", a, b, incremental=True)
                _check_pack_contents(inc_client, b, a, model_digest, AHEAD, "fetch-note.txt", EXPECTED_COUNT + 3)
                require((_snapshot(repo), _snapshot(h.old / "auth")) == before,
                        "Negotiated fetch changed working Git or SQLite state")
                _git(native, "branch", NESTED)
                _git(native, "push", HISTORY_URL, NESTED, account=owner)
                _remote(work, HISTORY_URL, owner, {MAIN: b, BRANCH: b, TAG_REF: a})
                require(_http(HISTORY_PATH + "/info/refs?service=git-upload-pack", account=dead).status == 401
                        and _http(HISTORY_PAGE, cookie=rc).status == 404,
                        "Fresh request using revoked credential retained Git/browse access")
                # The older tag is unchanged while Large file/ZIP downloads
                # continue to use separate HTTP endpoint authorizations.
                pinned = HISTORY_PAGE + "/large/raw?" + urlencode({"branch":"main", "tip":b.decode(), "path":MODEL})
                with _transfer(pinned, oc, "HEAD") as (status, headers, size, _):
                    require(_download_headers(status, headers, "application/octet-stream") == 8 * MIB
                            and size == 0, "Existing Large raw HEAD changed after enabling negotiated fetch")
                taglist = _http(HISTORY_PAGE + "/large-tags", cookie=oc)
                require(taglist.status == 200 and a in taglist.body and TAG.encode() in taglist.body,
                        "Previously shipped tag listing lost the original ancestor")
            _preflight(h.old)
            print(f"PASS exact same A->B stock fetch: .24 disabled {disabled[0]} bytes/{disabled[1]} records "
                  f"NAK/full; enabled {enabled[0]} bytes/{enabled[1]} records ACK(common)/incremental", flush=True)

            with h.ready("rollback-023", old, h.old, policy="existing", **args):
                _remote(work, HISTORY_URL, owner, {MAIN: b, BRANCH: b, TAG_REF: a})
                c = _commit(native, "old-append.txt", ROLLBACK)
                _git(native, "push", HISTORY_URL, "main", account=owner)
                before = (_snapshot(repo), _snapshot(h.old / "auth"))
                rollback = _fetch(work, full_client, owner, "old-C", b, c, incremental=False)
                _check_pack_contents(full_client, c, a, model_digest, ROLLBACK, "old-append.txt", EXPECTED_COUNT + 6)
                require((_snapshot(repo), _snapshot(h.old / "auth")) == before,
                        "Older full fetch wrote working Git or SQLite state")
                _regular(work, "rollback", auth, regular_tip, pointer, payload, lfs_key)
                _ordinary_pr(reg, rc)
                require(_http(HISTORY_PATH + "/info/refs?service=git-upload-pack", account=dead).status == 401
                        and _http(HISTORY_PAGE, cookie=rc).status == 404, "Old service restored revoked access")
                persist_probe.probe("verify", fingerprint, data=h.data, app=old)
            _preflight(h.old)
            with h.ready("return-024-on", new, h.old, policy="existing", fetch_enabled=True, **args):
                before = (_snapshot(repo), _snapshot(h.old / "auth"))
                restored = _fetch(work, inc_client, owner, "return-C", b, c, incremental=True)
                _check_pack_contents(inc_client, c, a, model_digest, ROLLBACK, "old-append.txt", EXPECTED_COUNT + 6)
                require((_snapshot(repo), _snapshot(h.old / "auth")) == before,
                        "Returning incremental fetch changed working Git or SQLite state")
                _remote(work, HISTORY_URL, owner, {MAIN: c, BRANCH: b, TAG_REF: a})
                _regular(work, "return", auth, regular_tip, pointer, payload, lfs_key)
                _ordinary_pr(reg, rc)
                require(_http(HISTORY_PATH + "/info/refs?service=git-upload-pack", account=dead).status == 401
                        and _http(HISTORY_PAGE, cookie=rc).status == 404, "Return restored revoked access")
                persist_probe.probe("verify", fingerprint, data=h.data, app=new)
        require((_snapshot(h.data), _snapshot(lfs)) == baseline,
                "Version switches altered legacy /data or LFS bytes/metadata")
        require(tuple((path.stat().st_dev, path.stat().st_ino) for path in volumes) == vol_ids
                and not any(h.new.iterdir()), "Version switches replaced a persistent volume")
        require(_db_version(h.old) == 4 and (repo / "config").read_bytes() == expected_profile,
                "Schema or profile marker changed")
        db_path = h.old / "auth" / "auth.sqlite3"
        with contextlib.closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
            require(db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
                    and db.execute("PRAGMA foreign_key_check").fetchone() is None, "SQLite integrity failure")
        for index, version, enabled_flag in ((2, "0.23", False), (3, "0.24", False), (4, "0.24", True),
                                             (5, "0.23", False), (6, "0.24", True)):
            log = h.logs[index].read_bytes()
            require(f"version={version} accounts=local schema=4".encode() in log
                    and (MARKER in log) == enabled_flag and TAG_READY in log
                    and b"RATTLE_IMPORT023_READY" in log and b"RATTLE_LARGEPR021_READY" in log
                    and b"RATTLE_LFS_READY" in log, "Unexpected executable startup markers")
            require(all(secret not in log for secret in (
                owner[1].encode(), reader[1].encode(), pat[1].encode(), dead[1].encode(),
                oc.split("=", 1)[1].encode(), rc.split("=", 1)[1].encode(),
            )), "Credentials leaked into a local service log")
    print(f"PASS exact 0.23→0.24→0.23→0.24: after stock rollback FF B->C exact old wire "
          f"{rollback[0]} bytes/{rollback[1]} records; new wire {restored[0]} bytes/{restored[1]} records. "
          "fsck strict, exact 8 MiB project file, nested branch and immutable ancestor tag, no new metadata; "
          "legacy TLS, ordinary PR/ZIP/LFS and auth revocations preserved.", flush=True)


if __name__ == "__main__":
    exercise(Path(os.environ.get("RV_TEST_V023_APP", HERE / "fixtures" / "releases" / "0.23")).resolve(),
             Path(os.environ.get("RV_TEST_NEW_APP", HERE)).resolve(),
             Path(os.environ.get("RV_TEST_NGINX", "/usr/sbin/nginx")).resolve())
