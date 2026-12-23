"""Offline v0.21 -> v0.22 tag profiles -> guarded v0.21 -> v0.22.

All data and endpoints are local fixtures. The incompatible-old pending PR
startup is exercised only on a detached synthetic copy, never on a live volume.
"""
import contextlib
import hashlib
import os
from pathlib import Path
import runpy
import secrets
import shutil
import sqlite3
import subprocess as sp
import sys
import tempfile
from urllib.parse import urlencode

from unittest.mock import patch

import forge_auth
import forge_compare
import forge_large_pr_publish as publisher
import forge_pr
import persist_probe
import receive_pack
import smart_http
from test_v09_upgrade import (
    FORGE_URL, Harness, PROJECT, _check_ports, _commit, _db_version, _git, _headers,
    _http, _snapshot, require,
)
from test_v011_upgrade import _auth_demo
from test_v012_upgrade import request
from test_v015_upgrade import BLOB_SIZE, LEGACY_README, LFS_OBJECTS, ORDINARY_BRANCH, _forms, _regular
from test_v017_upgrade import MULTI, MULTI_URL, NESTED, _seed_source
from test_v018_upgrade import _seed_owner
from test_v020_upgrade import HISTORY, HISTORY_PATH, HISTORY_URL, HISTORY_PAGE, HISTORY_BRANCH, PROFILE_FORM, _candidate
from test_v021_upgrade import (
    ORDINARY_COMMENT, REGULAR_PR_BRANCH, _actor, _comment, 
    _number, _ordinary_pr, _pr_page, _record, _token,
)
from test_v016_upgrade import _runtime

HERE = Path(__file__).resolve().parent
PREFLIGHT = runpy.run_path(str(HERE / "preflight-downgrade022.py"))
TAG = "release-1"
TAG_REF = "refs/tags/" + TAG
EMPTY = "marker-without-tags"
EMPTY_PAGE = "/r/" + EMPTY
EMPTY_PATH = "/git/" + EMPTY + ".git"
EMPTY_URL = FORGE_URL.rsplit("/", 1)[0] + "/" + EMPTY + ".git"
ACTIVATE = "/large/tags/enable"
CLASSIC_TEXT = b"The older release can still write this unmarked Large repository.\n"
BASE_TEXT = b"Ancestor model revision pinned by a lightweight tag.\n"
MAIN_TEXT = b"Existing extended Large main before tags.\n"
FEATURE_TEXT = b"Existing nested Large source for rollback-journal proof.\n"
CLASSIC_COMMENT = b"Unmarked Large PR comment from exact 0.21."
TAG_READY = b"RATTLE_LARGETAGS022_READY lightweight=yes immutable=yes opt_in=yes"


def _guest_parity(old, new):
    # The runtime inventory helper checks four original guests; delta is also
    # validated explicitly on both exact executable trees.
    require(_runtime(old, "0.21") == _runtime(new, "0.22"), "Prior native executables changed")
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


def _remote(work, url, owner, wanted):
    got = set(_git(work, "ls-remote", "--refs", url, account=owner).splitlines())
    expected = {value + b"\t" + name.encode("ascii") for name, value in wanted.items()}
    require(got == expected, f"Unexpected advertised heads or tags in {url.rsplit('/',1)[1]}: "
                             f"actual={sorted(got)!r}, expected={sorted(expected)!r}")


def _stock_failure(repo, owner, *command):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("GIT_", "CURL_")) and not k.upper().endswith("_PROXY")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="/bin/false")
    headers = _headers(owner)
    env["GIT_CONFIG_COUNT"] = str(len(headers))
    for index, (name, value) in enumerate(headers.items()):
        env[f"GIT_CONFIG_KEY_{index}"] = "http.extraHeader"
        env[f"GIT_CONFIG_VALUE_{index}"] = name + ": " + value
    failed = sp.run(["git", *command], cwd=repo, env=env, capture_output=True, timeout=70)
    require(failed.returncode != 0, "Incompatible app accepted a stock Git operation")


def _export_contents(where, wanted, tagged, expected_hash):
    rows = {oid + b" " + ref.encode("ascii") for ref, oid in wanted.items()}
    require(set(_git(where, "show-ref").splitlines()) == rows, "Stock mirror/bundle refs differ")
    require(_git(where, "cat-file", "-t", TAG_REF) == b"commit"
            and _git(where, "rev-parse", TAG_REF) == tagged
            and _git(where, "show", TAG_REF + ":docs/note.txt") == BASE_TEXT.strip(),
            "Repository export did not preserve the exact lightweight ancestor tag")
    with tempfile.TemporaryFile(mode="w+b") as output:
        from test_forge_large_graph import _git as raw_git
        raw_git(where, "cat-file", "blob", TAG_REF + ":model.step", out=output)
        require(output.seek(0, os.SEEK_END) == BLOB_SIZE, "Tagged model isn't an ordinary 20 MiB blob")
        output.seek(0)
        require(hashlib.file_digest(output, "sha256").digest() == expected_hash,
                "Tagged model showed different bytes in independent Git storage")
    _git(where, "fsck", "--strict")


def _verify_tag(active_cookie, revoked_cookie, owner, work, who, wanted, tagged, expected_hash, *, export):
    _remote(work, HISTORY_URL, owner, wanted)
    listing = _http(HISTORY_PAGE + "/large-tags", cookie=active_cookie)
    require(listing.status == 200 and TAG.encode() in listing.body and tagged in listing.body,
            "Lightweight tag listing lost the committed ancestor")
    if revoked_cookie is not None:
        denied = _http(HISTORY_PAGE + "/large-tags", cookie=revoked_cookie)
        require(denied.status == 404 and tagged not in denied.body and TAG.encode() not in denied.body,
                "Tag UI exposed marker or tip following access revocation")
    # Explicit checkout of an admitted tag exercises stock Git fetch by the
    # advertised OID, which is an older ancestor, not a current branch tip.
    clone = work / (who + "-tag-checkout")
    _git(work, "clone", "-q", "--branch", TAG, HISTORY_URL, str(clone), account=owner)
    require(_git(clone, "rev-parse", "HEAD") == tagged and (clone / "docs" / "note.txt").read_bytes() == BASE_TEXT,
            "Stock tagged checkout returned a current branch instead of the selected ancestor")
    with (clone / "model.step").open("rb") as model:
        require(hashlib.file_digest(model, "sha256").digest() == expected_hash, "Tagged stock checkout changed blob bytes")
    _git(clone, "fsck", "--strict")
    if not export:
        return None
    mirror = work / (who + "-mirror.git")
    _git(work, "clone", "--mirror", "-q", HISTORY_URL, str(mirror), account=owner)
    _export_contents(mirror, wanted, tagged, expected_hash)
    bundle = work / (who + "-tagged-export.bundle")
    _git(mirror, "bundle", "create", str(bundle), "--all")
    _git(mirror, "bundle", "verify", str(bundle))
    restored = work / (who + "-restored-offline.git")
    _git(work, "clone", "--mirror", "-q", str(bundle), str(restored))
    _export_contents(restored, wanted, tagged, expected_hash)
    return restored


def _preflight(root):
    PREFLIGHT["check"](root, uid=os.geteuid(), verify_mount=lambda path: require(path == root, "Unexpected mount"))


def _denied_without_write(root):
    saved = _snapshot(root)
    try:
        _preflight(root)
    except PREFLIGHT["UnresolvedMerge"]:
        pass
    else:
        raise AssertionError("Downgrade gate accepted a marked repository's unresolved PR")
    require(_snapshot(root) == saved, "Read-only preflight changed bytes or metadata")


def _rehearse_marked_intent(old, work, source, number, actor, previous_target, intended_source):
    """Prove old startup on the incompatible witnessed state, only on copies."""
    source_state = _snapshot(source)
    shadow = work / "marked-pending-shadow"
    shutil.copytree(source, shadow)
    store = forge_pr.PRStore(forge_auth.Store(shadow / "auth"))
    number = int(number)
    target = shadow / "repos" / (HISTORY + ".git") / "refs" / "heads" / "main"
    require(target.read_bytes() == previous_target + b"\n", "Copied fixture started with wrong target")
    try:
        store.merge(
            HISTORY, number, actor=actor,
            publish=lambda *args, **kwargs: publisher.merge_ff(shadow, HISTORY, *args, **kwargs),
            observe=lambda _branch: (_ for _ in ()).throw(forge_pr.MergeUncertain("synthetic observation stop")),
        )
    except (forge_pr.MergeUncertain, forge_compare.PublicationUncertain):
        pass
    else:
        raise AssertionError("Synthetic marker witness interruption didn't occur")
    require(store.pending() == [(HISTORY, number)] and target.read_bytes() == intended_source + b"\n",
            "The marked PR fixture lacks a valid pending FF publication witness")
    _denied_without_write(shadow)
    original_shadow = _snapshot(shadow)

    # Real exact-old constructor runs its normal .21 recovery before serving.
    # This never hosts a listener beyond this copied local model and explicitly
    # requires the unknown-marker refusal rather than a generic test failure.
    child = r"""
from pathlib import Path
import sys
import forge_large_mode
import forge_server
try:
    with forge_server.make_server(Path(sys.argv[1]), ("127.0.0.1", 0), "https://local-fixture.invalid",
                                  stream_enabled=True, delta_enabled=True, branch_enabled=True,
                                  thin_enabled=True, history_enabled=True, large_pr_enabled=True):
        raise SystemExit(4)
except forge_large_mode.LargeModeError:
    print("EXPECTED_EXACT_021_STARTUP_MARKER_REFUSAL")
"""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "RV_"))}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = sp.run([sys.executable, "-B", "-c", child, str(shadow)],
                    cwd=old, env=env, capture_output=True, timeout=35)
    require(result.returncode == 0 and result.stdout == b"EXPECTED_EXACT_021_STARTUP_MARKER_REFUSAL\n",
            "Exact 0.21 behavior on incompatible copied pending state was not confirmed")
    require(_snapshot(shadow) == original_shadow and store.pending() == [(HISTORY, number)],
            "Old recovery altered an incompatible pending intent or its Git target")

    detached = work / "marked-blocked-shadow"
    shutil.copytree(shadow, detached)
    other = forge_pr.PRStore(forge_auth.Store(detached / "auth"))
    observed = other.reconcile(HISTORY, number,
                               observe=lambda branch: publisher.ref_witness(detached, HISTORY, branch, sync=True))
    require(observed == "blocked" and not other.pending(), "Detached invalid witness was mistaken for a receipt")
    _denied_without_write(detached)
    intact = store.reconcile(HISTORY, number,
                             observe=lambda branch: publisher.ref_witness(shadow, HISTORY, branch, sync=True))
    require(intact == "merged" and not store.pending(), "Known current .22 physical witness did not reconcile")
    _preflight(shadow)
    require(_snapshot(source) == source_state and _record(source, HISTORY, number)[0] == "open",
            "Copied journal rehearsal touched the stopped original fixture")
    print("PASS pending/blocked preflight; actual .21 startup refuses the marked pending shadow without mutation", flush=True)


def _forbidden_response(response, private_data):
    status, body = response
    require((status >= 400 or b"ERR " in body or b"ng refs/heads/" in body)
            and b"PACK" not in body and b"ok refs/heads/" not in body
            and all(value not in body for value in private_data),
            "Incompatible mode disclosed or accepted a profile-gated Git operation")


def _deny_marked(path, page, tip, local, owner, cookie, candidate=None, *, branch="main"):
    for service in (smart_http.UPLOAD, smart_http.RECEIVE):
        advert = _http(path + "/info/refs?service=" + service, account=owner)
        _forbidden_response((advert.status, advert.body), (tip,))
    upload = smart_http.pkt(b"want " + tip + b"\n") + b"0000" + smart_http.pkt(b"done\n")
    _forbidden_response(request(path + "/git-upload-pack", owner, "POST", upload,
                                "application/x-git-upload-pack-request"), (tip,))
    if candidate is not None:
        target, pack = candidate
        ref = b"refs/heads/" + branch.encode()
        wire = receive_pack.pkt(tip + b" " + target + b" " + ref + b"\0report-status object-format=sha1\n")
        _forbidden_response(request(path + "/git-receive-pack", owner, "POST", wire + b"0000" + pack,
                                    "application/x-git-receive-pack-request"), (tip, target))
    else:
        _stock_failure(local, owner, "push", FORGE_URL.rsplit("/", 1)[0] + "/" + page.rsplit("/", 1)[-1] + ".git", branch)
    for route in (page, page + "/large-tags",
                  page + "/large/raw?" + urlencode({"branch":branch, "tip":tip.decode(), "path":"docs/note.txt"}),
                  page + "/large/archive.zip?" + urlencode({"branch":branch, "tip":tip.decode()})):
        result = _http(route, cookie=cookie)
        _forbidden_response((result.status, result.body), (tip,))


def exercise(old, new, nginx):
    _check_ports()
    require(old != new, "Release and candidate must be different local trees")
    _guest_parity(old, new)
    owner, reader = (("owner", secrets.token_urlsafe(27)), ("reader", secrets.token_urlsafe(27)))
    payload = b"Established independent rollback LFS specimen.\x00\n" * 2048
    lfs_key = hashlib.sha256(payload).hexdigest()
    pointer = f"version https://git-lfs.github.com/spec/v1\noid sha256:{lfs_key}\nsize {len(payload)}\n".encode()

    parent = os.environ.get("RV_TEST_TAG_WORKDIR")
    with tempfile.TemporaryDirectory(prefix="rv-v022-lifecycle-", dir=parent) as directory:
        work = Path(directory)
        h = Harness(work, nginx)
        lfs, standard, native, empty, classic = (work / n for n in ("lfs", "standard", "native", "empty", "classic"))
        for root in (lfs, standard, native, empty, classic):
            root.mkdir(mode=0o700)
        _, digest = _seed_source(native, 3141592602)
        ancestor = _commit(native, "docs/note.txt", BASE_TEXT)
        main = _commit(native, "docs/note.txt", MAIN_TEXT)
        _git(native, "switch", "-c", HISTORY_BRANCH)
        feature = _commit(native, "docs/note.txt", FEATURE_TEXT)
        for repo in (standard, empty, classic):
            _git(repo, "init", "--object-format=sha1", "-b", "main", "-q")
        empty_tip = _commit(empty, "test.txt", b"Marked later but intentionally no tags.\n")
        classic_main = _commit(classic, "initial.txt", b"Original unmarked Large Git content.\n")
        _git(classic, "switch", "-c", NESTED)
        classic_feature = _commit(classic, "proposal.txt", b"Old Large PR feature branch.\n")
        _commit(standard, "existing.txt", LEGACY_README)
        regular_tip = _commit(standard, "material.step", pointer)
        _git(standard, "branch", ORDINARY_BRANCH)
        _git(standard, "switch", "-c", REGULAR_PR_BRANCH)
        _commit(standard, "proposal.txt", b"Ordinary non-Large proposed change.\n")
        volumes = (h.data, h.old, lfs)
        vol_ids = tuple((path.stat().st_dev, path.stat().st_ino) for path in volumes)
        args = dict(domain=True, enabled=True, ro=False, lfs=lfs, stream_enabled=True,
                    delta_enabled=True, branch_enabled=True, thin_enabled=True,
                    history_enabled=True, large_pr_enabled=True)
        repos = h.old / "repos"
        tagged_repo, empty_repo, classic_repo = tuple(repos / (slug + ".git") for slug in (HISTORY, EMPTY, MULTI))
        untagged = {"refs/heads/main": main, "refs/heads/" + HISTORY_BRANCH: feature}
        should_have = {**untagged, TAG_REF: ancestor}
        no_tag = {"refs/heads/main": empty_tip}
        with patch.object(persist_probe.pilot, "exact_mount",
                          side_effect=lambda path, **_: Path(path) == h.data):
            with h.ready("original-legacy", old, h.old, domain=False, enabled=False):
                fingerprint = persist_probe.probe("seed", data=h.data, app=old)
            with h.ready("original-domain", old, h.old, domain=True, enabled=False):
                require(_http("/").status == 200, "Initial Dokploy origin unavailable")
            with h.ready("original-021", old, h.old, policy="fresh", lfs_policy="fresh", **args):
                _seed_owner(old, h.old, owner)
                auth = _auth_demo(owner, reader)
                oc, ox, rc, rx, pat = auth
                for slug in (HISTORY, EMPTY, MULTI):
                    _forms("/repos", oc, ox, slug=slug)
                    _forms("/stream/enable", oc, ox, slug=slug)
                    _forms("/access", oc, ox, slug=slug, username=reader[0], level="viewer")
                _git(native, "-c", "pack.window=0", "push", HISTORY_URL, "main", account=owner)
                _git(native, "-c", "pack.window=0", "push", HISTORY_URL, HISTORY_BRANCH, account=owner)
                _forms(PROFILE_FORM, oc, ox, slug=HISTORY, confirm="extended")
                _git(empty, "push", EMPTY_URL, "main", account=owner)
                _git(classic, "push", MULTI_URL, "main", account=owner)
                _git(classic, "push", MULTI_URL, NESTED, account=owner)
                _git(standard, "push", FORGE_URL, "main", account=owner)
                _git(standard, "push", FORGE_URL, ORDINARY_BRANCH, account=owner)
                _git(standard, "push", FORGE_URL, REGULAR_PR_BRANCH, account=owner)
                require(request(LFS_OBJECTS + lfs_key, owner, "PUT", payload, "application/octet-stream")[0]
                        in (200, 201, 204), "Could not seed original LFS bytes")
                reg = _number(PROJECT, oc, ox, REGULAR_PR_BRANCH, "Old ordinary PR")
                _comment(PROJECT, reg, rc, rx, ORDINARY_COMMENT)
                classic_pr = _number(MULTI, oc, ox, NESTED, "Old unmarked Large PR")
                _comment(MULTI, classic_pr, rc, rx, CLASSIC_COMMENT)
                old_marked_pr = _number(HISTORY, oc, ox, HISTORY_BRANCH, "Old PR whose repo will receive a tag profile")
                dead, dead_id = _token(forge_auth.Store(h.old / "auth"), reader, rc, rx)
                _remote(work, HISTORY_URL, dead, untagged)
                _ordinary_pr(reg, rc)
                _regular(work, "old", auth, regular_tip, pointer, payload, lfs_key)
            baseline = (_snapshot(h.data), _snapshot(lfs))
            expected_classic = (classic_repo / "config").read_bytes()
            before = tuple(_snapshot(p) for p in (tagged_repo, empty_repo))
            _preflight(h.old)

            with h.ready("stage-022-off", new, h.old, policy="existing", **args):
                _remote(work, HISTORY_URL, owner, untagged)
                _remote(work, EMPTY_URL, owner, no_tag)
                answer = _http(ACTIVATE, cookie=oc, form=dict(csrf=ox, slug=HISTORY, confirm="tags"))
                require(answer.status in (400, 403, 404, 409, 503), "Feature-off enabled new tag profile")
            require(tuple(_snapshot(p) for p in (tagged_repo, empty_repo)) == before,
                    "Flag-off migration changed already stored Git")
            with h.ready("active-022", new, h.old, policy="existing", large_tags_enabled=True, **args):
                answer = _http(ACTIVATE, cookie=rc, form=dict(csrf=rx, slug=HISTORY, confirm="tags"))
                require(answer.status in (403, 404) and _snapshot(tagged_repo) == before[0],
                        "Unused tag profile changed without owner choice")
                _forms(ACTIVATE, oc, ox, slug=HISTORY, confirm="tags")
                _forms(ACTIVATE, oc, ox, slug=EMPTY, confirm="tags")
                require(_git(tagged_repo, "config", "--get", "rattlevcs.immutabletags") == b"1"
                        and _git(tagged_repo, "config", "--get", "rattlevcs.historyprofile") == b"1"
                        and _git(empty_repo, "config", "--get", "rattlevcs.immutabletags") == b"1",
                        "The owner transition didn't create stock-readable tag config or lost history profile")
                _remote(work, EMPTY_URL, owner, no_tag)
                require(not any((empty_repo / "refs" / "tags").iterdir()), "Marker-only fixture already has tags")
                _git(native, "tag", TAG, ancestor.decode())
                _git(native, "push", HISTORY_URL, TAG_REF, account=owner)
                _stock_failure(native, owner, "push", HISTORY_URL, ":" + TAG_REF)
                _stock_failure(native, owner, "push", "--force", HISTORY_URL, feature.decode() + ":" + TAG_REF)
                offline = _verify_tag(rc, None, owner, work, "initial-022", should_have, ancestor, digest, export=True)
                require(_pr_page(HISTORY, old_marked_pr, oc).status == 200, "Tag profile lost a prior Large PR")
                _forms("/tokens/revoke", rc, rx, id=dead_id)
                _forms("/access", oc, ox, slug=HISTORY, username=reader[0], level="none")
                require(_http(HISTORY_PATH + "/info/refs?service=git-upload-pack", account=dead).status == 401
                        and _http(HISTORY_PAGE + "/large-tags", cookie=rc).status == 404, "Tag profile widened revoked access")
            require(_db_version(h.old) == 4 and (classic_repo / "config").read_bytes() == expected_classic,
                    "Tag profile changed schema or implicitly marked another Large repo")
            frozen = tuple(_snapshot(p) for p in (tagged_repo, empty_repo))
            candidate = _candidate(work, native, feature)
            _preflight(h.old)
            _rehearse_marked_intent(old, work, h.old, old_marked_pr, _actor(oc, ox), main, feature)
            _preflight(h.old)

            with h.ready("rollback-021", old, h.old, policy="existing", **args):
                _deny_marked(HISTORY_PATH, HISTORY_PAGE, feature, native, owner, oc, candidate,
                             branch=HISTORY_BRANCH)
                _deny_marked(EMPTY_PATH, EMPTY_PAGE, empty_tip, empty, owner, oc)
                require(tuple(_snapshot(p) for p in (tagged_repo, empty_repo)) == frozen,
                        "Old read or write changed a tagged or marker-only repo")
                _export_contents(offline, should_have, ancestor, digest)
                _ordinary_pr(reg, rc)
                _regular(work, "rollback", auth, regular_tip, pointer, payload, lfs_key)
                require(CLASSIC_COMMENT in _pr_page(MULTI, classic_pr, rc).body,
                        "Old unmarked Large PR no longer readable")
                _git(classic, "switch", "main")
                new_classic = _commit(classic, "history.txt", CLASSIC_TEXT)
                _git(classic, "push", MULTI_URL, "main", account=owner)
                classic_check = work / "old-unmarked-clone"
                _git(work, "clone", "-q", MULTI_URL, str(classic_check), account=owner)
                require(_git(classic_check, "rev-parse", "HEAD") == new_classic
                        and (classic_check / "history.txt").read_bytes() == CLASSIC_TEXT,
                        "Old stock writes did not work on untouched Large")
                _git(classic_check, "fsck", "--strict")
                require(_http(HISTORY_PATH + "/info/refs?service=git-upload-pack", account=dead).status == 401,
                        "Revoked tag-scoped PAT returned in old")
                persist_probe.probe("verify", fingerprint, data=h.data, app=old)
            print("PASS exact .21 clean rollback: marked repo and marker-only no-tag repo refuse, unmarked Large+ordinary preserved", flush=True)

            with h.ready("return-022-off", new, h.old, policy="existing", **args):
                _deny_marked(HISTORY_PATH, HISTORY_PAGE, feature, native, owner, oc, candidate,
                             branch=HISTORY_BRANCH)
                _deny_marked(EMPTY_PATH, EMPTY_PAGE, empty_tip, empty, owner, oc)
                require(tuple(_snapshot(p) for p in (tagged_repo, empty_repo)) == frozen,
                        "0.22 tag flag off altered source bytes")
            with h.ready("return-022-tag-without-history", new, h.old, policy="existing", large_tags_enabled=True,
                         **{**args, "history_enabled": False}):
                _deny_marked(HISTORY_PATH, HISTORY_PAGE, feature, native, owner, oc, candidate,
                             branch=HISTORY_BRANCH)
                _remote(work, EMPTY_URL, owner, no_tag)
                require(tuple(_snapshot(p) for p in (tagged_repo, empty_repo)) == frozen,
                        "An unrelated history switch changed marked repo data")
            with h.ready("return-022-on", new, h.old, policy="existing", large_tags_enabled=True, **args):
                _verify_tag(oc, rc, owner, work, "return-022", should_have, ancestor, digest, export=False)
                _remote(work, EMPTY_URL, owner, no_tag)
                _regular(work, "return", auth, regular_tip, pointer, payload, lfs_key)
                _ordinary_pr(reg, rc)
                require(_record(h.old, HISTORY, old_marked_pr) == ("open", None, feature.decode(), main.decode()),
                        "Marked original PR record changed on rollback")
                require(_http(HISTORY_PATH + "/info/refs?service=git-upload-pack", account=dead).status == 401,
                        "Revoked PAT returned after update")
                persist_probe.probe("verify", fingerprint, data=h.data, app=new)
            require(tuple(_snapshot(p) for p in (tagged_repo, empty_repo)) == frozen,
                    "Returning with tag profile changed preserved Git file contents or metadata")
        require((_snapshot(h.data), _snapshot(lfs)) == baseline,
                "Version switches altered legacy /data or LFS bytes/metadata")
        require(tuple((path.stat().st_dev, path.stat().st_ino) for path in volumes) == vol_ids
                and not any(h.new.iterdir()), "Version switches created or replaced a persistent volume")
        require(_db_version(h.old) == 4 and (classic_repo / "config").read_bytes() == expected_classic,
                "Schema or unrelated profile changed")
        db_path = h.old / "auth" / "auth.sqlite3"
        with contextlib.closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
            require(db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
                    and db.execute("PRAGMA foreign_key_check").fetchone() is None, "SQLite integrity failure")
        for index, version, enabled in ((2, "0.21", False), (3, "0.22", False), (4, "0.22", True),
                                        (5, "0.21", False), (6, "0.22", False), (7, "0.22", True), (8, "0.22", True)):
            log = h.logs[index].read_bytes()
            require(f"version={version} accounts=local schema=4".encode() in log and (TAG_READY in log) == enabled
                    and b"RATTLE_LARGEPR021_READY" in log and b"RATTLE_BRANCH017_READY" in log
                    and b"RATTLE_LFS_READY" in log, "Unexpected executable startup markers")
            require(all(secret not in log for secret in (
                owner[1].encode(), reader[1].encode(), pat[1].encode(), dead[1].encode(),
                oc.split("=", 1)[1].encode(), rc.split("=", 1)[1].encode(),
            )), "Credentials leaked into a local service log")
    print("PASS: exact 0.21 -> 0.22 tag profiles -> guarded 0.21 -> 0.22; exact immutable ancestor tag and independent "
          "bundle, marker-only refusal, real old pending-startup fail closed, unchanged schema/triple/auth, "
          "ordinary and unmarked Large Git/PR, original ZIP/LFS/TLS")


if __name__ == "__main__":
    exercise(Path(os.environ.get("RV_TEST_V021_APP", HERE / "fixtures" / "releases" / "0.21")).resolve(),
             Path(os.environ.get("RV_TEST_NEW_APP", HERE)).resolve(),
             Path(os.environ.get("RV_TEST_NGINX", "/usr/sbin/nginx")).resolve())
