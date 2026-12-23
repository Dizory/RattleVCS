"""Private 0.22 Large Git lightweight tags, stock Git via actual Nginx HTTPS.

  python3 -B test_large_git022.py --work-root /path/to/disk
  python3 -B test_large_git022.py --work-root /path/to/disk --qemu /path/to/qemu-x86_64

Disposable loopback TLS, random synthetic CAD-like files and ephemeral accounts.
No live service or production credential use.
"""

import argparse
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess as sp
import sys
import tempfile
from unittest.mock import patch

from forge_auth import Store
from test_forge_roundtrip import require
from test_large_git014 import (HERE, MIB, Meter, Redactor, StockGit, _basic, _filesystem_type,
                               _qemu_checkout, _sha, certpair, make_blob, serve)
from test_large_git015 import _get, _login, _node, _post
from test_large_git016 import _pkt, _repo, _text
from test_large_git017 import MAIN, _git_file, _ref
from test_large_git019 import _inventory


ACTIVE = "large-tags-fixture"
CAP = "large-tags-capacity"
HIDDEN = "private-tag-sibling"
UNTAGGED = "large-without-tags"
EMPTY = "tagged-unborn-control"
ORDINARY = "ordinary-tag-control"
MODEL = "CAD/synthetic.step"
SIZE = 24 * MIB
ZERO = "0" * 40


def _tag(name):
    return "refs/tags/" + name


def _branch(name):
    return "refs/heads/" + name


def _parse(out):
    rows = {}
    for line in out.decode("ascii").splitlines():
        oid, name = line.split("\t", 1)
        require(re.fullmatch(r"[a-f0-9]{40}", oid) is not None and
                name.startswith(("refs/heads/", "refs/tags/")) and name not in rows
                and not name.endswith("^{}"), "Unexpected or peeled lightweight remote ref")
        rows[name] = oid
    return rows


def _remote(client, work, edge, account, slug=ACTIVE):
    out = client.cmd(work, "ls-remote", "--refs", edge.url(slug), account=account).stdout
    return _parse(out)


def _assert_advertisement(client, work, edge, account, expected, target):
    tags = {name: commit for name, commit in expected.items() if name.startswith("refs/tags/")}
    # --tags WITHOUT --refs preserves possible annotated peeled ^{} rows.
    advertised = client.cmd(work, "ls-remote", "--tags", edge.url(ACTIVE), account=account).stdout
    require(_parse(advertised) == tags, "Lightweight tags were not advertised as exact direct refs")
    symref = client.cmd(work, "ls-remote", "--symref", edge.url(ACTIVE), "HEAD",
                        account=account).stdout.decode("ascii").splitlines()
    require(symref == ["ref: " + MAIN + "\tHEAD", target + "\tHEAD"],
            "Tagged advertisement changed default HEAD semantics")


def _marker(repo):
    raw = (repo / "config").read_bytes()
    present = b"\timmutabletags = 1\n" in raw
    return present, {n: _sha(repo / n) for n in ("config", "HEAD", ".rv-forge-registration")}


def _push(client, source, writer, *refspecs, expected=True, force=False):
    flags = ["--force"] if force else []
    # Git itself generates an ordinary HTTPS receive command and optional
    # PACK. The credential never enters .git/config or the remote URL.
    call = client.cmd(source, "push", *flags, "origin", *refspecs, account=writer, allowed=None)
    require((call.returncode == 0) is expected, "Real synthetic Git push did not match tag/ref policy")
    return call


def _sets_remote(client, source, edge, slug):
    client.cmd(source, "remote", "add", "origin", edge.url(slug))


def _enable(edge, session, slug, confirm="tags"):
    return edge.call("/large/tags/enable", cookie=session[0], form={
        "csrf": session[1], "slug": slug, "confirm": confirm,
    })


def _assert_tags_ui(page, expected, *, writer=False):
    listed = _node(page, "large-tags-list")
    rows = {}
    for row in listed.walk("li"):
        codes = list(row.walk("code"))
        if not codes:
            continue
        require(len(codes) == 2 and codes[0].text() not in rows, "Malformed or duplicate visible tag")
        rows[codes[0].text()] = codes[1].attrs.get("title")
    require(rows == expected, "Private tag page did not show exact lightweight names and commit ids")
    require(("git push origin refs/tags/" in page.text()) is writer, "Permissions do not match tag CLI guidance")


def _no_remote(client, work, edge, account, slug):
    got = client.cmd(work, "ls-remote", edge.url(slug), account=account, allowed=None)
    require(got.returncode != 0 and not got.stdout, "Unauthorized repository still advertised refs")


def _delete_on_wire(edge, actor, old, name):
    """Ordinary canonical no-PACK ref deletion (only if client declines early)."""
    ref = _tag(name)
    body = _pkt(f"{old} {ZERO} {ref}".encode("ascii") + b"\0report-status object-format=sha1\n") + b"0000"
    conn = http.client.HTTPSConnection("127.0.0.1", edge.port, context=edge.tls, timeout=30)
    try:
        conn.request("POST", f"/git/{ACTIVE}.git/git-receive-pack", body=body, headers={
            "Content-Type": "application/x-git-receive-pack-request",
            "Authorization": _basic(actor),
        })
        with conn.getresponse() as result:
            data = result.read(8192)
            require(result.status in (400, 403, 409) or (result.status == 200 and (
                     ("ng " + ref + " ").encode("ascii") in data or b"ERR " in data)),
                    "Real server did not refuse ordinary tag deletion")
            require(("ok " + ref + "\n").encode("ascii") not in data, "Refusal falsely reported a deleted tag")
    finally:
        conn.close()


def _signed_fixture(client, source, work, commit):
    signer = shutil.which("ssh-keygen", path=client.env.get("PATH"))
    require(signer is not None, "ssh-keygen required for the disposable signed tag fixture")
    key = work / "one-time-signing-key"
    generated = sp.run([signer, "-q", "-t", "ed25519", "-N", "", "-f", str(key)], env=client.env,
                       capture_output=True, timeout=20, check=False)
    require(generated.returncode == 0, "Ephemeral authenticated tag signing fixture could not be made")
    client.cmd(source, "-c", "gpg.format=ssh", "-c", "user.signingkey=" + str(key),
               "-c", "user.name=Fixture signer", "-c", "user.email=fixture@example.invalid",
               "tag", "-s", "-m", "A real, harmless locally signed annotation", "v-signed", commit)
    data = client.cmd(source, "cat-file", "tag", _tag("v-signed")).stdout
    require(b"-----BEGIN SSH SIGNATURE-----" in data, "Valid stock Git did not create its real signed tag")
    # Verification uses only the fixture's public key and local signer file.
    signers = work / "local-allowed-signers"
    signers.write_text("fixture@example.invalid " + key.with_suffix(".pub").read_text())
    client.cmd(source, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile=" + str(signers),
               "verify-tag", _tag("v-signed"), allowed=(0,))


def _setup(edge, store, redaction, owner, writer, viewer, outsider):
    admin = _login(edge, redaction, owner)
    for name in (ACTIVE, CAP, HIDDEN, UNTAGGED, EMPTY, ORDINARY):
        _post(edge, "/repos", *admin, slug=name)
        if name != ORDINARY:
            _post(edge, "/stream/enable", *admin, slug=name)
    for person, role in ((writer, "writer"), (viewer, "reader"), (outsider, "reader")):
        _post(edge, "/users", *admin, username=person[0], password=person[1], role=role)
    for person, slug, level in ((writer, ACTIVE, "contributor"), (viewer, ACTIVE, "viewer"),
                                (viewer, CAP, "viewer"), (outsider, HIDDEN, "viewer")):
        _post(edge, "/access", *admin, username=person[0], slug=slug, level=level)
    sessions = {"admin": admin, "writer": _login(edge, redaction, writer), "viewer": _login(edge, redaction, viewer),
                "outsider": _login(edge, redaction, outsider)}
    _, read = store.issue_pat(viewer[0], ACTIVE, "read", 1, "Fixture read-only Git")
    write_id, write = store.issue_pat(writer[0], ACTIVE, "write", 1, "Fixture tag Git write")
    read_pat = viewer[0], read
    write_pat = writer[0], write
    redaction.account(read_pat)
    redaction.account(write_pat)
    return sessions, read_pat, write_pat, write_id


@contextmanager
def _encoding_ingress(work, *args, **kwargs):
    # The fixture’s OUTER loopback TLS listener alone records the one ordinary
    # negotiation header, never Authorization, cookies, or body bytes. The
    # shipped origin template and the actual application remain untouched.
    trace = work / "content-encoding.log"
    standard = work / "http.log"
    original = Path.write_text

    def write(path, data, *other, **options):
        if path == work / "nginx.conf":
            needle = f"access_log {standard} rv_fixture;"
            require(data.count(needle) == 1, "Fixture metadata logger lost its location")
            data = data.replace("    access_log off;", "    access_log off;\n"
                                "    log_format rv_encoding '$request_method $uri $status $http_content_encoding';", 1)
            data = data.replace(needle, needle + f"\n        access_log {trace} rv_encoding;")
        return original(path, data, *other, **options)

    with patch.object(Path, "write_text", write):
        with serve(work, *args, **kwargs) as edge:
            yield edge, trace


def _capacity(client, work, edge, owner, admin, viewer, pages, root, encoding_log):
    src = _repo(client, work / "cap-source")
    _sets_remote(client, src, edge, CAP)
    before = _marker(root / "repos" / (CAP + ".git"))
    require(_enable(edge, admin, CAP).status == 303 and _marker(root / "repos" / (CAP + ".git"))[0] and not before[0],
            "Unborn marked Large repository could not opt in to tags independently")
    blank = _get(edge, f"/r/{CAP}/large-tags", viewer[0], pages, "unborn_capacity_tags")
    require("Тегов пока нет" in blank.text() and not _remote(client, work, edge, owner, CAP),
            "Unborn tag page advertises tags or creates a false ref")

    commits = []
    for i in range(4):
        _text(src, "readme.txt", f"Distinct owned small history stage {i}.\n")
        commits.append(client.commit(src, f"Small fixture stage {i}").decode("ascii"))
    client.cmd(src, "tag", "v-unborn", commits[0])
    _push(client, src, owner, _tag("v-unborn"), expected=False)
    require(not _remote(client, work, edge, owner, CAP), "Tag to a not-yet-reachable commit bypassed unborn policy")
    _push(client, src, owner, "HEAD:" + MAIN)
    expected = {MAIN: commits[-1]}
    for i in range(1, 16):
        name = f"bounds/branch-{i:02d}"
        target = commits[i % len(commits)]
        _push(client, src, owner, target + ":" + _branch(name))
        expected[_branch(name)] = target
    for i in range(1, 17):
        name = f"v-cap-{i:02d}"
        target = commits[(i + 1) % len(commits)]
        client.cmd(src, "tag", name, target)
        _push(client, src, owner, _tag(name))
        expected[_tag(name)] = target
    require(sum(name.startswith("refs/heads/") for name in expected) ==
            sum(name.startswith("refs/tags/") for name in expected) == 16,
            "Capacity fixture did not create 16 branches and 16 tags")
    require(_remote(client, work, edge, owner, CAP) == expected, "Branch and tag capacities are not independent")

    _push(client, src, owner, commits[-1] + ":refs/heads/bounds/branch-16", expected=False)
    client.cmd(src, "tag", "v-cap-17", commits[-1])
    _push(client, src, owner, _tag("v-cap-17"), expected=False)
    require(_remote(client, work, edge, owner, CAP) == expected, "A 17th branch/tag changed allowed refs")
    _assert_tags_ui(_get(edge, f"/r/{CAP}/large-tags", viewer[0], pages, "capacity_viewer"),
                    {name.removeprefix("refs/tags/"): value for name, value in expected.items()
                     if name.startswith("refs/tags/")})
    before = len(edge.access_rows())
    before_encoding = len(encoding_log.read_bytes().splitlines()) if encoding_log.exists() else 0
    fetched = client.cmd(work, "clone", "--bare", edge.url(CAP), "capacity.git", account=owner, allowed=None)
    encodings = [row.decode("ascii").split()[2:] for row in encoding_log.read_bytes().splitlines()[before_encoding:]
                 if row.startswith(f"POST /git/{CAP}.git/git-upload-pack ".encode("ascii"))]
    require(encodings, "No actual stock upload-pack negotiation metadata was observed")
    if fetched.returncode:
        # Fixed classifications only; never emit Git stderr or headers
        # verbatim. Credentials are checked by StockGit separately.
        hints = [token for token in ("400", "401", "403", "404", "413", "429", "500", "502", "503",
                                     "invalid upload-pack request", "cannot be exported", "not advertised",
                                     "invalid staged PACK", "branch changed", "RPC failed")
                 if token.encode("ascii") in fetched.stderr]
        rows = [row.decode("ascii") for row in edge.access_rows()[before:] if b"/git/large-tags-capacity.git/" in row]
        raise AssertionError(f"Stock at-capacity clone exit {fetched.returncode}: {hints}; local edge {rows}; Content-Encoding {encodings}")
    bare = work / "capacity.git"
    raw = client.cmd(work, "--git-dir", str(bare), "show-ref", "--heads", "--tags").stdout
    require(_parse(raw.replace(b" ", b"\t")) == expected, "Stock bare clone lost a branch/tag at simultaneous caps")
    client.cmd(work, "--git-dir", str(bare), "fsck", "--strict")
    return {"branches": 16, "tags": 16, "independent_17th_refusal": True, "at_capacity_bare_clone": len(expected),
            "clone_status_and_content_encoding": encodings}


def run(work, app, nginx, skip_capacity):
    root, source = work / "forge", work / "tag-source"
    root.mkdir(mode=0o700)
    owner, writer, viewer, outsider = ((name, secrets.token_urlsafe(27)) for name in
                                     ("fixture-owner", "fixture-writer", "fixture-viewer", "fixture-outsider"))
    redaction = Redactor()
    for person in (owner, writer, viewer, outsider):
        redaction.account(person)
    store = Store(root / "auth")
    store.bootstrap(*owner)
    cert, key = certpair(work)
    client = StockGit(work, cert, redaction)
    source = _repo(client, source)
    private = _repo(client, work / "hidden-source")
    regular = _repo(client, work / "normal-source")
    untagged = _repo(client, work / "unmarked-source")
    common = dict(delta_enabled=True, thin_enabled=True, branch_enabled=True)
    report = {"filesystem": _filesystem_type(work), "pages": {}, "operations": {},
              "git": client.cmd(work, "--version").stdout.decode("ascii").strip(),
              "note": "non-concurrent elapsed wall time and sampled process-tree RSS on local disk, not CPU or SLA"}
    pages, operations = report["pages"], report["operations"]
    repo = root / "repos" / (ACTIVE + ".git")
    with _encoding_ingress(work / "edge", root, app, nginx, cert, key, "branch",
                           large_tags_enabled=True, **common) as (edge, encoding_log):
        sessions, read_pat, write_pat, write_id = _setup(edge, store, redaction, owner, writer, viewer, outsider)
        admin, author, reader, unrelated = (sessions[k] for k in ("admin", "writer", "viewer", "outsider"))
        for fixture, slug in ((source, ACTIVE), (private, HIDDEN), (regular, ORDINARY), (untagged, UNTAGGED)):
            _sets_remote(client, fixture, edge, slug)
        require(not _remote(client, work, edge, read_pat), "Fresh profile fixture wasn't unborn")
        _text(source, "README.md", "# Синтетическая модель для проверки тегов.\n")
        (source / MODEL).parent.mkdir(mode=0o700, parents=True)
        old_sha = make_blob(source / MODEL, SIZE // MIB, "noise")
        history = client.commit(source, "Первая версия оснастки").decode("ascii")
        with Meter(edge) as sample:
            _push(client, source, write_pat, "HEAD:" + MAIN)
        operations["initial_24m_push"] = sample.result
        with (source / MODEL).open("r+b") as output:
            output.seek(5 * MIB + 52)
            output.write(b"Small synthetic test geometry revision version two.")
        new_sha = _sha(source / MODEL)
        tip = client.commit(source, "Локальное изменение модели в истории").decode("ascii")
        _push(client, source, write_pat, "HEAD:" + MAIN)
        _push(client, source, write_pat, tip + ":" + _branch("v1"))
        heads = {MAIN: tip, _branch("v1"): tip}
        require(old_sha != new_sha and _remote(client, work, edge, read_pat) == heads,
                "Distinct ordinary model versions or same-basename branch did not publish")
        require(client.cmd(source, "merge-base", "--is-ancestor", history, tip).returncode == 0 and history not in heads.values(),
                "v1 target must be truly historic rather than any current branch tip")
        client.cmd(source, "tag", "v1", history)
        client.cmd(source, "tag", "v2", tip)
        settings = _get(edge, f"/r/{ACTIVE}/settings", admin[0], pages, "available_settings")
        require(_node(settings, "large-tags-enable-form").attrs.get("action") == "/large/tags/enable",
                "Settings didn't present an explicit authorized per-repo opt-in")
        pre = _marker(repo)
        require(not pre[0] and edge.call(f"/r/{ACTIVE}/large-tags", cookie=reader[0]).status == 404,
                "Global feature implicitly activated per-repo tags")
        _push(client, source, write_pat, _tag("v1"), expected=False)
        require(_remote(client, work, edge, read_pat) == heads, "Tag was published without per-repo opt-in")
        require(_enable(edge, reader, ACTIVE).status == 403 and _enable(edge, author, ACTIVE).status == 403
                and _enable(edge, admin, ACTIVE, "not-confirmed").status == 400 and _marker(repo) == pre,
                "Non-owner/unchecked activation changed repository")
        require(_enable(edge, admin, ACTIVE).status == 303 and _marker(repo)[0] and _marker(repo)[1]["config"] != pre[1]["config"],
                "Explicit owner action did not publish exact tags profile")
        marked = _marker(repo)
        require(marked[1]["HEAD"] == pre[1]["HEAD"] and
                marked[1][".rv-forge-registration"] == pre[1][".rv-forge-registration"],
                "Marker activation changed HEAD or the repository registration")
        observed = _remote(client, work, edge, read_pat)
        require(observed == heads,
                f"Activated profile changed Git advertisement ({len(observed)} expected {len(heads)} refs)")
        _assert_tags_ui(_get(edge, f"/r/{ACTIVE}/large-tags", reader[0], pages, "empty_tag_page"), {})
        client.cmd(work, "clone", edge.url(ACTIVE), "pre-tag-clone", account=read_pat)
        fetched = work / "pre-tag-clone"
        require(not client.cmd(fetched, "tag", "--list").stdout, "Pre-tag general clone had an unexpected tag")

        objects = _inventory(repo / "objects")
        before_rows = len(edge.access_rows())
        with Meter(edge) as sample:
            _push(client, source, write_pat, _tag("v1"))
        operations["historic_v1_push"] = sample.result
        operations["historic_v1_push"]["http"] = edge.assert_access(before_rows, "POST", ACTIVE, "git-receive-pack", 200)
        require(operations["historic_v1_push"]["http"]["request_bytes"] < 4096,
                "Historical tag uploaded redundant large objects")
        _push(client, source, write_pat, _tag("v2"))
        refs = {**heads, _tag("v1"): history, _tag("v2"): tip}
        require(_remote(client, work, edge, read_pat) == refs, "Historical and tip tags did not coexist with exact branch refs")
        require(_inventory(repo / "objects") == objects, "Publishing only tags wrote or replaced Git objects")
        _assert_advertisement(client, work, edge, read_pat, refs, tip)
        _assert_tags_ui(_get(edge, f"/r/{ACTIVE}/large-tags", reader[0], pages, "viewer_release_tags"),
                        {"v1": history, "v2": tip})
        _assert_tags_ui(_get(edge, f"/r/{ACTIVE}/large-tags", author[0], pages, "writer_release_tags"),
                        {"v1": history, "v2": tip}, writer=True)

        before_rows = len(edge.access_rows())
        with Meter(edge) as sample:
            client.cmd(fetched, "fetch", "--tags", "origin", account=read_pat)
        operations["explicit_fetch_tags"] = sample.result
        # A stock Git which already has all tagged objects may fetch just
        # advertisement and not POST; exact refs and both historical blobs
        # below are the correctness oracle, not the presence of POST.
        operations["explicit_fetch_tags"]["new_edge_rows"] = len(edge.access_rows()) - before_rows
        for tag, oid, digest in (("v1", history, old_sha), ("v2", tip, new_sha)):
            require(_ref(client, fetched, _tag(tag)) == oid and
                    client.cmd(fetched, "cat-file", "-t", _tag(tag)).stdout == b"commit\n",
                    "Stock fetch did not recover exact lightweight tag type or OID")
            _git_file(client, work, fetched, _tag(tag), MODEL, SIZE // MIB, digest)
        client.cmd(fetched, "fsck", "--strict")

        before_rows = len(edge.access_rows())
        with Meter(edge) as sample:
            client.cmd(work, "clone", edge.url(ACTIVE), "fresh-tags", account=read_pat)
        operations["full_clone"] = sample.result
        operations["full_clone"]["http"] = edge.assert_access(before_rows, "POST", ACTIVE, "git-upload-pack", 200)
        fresh = work / "fresh-tags"
        require(_ref(client, fresh, "refs/remotes/origin/v1") == tip and _ref(client, fresh, _tag("v1")) == history
                and _ref(client, fresh, _tag("v2")) == tip and client.tip(fresh).decode("ascii") == tip,
                "Normal clone confused same-basename branch and tag, or default HEAD")
        _git_file(client, work, fresh, _tag("v1"), MODEL, SIZE // MIB, old_sha)
        _git_file(client, work, fresh, _tag("v2"), MODEL, SIZE // MIB, new_sha)
        client.cmd(fresh, "fsck", "--strict")
        client.cmd(work, "clone", "--branch", "v2", edge.url(ACTIVE), "tag-checkout", account=read_pat)
        named = work / "tag-checkout"
        require(client.tip(named).decode("ascii") == tip and
                client.cmd(named, "symbolic-ref", "-q", "HEAD", allowed=None).returncode != 0,
                "Tag-only stock clone --branch did not detach at lightweight tip")
        _git_file(client, work, named, "HEAD", MODEL, SIZE // MIB, new_sha)
        client.cmd(named, "fsck", "--strict")

        client.cmd(source, "-c", "user.name=Fixture tagger", "-c", "user.email=fixture@example.invalid",
                   "tag", "-a", "-m", "Ordinary annotation fixture", "v-annotated", tip)
        require(client.cmd(source, "cat-file", "-t", _tag("v-annotated")).stdout == b"tag\n",
                "Invalid annotated test input")
        _signed_fixture(client, source, work, tip)
        blob = _ref(client, source, tip + ":" + MODEL)
        client.cmd(source, "tag", "v-blob", blob)
        for tag in ("v-annotated", "v-signed", "v-blob"):
            _push(client, source, write_pat, _tag(tag), expected=False)
            require(_remote(client, work, edge, read_pat) == refs, "Unsupported tag kind changed exact refs")
        client.cmd(source, "switch", "-c", "never-shared", tip)
        _text(source, "later.txt", "Only in the local fixture history.\n")
        unpublished = client.commit(source, "Locally created but never advertised").decode("ascii")
        client.cmd(source, "tag", "v-unreachable", unpublished)
        _push(client, source, write_pat, _tag("v-unreachable"), expected=False)
        require(_remote(client, work, edge, read_pat) == refs, "Tag-only publication added unseen history")

        client.cmd(source, "tag", "-f", "v1", tip)
        _push(client, source, write_pat, _tag("v1"), force=True, expected=False)
        client.cmd(source, "tag", "-f", "v1", history)
        before_rows = len(edge.access_rows())
        _push(client, source, write_pat, ":" + _tag("v1"), expected=False)
        if not any(row.startswith(f"POST /git/{ACTIVE}.git/git-receive-pack ".encode("ascii"))
                   for row in edge.access_rows()[before_rows:]):
            _delete_on_wire(edge, write_pat, history, "v1")
        for tag, oid in (("v-bulk-a", history), ("v-bulk-b", tip)):
            client.cmd(source, "tag", tag, oid)
        _push(client, source, write_pat, _tag("v-bulk-a"), _tag("v-bulk-b"), expected=False)
        require(_remote(client, work, edge, read_pat) == refs and _inventory(repo / "objects") == objects,
                "Failed tag creation/force/delete/multi-ref partially changed refs or objects")

        client.cmd(source, "tag", "v-permissions", tip)
        _push(client, source, read_pat, _tag("v-permissions"), expected=False)
        require(store.revoke_pat(writer[0], write_id), "Expected live tag writer PAT did not revoke")
        _push(client, source, write_pat, _tag("v-permissions"), expected=False)
        require(_remote(client, work, edge, read_pat) == refs, "Out-of-scope or revoked tag push advanced refs")

        _text(private, "secret-fixture.txt", "Synthetic other repository owned commit.\n")
        hidden_tip = client.commit(private, "Independent private branch history").decode("ascii")
        _push(client, private, owner, "HEAD:" + MAIN)
        require(_enable(edge, admin, HIDDEN).status == 303, "Private sibling did not activate")
        client.cmd(private, "tag", "v1", hidden_tip)
        _push(client, private, owner, _tag("v1"))
        _assert_tags_ui(_get(edge, f"/r/{HIDDEN}/large-tags", unrelated[0], pages, "own_private_scope"),
                        {"v1": hidden_tip})
        sibling = edge.call(f"/r/{HIDDEN}/large-tags", cookie=reader[0])
        public = edge.call(f"/r/{ACTIVE}/large-tags", cookie=unrelated[0])
        require(sibling.status in (403, 404) and hidden_tip.encode("ascii") not in sibling.body and
                public.status in (403, 404) and history.encode("ascii") not in public.body,
                "Private scopes disclosed tag data across repositories")
        _no_remote(client, work, edge, read_pat, HIDDEN)
        _no_remote(client, work, edge, outsider, ACTIVE)
        wrong = edge.call(f"/r/{ACTIVE}/large-tags?oid={hidden_tip}", cookie=reader[0])
        require(wrong.status == 404 and hidden_tip.encode("ascii") not in wrong.body,
                "Large tag listing opened a caller-selected private object")

        _text(untagged, "readme.txt", "Ordinary Large Git, without per-repo tag opt-in.\n")
        untagged_tip = client.commit(untagged, "Independent unmarked Large repo").decode("ascii")
        _push(client, untagged, owner, "HEAD:" + MAIN)
        client.cmd(untagged, "tag", "v1", untagged_tip)
        _push(client, untagged, owner, _tag("v1"), expected=False)
        require(_remote(client, work, edge, owner, UNTAGGED) == {MAIN: untagged_tip} and not
                _marker(root / "repos" / (UNTAGGED + ".git"))[0],
                "Tagged neighbor leaked profile to a different ordinary Large repo")

        _text(regular, "readme.txt", "Legacy ordinary tags still published normally.\n")
        regular_tip = client.commit(regular, "Real old-style ordinary control").decode("ascii")
        _push(client, regular, owner, "HEAD:" + MAIN)
        require(_enable(edge, admin, EMPTY).status == 303 and not _remote(client, work, edge, owner, EMPTY),
                "Separate unborn profile did not activate without inventing a ref")
        empty_repo = root / "repos" / (EMPTY + ".git")
        empty_marked = _inventory(empty_repo)
        if not skip_capacity:
            report["capacity"] = _capacity(client, work, edge, owner, admin, reader, pages, root, encoding_log)
        durable = _inventory(repo)
        edge.assert_clean(redaction)
        redaction.check(encoding_log.read_bytes())

    with serve(work / "tags-paused", root, app, nginx, cert, key, "branch", **common) as edge:
        locked = edge.call(f"/git/{ACTIVE}.git/info/refs?service=git-upload-pack", account=read_pat)
        require(locked.status == 503 and history.encode("ascii") not in locked.body and
                tip.encode("ascii") not in locked.body, "Paused tagged repository advertised partial refs")
        _no_remote(client, work, edge, read_pat, ACTIVE)
        empty_http = edge.call(f"/git/{EMPTY}.git/info/refs?service=git-upload-pack", account=owner)
        require(empty_http.status == 503 and _inventory(empty_repo) == empty_marked,
                "Unborn marked profile was served or modified while globally paused")
        for slug in (ACTIVE, EMPTY):
            code = edge.call(f"/r/{slug}", cookie=admin[0])
            require(code.status == 503, "Paused tag-bearing repo exposed browsable code")
        _sets_remote_after_restart(client, source, edge, ACTIVE)
        _push(client, source, owner, _tag("v-permissions"), expected=False)
        require(_marker(repo) == marked and _inventory(repo) == durable, "Restart with tags paused changed stored refs/objects")
        settings = _get(edge, f"/r/{ACTIVE}/settings", admin[0], pages, "paused_settings")
        require(_node(settings, "large-tags-settings").attrs.get("data-state") == "paused",
                "Tagged repo settings did not expose persisted paused state to owner")
        require(_remote(client, work, edge, owner, UNTAGGED) == {MAIN: untagged_tip},
                "Global tag pause interfered with unmarked Large Git")
        _sets_remote_after_restart(client, regular, edge, ORDINARY)
        client.cmd(regular, "tag", "normal-v1", regular_tip)
        _push(client, regular, owner, _tag("normal-v1"))
        require(_remote(client, work, edge, owner, ORDINARY) == {MAIN: regular_tip, _tag("normal-v1"): regular_tip},
                "Legacy ordinary lightweight tags stopped when Large feature was paused")
        edge.assert_clean(redaction)

    with serve(work / "tags-restored", root, app, nginx, cert, key, "branch", large_tags_enabled=True, **common) as edge:
        require(_marker(repo) == marked and _remote(client, work, edge, read_pat) == refs and
                _inventory(repo) == durable, "Re-enable changed exact refs or data contents")
        _assert_advertisement(client, work, edge, read_pat, refs, tip)
        require(not _remote(client, work, edge, owner, EMPTY) and _inventory(empty_repo) == empty_marked,
                "Re-enable changed the separately paused unborn fixture")
        client.cmd(work, "clone", "--bare", edge.url(ACTIVE), "restored.git", account=read_pat)
        bare = work / "restored.git"
        require(_ref(client, work, _tag("v1"), bare=bare) == history and _ref(client, work, _branch("v1"), bare=bare) == tip,
                "Post-restart bare clone did not recover both basename namespaces")
        client.cmd(work, "--git-dir", str(bare), "fsck", "--strict")
        edge.assert_clean(redaction)
    client.cmd(work, "--git-dir", str(repo), "fsck", "--strict")
    report["historical_target"] = history
    report["tip_target"] = tip
    report["branch_tag_same_basename"] = {"branch": tip, "tag": history}
    print("PASS real Large Git lightweight tags: authorized historical v1/visible tip v2, explicit stock push, quiet fetch/clone, distinct namespace and exact bytes/fsck")
    print("PASS signed/annotated/blob/unreachable/multi-ref/force/delete/scoped/revoked refusal, unaffected ordinary tags, paused retention and recovery")
    if not skip_capacity:
        print("PASS real stock 16+16 separate capacities, simultaneous bare clone and no 17th mutations")
    return report


def _sets_remote_after_restart(client, source, edge, slug):
    client.cmd(source, "remote", "set-url", "origin", edge.url(slug))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, default=Path(os.environ.get(
        "RV_TEST_NGINX", "/usr/sbin/nginx")))
    parser.add_argument("--work-root", type=Path)
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--skip-capacity", action="store_true")
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    measured = {name: _sha(HERE / name) for name in (
        "forge_server.py", "forge_large_http.py", "forge_large_tags.py", "forge_large_tag_profile.py",
        "forge_large_tag_routes.py", "forge_large_graph.py", "forge_large_multi.py", "forge_large_ui.py",
        "nginx-forge.conf", "nginx-stream014.conf", "rv-blobstream", "rv-deltastream",
    ) if (HERE / name).is_file()}
    with tempfile.TemporaryDirectory(prefix="rv-large-git022-", dir=args.work_root) as tmp:
        work = Path(tmp).resolve()
        target = _qemu_checkout(HERE, work / "app-guest", args.qemu.resolve(strict=True)) if args.qemu else HERE
        sys.path.insert(0, str(target))
        report = run(work, target, args.nginx.resolve(strict=True), args.skip_capacity)
    report["execution"] = "x86-64 native guests via QEMU" if args.qemu else "native"
    report["selected_source_sha256"] = measured
    if args.json:
        args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
