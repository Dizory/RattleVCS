"""Offline v0.17 Large Git named-branch stock HTTPS acceptance.

  python3 -B test_large_git017.py --work-root /disk/scratch
  python3 -B test_large_git017.py --work-root /disk/scratch --qemu /path/to/qemu-x86_64
  python3 -B test_large_git017.py --mode disabled  # v0.17 branch opt-in off
  python3 -B test_large_git017.py --mode old --app ./fixtures/releases/0.16

Nginx/Git use genuine ephemeral loopback TLS and disposable accounts. The raw
exchange tests only normal single-ref Git requests using unmodified stock PACK.
"""

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import subprocess as sp
import sys
import tempfile

from forge_auth import Store
from test_forge_roundtrip import require
from test_large_git014 import (HERE, MIB, Meter, Redactor, StockGit, _basic, _filesystem_type,
                               _qemu_checkout, _sha, certpair, make_blob, serve)
from test_large_git015 import _login, _post
from test_large_git016 import _pkt, _repo, _stock_pack, _text


ACTIVE = "large-branch-fixture"
SIBLING = "private-branch-sibling"
MAIN = "refs/heads/main"
FEATURE = "refs/heads/feature/work"
ALIAS = "refs/heads/feature/reference-copy"
COMMON = "objects/shared-model.step"
MAIN_ASSET = "production/main-only.step"
FEATURE_ASSET = "proposal/feature-only.step"
EXTRA_ASSET = "bounds/extra.step"
ZERO = "0" * 40


def _remote(client, work, edge, account, slug=ACTIVE):
    out = client.cmd(work, "ls-remote", "--refs", edge.url(slug), account=account).stdout
    return _refs_rows(out)


def _refs_rows(out):
    rows = {}
    for value in out.decode("ascii").splitlines():
        oid, name = value.split("\t", 1)
        require(re.fullmatch(r"[a-f0-9]{40}", oid) is not None and name.startswith("refs/heads/") and name not in rows,
                "Advertisement contains unexpected or repeated reference data")
        rows[name] = oid
    return rows


def _ref(client, where, ref, bare=None):
    before = ("--git-dir", str(bare)) if bare else ()
    return client.cmd(where, *before, "rev-parse", "--verify", ref).stdout.decode("ascii").strip()


def _env_run(client, cwd, args, data=None):
    call = sp.run(["git", *args], cwd=cwd, env=client.env, input=data, capture_output=True, timeout=100)
    client.redact.check(call.stdout)
    client.redact.check(call.stderr)
    require(call.returncode == 0, "Stock Git stock object accounting failed")
    return call.stdout


def _objects(client, worktree, *heads):
    listed = client.cmd(worktree, "rev-list", "--objects", *heads).stdout.splitlines()
    ids = {line.split(maxsplit=1)[0] for line in listed}
    require(ids and all(re.fullmatch(rb"[a-f0-9]{40}", oid) for oid in ids), "Independent Git object list is malformed")
    rows = _env_run(client, worktree, ["cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)"],
                    b"\n".join(sorted(ids)) + b"\n")
    returned = {}
    for line in rows.splitlines():
        oid, kind, size = line.split()
        returned[oid] = (kind.decode("ascii"), int(size))
    require(ids == returned.keys(), "Stock Git did not return the same complete object inventory")
    return returned


def _total(items):
    return sum(size for _, size in items.values())


def _check_union(client, source, main, feature):
    one, two, both = (_objects(client, source, *which) for which in ((main,), (feature,), (main, feature)))
    require(both == {**one, **two}, "Independent Git does not agree on the exact unique union")
    common = _ref(client, source, main + ":" + COMMON)
    require(common == _ref(client, source, feature + ":" + COMMON) and
            both[common.encode("ascii")] == ("blob", 22 * MIB),
            "Fixture did not use the same common 22 MiB object")
    require(len(both) <= 128 and _total(both) < 56 * MIB < _total(one) + _total(two),
            "Shared-object case does not isolate unique union from counting each branch")
    return {"main_bytes": _total(one), "feature_bytes": _total(two), "unique_bytes": _total(both),
            "naive_sum_bytes": _total(one) + _total(two), "unique_objects": len(both)}


def _remote_head(client, work, edge, account, expected):
    out = client.cmd(work, "ls-remote", "--symref", edge.url(ACTIVE), "HEAD",
                     account=account).stdout.decode("ascii").splitlines()
    require(out == ["ref: " + MAIN + "\tHEAD", expected + "\tHEAD"],
            "HEAD was no longer a symbolic alias for the original main branch")


def _ordinary_file(path, mib, digest):
    require(path.is_file() and path.stat().st_size == mib * MIB and _sha(path) == digest,
            "Stock clone has wrong bytes/size for an ordinary Git object")


def _git_file(client, work, repo, revision, path, mib, digest, *, is_bare=False):
    gui = ("--git-dir", str(repo)) if is_bare else ("-C", str(repo))
    spec = revision + ":" + path
    require(client.cmd(work, *gui, "cat-file", "-t", spec).stdout == b"blob\n" and
            int(client.cmd(work, *gui, "cat-file", "-s", spec).stdout) == mib * MIB,
            "Ref does not hold a full normal stock Git blob")
    h = hashlib.sha256()
    read = 0
    with sp.Popen(["git", *gui, "cat-file", "blob", spec], cwd=work, env=client.env,
                  stdout=sp.PIPE, stderr=sp.PIPE) as git:
        while piece := git.stdout.read(128 * 1024):
            h.update(piece)
            read += len(piece)
            require(read <= mib * MIB, "Unexpected extra data while checking clone")
        diagnostics = git.stderr.read(8192)
        client.redact.check(diagnostics)
        require(git.wait(timeout=15) == 0 and read == mib * MIB and h.hexdigest() == digest,
                "Stock Git object digest differed after real HTTPS fetch or clone")


def _verify_full(client, work, clone, expected, base, digests, *, bare=False, fetched=False):
    if bare:
        opts = ("--git-dir", str(clone))
        primary, alternate = MAIN, FEATURE
    else:
        opts = ("-C", str(clone))
        primary, alternate = "refs/remotes/origin/main", "refs/remotes/origin/feature/work"
    require(_ref(client, clone, primary, bare=clone if bare else None) == expected[MAIN] and
            _ref(client, clone, alternate, bare=clone if bare else None) == expected[FEATURE],
            "Full clone/fetch did not recover both exact ref tips")
    require(client.cmd(work, *opts, "merge-base", primary, alternate).stdout.decode().strip() == base,
            "The two fetched refs did not in fact diverge after the expected common ancestor")
    for marker, ref, asset, mib in (("main", primary, MAIN_ASSET, 14), ("feature", alternate, FEATURE_ASSET, 13)):
        _git_file(client, work, clone, ref, COMMON, 22, digests["common"], is_bare=bare)
        _git_file(client, work, clone, ref, asset, mib, digests[marker], is_bare=bare)
    if not bare and not fetched:
        require(client.cmd(work, *opts, "symbolic-ref", "HEAD").stdout == b"refs/heads/main\n",
                "Default checkout from normal clone does not point to main")
        _ordinary_file(clone / MAIN_ASSET, 14, digests["main"])
        require(not (clone / FEATURE_ASSET).exists(), "Feature work leaked into default main checkout")
    client.cmd(work, *opts, "fsck", "--strict")


def _git_update(edge, account, old, new, ref, archive=None):
    """Send only a legitimate standard one-ref Smart HTTP command and stock PACK."""
    fixed = _pkt(f"{old} {new} {ref}".encode("ascii") + b"\0report-status object-format=sha1\n") + b"0000"
    length = archive.stat().st_size if archive else 0
    require(0 <= length < 40 * MIB, "Unexpected generated packet fixture size")

    def chunks():
        yield fixed
        if archive:
            with archive.open("rb") as file:
                while data := file.read(128 * 1024):
                    yield data

    conn = http.client.HTTPSConnection("127.0.0.1", edge.port, context=edge.tls, timeout=160)
    try:
        conn.request("POST", f"/git/{ACTIVE}.git/git-receive-pack", body=chunks(), headers={
            "Content-Type": "application/x-git-receive-pack-request",
            "Accept": "application/x-git-receive-pack-result",
            "Content-Length": str(len(fixed) + length),
            "Authorization": _basic(account),
        })
        with conn.getresponse() as result:
            return result.status, result.read(8192)
    finally:
        conn.close()


def _negative_report(result, ref, client):
    code, body = result
    client.redact.check(body)
    require(code in (400, 403, 409) or (code == 200 and (
        (b"ng " + ref.encode("ascii") + b" ") in body or b"ERR " in body
    )), "Expected a normal Git or HTTP ref refusal")
    require((b"ok " + ref.encode("ascii") + b"\n") not in body, "Refusal unexpectedly included a successful status")
    return code


def _setup(edge, store, redaction, owner, reader, writer):
    cookie, csrf = _login(edge, redaction, owner)
    for slug in (ACTIVE, SIBLING):
        _post(edge, "/repos", cookie, csrf, slug=slug)
        _post(edge, "/stream/enable", cookie, csrf, slug=slug)
    _post(edge, "/users", cookie, csrf, username=reader[0], password=reader[1], role="reader")
    _post(edge, "/users", cookie, csrf, username=writer[0], password=writer[1], role="writer")
    _post(edge, "/access", cookie, csrf, slug=ACTIVE, username=reader[0], level="viewer")
    _post(edge, "/access", cookie, csrf, slug=ACTIVE, username=writer[0], level="contributor")
    read_id, read_password = store.issue_pat(reader[0], ACTIVE, "read", 1, "Named ref read")
    write_id, write_password = store.issue_pat(writer[0], ACTIVE, "write", 1, "Named ref write")
    read_pat = reader[0], read_password
    write_pat = writer[0], write_password
    redaction.account(read_pat)
    redaction.account(write_pat)
    return read_pat, write_pat, read_id, write_id


def _checks_ref_denials(work, client, source, edge, owner, read_pat, write_pat, expected, fork, prior, store, ids):
    report = {}
    # Force a genuinely different branch history from the accepted common
    # commit, with a new valid ordinary Git commit/pack. Not a client-side FF
    # refusal: --force attempts to send the request to the actual edge.
    client.cmd(source, "switch", "--detach", fork)
    _text(source, "alternative.txt", "Alternative ordinary history.\n")
    alternative = client.commit(source, "Deliberately non-fast-forward isolated QA update").decode("ascii")
    require(alternative not in expected.values(), "Force case has no actual alternative commit")
    before = len(edge.access_rows())
    failed = client.cmd(source, "push", "--force", edge.url(ACTIVE), "HEAD:" + FEATURE,
                        account=write_pat, allowed=None)
    require(failed.returncode != 0, "Server accepted ordinary forced history rewrite")
    report["non_fast_forward_http"] = edge.assert_access(before, "POST", ACTIVE, "git-receive-pack", 200)["http"]
    require(_remote(client, work, edge, read_pat) == expected, "Failed force changed a live branch")

    force_del = client.cmd(source, "push", edge.url(ACTIVE), ":" + FEATURE, account=write_pat, allowed=None)
    require(force_del.returncode != 0, "Stock Git deleted the branch")
    # Some Git clients decline to send deletion when the service advertises no
    # delete-refs. Independently validate the server receives a legitimate
    # canonical delete request and denies it, rather than only testing Git UI.
    report["delete_http"] = _negative_report(_git_update(edge, write_pat, expected[FEATURE], ZERO, FEATURE), FEATURE, client)
    require(_remote(client, work, edge, read_pat) == expected, "Delete request changed a live branch")

    client.cmd(source, "switch", "feature/work")
    require(_ref(client, source, "HEAD") == expected[FEATURE] and prior != expected[FEATURE],
            "Missing actual older feature witness for stale request")
    _text(source, "publisher-note.txt", "Unsaved remote edit: valid new commit.\n")
    pending = client.commit(source, "Fast-forward used for stale and scope checks").decode("ascii")
    pack = work / "stale-ordinary.pack"
    _stock_pack(client, source, pending, expected[FEATURE], pack)
    report["stale_http"] = _negative_report(_git_update(edge, write_pat, prior, pending, FEATURE, pack), FEATURE, client)
    require(_remote(client, work, edge, read_pat) == expected, "Outdated old ref changed current heads")

    before = len(edge.access_rows())
    multiple = client.cmd(source, "push", edge.url(ACTIVE), "HEAD:refs/heads/feature/bulk-a",
                          "HEAD:refs/heads/feature/bulk-b", account=write_pat, allowed=None)
    require(multiple.returncode != 0, "One stock push unexpectedly published multiple named refs")
    report["multi_update_http"] = edge.assert_access(before, "POST", ACTIVE, "git-receive-pack", 200)["http"]
    require(_remote(client, work, edge, read_pat) == expected, "Multi-ref push left a partial update")

    client.cmd(source, "switch", "--detach", fork)
    (source / EXTRA_ASSET).parent.mkdir(mode=0o700, parents=True)
    make_blob(source / EXTRA_ASSET, 8, "noise")
    too_large = client.commit(source, "Allowed branch-shape but too large unique union").decode("ascii")
    unique = _objects(client, source, expected[MAIN], expected[FEATURE], too_large)
    require(_total(unique) > 56 * MIB and _total(_objects(client, source, too_large)) < 56 * MIB,
            "Aggregate rejection case is not clearly under a per-branch and over a union limit")
    before = len(edge.access_rows())
    client.push(source, edge, write_pat, slug=ACTIVE, branch="feature/too-large", expected=False, full=True)
    report["union_limit_http"] = edge.assert_access(before, "POST", ACTIVE, "git-receive-pack", 200)["http"]
    report["rejected_unique_bytes"] = _total(unique)
    require(_remote(client, work, edge, read_pat) == expected, "Union limit failure retained a new ref")

    client.cmd(source, "switch", "feature/work")
    require(_ref(client, source, "HEAD") == pending and _ref(client, source, "HEAD^") == expected[FEATURE],
            "Permission control must be a valid forward named-branch update")
    client.push(source, edge, read_pat, slug=ACTIVE, branch="feature/work", expected=False)
    require(edge.call(f"/git/{ACTIVE}.git/info/refs?service=git-receive-pack", account=read_pat).status == 403,
            "Read PAT could discover receive-pack for a named-branch update")
    cross = client.cmd(work, "ls-remote", edge.url(SIBLING), account=read_pat, allowed=None)
    require(cross.returncode != 0 and not cross.stdout, "Read PAT discovered sibling private refs")
    cross = client.cmd(work, "ls-remote", edge.url(SIBLING), account=write_pat, allowed=None)
    require(cross.returncode != 0 and not cross.stdout, "Write PAT discovered sibling private refs")
    require(store.revoke_pat(write_pat[0], ids[1]), "Live write PAT was not revoked")
    client.push(source, edge, write_pat, slug=ACTIVE, branch="feature/work", expected=False)
    require(_remote(client, work, edge, read_pat) == expected, "Unauthorized/refused update changed current heads")
    require(store.revoke_pat(read_pat[0], ids[0]), "Live read PAT was not revoked")
    denied = client.cmd(work, "ls-remote", edge.url(ACTIVE), account=read_pat, allowed=None)
    require(denied.returncode != 0 and not denied.stdout and _remote(client, work, edge, owner) == expected,
            "Revoked PAT could still see a private branch or authorized heads moved")
    return report


def run(work, app, nginx, mode):
    new = mode == "enabled"
    forge = work / "forge"
    forge.mkdir(mode=0o700)
    owner, reader, writer = ((name, secrets.token_urlsafe(27)) for name in
                            ("fixture-owner", "fixture-reader", "fixture-writer"))
    redaction = Redactor()
    for principal in (owner, reader, writer):
        redaction.account(principal)
    store = Store(forge / "auth")
    store.bootstrap(*owner)
    cert, key = certpair(work)
    client = StockGit(work, cert, redaction)
    source = _repo(client, work / "source")
    _text(source, "README.md", "# Проверка оснастки\nОбщая ветка проекта.\n")
    initially = client.commit(source, "Начальная небольшая история").decode("ascii")
    stats = {}
    report = {"filesystem": _filesystem_type(work), "mode": mode, "phases": stats,
              "git": client.cmd(work, "--version").stdout.decode("ascii").strip(),
              "note": "non-concurrent process RSS sampled every ~20ms; client/page cache excluded, allocated ext4 spool blocks"}
    flags = {"branch_enabled": True} if new else {}
    with serve(work / "edge", forge, app, nginx, cert, key, "branch", delta_enabled=True, **flags) as edge:
        read_pat, write_pat, read_id, write_id = _setup(edge, store, redaction, owner, reader, writer)
        client.push(source, edge, owner, slug=SIBLING)
        client.push(source, edge, write_pat, slug=ACTIVE)
        (source / COMMON).parent.mkdir(mode=0o700, parents=True)
        shared = make_blob(source / COMMON, 22, "noise")
        fork = client.commit(source, "Добавлена общая модель 22 МиБ").decode("ascii")
        before = len(edge.access_rows())
        with Meter(edge) as sample:
            client.push(source, edge, write_pat, slug=ACTIVE)
        stats["push_shared22"] = sample.result
        stats["push_shared22"]["http"] = edge.assert_access(before, "POST", ACTIVE, "git-receive-pack", 200)
        require(stats["push_shared22"]["http"]["transfer_encoding"] == "chunked",
                "Ordinary 22 MiB main push did not use default stream transport")
        require(_remote(client, work, edge, read_pat) == {MAIN: fork}, "Baseline large main not correctly published")
        _remote_head(client, work, edge, read_pat, fork)
        client.cmd(work, "clone", edge.url(ACTIVE), "fetch-before", account=read_pat)
        fetched = work / "fetch-before"
        require(client.tip(fetched).decode("ascii") == fork, "Initial clone did not have common main")
        _ordinary_file(fetched / COMMON, 22, shared)
        client.cmd(source, "switch", "-c", "feature/work", fork)
        (source / FEATURE_ASSET).parent.mkdir(mode=0o700, parents=True)
        feature_bytes = make_blob(source / FEATURE_ASSET, 13, "noise")
        first_feature = client.commit(source, "Предложение отдельной ветки").decode("ascii")
        before = len(edge.access_rows())
        with Meter(edge) as sample:
            client.push(source, edge, write_pat, slug=ACTIVE, branch="feature/work", expected=new)
        stats["push_feature13"] = sample.result
        if not new:
            require(_remote(client, work, edge, read_pat) == {MAIN: fork},
                    "Branch-disabled control changed or added a live ref")
            edge.assert_clean(redaction)
            print(f"PASS {mode}: 22MiB ordinary main succeeded, real stock nested branch push refused; main unchanged")
            return report
        stats["push_feature13"]["http"] = edge.assert_access(before, "POST", ACTIVE, "git-receive-pack", 200)
        require(_remote(client, work, edge, read_pat) == {MAIN: fork, FEATURE: first_feature},
                "Named branch initial push did not expose both exact refs")

        _text(source, "notes.txt", "Уточнение отдельной ветки.\n")
        feature_tip = client.commit(source, "Уточнена технология").decode("ascii")
        client.push(source, edge, write_pat, slug=ACTIVE, branch="feature/work")
        client.cmd(source, "switch", "main")
        (source / MAIN_ASSET).parent.mkdir(mode=0o700, parents=True)
        main_bytes = make_blob(source / MAIN_ASSET, 14, "noise")
        main_tip = client.commit(source, "Отдельный результат основной ветки").decode("ascii")
        before = len(edge.access_rows())
        with Meter(edge) as sample:
            client.push(source, edge, write_pat, slug=ACTIVE)
        stats["push_main14"] = sample.result
        stats["push_main14"]["http"] = edge.assert_access(before, "POST", ACTIVE, "git-receive-pack", 200)
        expected = {MAIN: main_tip, FEATURE: feature_tip}
        require(_remote(client, work, edge, read_pat) == expected, "Diverged branch refs do not match exact wall fixture")
        _remote_head(client, work, edge, read_pat, main_tip)
        require(_remote(client, work, edge, owner, SIBLING) == {MAIN: initially}, "Unrelated private repo changed")
        report["shared_union"] = _check_union(client, source, main_tip, feature_tip)
        digests = {"common": shared, "main": main_bytes, "feature": feature_bytes}

        before = len(edge.access_rows())
        with Meter(edge) as sample:
            client.cmd(fetched, "fetch", "origin", account=read_pat)
        stats["multi_ref_fetch"] = sample.result
        stats["multi_ref_fetch"]["http"] = edge.assert_access(before, "POST", ACTIVE, "git-upload-pack", 200)
        _verify_full(client, work, fetched, expected, fork, digests, fetched=True)

        client.cmd(work, "clone", "--single-branch", "--branch", "feature/work", edge.url(ACTIVE), "feature-only",
                   account=read_pat)
        checkout = work / "feature-only"
        require(client.cmd(checkout, "symbolic-ref", "HEAD").stdout == b"refs/heads/feature/work\n" and
                client.tip(checkout).decode("ascii") == feature_tip, "Nested branch-only clone checked out wrong ref")
        _ordinary_file(checkout / COMMON, 22, shared)
        _ordinary_file(checkout / FEATURE_ASSET, 13, feature_bytes)
        require(not (checkout / MAIN_ASSET).exists(), "Main's unique object unexpectedly appears in named checkout")
        client.cmd(checkout, "fsck", "--strict")

        client.cmd(work, "clone", "--branch", "feature/work", edge.url(ACTIVE), "feature-full", account=read_pat)
        checkout_all = work / "feature-full"
        require(client.tip(checkout_all).decode("ascii") == feature_tip, "Normal --branch clone checked out wrong ref")
        _verify_full(client, work, checkout_all, expected, fork, digests, fetched=True)

        before = len(edge.access_rows())
        with Meter(edge) as sample:
            client.cmd(work, "clone", edge.url(ACTIVE), "full", account=read_pat)
        stats["full_clone"] = sample.result
        stats["full_clone"]["http"] = edge.assert_access(before, "POST", ACTIVE, "git-upload-pack", 200)
        _verify_full(client, work, work / "full", expected, fork, digests)
        before = len(edge.access_rows())
        with Meter(edge) as sample:
            client.cmd(work, "clone", "--bare", edge.url(ACTIVE), "bare.git", account=read_pat)
        stats["bare_clone"] = sample.result
        stats["bare_clone"]["http"] = edge.assert_access(before, "POST", ACTIVE, "git-upload-pack", 200)
        _verify_full(client, work, work / "bare.git", expected, fork, digests, bare=True)
        report["refusal"] = _checks_ref_denials(work, client, source, edge, owner, read_pat, write_pat, expected,
                                                fork, first_feature, store, (read_id, write_id))
        require(_remote(client, work, edge, owner, SIBLING) == {MAIN: initially}, "Refusal touched unrelated repo")

        # An ordinary stock command creates a new named branch pointing to a
        # shared commit already reachable from both tips. Network accounting
        # confirms Git did not have to send another copy of the large object.
        before = len(edge.access_rows())
        client.cmd(source, "push", edge.url(ACTIVE), fork + ":" + ALIAS, account=owner)
        alias = edge.assert_access(before, "POST", ACTIVE, "git-receive-pack", 200)
        require(alias["request_bytes"] < 4096 and
                _remote(client, work, edge, owner) == {**expected, ALIAS: fork},
                "Named ref of a common commit did not reuse stored objects or changed an existing head")
        report["shared_tip_create"] = alias
        _remote_head(client, work, edge, owner, main_tip)
        edge.assert_clean(redaction)
    client.cmd(work, "--git-dir", str(forge / "repos" / (ACTIVE + ".git")), "fsck", "--strict")
    print("PASS ordinary active Large Git: 22MiB common main + 14MiB main and 13MiB nested feature diverged, "
          "multi-ref fetch and feature-only/full/bare clone, exact SHA-256/refs/fsck")
    print("PASS existing shared-tip branch creation, unique decoded union, and over-budget/force/delete/stale/multiple/scope/refusal without partial refs")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, default=Path(os.environ.get(
        "RV_TEST_NGINX", "/usr/sbin/nginx")))
    parser.add_argument("--work-root", type=Path)
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--mode", choices=("enabled", "disabled", "old"), default="enabled")
    parser.add_argument("--app", type=Path)
    args = parser.parse_args()
    app = (args.app or (HERE / "fixtures" / "releases" / "0.16" if args.mode == "old" else HERE)).resolve(strict=True)
    selected = {name: _sha(app / name) for name in (
        "forge_large_multi.py", "forge_large_graph.py", "forge_large_objects.py", "forge_large_delta.py",
        "forge_large_http.py", "forge_large_mode.py", "forge_server.py", "nginx-stream014.conf",
        "rv-blobstream", "rv-deltastream",
    ) if (app / name).is_file()}
    with tempfile.TemporaryDirectory(prefix="rv-large-git017-", dir=args.work_root) as tmp:
        work = Path(tmp).resolve()
        target = _qemu_checkout(app, work / "app-guest", args.qemu.resolve(strict=True)) if args.qemu else app
        sys.path.insert(0, str(target))
        report = run(work, target, args.nginx.resolve(strict=True), args.mode)
    report["selected_source_sha256"] = selected
    report["execution"] = "x86-64 native guests via QEMU" if args.qemu else "native"
    if args.json:
        args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
