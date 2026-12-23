"""Private 0.19 Large Git raw/ZIP acceptance on actual loopback TLS and Nginx.

  python3 -B test_large_git019.py --work-root /path/to/disk
  python3 -B test_large_git019.py --work-root /path/to/disk --qemu /path/to/qemu-x86_64

Stock Git alone supplies the fixtures; stock git ls-tree/show is the independent
oracle. Archive contents are never extracted to a directory. No live service.
"""

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess as sp
import sys
import tempfile
import time
import zipfile
from urllib.parse import parse_qs, quote, urlencode, urlsplit

from forge_auth import Store
from test_forge_roundtrip import require
from test_large_git014 import (HERE, MIB, Meter, Redactor, StockGit, _basic, _filesystem_type,
                               _qemu_checkout, _sha, certpair, make_blob, serve)
from test_large_git015 import _get, _login, _node, _post
from test_large_git016 import _repo, _text
from test_large_git017 import MAIN, _ref, _refs_rows


ACTIVE = "cad-download-fixture"
HIDDEN = "private-hidden-fixture"
ORDINARY = "legacy-zip-fixture"
UNBORN = "unborn-large-fixture"
FEATURE = "feature/work"
REPEAT = "feature/repeated-paths"
MODEL = "Чертежи/CAD-деталь.step"
MODEL_NAME = "CAD-деталь.step"
MODEL_FALLBACK = "CAD-______.step"
EXEC = "scripts/setup.sh"
OPTIONAL_TEXT = "Чертежи/допуск & ось.txt"
MODEL_BYTES = 24 * MIB
CHUNK = 128 * 1024
BASE_README = "# Синтетическая оснастка\nПроверочный Large Git репозиторий.\n"
LIMIT_FILES = ("copies/model-01.step", "copies/model-02.step")


def _remote(client, work, edge, account, slug=ACTIVE):
    out = client.cmd(work, "ls-remote", "--refs", edge.url(slug), account=account).stdout
    return _refs_rows(out)


def _urls(kind, slug, branch, tip, *, path=None):
    query = {"branch": branch, "tip": tip}
    if path is not None:
        query["path"] = path
    return f"/r/{slug}/large/{kind}?" + urlencode(query)


def _browse(slug, branch, tip, *, view, path=None):
    query = {"view": view, "branch": branch, "tip": tip}
    if path is not None:
        query["path"] = path
    return f"/r/{slug}/large?" + urlencode(query)


def _archive_legacy(slug, tip):
    return f"/r/{slug}/archive.zip?" + urlencode({"branch": "main", "oid": tip})


def _disposition(fallback, full, legacy=False):
    if legacy:
        return 'attachment; filename="' + fallback + '"'
    return 'attachment; filename="' + fallback + '"; filename*=UTF-8\'\'' + quote(full, safe="")


def _stock_tree(client, where, pin):
    tree = client.cmd(where, "ls-tree", "-r", "-t", "-z", pin).stdout
    result = {}
    for entry in tree.rstrip(b"\0").split(b"\0") if tree else ():
        meta, raw = entry.split(b"\t", 1)
        mode, kind, oid = meta.decode("ascii").split(" ")
        name = raw.decode("utf-8")
        if kind == "tree":
            name += "/"
        require(name not in result, "Invalid independent stock tree path")
        result[name] = (mode, kind, oid)
    require(result, "Expected real stock Git file and directory entries")
    return result


def _stock_show(client, source, pin, path):
    with sp.Popen(["git", "show", pin + ":" + path], cwd=source, env=client.env,
                  stdout=sp.PIPE, stderr=sp.PIPE) as git:
        count, digest = _stream_hash(git.stdout, MODEL_BYTES + MIB * 8)
        client.redact.check(git.stderr.read(8192))
        require(git.wait(timeout=20) == 0, "Independent Git object reading failed")
        return count, digest


def _stream_hash(stream, cap, target=None):
    count = 0
    digest = hashlib.sha256()
    while piece := stream.read(CHUNK):
        count += len(piece)
        require(count <= cap, "Unexpected response/member size; discard incomplete local artifact")
        digest.update(piece)
        if target is not None:
            target.write(piece)
    return count, digest.hexdigest()


def _packet(edge, method, resource, cookie=None, account=None, output=None, headers=None, cap=64 * MIB):
    h = dict(headers or {})
    if cookie:
        h["Cookie"] = cookie
    if account:
        h["Authorization"] = _basic(account)
    before = len(edge.access_rows())
    conn = http.client.HTTPSConnection("127.0.0.1", edge.port, context=edge.tls, timeout=108)
    try:
        conn.request(method, resource, headers=h)
        with conn.getresponse() as result:
            status = result.status
            headers = result.headers
            if status == 200 and output is not None and method == "GET":
                with output.open("xb") as file:
                    size, digest = _stream_hash(result, cap, file)
                body = b""
            else:
                body = result.read(32 * 1024 + 1)
                require(len(body) <= 32 * 1024, "Expected a bounded no-file response")
                size, digest = len(body), None
    finally:
        conn.close()
    prefix = f"{method} {urlsplit(resource).path} ".encode("ascii")
    until = time.monotonic() + 1
    while True:
        rows = [row[len(prefix):].split() for row in edge.access_rows()[before:] if row.startswith(prefix)]
        if rows and len(rows[-1]) == 5 and int(rows[-1][0]) == status:
            return dict(status=status, headers=headers, bytes=size, sha256=digest, body=body,
                        nginx_sent=int(rows[-1][2]))
        require(time.monotonic() < until, "Measured endpoint did not traverse real Nginx")
        time.sleep(0.005)


def _header_ok(result, kind, size, disposition, *, legacy=False):
    h = result["headers"]
    require(result["status"] == 200 and h.get("Content-Length") == str(size), "Exact attachment length/status mismatch")
    require(h.get("Content-Type") == ("application/zip" if kind == "archive.zip" else "application/octet-stream"),
            "Attachment sent an unexpected Content-Type")
    require(h.get("Content-Disposition") == disposition, "Attachment filename or encoding changed")
    caches = ",".join(h.get_all("Cache-Control", [])).lower().split(",")
    require({"private", "no-store"} <= {term.strip() for term in caches},
            "Private attachment did not forbid shared caches")
    require(h.get("X-Content-Type-Options") == "nosniff" and h.get("Cross-Origin-Resource-Policy") == "same-origin",
            "Attachment type or origin safeguard missing")
    if not legacy:
        require(h.get("Accept-Ranges") == "none" and h.get("Referrer-Policy") == "no-referrer",
                "New attachment metadata does not report its actual range/privacy rules")


def _collect(edge, resource, cookie, results, dest, kind, label, disposition, expect_size=None, *, legacy=False):
    with Meter(edge) as sample:
        delivered = _packet(edge, "GET", resource, cookie=cookie, output=dest)
    results[label + "_get"] = sample.result
    n = dest.stat().st_size if expect_size is None else expect_size
    _header_ok(delivered, kind, n, disposition, legacy=legacy)
    require(delivered["bytes"] == delivered["nginx_sent"] == n and delivered["sha256"] == _sha(dest),
            "Downloaded bytes/size or network SHA-256 disagrees with saved local file")
    with Meter(edge) as sample:
        head = _packet(edge, "HEAD", resource, cookie=cookie)
    results[label + "_head"] = sample.result
    _header_ok(head, kind, n, disposition, legacy=legacy)
    require(head["bytes"] == head["nginx_sent"] == 0 and not head["body"], "HEAD emitted a nonempty response body")
    return n, delivered["sha256"]


def _deny(edge, method, resource, statuses, *, cookie=None, account=None, forbidden=(), headers=None):
    result = _packet(edge, method, resource, cookie=cookie, account=account, headers=headers)
    require(result["status"] in statuses and result["headers"].get("Content-Disposition") is None
            and result["headers"].get("Content-Type", "").split(";", 1)[0] not in ("application/zip", "application/octet-stream"),
            f"Unauthorized, expired or out-of-policy selection exposed an attachment (HTTP {result['status']})")
    require(not any(value.encode("utf-8") in result["body"] for value in forbidden),
            "Rejected selection exposed private content/tip")
    if method == "HEAD":
        require(result["nginx_sent"] == 0 and result["bytes"] == 0, "Error to HEAD emitted a body")
    return result


def _link(page, key, expected):
    item = _node(page, key)
    found, spec = urlsplit(item.attrs["href"]), urlsplit(expected)
    require(not found.scheme and not found.netloc and not found.fragment
            and found.path == spec.path and parse_qs(found.query, strict_parsing=True) == parse_qs(spec.query, strict_parsing=True),
            "Rendered attachment link didn't preserve the exact selected branch/tip/path on the same origin")
    return item.attrs["href"]


def _zip_verify(client, source, tip, path):
    expected = _stock_tree(client, source, tip)
    files, expanded = 0, 0
    with zipfile.ZipFile(path, "r") as pack:
        entries = pack.infolist()
        require(len(entries) == len(expected) and {i.filename for i in entries} == set(expected),
                "ZIP contents differ from the complete stock Git tree")
        for entry in entries:
            mode, kind, _ = expected[entry.filename]
            unix = (entry.external_attr >> 16) & 0xFFFF
            require(entry.create_system == 3, "ZIP did not preserve POSIX permissions")
            if kind == "tree":
                require(entry.is_dir() and stat.S_ISDIR(unix) and stat.S_IMODE(unix) == 0o755 and entry.file_size == 0,
                        "ZIP directory mode/shape differs from the Git tree")
                continue
            require(not entry.is_dir() and kind == "blob" and mode in ("100644", "100755")
                    and stat.S_ISREG(unix) and stat.S_IMODE(unix) == int(mode[-3:], 8),
                    "ZIP lost regular/executable file mode")
            expect_n, expect_hash = _stock_show(client, source, tip, entry.filename)
            with pack.open(entry) as stream:
                actual_n, actual_hash = _stream_hash(stream, MODEL_BYTES + 32)
            require(actual_n == expect_n == entry.file_size and actual_hash == expect_hash,
                    "ZIP file data differs from stock git show")
            files += 1
            expanded += actual_n
    return {"entries": len(entries), "files": files, "expanded_bytes": expanded, "sha256": _sha(path)}


def _inventory(path):
    # Read only the durable synthetic Git repository. This excludes logs,
    # ephemeral spools, web auth/SQLite and access-time updates from reads.
    result = {}
    for entry in sorted(path.rglob("*")):
        mode = entry.lstat().st_mode
        rel = entry.relative_to(path).as_posix()
        if stat.S_ISDIR(mode):
            result[rel] = ("dir", stat.S_IMODE(mode))
        else:
            require(stat.S_ISREG(mode), "Unexpected file type in disposable fixture")
            m = entry.stat()
            result[rel] = ("file", stat.S_IMODE(mode), m.st_size, m.st_mtime_ns, _sha(entry))
    return result


def _setup(edge, store, redaction, owner, reader):
    cookie, csrf = _login(edge, redaction, owner)
    _post(edge, "/users", cookie, csrf, username=reader[0], password=reader[1], role="reader")
    for slug in (ACTIVE, HIDDEN, ORDINARY, UNBORN):
        _post(edge, "/repos", cookie, csrf, slug=slug)
        if slug != ORDINARY:
            _post(edge, "/stream/enable", cookie, csrf, slug=slug)
        if slug != HIDDEN:
            _post(edge, "/access", cookie, csrf, slug=slug, username=reader[0], level="viewer")
    reader_cookie, reader_csrf = _login(edge, redaction, reader)
    _, token = store.issue_pat(reader[0], ACTIVE, "read", 1, "Download fence ordinary read PAT")
    token = reader[0], token
    redaction.account(token)
    return cookie, csrf, reader_cookie, reader_csrf, token


def run(work, app, nginx):
    root = work / "forge"
    root.mkdir(mode=0o700)
    owner, reader = ((name, secrets.token_urlsafe(27)) for name in ("fixture-owner", "fixture-reader"))
    redact = Redactor()
    for principal in (owner, reader):
        redact.account(principal)
    store = Store(root / "auth")
    store.bootstrap(*owner)
    cert, key = certpair(work)
    client = StockGit(work, cert, redact)
    source = _repo(client, work / "source")
    legacy = _repo(client, work / "legacy-src")
    private = _repo(client, work / "hidden-src")
    _text(source, "README.md", BASE_README)
    _text(source, EXEC, "#!/bin/sh\nprintf '%s\\n' 'Synthetic sample'\n")
    (source / EXEC).chmod(0o755)
    _text(source, "empty.txt", "")
    _text(source, OPTIONAL_TEXT, "Локальные параметры оснастки: ось C.\n")
    (source / MODEL).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    old_sha = make_blob(source / MODEL, 24, "noise")
    main_tip = client.commit(source, "Начальная 24 МиБ модель и исполняемый скрипт").decode("ascii")
    _text(legacy, "readme.txt", "Small ordinary repository still exports the original ZIP.\n")
    legacy_tip = client.commit(legacy, "Legacy archive baseline").decode("ascii")
    _text(private, "not-shared.txt", "Fixture hidden-only passage; never displayed to reader.\n")
    hidden_tip = client.commit(private, "Private catalog marker").decode("ascii")
    report = {"filesystem": _filesystem_type(work), "pages": {}, "operations": {},
              "git": client.cmd(work, "--version").stdout.decode("ascii").strip(),
              "note": "non-concurrent /proc process RSS sampled ~20ms; client/page cache excluded; disk spools allocated"}
    pages, operations = report["pages"], report["operations"]
    with serve(work / "edge", root, app, nginx, cert, key, "branch",
               delta_enabled=True, thin_enabled=True, branch_enabled=True) as edge:
        admin, csrf, viewer, viewer_csrf, git_read = _setup(edge, store, redact, owner, reader)
        client.push(source, edge, owner, slug=ACTIVE)
        client.push(legacy, edge, owner, slug=ORDINARY)
        client.push(private, edge, owner, slug=HIDDEN)
        client.cmd(source, "switch", "-c", FEATURE, main_tip)
        with (source / MODEL).open("r+b") as file:
            file.seek(4 * MIB + 123)
            file.write(b"Synthetic stock-model localized edit for branch selection.")
        new_sha = _sha(source / MODEL)
        _text(source, OPTIONAL_TEXT, "Локальные параметры оснастки: ось B, 144.\n")
        _text(source, "only-feature.txt", "Этого файла нет в main.\n")
        tip = client.commit(source, "Данные другой ветки и малый двоичный сдвиг").decode("ascii")
        client.push(source, edge, owner, slug=ACTIVE, branch=FEATURE)
        current = {MAIN: main_tip, "refs/heads/" + FEATURE: tip}
        require(old_sha != new_sha and _remote(client, work, edge, git_read) == current,
                "Distinct main and feature versions did not arrive over stock Git HTTPS")

        landing = _get(edge, f"/r/{ACTIVE}?" + urlencode({"branch": FEATURE}), viewer, pages, "feature_tree")
        require(_node(landing, "large-snapshot-branch").text() == FEATURE, "Viewer branch context wrong")
        raw_path = _urls("raw", ACTIVE, FEATURE, tip, path=MODEL)
        zip_path = _urls("archive.zip", ACTIVE, FEATURE, tip)
        _link(landing, "large-archive-link", zip_path)
        require(landing.find("large-raw-link") is None, "Repository root should not link an arbitrary file")
        file_page = _get(edge, _browse(ACTIVE, FEATURE, tip, view="file", path=MODEL), viewer, pages, "feature_file")
        raw_path = _link(file_page, "large-raw-link", raw_path)
        zip_path = _link(file_page, "large-archive-link", zip_path)
        require(file_page.find("large-file-preview") is None, "Large file HTML should still be metadata-only")
        raw_name = _disposition(MODEL_FALLBACK, MODEL_NAME)
        zip_name = f"{ACTIVE}-{tip[:12]}.zip"

        stable = _inventory(root / "repos" / (ACTIVE + ".git"))
        raw_len, raw_sha = _collect(edge, raw_path, viewer, operations, work / "feature-raw.step", "raw",
                                   "feature_raw", raw_name, MODEL_BYTES)
        require((raw_len, raw_sha) == _stock_show(client, source, tip, MODEL) == (MODEL_BYTES, new_sha),
                "Feature raw bytes disagreed with Git")
        _, main_sha = _collect(edge, _urls("raw", ACTIVE, "main", main_tip, path=MODEL), viewer, operations,
                              work / "main-raw.step", "raw", "main_raw", raw_name, MODEL_BYTES)
        require(main_sha == old_sha and main_sha != raw_sha == _stock_show(client, source, tip, MODEL)[1],
                "Selected feature/main blobs were not distinguished")
        zip_len, zip_sha = _collect(edge, zip_path, viewer, operations, work / "download.zip", "archive.zip",
                                   "feature_zip", _disposition(zip_name, zip_name))
        report["feature_archive"] = _zip_verify(client, source, tip, work / "download.zip")
        report["feature_archive"]["wire_bytes"] = zip_len
        require(report["feature_archive"]["sha256"] == zip_sha and
                "only-feature.txt" in _stock_tree(client, source, tip) and
                "only-feature.txt" not in _stock_tree(client, source, main_tip),
                "Exact complete branch ZIP not validated")
        empty = _urls("raw", ACTIVE, FEATURE, tip, path="empty.txt")
        _collect(edge, empty, viewer, operations, work / "empty", "raw", "empty_file",
                 _disposition("empty.txt", "empty.txt"), 0)
        require(_inventory(root / "repos" / (ACTIVE + ".git")) == stable and
                _remote(client, work, edge, git_read) == current,
                "GET/HEAD altered the durable Git refs or objects")

        for endpoint in (raw_path, zip_path):
            _deny(edge, "GET", endpoint, (401, 403, 404))
            _deny(edge, "HEAD", endpoint, (401, 403, 404))
            _deny(edge, "GET", endpoint, (401, 403, 404), account=git_read)
            ranged = _deny(edge, "GET", endpoint, (416,), cookie=viewer, headers={"Range": "bytes=0-63"})
            require(ranged["headers"].get("Accept-Ranges") == "none", "Range rejection failed to describe behavior")
        for method in ("GET", "HEAD"):
            for kind, file in (("raw", "not-shared.txt"), ("archive.zip", None)):
                _deny(edge, method, _urls(kind, HIDDEN, "main", hidden_tip, path=file), (403, 404),
                      cookie=viewer, forbidden=(hidden_tip, "Fixture hidden-only passage"))
            for kind, file in (("raw", "readme.txt"), ("archive.zip", None)):
                _deny(edge, method, _urls(kind, ORDINARY, "main", legacy_tip, path=file), (404,), cookie=viewer)
            for kind, file in (("raw", "readme.txt"), ("archive.zip", None)):
                _deny(edge, method, _urls(kind, UNBORN, "main", tip, path=file), (404,), cookie=viewer)
        unborn = _get(edge, "/r/" + UNBORN, viewer, pages, "unborn")
        require(unborn.find("large-archive-link") is None and unborn.find("large-raw-link") is None,
                "Unborn branch advertises a live download")
        legacy_name = f"{ORDINARY}-{legacy_tip[:12]}.zip"
        _collect(edge, _archive_legacy(ORDINARY, legacy_tip), viewer, operations,
                 work / "legacy.zip", "archive.zip", "old_zip",
                 _disposition(legacy_name, legacy_name, legacy=True), legacy=True)
        report["ordinary_old_archive"] = _zip_verify(client, legacy, legacy_tip, work / "legacy.zip")

        _text(source, "only-feature.txt", "Обновление ветки, модель не менялась.\n")
        refreshed = client.commit(source, "Изменилась только метаинформация выбранной ветки").decode("ascii")
        client.push(source, edge, owner, slug=ACTIVE, branch=FEATURE)
        require(_remote(client, work, edge, git_read) == {MAIN: main_tip, "refs/heads/" + FEATURE: refreshed},
                "Git branch did not advance before stale-pin checks")
        for target in (raw_path, zip_path):
            _deny(edge, "GET", target, (409,), cookie=viewer)
            _deny(edge, "HEAD", target, (409,), cookie=viewer)
        fresh = _urls("raw", ACTIVE, FEATURE, refreshed, path=MODEL)
        require(_packet(edge, "HEAD", fresh, cookie=viewer)["status"] == 200,
                "Current pin did not reauthorize identical bytes on advanced branch")

        client.cmd(source, "switch", "-c", REPEAT, refreshed)
        for file in LIMIT_FILES:
            (source / file).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copyfile(source / MODEL, source / file)
        capped_tip = client.commit(source, "Один и тот же blob под тремя именами").decode("ascii")
        official = _stock_tree(client, source, capped_tip)
        aliases = {official[path][2] for path in (MODEL, *LIMIT_FILES)}
        require(len(aliases) == 1 and (len(LIMIT_FILES) + 1) * MODEL_BYTES > 56 * MIB and
                int(client.cmd(source, "cat-file", "-s", aliases.pop()).stdout) == MODEL_BYTES,
                "Invalid repeated-path stock ZIP expanded-size fixture")
        client.push(source, edge, owner, slug=ACTIVE, branch=REPEAT)
        accepted_refs = {MAIN: main_tip, "refs/heads/" + FEATURE: refreshed, "refs/heads/" + REPEAT: capped_tip}
        require(_remote(client, work, edge, git_read) == accepted_refs,
                "Normal git rejected unique blob graph before we could test ZIP path-expanded budget")
        before_deny = _inventory(root / "repos" / (ACTIVE + ".git"))
        resource = _urls("archive.zip", ACTIVE, REPEAT, capped_tip)
        with Meter(edge) as sample:
            cap = _deny(edge, "GET", resource, (413,), cookie=viewer)
        operations["expanded_zip_refusal"] = sample.result
        _deny(edge, "HEAD", resource, (413,), cookie=viewer)
        require(cap["nginx_sent"] < 1024, "Repeated entries output a partial archive before rejection")
        still_raw = _urls("raw", ACTIVE, REPEAT, capped_tip, path=LIMIT_FILES[-1])
        result = _packet(edge, "HEAD", still_raw, cookie=viewer)
        require(result["status"] == 200 and result["headers"].get("Content-Length") == str(MODEL_BYTES)
                and result["nginx_sent"] == 0, "ZIP path expansion failure wrongly prevented ordinary raw access")
        require(_remote(client, work, edge, git_read) == accepted_refs and
                _inventory(root / "repos" / (ACTIVE + ".git")) == before_deny,
                "Failed ZIP check altered committed refs or durable object files")
        report["expanded_zip_control"] = {"paths": len(LIMIT_FILES) + 1, "same_blob_bytes": MODEL_BYTES,
                                          "minimum_expanded_bytes": (len(LIMIT_FILES) + 1) * MODEL_BYTES,
                                          "zip_http": cap["status"]}

        _post(edge, "/access", admin, csrf, slug=ACTIVE, username=reader[0], level="none")
        _deny(edge, "GET", fresh, (403, 404), cookie=viewer)
        _deny(edge, "HEAD", _urls("archive.zip", ACTIVE, FEATURE, refreshed), (403, 404), cookie=viewer)
        _post(edge, "/access", admin, csrf, slug=ACTIVE, username=reader[0], level="viewer")
        require(_packet(edge, "HEAD", fresh, cookie=viewer)["status"] == 200, "Restored grant did not restore expected access")
        _post(edge, "/logout", viewer, viewer_csrf)
        _deny(edge, "GET", fresh, (401, 403, 404), cookie=viewer)
        _deny(edge, "HEAD", _urls("archive.zip", ACTIVE, FEATURE, refreshed), (401, 403, 404), cookie=viewer)

        client.cmd(work, "clone", "--branch", FEATURE, edge.url(ACTIVE), "after-download", account=owner)
        final = work / "after-download"
        require(client.tip(final).decode("ascii") == refreshed and _sha(final / MODEL) == new_sha,
                "Viewer downloads interfered with ordinary Git clone content")
        client.cmd(final, "fsck", "--strict")
        edge.assert_clean(redact)
    client.cmd(work, "--git-dir", str(root / "repos" / (ACTIVE + ".git")), "fsck", "--strict")
    print("PASS real HTTPS branch-pinned raw/ZIP GET+HEAD; exact attachment headers, Git bytes/modes, no mutation or partial ZIP")
    print("PASS ordinary archive, unborn/hidden/stale/session/ACL/range controls and 72MiB duplicate-path expanded rejection")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, default=Path(os.environ.get(
        "RV_TEST_NGINX", "/usr/sbin/nginx")))
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--work-root", type=Path)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    measured = {name: _sha(HERE / name) for name in (
        "forge_server.py", "forge_large_download.py", "forge_large_download_routes.py",
        "forge_large_browse.py", "forge_large_ui.py", "forge_source_archive.py",
        "nginx-stream014.conf", "rv-blobstream", "rv-deltastream",
    ) if (HERE / name).is_file()}
    with tempfile.TemporaryDirectory(prefix="rv-large-git019-", dir=args.work_root) as tmp:
        work = Path(tmp).resolve()
        target = _qemu_checkout(HERE, work / "app-guest", args.qemu.resolve(strict=True)) if args.qemu else HERE
        sys.path.insert(0, str(target))
        report = run(work, target, args.nginx.resolve(strict=True))
    report["execution"] = "x86-64 native guests via QEMU" if args.qemu else "native"
    report["selected_source_sha256"] = measured
    if args.json:
        args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
