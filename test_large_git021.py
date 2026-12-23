"""Private 0.21 Large PR acceptance on actual stock Git/Nginx HTTPS.

  python3 -B test_large_git021.py --work-root /path/to/disk
  python3 -B test_large_git021.py --work-root /path/to/disk --qemu /path/to/qemu-x86_64
  python3 -B test_large_git021.py --work-root /path/to/disk --extended

Only ephemeral localhost TLS, disposable Forge sessions and synthetic Git data.
No public service, hardware, or production credentials are used.
"""

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
from urllib.parse import urlsplit

from forge_auth import Store
from test_forge_roundtrip import require
from test_large_git014 import (HERE, MIB, Meter, Redactor, StockGit, _filesystem_type,
                               _qemu_checkout, _sha, certpair, make_blob, serve)
from test_large_git015 import _get, _login, _node, _post
from test_large_git016 import _repo, _text
from test_large_git017 import MAIN, _git_file, _ref, _refs_rows
from test_large_git019 import _inventory


ACTIVE = "large-pr-cad"
OTHER = "private-pr-sibling"
ORDINARY = "ordinary-pr-control"
SOURCE = "feature/work"
TARGET = "review/stable"
OLDER = "review/older"
COMBINED = "local/two-parents"
PAUSED = "feature/waiting"
MODEL = "CAD/synthetic.step"
RULE = "tech/параметры.txt"
EXEC = "scripts/check.sh"
MM = 24
READY = "Готов к слиянию"
ALREADY = "Изменения уже в целевой ветке"
STALE = "Сравнение устарело"
DIVERGED = "Ветки разошлись"
MERGED = "Слияние выполнено"
REGULAR_THREEWAY = "Можно создать коммит слияния"
TITLE = "Модель оснастки и режимы"
HIDDEN_TITLE = "Синтетическое закрытое описание другой команды"
HIDDEN_PATH = "private-layout.txt"
COMMENT = "Проверены настройки <режим> и модель. Комментарий читателя."


def _heads(client, cwd, edge, account, slug=ACTIVE):
    out = client.cmd(cwd, "ls-remote", "--refs", edge.url(slug), account=account).stdout
    return _refs_rows(out)


def _branch(name):
    return "refs/heads/" + name


def _url(slug, number=None):
    return f"/r/{slug}/pulls" + (f"/{number}" if number is not None else "")


def _refs_only(before, after, key, value):
    require(after == {**before, _branch(key): value}, "Request changed unapproved refs or missed target")


def _deny(edge, *, path, statuses, cookie=None, form=None, forbidden=()):
    reply = edge.call(path, cookie=cookie, form=form)
    require(reply.status in statuses, f"Scoped PR action returned HTTP {reply.status} instead of refusal")
    for term in forbidden:
        require(term.encode("utf-8") not in reply.body, "Scoped private PR refusal revealed fixture details")
    return reply


def _open(edge, session, slug, source, target, title):
    cookie, csrf = session
    reply = edge.call("/pulls/create", cookie=cookie, form={"csrf": csrf, "slug": slug, "source": source,
                     "target": target, "title": title, "description": "Синтетическое сравнение веток."})
    require(reply.status == 303, f"Real authenticated PR creation failed with HTTP {reply.status}")
    got = urlsplit(reply.headers.get("Location", ""))
    match = re.fullmatch(re.escape(_url(slug)) + r"/([1-9][0-9]*)", got.path)
    require(match is not None and not (got.scheme or got.netloc or got.query or got.fragment),
            "Create did not redirect to its exact same-repo record")
    return int(match.group(1))


def _merge_args(session, slug, number, source, target):
    return dict(csrf=session[1], slug=slug, id=str(number), expected_source=source, expected_target=target)


def _merge(edge, session, slug, number, source, target):
    reply = edge.call("/pulls/merge", cookie=session[0], form=_merge_args(session, slug, number, source, target))
    require(reply.status == 303 and reply.headers.get("Location") == _url(slug, number),
            f"Real approved stock-ref publication failed: HTTP {reply.status}")


def _close(edge, session, slug, number):
    _post(edge, "/pulls/close", session[0], session[1], slug=slug, id=str(number))


def _state(page):
    return _node(page, "pull-comparison-state").text().strip()


def _classes(page, attr):
    return [node for node in page.walk() if attr in node.attrs.get("class", "").split()]


def _pinned(client, source_dir, page, expected_state, source, target, *, allow_merge):
    require(_state(page) == expected_state, "Range display doesn't match expected pinned branch relation")
    require(_node(page, "pull-source-oid").text() == source and _node(page, "pull-target-oid").text() == target,
            "Visible compared commits do not match exact Git refs")
    sets = _classes(page, "pull-metrics")
    require(len(sets) == 1, "Browser lost the actual ahead/behind comparison")
    got = tuple(int(item.text()) for item in sets[0].walk("dd"))
    expected = tuple(map(int, client.cmd(source_dir, "rev-list", "--left-right", "--count",
                                         source + "..." + target).stdout.split()))
    require(got == expected, "Displayed ahead/behind differs from stock git rev-list")
    merge = page.find("pull-merge")
    require((merge is not None) is allow_merge, "Merge action inconsistent with role and current review state")
    if merge:
        form = {i.attrs.get("name"): i.attrs.get("value") for i in merge.walk("input")}
        require(form.get("expected_source") == source and form.get("expected_target") == target and
                bool(form.get("csrf")), "Rendered merge form did not carry exact reviewed pins")


def _diff_check(client, source, page, tip, old):
    entries = client.cmd(source, "diff", "--no-renames", "--name-status", "-z", old, tip).stdout.rstrip(b"\0").split(b"\0")
    require(len(entries) % 2 == 0, "Stock Git did not give a plain status/path fixture")
    oracle = {path.decode("utf-8"): mode.decode("ascii") for mode, path in zip(entries[::2], entries[1::2])}
    listing = _classes(page, "changes-list")
    require(len(listing) == 1, "Changed paths did not render for large comparison")
    actual = {}
    labels = {"A": "Добавлен", "D": "Удалён", "M": "Изменён"}
    for row in listing[0].walk("li"):
        code = next(row.walk("code"))
        state = _classes(row, "change-state")
        require(len(state) == 1 and code.text() not in actual, "Duplicate or missing comparison path status")
        actual[code.text()] = state[0].text()
    require(actual == {name: labels[status] for name, status in oracle.items()},
            "Large PR changed paths/status differ from stock Git")
    patches = _classes(page, "pr-diff")
    chosen = [node for node in patches if RULE in node.text()]
    require(len(chosen) == 1 and 0 < len(patches) <= 8,
            "Representative real text patch missing or patch budget exceeded")
    stock = client.cmd(source, "diff", "--no-color", old, tip, "--", RULE).stdout.decode("utf-8")
    for line in ("-ось=A", "+ось=C"):
        require(line in stock and line in chosen[0].text(), "Actual small patch didn't match git diff")
    oversized = [item for item in listing[0].walk("li") if next(item.walk("code")).text() == MODEL]
    require(len(oversized) == 1 and "слишком большой" in oversized[0].text() and not _classes(oversized[0], "diff-content"),
            "24 MiB file was unexpectedly rendered as a text patch")
    require("100644 → 100755" in listing[0].text(), "Mode-only change was not shown")
    require("Построчное сравнение показано не для всех файлов" in page.text(),
            "Bounded/clipped diff limitation was not communicated")
    return dict(paths=len(actual), shown_text_patches=len(patches), stock_binary_bytes=MM * MIB)


def _rows(store):
    # Narrow read-only snapshot of logical PR data in the disposable fixture,
    # not volatile WAL/mtime bytes and no personal or authentication records.
    with store._connection(snapshot=True) as db:
        return tuple(tuple(sorted((tuple(row) for row in db.execute("SELECT * FROM " + table)), key=repr))
                     for table in ("pull_requests", "pull_request_comments", "pull_request_merges"))


def _set_mode(path, executable):
    path.chmod(0o755 if executable else 0o644)


def _ordinary_seed(client, work, edge, actor):
    src = _repo(client, work / "ordinary-source")
    _text(src, "README.md", "Legacy-small comparison baseline.\n")
    base = client.commit(src, "Ordinary baseline").decode("ascii")
    client.push(src, edge, actor, slug=ORDINARY)
    _text(src, "target-item.txt", "Only the target branch adds this file.\n")
    target = client.commit(src, "Ordinary target unique commit").decode("ascii")
    client.push(src, edge, actor, slug=ORDINARY)
    client.cmd(src, "switch", "-c", "legacy/feature", base)
    _text(src, "other-item.txt", "Only the ordinary source branch adds this file.\n")
    feature = client.commit(src, "Ordinary feature unique commit").decode("ascii")
    client.push(src, edge, actor, slug=ORDINARY, branch="legacy/feature")
    return src, target, feature


def _ordinary_legacy_merge(client, work, edge, owner, session, seed, pages):
    src, target, feature = seed
    ordinary = _open(edge, session, ORDINARY, "legacy/feature", "main", "Обычный трёхсторонний PR")
    page = _get(edge, _url(ORDINARY, ordinary), session[0], pages, "ordinary_threeway_flag_off")
    require(page.find("large-pr-policy") is None, "Feature switch leaked into ordinary repository UX")
    _pinned(client, src, page, REGULAR_THREEWAY, feature, target, allow_merge=True)
    _merge(edge, session, ORDINARY, ordinary, feature, target)
    live = _heads(client, work, edge, owner, ORDINARY)
    require(live[MAIN] not in (target, feature) and live[_branch("legacy/feature")] == feature,
            "Ordinary repository failed to preserve its old three-way behavior")
    client.cmd(work, "clone", edge.url(ORDINARY), "ordinary-threeway", account=owner)
    clone = work / "ordinary-threeway"
    parents = client.cmd(clone, "rev-list", "--parents", "-n1", "HEAD").stdout.decode().split()
    require(parents == [live[MAIN], target, feature] and
            (clone / "other-item.txt").is_file() and (clone / "target-item.txt").is_file(),
            "Stock clone didn't preserve ordinary legacy two-parent merge")
    client.cmd(clone, "fsck", "--strict")
    return {"actual_parents": parents[1:], "ordinary_generated_commit": live[MAIN]}


def _accounts(edge, redaction, owner, writer, viewer, outsider):
    admin = _login(edge, redaction, owner)
    for name in (ACTIVE, OTHER, ORDINARY):
        _post(edge, "/repos", *admin, slug=name)
        if name != ORDINARY:
            _post(edge, "/stream/enable", *admin, slug=name)
    for user, role in ((writer, "writer"), (viewer, "reader"), (outsider, "reader")):
        _post(edge, "/users", *admin, username=user[0], password=user[1], role=role)
    for user, slug, level in ((writer, ACTIVE, "contributor"), (viewer, ACTIVE, "viewer"),
                              (outsider, OTHER, "viewer"), (viewer, ORDINARY, "viewer")):
        _post(edge, "/access", *admin, username=user[0], level=level, slug=slug)
    return admin, *(_login(edge, redaction, principal) for principal in (writer, viewer, outsider))


def _hidden_seed(client, work, edge, owner, admin):
    source = _repo(client, work / "hidden-source")
    _text(source, "README.md", "Separate owned fixture.\n")
    client.commit(source, "Hidden small original")
    client.push(source, edge, owner, slug=OTHER)
    client.cmd(source, "switch", "-c", "hidden/isolated")
    _text(source, HIDDEN_PATH, "Owned by another synthetic permission scope.\n")
    hidden = client.commit(source, "Hidden another synthetic stock DAG").decode("ascii")
    client.push(source, edge, owner, slug=OTHER, branch="hidden/isolated")
    return _open(edge, admin, OTHER, "hidden/isolated", "main", HIDDEN_TITLE), hidden


def _make_model(source, client, edge, owner):
    _text(source, "README.md", "# Синтетическая оснастка\nПроверка безопасного показа больших изменений.\n")
    _text(source, RULE, "единицы=миллиметры\nось=A\nциклы=2\n")
    _text(source, EXEC, "#!/bin/sh\nprintf '%s\\n' 'Synthetic stock fixture'\n")
    _set_mode(source / EXEC, executable=False)
    (source / MODEL).parent.mkdir(mode=0o700, parents=True)
    old_sha = make_blob(source / MODEL, MM, "noise")
    base = client.commit(source, "Исходная модель 24 МиБ").decode("ascii")
    client.push(source, edge, owner, slug=ACTIVE)
    client.cmd(source, "switch", "-c", TARGET, base)
    client.push(source, edge, owner, slug=ACTIVE, branch=TARGET)
    client.cmd(source, "switch", "-c", SOURCE, base)
    _text(source, RULE, "единицы=миллиметры\nось=C\nциклы=2\n")
    _set_mode(source / EXEC, executable=True)
    with (source / MODEL).open("r+b") as body:
        body.seek(5 * MIB + 123)
        body.write(b"Synthetic model changed on feature branch.")
    new_sha = _sha(source / MODEL)
    for n in range(10):
        _text(source, f"z-example/row-{n:02d}.txt", f"Небольшой синтетический режим {n}.\n")
    feature = client.commit(source, "Изменена большая модель и режим C").decode("ascii")
    client.push(source, edge, owner, slug=ACTIVE, branch=SOURCE)
    require(old_sha != new_sha and _heads(client, source, edge, owner) ==
            {MAIN: base, _branch(TARGET): base, _branch(SOURCE): feature},
            "Large synthetic nested fixture did not publish exact refs")
    return base, feature, old_sha, new_sha


def run(work, app, nginx, extended):
    root, empty = work / "forge", work / "source"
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
    source = _repo(client, empty)
    profile = {"history_enabled": True} if extended else {}
    common = dict(delta_enabled=True, thin_enabled=True, branch_enabled=True, **profile)
    report = {"filesystem": _filesystem_type(work), "extended_history": extended,
              "git": client.cmd(work, "--version").stdout.decode("ascii").strip(),
              "pages": {}, "operations": {},
              "note": "non-concurrent elapsed wall time and sampled process-tree RSS; not CPU or production quota"}
    pages, operations = report["pages"], report["operations"]
    objects = root / "repos" / (ACTIVE + ".git") / "objects"

    with serve(work / "edge", root, app, nginx, cert, key, "branch", large_pr_enabled=True, **common) as edge:
        admin, author, reader, unrelated = _accounts(edge, redaction, owner, writer, viewer, outsider)
        base, feature, old_sha, new_sha = _make_model(source, client, edge, owner)
        if extended:
            _post(edge, "/large/history/enable", *admin, slug=ACTIVE, confirm="extended")
        ordinary_seed = _ordinary_seed(client, work, edge, owner)
        foreign, foreign_tip = _hidden_seed(client, work, edge, owner, admin)
        outsider_page = _get(edge, _url(OTHER, foreign), unrelated[0], pages, "owner_granted_sibling")
        require(HIDDEN_TITLE in outsider_page.text() and HIDDEN_PATH in outsider_page.text(),
                "Hidden scope fixture did not produce its genuine private comparison")
        listing = _get(edge, _url(ACTIVE), author[0], pages, "writer_list")
        form = _node(listing, "pull-create")
        options = {o.attrs.get("value") for o in form.walk("option")}
        require(set((SOURCE, TARGET)) <= options and "hidden/isolated" not in options,
                "Large create form contains wrong namespace/branches")
        require(_node(listing, "large-pr-policy") is not None, "Large FF-only description not reflected on UI")
        readonly = _get(edge, _url(ACTIVE), reader[0], pages, "viewer_list")
        require(readonly.find("pull-create") is None, "Viewer unexpectedly has create control")
        result = _open(edge, author, ACTIVE, SOURCE, TARGET, TITLE)
        approved = _heads(client, work, edge, owner)
        expected_old = {MAIN: base, _branch(TARGET): base, _branch(SOURCE): feature}
        require(approved == expected_old, "PR creation changed stock refs before merge")
        # Independent reader clone before any PR publication: each of the
        # reviewed branch tips really contains its own complete audited blob.
        client.cmd(work, "clone", "--branch", TARGET, edge.url(ACTIVE), "before-ff", account=viewer)
        before_clone = work / "before-ff"
        require(client.tip(before_clone).decode("ascii") == base and
                _ref(client, before_clone, "refs/remotes/origin/" + SOURCE) == feature,
                "Pre-PR stock clone disagrees with exact reviewed source/target refs")
        _git_file(client, work, before_clone, base, MODEL, MM, old_sha)
        _git_file(client, work, before_clone, feature, MODEL, MM, new_sha)
        client.cmd(before_clone, "fsck", "--strict")
        report["before_publication_clone"] = {"source": feature, "target": base}
        with Meter(edge) as sample:
            writer_page = _get(edge, _url(ACTIVE, result), author[0], pages, "pinned_ff_review")
        operations["compare"] = sample.result
        _pinned(client, source, writer_page, READY, feature, base, allow_merge=True)
        report["diff"] = _diff_check(client, source, writer_page, feature, base)
        current_viewer = _get(edge, _url(ACTIVE, result), reader[0], pages, "pinned_viewer")
        _pinned(client, source, current_viewer, READY, feature, base, allow_merge=False)
        require(current_viewer.find("pull-comment") is not None, "Viewer review can no longer comment")

        snapshot = _rows(store)
        _deny(edge, path="/pulls/merge", cookie=reader[0], form=_merge_args(reader, ACTIVE, result, feature, base),
              statuses=(403, 404))
        _deny(edge, path="/pulls/create", cookie=reader[0], statuses=(403, 404),
              form=dict(csrf=reader[1], slug=ACTIVE, source=SOURCE, target=TARGET, title="Viewer cannot create"))
        _deny(edge, path=_url(ACTIVE, result), statuses=(403, 404),
              cookie=unrelated[0], forbidden=(TITLE, MODEL, feature))
        _deny(edge, path=_url(OTHER, foreign), statuses=(403, 404), cookie=reader[0],
              forbidden=(HIDDEN_TITLE, HIDDEN_PATH, foreign_tip))
        _deny(edge, path=_url(ACTIVE, result), statuses=(401, 403, 404), forbidden=(TITLE, MODEL, feature))
        _deny(edge, path=_url(ACTIVE, result) + "?oid=" + foreign_tip, statuses=(400, 404), cookie=author[0],
              forbidden=(HIDDEN_PATH, HIDDEN_TITLE, foreign_tip))
        _deny(edge, path="/pulls/create", cookie=author[0], statuses=(404,),
              form=dict(csrf=author[1], slug=ACTIVE, source="hidden/isolated", target=TARGET, title="Unknown branch"))
        _deny(edge, path="/pulls/merge", cookie=author[0], form=_merge_args(author, ACTIVE, result, foreign_tip, base),
              statuses=(409,), forbidden=(HIDDEN_PATH, HIDDEN_TITLE, foreign_tip))
        require(_rows(store) == snapshot and _heads(client, work, edge, owner) == approved,
                "Denied scope or wrong pin mutated PR state or refs")

        _post(edge, "/pulls/comment", *reader, slug=ACTIVE, id=str(result), body=COMMENT)
        after_comment = _get(edge, _url(ACTIVE, result), author[0], pages, "reader_comment")
        require(COMMENT in after_comment.text() and not list(after_comment.walk("режим")),
                "Viewer comment was not faithfully rendered as plain text")
        old_objects = _inventory(objects)
        with Meter(edge) as sample:
            _merge(edge, author, ACTIVE, result, feature, base)
        operations["first_ff"] = sample.result
        after = _heads(client, work, edge, owner)
        _refs_only(approved, after, TARGET, feature)
        require(_inventory(objects) == old_objects, "Fast-forward published or replaced Git objects")
        page = _get(edge, _url(ACTIVE, result), reader[0], pages, "first_merged")
        require(_state(page) == MERGED and "Новый коммит не создан" in page.text()
                and list(_classes(page, "pull-merged-head"))[0].text().endswith(feature),
                "Merged status did not certify the exact pre-existing source tip")

        # Equal pairs are intentionally no-ops and rejected at creation
        # by the unchanged database rules; do not seed an impossible PR row.
        matched = client.cmd(source, "rev-list", "--left-right", "--count",
                             feature + "..." + feature).stdout.split()
        stable_rows = _rows(store)
        _deny(edge, path="/pulls/create", statuses=(409,), cookie=author[0],
              form=dict(csrf=author[1], slug=ACTIVE, source=SOURCE, target=TARGET, title="Равные вершины"))
        require(matched == [b"0", b"0"] and _rows(store) == stable_rows and
                _heads(client, work, edge, owner) == after,
                "Equal stock tips did not get a clean no-op PR refusal")
        client.cmd(source, "push", edge.url(ACTIVE), base + ":" + _branch(OLDER), account=owner)
        behind = _open(edge, author, ACTIVE, OLDER, TARGET, "Отстающая исходная ветка")
        bp = _get(edge, _url(ACTIVE, behind), author[0], pages, "source_behind")
        _pinned(client, source, bp, ALREADY, base, feature, allow_merge=False)

        # The source and target stale witnesses are independent; both are
        # exact old Git ancestors, not a random pinned object or fake diff.
        _text(source, "source-note.txt", "Ветка исходника: первое изменение.\n")
        s1 = client.commit(source, "Первое продвижение feature").decode("ascii")
        client.push(source, edge, owner, slug=ACTIVE, branch=SOURCE)
        source_stale = _open(edge, author, ACTIVE, SOURCE, TARGET, "Проверка изменения исходной")
        _pinned(client, source, _get(edge, _url(ACTIVE, source_stale), author[0], pages, "source_before"),
                READY, s1, feature, allow_merge=True)
        _text(source, "source-note.txt", "Ветка исходника: второе изменение.\n")
        s2 = client.commit(source, "Второе продвижение feature").decode("ascii")
        client.push(source, edge, owner, slug=ACTIVE, branch=SOURCE)
        before = _heads(client, work, edge, owner)
        page = _get(edge, _url(ACTIVE, source_stale), author[0], pages, "source_stale")
        _pinned(client, source, page, STALE, s1, feature, allow_merge=False)
        require(s2 in page.text(), "Stale PR didn't display actual current source stock commit")
        _deny(edge, path="/pulls/merge", statuses=(409,), cookie=author[0],
              form=_merge_args(author, ACTIVE, source_stale, s1, feature))
        require(_heads(client, work, edge, owner) == before, "Stale source merge moved a Git ref")
        _close(edge, author, ACTIVE, source_stale)

        target_stale = _open(edge, author, ACTIVE, SOURCE, TARGET, "Проверка изменения целевой")
        _pinned(client, source, _get(edge, _url(ACTIVE, target_stale), author[0], pages, "target_before"),
                READY, s2, feature, allow_merge=True)
        client.cmd(source, "switch", TARGET)
        client.cmd(source, "reset", "--hard", feature)
        _text(source, "target-note.txt", "Собственная версия целевой ветки.\n")
        t1 = client.commit(source, "Независимое продвижение review").decode("ascii")
        client.push(source, edge, owner, slug=ACTIVE, branch=TARGET)
        before = _heads(client, work, edge, owner)
        page = _get(edge, _url(ACTIVE, target_stale), author[0], pages, "target_stale")
        _pinned(client, source, page, STALE, s2, feature, allow_merge=False)
        require(t1 in page.text(), "Stale PR didn't display actual current target stock commit")
        _deny(edge, path="/pulls/merge", statuses=(409,), cookie=author[0],
              form=_merge_args(author, ACTIVE, target_stale, s2, feature))
        require(_heads(client, work, edge, owner) == before, "Stale target merge moved a Git ref")
        _close(edge, author, ACTIVE, target_stale)

        diverged = _open(edge, author, ACTIVE, SOURCE, TARGET, "Разошедшиеся обычные коммиты")
        page = _get(edge, _url(ACTIVE, diverged), author[0], pages, "diverged")
        _pinned(client, source, page, DIVERGED, s2, t1, allow_merge=False)
        require("только fast-forward" in page.text() and "Создать коммит слияния" not in page.text(),
                "Large divergence UI advertised unsupported PR merge")
        _deny(edge, path="/pulls/merge", statuses=(409,), cookie=author[0],
              form=_merge_args(author, ACTIVE, diverged, s2, t1))
        require(_heads(client, work, edge, owner) == before, "Diverged FF refusal moved a branch")

        # Type-check the path through a real two-parent Git history. Target
        # is the second parent, so a first-parent-only comparator would not
        # certify this as a legitimate fast-forward. Forge adds no new commit.
        client.cmd(source, "switch", "-c", COMBINED, s2)
        client.cmd(source, "-c", "user.name=Stock Fixture", "-c", "user.email=fixture@example.invalid",
                   "merge", "--no-ff", "-m", "Two-parent merge performed by stock Git only", TARGET)
        pair = client.cmd(source, "rev-list", "--parents", "-n1", "HEAD").stdout.decode().split()
        combined = pair[0]
        require(pair == [combined, s2, t1], "Local Git did not produce requested first/second parent order")
        client.push(source, edge, owner, slug=ACTIVE, branch=COMBINED)
        before = _heads(client, work, edge, owner)
        two = _open(edge, author, ACTIVE, COMBINED, TARGET, "Существующий коммит с двумя родителями")
        page = _get(edge, _url(ACTIVE, two), author[0], pages, "two_parents_ready")
        _pinned(client, source, page, READY, combined, t1, allow_merge=True)

        _post(edge, "/access", *admin, slug=ACTIVE, username=writer[0], level="none")
        rows_before = _rows(store)
        _deny(edge, path="/pulls/merge", statuses=(403, 404), cookie=author[0],
              form=_merge_args(author, ACTIVE, two, combined, t1))
        require(_rows(store) == rows_before and _heads(client, work, edge, owner) == before,
                "Revoked author's request changed a ref or receipt")
        _pinned(client, source, _get(edge, _url(ACTIVE, two), admin[0], pages, "after_revoke"),
                READY, combined, t1, allow_merge=True)
        old_objects = _inventory(objects)
        with Meter(edge) as sample:
            _merge(edge, admin, ACTIVE, two, combined, t1)
        operations["second_parent_ff"] = sample.result
        after = _heads(client, work, edge, owner)
        _refs_only(before, after, TARGET, combined)
        require(_inventory(objects) == old_objects, "FF to existing 2-parent commit wrote new Git objects")
        client.cmd(work, "clone", "--branch", TARGET, edge.url(ACTIVE), "after-ff", account=owner)
        clone = work / "after-ff"
        require(client.cmd(clone, "rev-list", "--parents", "-n1", "HEAD").stdout.decode().split() == pair,
                "Stock clone lost the exact originally existing merge DAG")
        _git_file(client, work, clone, base, MODEL, MM, old_sha)
        _git_file(client, work, clone, combined, MODEL, MM, new_sha)
        client.cmd(clone, "fsck", "--strict")
        report["existing_stock_parents"] = pair

        client.cmd(source, "switch", "-c", PAUSED, combined)
        _text(source, "waiting.txt", "Valid pending stock branch for the pause exercise.\n")
        waiting = client.commit(source, "Готовая ветка для проверки выключения флага").decode("ascii")
        client.push(source, edge, owner, slug=ACTIVE, branch=PAUSED)
        paused = _open(edge, admin, ACTIVE, PAUSED, TARGET, "Ожидает после выключения")
        _pinned(client, source, _get(edge, _url(ACTIVE, paused), admin[0], pages, "before_flag_off"),
                READY, waiting, combined, allow_merge=True)
        frozen_refs = _heads(client, work, edge, owner)
        frozen_rows = _rows(store)
        frozen_objects = _inventory(objects)
        edge.assert_clean(redaction)

    with serve(work / "flag-off", root, app, nginx, cert, key, "branch", **common) as edge:
        for path in (_url(ACTIVE), _url(ACTIVE, paused)):
            _deny(edge, path=path, statuses=(409,), cookie=admin[0], forbidden=(waiting, "Ожидает после выключения"))
        for path, data in (
            ("/pulls/merge", _merge_args(admin, ACTIVE, paused, waiting, combined)),
            ("/pulls/comment", dict(csrf=admin[1], slug=ACTIVE, id=str(paused), body="Not applied while off")),
            ("/pulls/create", dict(csrf=admin[1], slug=ACTIVE, source=PAUSED, target=TARGET, title="Never queued")),
        ):
            _deny(edge, path=path, statuses=(409,), cookie=admin[0], form=data)
        require(_rows(store) == frozen_rows and _heads(client, work, edge, owner) == frozen_refs and
                _inventory(objects) == frozen_objects, "Turning the Large PR feature off altered durable PR/Git data")
        report["ordinary_control"] = _ordinary_legacy_merge(client, work, edge, owner, admin, ordinary_seed, pages)
        edge.assert_clean(redaction)

    with serve(work / "flag-restored", root, app, nginx, cert, key, "branch", large_pr_enabled=True, **common) as edge:
        _pinned(client, source, _get(edge, _url(ACTIVE, paused), admin[0], pages, "after_flag_on"),
                READY, waiting, combined, allow_merge=True)
        require(_heads(client, work, edge, owner) == frozen_refs and _inventory(objects) == frozen_objects,
                "Turning the feature on replayed an operation or changed refs")
        edge.assert_clean(redaction)
    client.cmd(work, "--git-dir", str(objects.parent), "fsck", "--strict")
    print("PASS real stock HTTPS/nested 24MiB Large PR: exact pinned comparison + bounded diffs, viewer comment, private scope, no new Git objects")
    print("PASS equal/ahead/behind/diverged; stale source+target; existing second-parent fast-forward; revoked author")
    print("PASS feature-off preserves refs+PR state, restart does not replay; existing ordinary three-way path remained operational")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, default=Path(os.environ.get(
        "RV_TEST_NGINX", "/usr/sbin/nginx")))
    parser.add_argument("--work-root", type=Path)
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--extended", action="store_true", help="Exercise activated extended history on an existing Large repo")
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    measured = {name: _sha(HERE / name) for name in (
        "forge_server.py", "forge_pull_routes.py", "forge_pr.py", "forge_large_compare.py",
        "forge_large_pr_publish.py", "forge_large_multi.py", "forge_large_graph.py",
        "forge_ui.py", "nginx-forge.conf", "nginx-stream014.conf", "rv-blobstream", "rv-deltastream",
    ) if (HERE / name).is_file()}
    with tempfile.TemporaryDirectory(prefix="rv-large-git021-", dir=args.work_root) as tmp:
        work = Path(tmp).resolve()
        target = _qemu_checkout(HERE, work / "app-guest", args.qemu.resolve(strict=True)) if args.qemu else HERE
        sys.path.insert(0, str(target))
        report = run(work, target, args.nginx.resolve(strict=True), args.extended)
    report["execution"] = "x86-64 native guests via QEMU" if args.qemu else "native"
    report["selected_source_sha256"] = measured
    if args.json:
        args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
