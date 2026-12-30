#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify branch-level code analytics on a disposable paired native service."""
import datetime
import html
from pathlib import Path
import re
import runpy
import sys
import tempfile


ROOT = Path(__file__).parent
COLLAB = runpy.run_path(str(ROOT / "verify-native-collaboration.py"))
LIFE = runpy.run_path(str(ROOT / "verify-native-repository-lifecycle.py"))
REPO = "/r/insights-fixture"
INSIGHTS = REPO + "/insights"
BRANCH = "feature/analysis"


def check(condition, name):
    COLLAB["check"](condition, name)


def make_history(owner):
    browser = LIFE["Browser"]()
    browser.session = next(cookie for cookie in owner.cookie.split("; ") if cookie.startswith("__Host-rvsession="))
    token = LIFE["pat"](browser, "write", "insights-fixture")
    with tempfile.TemporaryDirectory(prefix="insights-git-") as raw:
        path = Path(raw)
        git = lambda *args: LIFE["git"](path, token, *args)
        git("clone", "-q", LIFE["remote"]("insights-fixture"), ".")

        def commit(file, message, author, ago):
            written = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=ago)
            (path / file).write_text(message + "\n", encoding="utf-8")
            git("add", file)
            git("commit", "-m", message, "--author", f"{author} <gitprivate@example.invalid>",
                "--date", written.isoformat(timespec="seconds"))
            return git("rev-parse", "HEAD")

        base = commit("base.txt", "Root from 42 days ago", "Original Author", 42)
        head = commit("main.txt", "Main-only improvement", "Main Author", 1)
        git("push", "-q", "origin", "HEAD:refs/heads/main")
        git("switch", "-c", BRANCH, base)
        commit("feature.txt", "Feature-only draft", "Feature Author", 2)
        git("switch", "-c", "topic/merged")
        side = commit("side.txt", "Merged side contribution", "Side Author", 1)
        git("switch", BRANCH)
        commit("second.txt", "Feature-only follow-up", "Feature Author", 1)
        git("merge", "--no-ff", "topic/merged", "-m", "Merge feature contributions")
        git("push", "-q", "origin", "HEAD:refs/heads/" + BRANCH)
        git("fsck", "--full")
    return head, side


def summary(page, total, period, contributors):
    for name, value in (("git-history-total", total), ("git-period-total", period),
                        ("git-contributor-count", contributors)):
        check(f'id="{name}">{value}<' in page, "git insights " + name)


def exercise(owner, ip):
    form = LIFE["form_fields"](owner.page("/"), "/repos", "csrf")
    check(owner.page("/repos", dict(form, slug="insights-fixture"), 303) == REPO, "registered insights repo")
    html_empty = owner.page(INSIGHTS)
    check("No branch has published commits." in html_empty, "clear empty-repository state")
    main_commit, side_commit = make_history(owner)

    weekly = owner.page(INSIGHTS + "?days=7")
    summary(weekly, 2, 1, 1)
    check("Main-only improvement" in weekly and "Main Author" in weekly
          and "Feature-only" not in weekly and "Root from 42 days ago" not in weekly,
          "selected days and default branch")
    check("Collaboration events" in weekly, "existing collaboration activity is still present")
    links = re.findall(r'href="([^"]+/commit/[^"]+)"', weekly)
    check(len(links) == 1 and main_commit in links[0], "pinned link for current first-parent commit")
    check("Main-only improvement" in owner.page(html.unescape(links[0])), "history link resolves")

    extended = owner.page(INSIGHTS + "?branch=main&days=90")
    summary(extended, 2, 2, 2)
    check("Root from 42 days ago" in extended and extended.count("<meter ") == 180, "90 days on both graphs")
    query = INSIGHTS + "?branch=feature%2Fanalysis&days=7"
    feature = owner.page(query)
    summary(feature, 5, 4, 3)
    check(all(text in feature for text in ("Feature Author", "Side Author", "Merged side contribution",
                                           'value="feature/analysis" selected')),
          "only reachable history counts, including the second parent")
    check("Main-only improvement" not in feature and "gitprivate@example.invalid" not in feature,
          "no other-branch work or author email in the analytics HTML")
    check(side_commit[:8] in feature and f"/commit/{side_commit}" not in feature, "non-linkable side commit has an ID")
    owner.page(INSIGHTS + "?branch=missing", status=404)
    owner.page(INSIGHTS + "?branch=..", status=400)
    owner.page(INSIGHTS + "?days=30", status=400)

    viewer = COLLAB["account"](owner, "insights-viewer", "reader", "viewer")
    viewer.page(query, status=404)
    COLLAB["grant"](owner, "insights-viewer", "viewer", REPO + "/settings")
    summary(viewer.page(query), 5, 4, 3)
    viewer.cookie = viewer.cookie.replace("__Host-rvlocale=en", "__Host-rvlocale=ru")
    check("История кода" in viewer.page(query), "Russian insights UI")
    COLLAB["grant"](owner, "insights-viewer", "none", REPO + "/settings")
    viewer.page(query, status=404)


if __name__ == "__main__":
    if sys.argv[1:] != ["127.0.0.1"]:
        sys.exit("Usage: verify-native-insights.py 127.0.0.1 < disposable-owner-password")
    owner = COLLAB["login"](sys.argv[1], "owner", sys.stdin.readline().rstrip("\r\n"))
    exercise(owner, sys.argv[1])
    print("Paired branch analytics verified with stock Git history, dates, contributors and ACLs.")
