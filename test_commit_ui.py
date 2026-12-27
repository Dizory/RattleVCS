"""Commit timelines render native disclosures only for valid commit IDs."""
from email.message import Message
from html import escape, unescape
from urllib.parse import parse_qs, urlsplit
import re
import unittest

import forge_i18n as locale
from forge_ui import _commits, render


TIP = "ab12" * 10
PARENT = "cd34" * 10


class CommitUITests(unittest.TestCase):
    def assert_commit_codes(self, markup, oids):
        self.assertEqual(markup.count('<details class="commit-details">'), len(oids))
        self.assertEqual(
            re.findall(r'<code translate="no">([^<]+)</code>', markup),
            [text for oid in oids for text in (oid, f"git show {oid}")],
        )
        for oid in oids:
            self.assertIn(f'<code title="{oid}">{oid[:12]}</code>', markup)
        self.assertNotIn("<a ", markup)
        self.assertNotIn("<script", markup)

    def test_hash_and_clone_command_are_localized_and_standalone(self):
        items = [
            {"oid": TIP, "subject": '<script>subject; $(example)</script>',
             "branch": "fixture/branch", "path": "notes.txt", "url": "https://example.invalid"},
            {"oid": PARENT, "subject": "Previous change"},
        ]
        for lang, summary, full, command in (
            ("en", "Commit details for", "Full commit ID", "Run in your local clone"),
            ("ru", "Сведения о коммите", "Полный хеш коммита", "Выполнить в локальном клоне"),
        ):
            with self.subTest(lang=lang), locale.request(Message(), active=True, default=lang, path="/"):
                markup = _commits(items)
                self.assert_commit_codes(markup, [TIP, PARENT])
                for oid in (TIP, PARENT):
                    self.assertIn(f'<summary aria-label="{summary} {oid[:12]}">', markup)
                self.assertEqual(markup.count(f"<dt>{full}</dt>"), 2)
                self.assertEqual(markup.count(f"<dt>{command}</dt>"), 2)
                self.assertIn("&lt;script&gt;subject; $(example)&lt;/script&gt;", markup)
                for value in ("fixture/branch", "notes.txt", "https://example.invalid"):
                    self.assertNotIn(value, markup)

    def test_invalid_or_non_string_oids_keep_the_original_short_display(self):
        for oid in (None, "", TIP[:12], TIP[:-1], TIP + "a", TIP.upper(), "0" * 40,
                    TIP + "\n", TIP + "; example", '<img src="local-invalid">', TIP.encode(), int("1" * 40)):
            with self.subTest(oid=oid):
                markup = _commits([{"oid": oid, "subject": "Visible title"}])
                fallback = str(oid or "")
                self.assertIn(f'<code title="{escape(fallback)}">{escape(fallback[:12])}</code>', markup)
                self.assertIn('<span class="commit-subject">Visible title</span>', markup)
                self.assertNotIn("<details", markup)
                self.assertNotIn("git show ", markup)
                self.assertNotIn("<img", markup)

    def test_standard_large_and_pull_review_render_the_same_disclosure(self):
        base = {"slug": "fixture", "username": "reviewer", "role": "reader", "permission": "viewer"}
        rows = [{"oid": PARENT, "subject": "Reviewed change"}]
        snapshot = {"branch": "main", "tip": TIP, "commits": rows}
        review = {
            "pull": {"id": 1, "state": "open", "source": "feature", "target": "main",
                     "source_oid": PARENT, "target_oid": TIP, "title": "Review"},
            "current_source_oid": TIP,
            "current_target_oid": TIP,
            "commits": rows,
        }
        for page, data in (
            ("repo", {"snap": {**snapshot, "branches": ["main"]}}),
            ("large_repo", {"large_mode_enabled": True, "branch_heads": {"main": TIP}, "tip": TIP,
                            "browse": {**snapshot, "section": "history"}}),
            ("pull", review),
            ("pull", {**review, "large_mode_enabled": True, "large_pr_enabled": True}),
        ):
            with self.subTest(page=page, large=data.get("large_mode_enabled")):
                html = render(page, {**base, **data})
                timeline = re.search(r'<ol class="timeline">.*?</ol>', html, re.DOTALL)
                self.assertIsNotNone(timeline)
                self.assert_commit_codes(timeline[0], [PARENT])
                self.assertNotIn(f"git show {TIP}", html)
                self.assertNotIn('id="pull-merge"', html)


class VersionUITests(unittest.TestCase):
    path = "Чертежи/узел + 50% & контур.txt"
    oldest = "a" * 40
    before = "b" * 40
    mode = "100644"

    def show(self, large=False, *, version=None, deleted=False, empty=False, search=True):
        slug = "fixture"
        branch = "feature/work"
        base = dict(slug=slug, username="reviewer", role="reader", permission="viewer",
                    repo_search_enabled=search, branch=branch)
        changes = [
            dict(oid=TIP, subject="Restore", before=None, after=self.mode),
            dict(oid=PARENT, subject="Remove", before=self.mode, after=None),
            dict(oid=self.before, subject="<i>&", before=self.mode, after="100755"),
            dict(oid=self.oldest, subject="Start", before=None, after=self.mode),
        ]
        data = dict(tip=TIP, at_tip=not deleted, limited=True, version=version,
                    changes=[] if empty else changes[int(deleted):])
        if large:
            return render("large_repo", dict(base, large_mode_enabled=True, large_branches_enabled=True,
                          branch_heads={"main": PARENT, branch: TIP}, tip=TIP,
                          browse=dict(data, section="versions", path=tuple(self.path.split("/")))))
        return render("file_history", dict(base, path=self.path, versions=data))

    def test_correct_pins_on_added_modified_and_deleted_rows(self):
        for large in (False, True):
            html = self.show(large)
            self.assertIn("100644 → 100755", html)
            self.assertIn("&lt;i&gt;&amp;", html)
            self.assertNotIn("<i>", html)
            links = re.findall(r'class="version-open" href="([^"]+)"', html)
            self.assertEqual(len(links), 3)
            for url, oid in zip(links, (TIP, self.before, self.oldest)):
                target = urlsplit(unescape(url))
                self.assertEqual(target.path, "/r/fixture/" + ("large" if large else "history"))
                expected = {"branch": ["feature/work"], "path": [self.path], "rev": [oid]}
                expected.update({"view": ["versions"], "tip": [TIP]} if large else {"expected_tip": [TIP]})
                self.assertEqual(parse_qs(target.query), expected)
            self.assertNotIn('class="version-current"', self.show(large, deleted=True))
            self.assertIn('class="version-current"', self.show(large, empty=True))
            self.assertNotIn('class="version-open"', self.show(large, empty=True))
        # Without the optional search route a current-file link remains pinned.
        self.assertIn(f'&amp;rev={TIP}"', self.show(empty=True, search=False))

    def test_older_text_links_bypass_deletion_and_binary_never_displays_text(self):
        for large in (False, True):
            version = dict(oid=self.before, mode="100755", kind="text", text="one\n<script>")
            html = self.show(large, version=version)
            self.assertIn('id="L2"', html)
            self.assertIn('&lt;script&gt;', html)
            self.assertNotIn("<script>", html)
            self.assertNotIn(f"rev={PARENT}", html)
            self.assertIn(f"rev={TIP}", html)
            self.assertIn(f"rev={self.oldest}", html)
            for kind in ("binary", "large"):
                page = self.show(large, version=dict(version, kind=kind, text="hidden content"))
                self.assertNotIn("hidden content", page)
                self.assertNotIn('class="source-lines"', page)
                self.assertNotIn('id="large-raw-link"', page)


if __name__ == "__main__":
    unittest.main()
