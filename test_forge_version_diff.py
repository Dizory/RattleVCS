"""History comparisons are complete, pinned to both snapshots and bounded."""
from email.message import Message
from html import unescape
from pathlib import Path
import tempfile
import unittest
from urllib.parse import parse_qs, urlsplit

import forge_i18n
from forge_compare import version_hunks
from forge_ui import _versions_panel
from test_forge_git import TEST_GIT, git


OLD, NEW, TIP, DELETED = (digit * 40 for digit in "abcd")
BRANCH = "feature/цех+1"
PATH = "src/часть + #1 & <2>.rs"
MODE = "100644"


def snapshot(oid, text, *, mode=MODE, kind="text"):
    return {"oid": oid, "text": text, "mode": mode, "kind": kind, "size": len(text.encode())}


def page(before=None, after=None, *, large=False, single=False):
    changes = [
        {"oid": NEW, "after": MODE, "subject": "Правка <style> & 'x'"},
        {"oid": DELETED, "before": MODE, "subject": "Delete"},
    ]
    if not single:
        changes.append({"oid": OLD, "after": MODE, "subject": "Добавление"})
    data = {"tip": TIP, "changes": changes, "version": after, "base": before}
    with forge_i18n.request(Message(), active=True, default="ru", path="/r/repo"):
        return _versions_panel({"slug": "repo"}, data, BRANCH, PATH, large=large)


class FileComparison(unittest.TestCase):
    def test_selects_existing_versions_only_and_skips_deletions(self):
        html = page()
        self.assertIn(f'<option value="{OLD}" selected>{OLD[:7]} · ', html)
        self.assertIn(f'<option value="{NEW}" selected>', html)
        self.assertNotIn(f'value="{DELETED}"', html)
        self.assertNotIn("<style>", html)
        self.assertIn("Правка &lt;style&gt; &amp;", html)
        self.assertNotIn("version-picker", page(single=True))
        self.assertIn("version-previous", page(after=snapshot(NEW, "new")))
        self.assertNotIn("version-previous", page(after=snapshot(OLD, "old")))

    def test_colliding_prefixes_and_keyboard_navigation(self):
        other = OLD[:7] + "1" * 33
        html = page(snapshot(OLD, "a\nb\n"), snapshot(other, "y\nz\n"))
        for oid in (OLD, other):
            self.assertIn(f'<option value="{oid}" selected>{oid[:8]}', html)
            self.assertIn(oid + '#L1" aria-label=', html)
            self.assertIn(oid + '#L2" tabindex="-1"', html)

    def test_reverse_pinned_links_and_line_numbers(self):
        for large in (False, True):
            with self.subTest(large=large):
                html = page(snapshot(NEW, "one\n<script>\n"), snapshot(OLD, "one\nдва\n"), large=large)
                self.assertIn("<code>-&lt;script&gt;</code>", html)
                self.assertNotIn("<script>", html)
                self.assertIn("<code>+два</code>", html)
                links = [urlsplit(unescape(part.split('"', 1)[0])) for part in html.split('href="')[1:]]
                by_line = [link for link in links if link.fragment == "L2"]
                self.assertEqual(len(by_line), 2)
                for link, rev in zip(by_line, (NEW, OLD)):
                    query = parse_qs(link.query)
                    self.assertEqual(query.pop("rev"), [rev])
                    self.assertEqual(query.pop("branch"), [BRANCH])
                    self.assertEqual(query.pop("path"), [PATH])
                    self.assertEqual(query.pop("tip" if large else "expected_tip"), [TIP])
                    self.assertEqual(query, {"view": ["versions"]} if large else {})
                swap, = [parse_qs(link.query) for link in links if "&base=" in link.query]
                self.assertEqual((swap["base"], swap["rev"]), ([OLD], [NEW]))

    def test_same_revision_or_no_path_change(self):
        identical = page(snapshot(NEW, "x"), snapshot(NEW, "x"))
        self.assertIn("файл одинаковый", identical)
        self.assertNotIn("review-counts", identical)
        mode = page(snapshot(OLD, "x"), snapshot(NEW, "x", mode="100755"))
        self.assertIn("только права файла", mode)
        self.assertIn("100644 → 100755", mode)
        unlisted = page(snapshot(TIP, "tip"), snapshot(NEW, "version"), single=True)
        self.assertIn(f'<option value="{TIP}" selected>', unlisted)

    def test_non_text_and_large_previews_do_not_embed_contents(self):
        pointer = "version https://git-lfs.github.com/spec/v1\noid sha256:" + "e" * 64 + "\nsize 100\n"
        for file, label in [
            (snapshot(OLD, pointer), "Git LFS"),
            (snapshot(OLD, "hidden text", kind="binary"), "Двоичный"),
            (snapshot(OLD, "hidden text", kind="large"), "лимит"),
            (snapshot(OLD, "я" * 8193), "лимит"),
        ]:
            with self.subTest(label=label):
                html = page(file, snapshot(NEW, "secret text"), large=True)
                self.assertIn(label, html)
                for disallowed in ("review-code", "review-wrap", "hidden text", "secret text", "e"*64, "яяяяя"):
                    self.assertNotIn(disallowed, html)

    def test_line_endings_and_budget_messages(self):
        html = page(snapshot(OLD, "аа\r\nтест\n"), snapshot(NEW, "аа\nтест"))
        self.assertIn("-аа␍", html)
        self.assertEqual(html.count("В конце файла нет перевода строки"), 1)
        self.assertIn(OLD + "#L1", html)
        html = page(snapshot(OLD, "a\rb\nc\n"), snapshot(NEW, "a\nb\nd\n"))
        self.assertNotIn(OLD + "#L", html)
        self.assertIn(NEW + "#L3", html)
        for before, after in [("a\n" * 4097, "a"), ("a", "я" * 65537),
                              ("", "b\n" * 1801), ("a\n"*1500, "b\n"*1500)]:
            self.assertIsNone(version_hunks(before, after))
            html = page(snapshot(OLD, before), snapshot(NEW, after))
            self.assertIn("лимит", html)
            self.assertNotIn("review-hunk", html)
        # Rendering many links with a long path also needs a byte budget.
        html = page(snapshot(OLD, ""), snapshot(NEW, "x\n" * 1700))
        self.assertIn("лимит", html)
        self.assertNotIn("review-row", html)

    @unittest.skipUnless(TEST_GIT, "System Git is required for the external-client test")
    def test_git_apply_round_trip(self):
        def patch(before, after):
            parts = ["--- a/sample\n+++ b/sample\n"]
            for header, rows in version_hunks(before, after):
                parts.append(header + "\n")
                for op, _, _, line in rows:
                    parts.append(op + line)
                    if not line.endswith("\n"):
                        parts.append("\n\\ No newline at end of file\n")
            return "".join(parts).encode()

        with tempfile.TemporaryDirectory() as root:
            sample, delta = Path(root, "sample"), Path(root, "sample.diff")
            middle = "".join(f"{n} строка\n" for n in range(36))
            common = "повтор\n" * 1900
            for before, after in [
                ("", "line"),
                ("one\r\ntwo\n", "one\ntwo"),
                ("x\n" + middle + "y", "x\nz\n" + middle + "z\n"),
                (common + "old\n" + common, common + "new\n" + common),
                ("\n\nA\nB\nB\nC\n", "A\n\nB\nD\nC\n"),
            ]:
                for a, b in ((before, after), (after, before)):
                    sample.write_bytes(a.encode())
                    delta.write_bytes(patch(a, b))
                    git(root, "apply", "--whitespace=nowarn", "sample.diff")
                    self.assertEqual(sample.read_bytes(), b.encode())


if __name__ == "__main__":
    unittest.main()
