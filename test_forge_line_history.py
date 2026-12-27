"""Line history is literal, escaped, and pinned to the selected revision."""
from email.message import Message
from html import unescape
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import forge_git
import forge_i18n
from forge_ui import _versions_link, _versions_panel


TIP, NEW, OLD, DELETED = (digit * 40 for digit in "abcd")
BRANCH = "feature/цех+1"
PATH = "src/часть + #1 & <2>.rs"


def page(text, owners, start=1, *, large=False, kind="text", path=PATH):
    data = {
        "tip": TIP, "blame": owners, "blame_start": start,
        "version": {"oid": NEW, "mode": "100644", "kind": kind, "text": text},
        "changes": [
            {"oid": NEW, "after": "100644", "subject": "Правка <style> & 'x'"},
            {"oid": OLD, "after": "100644", "subject": ""},
            {"oid": DELETED, "after": None, "subject": "Delete"},
        ],
    }
    with forge_i18n.request(Message(), active=True, default="ru", path="/r/repo"):
        return _versions_panel({"slug": "repo"}, data, BRANCH, path, large=large)


def links(html):
    return [urlsplit(unescape(part.split('"', 1)[0])) for part in html.split('href="')[1:]]


def origin(oid, line):
    return {"oid": oid, "line": line}


class LineHistory(unittest.TestCase):
    def test_exact_origins_and_original_line_numbers(self):
        for large in (False, True):
            with self.subTest(large=large):
                source = "<script>\r\n\r\n\t3 & 4\u2028not-LF\nlast\n?"
                owners = [origin(NEW, 1), origin(NEW, 2), origin(OLD, 37), origin(OLD, 50), None]
                html = page(source, owners, large=large)
                self.assertIn("История строк", html)
                self.assertNotIn("<style>", html)
                self.assertIn("Правка &lt;style&gt; &amp;", html)
                self.assertIn("Без сообщения", html)
                self.assertIn("&lt;script&gt;", html)
                self.assertIn("\t3 &amp; 4\u2028not-LF", html)
                self.assertNotIn("\r", html)
                self.assertEqual(html.count('class="blame-row'), 5)
                self.assertEqual(html.count("blame-repeat"), 1)
                self.assertEqual(html.count("blame-origin earlier"), 1)
                self.assertNotIn("blame-pages", html)
                self.assertIn("blame-wrap", html)
                targets = [link for link in links(html) if link.fragment and link.query]
                self.assertEqual([link.fragment for link in targets], ["L1", "L2", "L37", "L50"])
                for link, oid in zip(targets, (NEW, NEW, OLD, OLD)):
                    query = parse_qs(link.query)
                    self.assertEqual(query.pop("rev"), [oid])
                    self.assertEqual(query.pop("branch"), [BRANCH])
                    self.assertEqual(query.pop("path"), [PATH])
                    self.assertEqual(query.pop("tip" if large else "expected_tip"), [TIP])
                    self.assertEqual(query, {"view": ["versions"]} if large else {})

    def test_same_prefix_is_expanded_and_links_keep_full_ids(self):
        other = NEW[:7] + "1" * 33
        with patch(__name__ + ".OLD", other):
            html = page("a\nb", [origin(NEW, 1), origin(other, 2)])
        for oid in (NEW, other):
            self.assertIn(f"<code>{oid[:8]}</code>", html)
            self.assertIn(f"rev={oid}#L", html)

    def test_next_previous_and_direct_jump(self):
        for large in (False, True):
            html = page("а\n" * 4096, [None] * 4096, 101, large=large)
            self.assertEqual(html.count('class="blame-row'), 100)
            self.assertIn('id="L101"', html)
            self.assertNotIn('id="L100"', html)
            self.assertIn('name="branch" value="feature/цех+1"', html)
            self.assertIn('name="path" value="src/часть + #1 &amp; &lt;2&gt;.rs"', html)
            self.assertIn(f'name="rev" value="{NEW}"', html)
            self.assertIn('name="blame" type="number" min="1" max="4096"', html)
            self.assertEqual('name="view" value="versions"' in html, large)
            steps = [parse_qs(link.query) for link in links(html) if 'blame=' in link.query]
            self.assertEqual([step["blame"] for step in steps], [["1"], ["201"], ["201"]])
            self.assertIn('class="blame-next"', html)
            for step in steps:
                self.assertEqual(step["rev"], [NEW])
                self.assertEqual(step["tip" if large else "expected_tip"], [TIP])
        self.assertEqual(page("a\n" * 4096, [None] * 4096, 4096).count('class="blame-row'), 1)
        self.assertIn('&amp;blame=1"', page("x", [None], 2))

    def test_origin_list_validation_and_unavailable_states(self):
        version = {"kind": "text", "text": "a"}
        for owners in ([], [origin(NEW, True)], [origin(NEW, 4097)], [origin(NEW, 0)],
                       [origin("a", 1)], [origin("0" * 40, 1)], [None, None], "x"):
            self.assertFalse(forge_git.valid_blame(owners, version, max_bytes=10))
        for text, owners in (("x", None), ("x", [origin(DELETED, 1)]), ("x", []), ("x", "bad"),
                             ("x", [origin(NEW, 4097)]), ("x\rreturn", [origin(OLD, 1)])):
            html = page(text, owners)
            self.assertNotIn("blame-origin", html)
            self.assertNotIn("blame-wrap", html)
            self.assertIn("git blame", html)
        self.assertIn("Файл пуст", page("", []))
        self.assertNotIn("blame-text", page(None, None, kind="binary"))
        for start in (True, 0, 4097, "1"):
            self.assertNotIn("blame-panel", page("x", [None], start))

    def test_limits_and_source_actions(self):
        source = "&" * (128 * 1024 - 198) + "\na" * 99
        html = page(source, [origin(NEW, i) for i in range(1, 101)], path="д/" * 500 + "ф")
        self.assertIn("blame-origin", html)
        self.assertLess(len(html.encode()), 1024 * 1024)
        with forge_i18n.request(Message(), active=True, default="en", path="/r/repo"):
            for large, size in ((False, 128 * 1024), (True, 16 * 1024)):
                def action(body):
                    return _versions_link("repo", TIP, BRANCH, PATH, large=large, text=body)

                self.assertIn(f'&amp;rev={TIP}&amp;blame=1"', action("x" * size))
                for body in (None, "", "x\rz", "\n" * 4097, "x" * (size + 1),
                             "version https://git-lfs.github.com/spec/v1\noid sha256:" + "a" * 64 + "\nsize 12\n"):
                    self.assertNotIn("blame-link", action(body))
                    self.assertIn("file-history-link", action(body))


if __name__ == "__main__":
    unittest.main()
