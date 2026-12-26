"""Numbered ordinary and large Git previews and pinned search links."""
from email.message import Message
from html import unescape
import re
import unittest
from urllib.parse import parse_qs, urlsplit

import forge_i18n as i18n
import forge_ui as ui
from forge_large_ui import _file_content
from forge_repo_search_ui import _results


class SourceLines(unittest.TestCase):
    def test_stats_follow_html_lines_and_utf8_bytes(self):
        for text, count in (("", 0), ("\r", 1), ("\n", 1), ("\n\n", 2),
                            ("a\r\n", 1), ("a\r\n\r\nb", 3), ("a\rb\nc", 3)):
            self.assertEqual(ui._line_count(text), count)
        with i18n.request(Message(), active=True, default="ru", path="/r/demo"):
            self.assertEqual(ui._file_stats("Ж\n"), "1 строка · 3 Б")
            for n, word in ((0, "строк"), (2, "строки"), (11, "строк"), (14, "строк"),
                            (21, "строка"), (24, "строки"), (112, "строк")):
                self.assertEqual(ui._file_stats("\n" * n), f"{n} {word} · {n} Б")
        with i18n.request(Message(), active=True, default="en", path="/r/demo"):
            self.assertEqual(ui._file_stats("a" * 1024), "1 line · 1\u202f024 B")
            self.assertEqual(ui._file_stats("a\nb"), "2 lines · 3 B")

    def test_escaped_source_has_no_inline_line_markup(self):
        text = 'one\r\n\n</code><script>"&"\n'
        with i18n.request(Message(), active=True, default="ru", path="/r/demo"):
            for html in (ui._source_preview({}, text),
                         _file_content(dict(kind="text", text=text))):
                self.assertEqual(re.findall(r'id="L(\d+)"', html), ["1", "2", "3"])
                self.assertIn('href="#L2" tabindex="-1" aria-label="Строка 2"', html)
                self.assertNotIn("<script>", html)
                self.assertIn("<code>" + ui._e(text) + '<br aria-hidden="true"></code>', html)
            self.assertNotIn("source-lines", ui._source_preview({}, ""))
            self.assertIn("Файл пуст.", ui._source_preview({}, ""))
            self.assertNotIn("<br", ui._source_preview({}, "no newline"))
            pointer = "version https://git-lfs.github.com/spec/v1\noid sha256:" + "1" * 64 + "\nsize 12\n"
            self.assertNotIn("source-lines", ui._source_preview({"lfs_enabled": True}, pointer))

    def test_link_cap_preserves_last_source_line(self):
        text = "\n" * (ui.MAX_LINE_LINKS + 2) + "last"
        html = ui._source_preview({}, text)
        self.assertEqual(html.count('<span id="L'), ui.MAX_LINE_LINKS)
        self.assertIn("<code>" + text + "</code>", html)

    def test_pins_and_encoded_paths_survive_fragments(self):
        path, tip = "src/точка & #.txt", "a" * 40
        for large in (True, False):
            ctx = dict(slug="demo", branch="feature/a", large_mode_enabled=large,
                       large_branches_enabled=large)
            for line, anchor in ((2, "L2"), (None, ""), (0, ""), (ui.MAX_LINE_LINKS + 1, "")):
                row = dict(path=path, line=line, snippet=None)
                result = dict(tip=tip, results=[row], mode="content" if line else "path",
                              stats=dict(entries=1, text_files=1), skipped={}, truncated=False)
                rendered = _results(ctx, result)
                url = urlsplit(unescape(re.search(r'href="([^"]+)"', rendered)[1]))
                query = parse_qs(url.query)
                self.assertEqual(query["tip" if large else "expected_tip"], [tip])
                self.assertEqual(query["path"], [path])
                self.assertEqual(query["branch"], ["feature/a"])
                self.assertEqual(url.fragment, anchor)
