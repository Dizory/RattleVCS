"""Addressing and bounded quote placement, independent of browser automation."""
import unittest

from forge_discussion_routes import reply_url
from forge_pull_routes import positive
from forge_pr import MAX_COMMENT_BYTES, _text
from forge_thread import comment_suffix, from_thread, page_cursor


class QuoteTests(unittest.TestCase):
    def test_one_cursor_brings_target_into_same_result_page(self):
        self.assertEqual(page_cursor({}, positive), (None, None))
        self.assertEqual(page_cursor({"after": "20"}, positive), (20, None))
        for n, cursor in [(1, None), (20, None), (21, 20), (22, 21), (128, 127)]:
            with self.subTest(n=n):
                self.assertEqual(page_cursor({"quote": str(n)}, positive), (cursor, n))
                lead = f"?after={cursor}" if cursor else ""
                self.assertEqual(comment_suffix("issues", n), lead + f"#issue-comment-{n}")
                self.assertEqual(comment_suffix("pulls", n), lead + f"#pull-comment-{n}")
                self.assertEqual(reply_url("sample", 3, n), f"/r/sample/discussions/3{lead}#discussion-reply-{n}")

    def test_rejects_ambiguous_cursor(self):
        for query in ({"before": "3"}, {"quote": "0"}, {"quote": ""}, {"quote": "00"},
                      {"after": "2", "quote": "3"}, {"quote": "1", "q": "hello"}, {"quote": "-1"}):
            with self.subTest(query=query), self.assertRaises(ValueError):
                page_cursor(query, positive)

    def test_reads_only_visible_matching_comment(self):
        rows = [{"number": 1, "body": "first"}, {"number": 2, "body": "hidden", "hidden": True},
                {"number": 3, "body": "Line 1\r\n\r\n> nested\rsecond line\n\n**hi**"}]
        self.assertIsNone(from_thread(rows, None, enabled=False))
        for n, enabled in [(1, False), (2, True), (4, True)]:
            with self.subTest(n=n), self.assertRaises(FileNotFoundError):
                from_thread(rows, n, enabled=enabled)
        actual = from_thread(rows, 3, enabled=True)
        self.assertEqual(actual["body"], "> Line 1\n> \n> > nested\n> second line\n> \n> **hi**\n\n")
        self.assertFalse(actual["clipped"])

    def test_clipped_text_leaves_space_for_answer_in_utf16_and_crlf(self):
        for text in ("x" * 1000, "😀" * 500, "文" * 680, "\n" * 800 + "end", "Ж\n" * 500):
            with self.subTest(prefix=text[:1]):
                row = from_thread([{"number": 1, "body": text}], 1, enabled=True)
                self.assertTrue(row["clipped"])
                self.assertTrue(row["body"].endswith("…\n\n"))
                typed = row["body"] + "ответ " * 30
                self.assertLessEqual(len(typed.encode("utf-16-le")) // 2, 1000)
                wire = typed.replace("\n", "\r\n")
                self.assertEqual(_text(wire, "body", MAX_COMMENT_BYTES, multiline=True), typed)


if __name__ == "__main__":
    unittest.main()
