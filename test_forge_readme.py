from html.parser import HTMLParser
import random
import unittest

from forge_readme import MAX_LINES, MAX_SOURCE_BYTES, render_markdown


class Capture(HTMLParser):
    def __init__(self, source):
        super().__init__()
        self.tags = []
        self.feed(source)

    def handle_starttag(self, name, attrs):
        self.tags.append((name, dict(attrs)))


class ReadmeTests(unittest.TestCase):
    def test_formats_headings_paragraph_inline_code_emphasis(self):
        html = render_markdown("# Setup\n\nFollow **these steps** and *check*. Use \x60build <out>\x60.")
        self.assertIn("<h3>Setup</h3>", html)
        self.assertIn("<strong>these steps</strong>", html)
        self.assertIn("<em>check</em>", html)
        self.assertIn("<code>build &lt;out&gt;</code>", html)
        self.assertIn("<p>Follow", html)

    def test_renders_nested_lists_quotes_and_fenced_code(self):
        sample = "2. First\n   - Child\n   - Child 2\n3. Second\n\n> **note**\n\n~~~cs\n<sample>\n~~~"
        html = render_markdown(sample)
        self.assertIn('<ol start="2"><li>First<ul><li>Child</li><li>Child 2</li></ul></li><li>Second</li></ol>', html)
        self.assertIn("<blockquote><p><strong>note</strong></p></blockquote>", html)
        self.assertIn('<pre tabindex="0"><code>&lt;sample&gt;</code></pre>', html)

    def test_does_not_create_links_images_or_execute_html(self):
        raw = (
            "[Manual](https://elsewhere.test/doc) ![alt](https://evil.test/image)\n"
            "[Another][external]\n\n[external]: javascript:bad()\n"
            "<img src=x onerror=bad> <script>alert(1)</script> <https://autolink.test>\n"
            "<iframe src='https://embed.test'></iframe> &lt;a onclick=bad&gt;"
        )
        html = render_markdown(raw)
        self.assertIn("Manual alt", html)
        self.assertIn("Another", html)
        self.assertIn("&lt;img src=x onerror=bad&gt;", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertIn("&lt;https://autolink.test&gt;", html)
        self.assertNotIn("elsewhere.test", html)
        self.assertNotIn("evil.test", html)
        self.assertNotIn("javascript:", html)
        for tag, attrs in Capture(html).tags:
            self.assertNotIn(tag, {"script", "iframe", "a", "img", "style", "svg"})
            self.assertFalse({"href", "src", "onerror", "onclick"} & attrs.keys())

    def test_falls_back_when_source_or_line_cap_is_exceeded(self):
        self.assertIsNone(render_markdown("x" * (MAX_SOURCE_BYTES + 1)))
        self.assertIsNone(render_markdown("Я" * (MAX_SOURCE_BYTES // 2 + 1)))
        self.assertIsNone(render_markdown("X\n" * (MAX_LINES + 1)))
        self.assertIsNone(render_markdown("\ud800"))
        self.assertEqual(render_markdown(""), "")

    def test_escaped_malformed_and_adversarial_sequences_stay_bounded(self):
        rng = random.Random(17)
        alphabet = "a\n* _-\x60[(/!> <&=\""
        allowed = {"p", "h3", "h4", "h5", "h6", "pre", "code", "ul", "ol",
                   "li", "strong", "em", "blockquote", "hr"}
        for n in (256, 1000, 2048, 4096):
            text = "".join(rng.choices(alphabet, k=n))
            for tag, attrs in Capture(render_markdown(text)).tags:
                self.assertIn(tag, allowed)
                self.assertTrue(set(attrs).issubset({"start", "tabindex"}))
        self.assertIsNotNone(render_markdown("[" * MAX_SOURCE_BYTES))


if __name__ == "__main__":
    unittest.main()
