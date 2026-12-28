"""Contract and safety checks for conversation Markdown."""

from html.parser import HTMLParser
import random
import unittest

from forge_comment_markdown import render_comment, task_progress
from forge_readme import MAX_LINES, MAX_SOURCE_BYTES, render_markdown


class Fragment(HTMLParser):
    def __init__(self, source):
        super().__init__()
        self.tags = []
        self.anchor_depth = 0
        self.nested_anchors = False
        self.feed(source)

    def handle_starttag(self, name, attrs):
        self.tags.append((name, dict(attrs)))
        if name == "a":
            self.nested_anchors |= self.anchor_depth > 0
            self.anchor_depth += 1

    def handle_endtag(self, name):
        if name == "a":
            self.anchor_depth -= 1

    def links(self):
        return [attrs["href"] for name, attrs in self.tags if name == "a"]


class CommentMarkdownTests(unittest.TestCase):
    def test_text_formats_and_links_are_scoped_by_conversation_kind(self):
        raw = ("## Готово\n\n"
               "Ветка feature-ветка, @агент. **жирный и *курсив***, ~~старое~~.\n"
               "<script>alert(1)</script> & #123\n\n> заметка #2")
        for kind in ("issues", "pulls", "discussions"):
            with self.subTest(kind=kind):
                html = render_comment(raw, "project-one", kind)
                self.assertIn("<h4>Готово</h4>", html)
                self.assertIn("<strong>жирный и <em>курсив</em></strong>", html)
                self.assertIn("<del>старое</del>", html)
                self.assertIn("feature-ветка, @агент.", html)
                self.assertIn("<br>&lt;script&gt;alert(1)&lt;/script&gt; &amp;", html)
                self.assertIn("<blockquote>", html)
                self.assertEqual(Fragment(html).links(),
                                 [f"/r/project-one/{kind}/123", f"/r/project-one/{kind}/2"])
        self.assertEqual(Fragment(render_comment("#14", "../bad", "issues")).links(), [])
        self.assertEqual(Fragment(render_comment("#14", "project-one", "unknown")).links(), [])

    def test_tasks_are_static_and_progress_ignores_code(self):
        raw = ("- [x] Родитель #1\n"
               "  ```text\n"
               "  - [x] in a fence #2\n"
               "  ```\n"
               "    - [ ] Дочерняя `#3 [x]`\n\n"
               "9. [X] Продолжение\n"
               "10. [ ] Открыта\n\n"
               "        - [x] indented code #4\n\n"
               "> - [ ] В цитате #5\n")
        html = render_comment(raw, "project-one", "issues")
        self.assertIn('<ul class="task-list">', html)
        self.assertIn('<ol start="9" class="task-list">', html)
        self.assertIn('<li class="task-list-item"><span class="task-checkbox checked">☑</span> ', html)
        self.assertIn('<span class="task-checkbox">☐</span>', html)
        self.assertIn('<code>- [x] in a fence #2</code>', html)
        self.assertIn('<code>- [x] indented code #4</code>', html)
        self.assertIn('<code>#3 [x]</code>', html)
        self.assertEqual(Fragment(html).links(), ["/r/project-one/issues/1", "/r/project-one/issues/5"])
        self.assertEqual(task_progress(raw), (2, 5))
        self.assertFalse({"input", "form", "button"} & {t for t, _ in Fragment(html).tags})

    def test_links_cannot_create_nested_links_images_or_active_markup(self):
        raw = (
            "[ok & safe](HTTPS://example.test/a_(b)?x=1&y=2) [local](#note)\n"
            "[outer [inner #3](https://hidden.test/)](https://visible.test/)\n"
            "[javascript](javAScript:alert(1)) [data](data:text/html,x) [file](file:///etc/hosts)\n"
            "[relative](docs/readme.md) [network](//example.test) [credential](https://u:p@some.test/)\n"
            "[backslash](https://a.test/\\foo) [broken](https://a.test/ x)\n"
            "![alt #7](https://evil.test/image) [ref #6][id]\n"
            "<svg onload='x'> <img src='http://attacker.test/' onerror='x'>\n"
            "``#10 `not active``` #11 \\#12 feature-#13 repo#14 #01 #0 #2147483648 #17word"
        )
        html = render_comment(raw, "project-one", "issues")
        fragment = Fragment(html)
        self.assertEqual(fragment.links(), [
            "HTTPS://example.test/a_(b)?x=1&y=2", "#note",
            "https://visible.test/", "/r/project-one/issues/11",
        ])
        self.assertFalse(fragment.nested_anchors)
        self.assertEqual(fragment.anchor_depth, 0)
        self.assertIn('rel="nofollow noopener noreferrer"', html)
        self.assertIn("&lt;svg onload=&#x27;x&#x27;&gt;", html)
        self.assertIn("alt #7", html)
        self.assertIn("#12 feature-#13 repo#14 #01 #0 #2147483648 #17word", html)
        for tag, attrs in fragment.tags:
            self.assertNotIn(tag, {"script", "iframe", "img", "form", "input", "svg", "style", "object"})
            self.assertFalse({"onerror", "onclick", "onload", "src", "target", "style"} & attrs.keys())

    def test_fallback_is_escaped_and_unparsed_and_hides_progress(self):
        for raw in (
            "- [x] #12\r\n<div>" + "x" * MAX_SOURCE_BYTES,
            "- [x] #12\n" + "\n" * MAX_LINES,
            "- [x] #12\n" + "#1 " * 8000,
            "- [x] #12\n>>>>>> - [x] too deep",
            "- [x] #12\n\ud800",
        ):
            with self.subTest(prefix=raw[:64]):
                html = render_comment(raw, "x" * 63, "discussions")
                self.assertTrue(html.startswith("<p>- [x] #12<br>"))
                self.assertNotIn("<a ", html)
                self.assertNotIn("task-checkbox", html)
                self.assertNotIn("<div>", html)
                html.encode("utf-8")
                self.assertEqual(task_progress(raw), (0, 0))

    def test_pasted_urls_respect_punctuation_and_remaining_inline_contexts(self):
        raw = (
            "Docs https://example.com/doc?a=1&b=2. <https://example.com/doc#19> "
            "(https://example.com/a_(b)#22), [http://example.test/a].\n\n"
            "`https://code.test/#9` [label https://label.test/#8](#note) "
            "![alt https://image.test/#7](https://img.test/x)\n\n"
            "\\<https://escaped.test/#6> \\https://escaped.test/#5 embedhttps://no.test/#4 "
            "https://bad:user@host.test/#3 <https://bad:user@host.test/#2>\n\n"
            "```\nhttps://fenced.test/#1\n```"
        )
        html = render_comment(raw, "project-one", "issues")
        fragment = Fragment(html)
        self.assertEqual(fragment.links(), [
            "https://example.com/doc?a=1&b=2", "https://example.com/doc#19",
            "https://example.com/a_(b)#22", "http://example.test/a", "#note",
        ])
        self.assertFalse(fragment.nested_anchors)
        self.assertIn('href="https://example.com/doc?a=1&amp;b=2"', html)
        self.assertIn('https://example.com/doc?a=1&amp;b=2</a>.', html)
        self.assertIn('https://example.com/a_(b)#22</a>),', html)
        self.assertIn('&lt;https://escaped.test/#6&gt;', html)
        self.assertIn('<code>https://code.test/#9</code>', html)
        self.assertIn('<code>https://fenced.test/#1</code>', html)
        self.assertIn('alt https://image.test/#7', html)
        self.assertIn('label https://label.test/#8</a>', html)

    def test_tables_use_bounded_safe_markup_and_preserve_escaped_pipes(self):
        raw = (
            "| Тема | Состояние | Ссылка | Обычная |\n"
            "| :--- | :----: | ---: | --- |\n"
            "| `a\\|b` | **готово** | https://example.test/(p)#5 | <script> |\n"
            "| one\\|two | #14 |\n"
            "| enough | c | d | e | surplus cell |\n\n"
            "A | B\n--- | ---:\nx | y\n\n- [x] #1"
        )
        html = render_comment(raw, "project-one", "issues")
        self.assertEqual(html.count('<div class="comment-table" tabindex="0"><table>'), 2)
        self.assertIn('<th scope="col" class="align-left">Тема</th>', html)
        self.assertIn('<th scope="col" class="align-center">Состояние</th>', html)
        self.assertIn('<th scope="col" class="align-right">Ссылка</th>', html)
        self.assertIn('<th scope="col">Обычная</th>', html)
        self.assertIn('<td class="align-left"><code>a|b</code></td>', html)
        self.assertIn('<td class="align-left">one|two</td>', html)
        self.assertIn('<td class="align-right"></td><td></td>', html)
        self.assertIn('<td>&lt;script&gt;</td>', html)
        self.assertNotIn('surplus cell', html)
        self.assertEqual(Fragment(html).links(), [
            "https://example.test/(p)#5", "/r/project-one/issues/14", "/r/project-one/issues/1",
        ])
        self.assertEqual(task_progress(raw), (1, 1))
        self.assertNotIn('style=', html)
        self.assertNotIn('<table>', render_comment('a | b\n--- | --\nc | d', 'project-one', 'issues'))
        self.assertNotIn('<table>', render_comment('```\na | b\n--- | ---\n```', 'project-one', 'issues'))

    def test_wide_table_falls_back_and_readme_does_not_enable_the_new_features(self):
        wide = "- [x] #1\n\n|" + " h |" * 1400 + "\n|" + " --- |" * 1400 + "\n" + "| data |\n" * 60
        self.assertTrue(render_comment(wide, "project-one", "issues").startswith("<p>- [x] #1<br>"))
        self.assertEqual(task_progress(wide), (0, 0))
        readme = render_markdown("https://example.test/a <https://example.test/b>\n\n| a |\n| --- |\n| b |")
        self.assertNotIn("<a ", readme)
        self.assertNotIn("<table>", readme)

    def test_malformed_text_and_readme_keep_their_allowlists(self):
        rng = random.Random(17)
        alphabet = "a\n* _-\x60[(/!> <&=\"#~"
        allowed = {"p", "h3", "h4", "h5", "h6", "pre", "code", "ul", "ol",
                   "li", "strong", "em", "blockquote", "hr", "del", "br", "span", "a"}
        for n in (256, 1000, 2048, 4096):
            text = "".join(rng.choices(alphabet, k=n))
            fragment = Fragment(render_comment(text, "fixture", "issues"))
            for tag, attrs in fragment.tags:
                self.assertIn(tag, allowed)
                self.assertTrue(set(attrs).issubset({"class", "href", "rel", "tabindex", "start"}))
            self.assertFalse(fragment.nested_anchors)
        raw = "- [x] #2 [link](https://example.test)\n\n<svg onload=fail>"
        self.assertEqual(render_markdown(raw), "<ul><li>[x] #2 link</li></ul><p>&lt;svg onload=fail&gt;</p>")


if __name__ == "__main__":
    unittest.main()
