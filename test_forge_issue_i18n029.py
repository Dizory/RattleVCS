"""Issues locale coverage: exact field shape, escaping and unchanged shell fallback."""
from contextlib import contextmanager
from email.message import Message
import re
import tempfile
import unittest
from pathlib import Path

import forge_i18n as i18n
from forge_ui import render


@contextmanager
def localized(tag, *, active=True):
    headers = Message()
    headers["Cookie"] = "__Host-rvlocale=" + tag
    with i18n.request(headers, active=active, default="ru", path="/r/project/issues"):
        yield


class IssueLocaleTests(unittest.TestCase):
    def test_catalog_schema_and_exact_placeholder_parity(self):
        bundles, shapes = i18n.catalogs()
        selected = {key for key in shapes if key.startswith("issue.")}
        self.assertEqual(len(selected), 36)
        actual = {key: set(shapes[key]) for key in selected if shapes[key]}
        self.assertEqual(actual, {
            "issue.form.limit": {"chars", "bytes"}, "issue.list.comment_count": {"count"},
            "issue.list.counts": {"open", "closed"}, "issue.detail.closed_by": {"author"},
            "issue.mention.badge": {"agent"},
        })
        for tag in ("en","ru"):
            for key in selected:
                self.assertEqual(i18n._placeholders(bundles[tag][key]),
                                 i18n._placeholders(bundles["ru"][key]))
        with tempfile.TemporaryDirectory() as temp:
            dst=Path(temp)
            (dst/"ru.json").write_text('{"issue.invalid":"{author} {author}"}')
            (dst/"en.json").write_text('{"issue.invalid":"{author}"}')
            with self.assertRaises(ValueError):
                i18n.load_catalogs(dst)

    def test_en_ru_issues_ui_and_flag_off_content(self):
        ctx = dict(slug="project", username="reader", role="reader", permission="viewer")
        for tag, title, empty in (("en","Issues","No issues yet"),("ru","Задачи","Задач пока нет")):
            with localized(tag):
                view=render("issues",ctx)
            self.assertIn(f"<title>{title}",view)
            self.assertEqual(re.findall(r"<h1(?:\s[^>]*)?>(.*?)</h1>", view), [title])
            self.assertIn(f'<html lang="{tag}">', view)
            self.assertIn(empty,view)
            self.assertNotIn("data-ui-partial",view)
            self.assertNotIn('id="issue-create"',view)
        with localized("en",active=False):
            off=render("issues",ctx)
        self.assertIn('lang="ru"',off)
        self.assertIn("Задач пока нет",off)
        self.assertNotIn('action="/locale"',off)

    def test_html_attribute_substitutions_and_user_text_are_always_escaped(self):
        raw='<em data-not-code="true">& Cyrillic: Я</em>'
        issue={"title":raw,"body":raw,"number":1,"status":"closed","author":raw,"closed_by":raw,
               "comments":[{"number":1,"body":raw,"author":raw}]}
        ctx=dict(slug="regular-project", issue=issue, username="owner", role="owner", permission="owner",
                 csrf="fixture-csrf", reply_mentions={1:raw})
        with localized("en"):
            result=render("issue",ctx)
        self.assertIn('href="/r/regular-project/issues"',result)
        self.assertIn("Closed by &lt;em data-not-code=&quot;true&quot;&gt;&amp; Cyrillic: Я&lt;/em&gt;",result)
        self.assertIn("&lt;em data-not-code=&quot;true&quot;&gt;&amp; Cyrillic: Я&lt;/em&gt;",result)
        self.assertNotIn(raw,result)
        self.assertIn("Reopen issue",result)
        self.assertNotIn('id="issue-comment"',result)

    def test_form_labels_ids_limits_and_allowed_actions_do_not_change(self):
        agent='ab"c<d'
        ctx=dict(slug="regular-project", issue={"number":1,"title":"one","status":"open"},
                 username="owner",role="owner",permission="owner",csrf="fixture",
                 mention_targets=[{"agent_id":agent,"alias":"<private-label>","audience":"forge-api"}])
        payloads=[]
        for tag in ("en","ru"):
            with localized(tag):
                found=render("issue",ctx)
                payloads.append(re.findall(r'<form[^>]+>|<input[^>]+>|<select[^>]+>|<textarea[^>]*>',found))
                self.assertIn('value="ab&quot;c&lt;d"',found)
                self.assertIn("&lt;private-label&gt;",found)
                self.assertNotIn("<private-label>",found)
        # Form routes and all Issue machine fields remain the same, independent
        # of translated text, shell language choices and submit labels.
        a,b=([x for x in v if '/issues/' in x or 'name="slug"' in x or 'name="id"' in x or
              'name="body"' in x or 'mention_agent' in x] for v in payloads)
        self.assertEqual(a,b)

    def test_fixed_controller_messages_and_other_partial_shells(self):
        legacy=(
            ("Не удалось обновить задачу: её состояние изменилось или достигнут лимит.",
             "Could not update the issue: its state changed or a limit was reached."),
            ("Ответ не отправлен: выбранный агент не может получить сигнал.",
             "The reply was not sent: the selected agent cannot receive the signal."),
            ("Изменение не сохранено: очередь событий заполнена.",
             "The change was not saved: the event queue is full."),
        )
        with localized("en"):
            for text, expected in legacy:
                screen=render("error",dict(username="owner",role="owner",message=text))
                self.assertIn(expected,screen)
                self.assertNotIn(text,screen)
            elsewhere=render("discussions",dict(slug="project",username="owner",role="owner",
                                             permission="owner",discussions_enabled=True, items=[],categories=[]))
            self.assertIn(">Discussions</h1>",elsewhere)
            self.assertNotIn("data-ui-partial",elsewhere)


if __name__=="__main__":
    unittest.main()
