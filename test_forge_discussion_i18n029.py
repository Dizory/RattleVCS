"""Discussions localization registry, placeholders, permissions and text boundaries."""
import ast
from email.message import Message
from pathlib import Path
import re
import unittest

import forge_discussion_routes
import forge_i18n as i18n
import forge_ui
from forge_ui_i18n_notes import _KNOWN_MESSAGES

HERE = Path(__file__).resolve().parent
CTX = dict(slug="synthetic", username="owner", role="owner", permission="owner",
           csrf="fixture", discussions_enabled=True)
SAMPLE = '<mark data-fixture="literal">范例 & пример</mark>'
AUTHOR = "synthetic"


def request(lang, path="/r/synthetic/discussions"):
    return i18n.request(Message(), active=True, default=lang, path=path)


class DiscussionTranslations(unittest.TestCase):
    def test_exact_component_and_placeholders(self):
        catalogs, slots = i18n.catalogs()
        src = (HERE / "forge_discussion_ui.py").read_text()
        tree = ast.parse(src)
        used = {node.value for node in ast.walk(tree) if isinstance(node, ast.Constant)
                and isinstance(node.value, str) and re.fullmatch(r"discussion(?:\.[a-z_]+)+", node.value)}
        used |= {key for key in _KNOWN_MESSAGES.values() if key.startswith("discussion.")}
        self.assertEqual({key for key in slots if key.startswith("discussion.")}, used)
        self.assertEqual({key: fields for key, fields in slots.items() if key in used and fields}, {
            "discussion.answer.link": {"number"}, "discussion.audit.topic": {"number"},
            "discussion.field.limit": {"characters", "bytes"}, "discussion.reply.count": {"count"},
            "discussion.reply.id": {"number"}, "discussion.reply.nested": {"number"}, "discussion.reply.parent": {"number"},
        })
        self.assertFalse(re.search("[А-Яа-яЁё]", src))
        self.assertTrue(all(not re.search("[А-Яа-яЁё]", catalogs["en"][key]) for key in used))

    def test_locale_return_remains_exact_and_drops_queries(self):
        self.assertEqual(i18n.safe_return("/r/synthetic/discussions/audit?before=29"), "/r/synthetic/discussions/audit")
        for value in ("/r/synthetic/discussions/audit/", "/r/synthetic/discussions/audit/1",
                      "/r/synthetic/discussions/admin", "/r/synthetic/discussions/%61udit",
                      "//outside.invalid/r/synthetic/discussions/audit",
                      "/r/synthetic/discussions/audit\\outside.invalid", "/r/-synthetic/discussions/audit"):
            with self.subTest(path=value):
                self.assertEqual(i18n.safe_return(value), "/")

    def test_moderation_actions_permissions_and_literals(self):
        topic = dict(number=1, title=SAMPLE, body=SAMPLE, category_name=SAMPLE, author=AUTHOR, created_at=1,
                     kind="qa", hidden=False, locked=False, accepted_reply=2, reply_count=1, next_after=51,
                     replies=[dict(number=2, parent_number=1, depth=1, author=AUTHOR, body=SAMPLE, created_at=1, hidden=False)])
        ctx = dict(CTX, topic=topic, mention_targets=[dict(agent_id="local", alias=SAMPLE, audience="forge-api")],
                   reply_mentions={2: SAMPLE})
        for locale, accept, page, note in (
            ("en", "Accepted answer", "Next replies", "Signal queued for"),
            ("ru", "Принятый ответ", "Следующие ответы", "Позван"),
        ):
            with self.subTest(locale=locale), request(locale):
                html = forge_ui.render("discussion", ctx)
                self.assertNotIn(SAMPLE, html)
                self.assertIn(forge_ui._e(SAMPLE), html)
                self.assertIn(accept, html)
                self.assertIn(page, html)
                self.assertIn(note, html)
                self.assertNotIn("data-ui-partial", html)
                actions = set(re.findall(r'action="(/discussions/[a-z-]+)"', html))
                self.assertEqual(actions, {"/discussions/"+x for x in ("lock", "hide-topic", "reply", "answer", "hide-reply")})
                self.assertTrue(actions <= forge_discussion_routes.MUTATIONS)
                viewer = forge_ui.render("discussion", dict(ctx, role="reader", permission="viewer", username="viewer"))
                self.assertEqual(set(re.findall(r'action="(/discussions/[a-z-]+)"', viewer)), {"/discussions/reply"})
                hidden = forge_ui.render("discussion", dict(ctx, topic=dict(topic, hidden=True)))
                self.assertNotIn(forge_ui._e(SAMPLE), hidden)
                self.assertNotIn('action="/discussions/', hidden)
                locked = forge_ui.render("discussion", dict(ctx, topic=dict(topic, locked=True)))
                self.assertIn('action="/discussions/unlock"', locked)
                self.assertNotIn('action="/discussions/reply"', locked)
                self.assertNotIn('action="/discussions/answer"', locked)

    def test_list_audit_and_error_placeholders(self):
        conflict = next(s for s, k in _KNOWN_MESSAGES.items() if k == "discussion.error.conflict")
        category = dict(number=1, name=SAMPLE, kind="qa")
        event = dict(topic_number=1, reply_number=2, reason=SAMPLE, action="reply-hidden", actor=AUTHOR, created_at=1)
        for lang in ("en", "ru"):
            with self.subTest(lang=lang), request(lang):
                listing = forge_ui.render("discussions", dict(CTX, categories=[category], items=[], next_before=2,
                                                               selected_category=1))
                self.assertIn(forge_ui._e(SAMPLE), listing)
                self.assertNotIn("data-ui-partial", listing)
                self.assertIn(i18n.translate("discussion.empty.category"), listing)
                self.assertIn("?category=1&amp;before=2", listing)
                audit = forge_ui.render("discussion_audit", dict(CTX, items=[event], next_before=3))
                self.assertIn(i18n.translate("discussion.audit.reply_hidden"), audit)
                self.assertNotIn(SAMPLE, audit)
                self.assertIn(forge_ui._e(SAMPLE), audit)
                error = forge_ui.render("error", dict(CTX, message=conflict))
                self.assertIn(i18n.translate("discussion.error.conflict"), error)
                self.assertNotIn("data-ui-partial", error)
