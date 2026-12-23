"""Private Discussions against real Forge sessions, identity and SQL outbox.

With the isolated lab next to v0.24:
  python3 -B -m unittest -q test_forge_discussions
"""

import json
from concurrent.futures import ThreadPoolExecutor
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import forge_auth as auth
import forge_agent_identity as identity
import forge_discussions as discussions
import forge_events as events


SLUG = "synthetic-project"
OTHER = "synthetic-sibling"
PASSWORD = "local disposable discussion fixture only"


class DiscussionTests(unittest.TestCase):
    def setUp(self):
        path = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-discussions-")))
        self.store = auth.Store(path / "auth")
        self.store.bootstrap("owner", PASSWORD)
        for name, role in (("writer", "writer"), ("another-writer", "writer"), ("viewer", "reader"),
                           ("outsider", "reader"), ("guestwriter", "writer")):
            self.store.add_user(name, PASSWORD, role)
        for slug in (SLUG, OTHER):
            self.store.register_repo(slug)
        for name, level in (("writer", "contributor"), ("another-writer", "contributor"),
                            ("viewer", "contributor"), ("guestwriter", "viewer")):
            self.store.grant(SLUG, name, level)
        self.sessions = {name: self.store.login(name, PASSWORD) for name in
                         ("owner", "writer", "another-writer", "viewer", "outsider", "guestwriter")}
        with self.store._connection(write=True) as conn:
            version, = conn.execute("PRAGMA user_version").fetchone()
            if version == 4:
                for stmt in identity.AGENT_SCHEMA_SQL + events.EVENT_SCHEMA_SQL + discussions.DISCUSSION_SCHEMA_SQL:
                    conn.execute(stmt)
            else:
                self.assertEqual(version, 5)
        self.discuss = discussions.DiscussionStore(self.store)

    def category(self, name="Questions", kind="qa", slug=SLUG):
        return self.discuss.create_category(slug, actor=self.sessions["owner"], name=name, kind=kind)

    def topic(self, category, *, slug=SLUG, author="writer", **overrides):
        data = {"actor": self.sessions[author], "category_number": category,
                "title": "Synthetic topic", "body": "Example description <test>."}
        return self.discuss.create_topic(slug, **{**data, **overrides})

    def read(self, slug=SLUG, name="viewer"):
        return self.discuss.list(slug, self.sessions[name][0])

    def machine(self, scopes, *, audience="forge-api", slug=SLUG):
        with self.store._connection(write=True) as conn:
            issued = identity.issue(conn, actor=self.sessions["owner"], audience=audience, slug=slug,
                                    scopes=scopes, label="Disposable discussion bot")
        return discussions.MachineCredentials(issued.take_token(), audience), issued.principal

    def test_scoped_live_sessions_and_csrf(self):
        first = self.category()["number"]
        with self.assertRaises(auth.ActorDenied):
            self.category_for("writer")
        for who in ("viewer", "guestwriter", "outsider"):
            with self.subTest(who=who), self.assertRaises(auth.ActorDenied):
                self.topic(first, author=who)
        with self.assertRaises(auth.ActorDenied):
            self.topic(first, actor=(self.sessions["writer"][0], self.sessions["owner"][1]))
        with self.assertRaises(auth.ActorDenied):
            self.topic(first, actor=None)
        with self.assertRaises(FileNotFoundError):
            self.read(name="outsider")
        with self.assertRaises(FileNotFoundError):
            self.read(OTHER, "writer")
        self.assertEqual(self.read()["items"], [])
        row = self.topic(first)
        self.assertEqual(row["author"], "writer")
        reply = self.discuss.reply(SLUG, row["number"], "Viewer can discuss", actor=self.sessions["viewer"])
        self.assertEqual(reply["author"], "viewer")
        self.store.grant(SLUG, "writer", "none")
        with self.assertRaises(auth.ActorDenied):
            self.topic(first)
        with self.assertRaises(FileNotFoundError):
            self.read(name="writer")
        self.store.logout(self.sessions["viewer"][0])
        with self.assertRaises(auth.ActorDenied):
            self.discuss.reply(SLUG, row["number"], "Logged out", actor=self.sessions["viewer"])

    def category_for(self, account):
        return self.discuss.create_category(SLUG, actor=self.sessions[account], name="Another", kind="discussion")

    def test_categories_order_lists_and_stable_cursors(self):
        general = self.category("Обсуждения", "discussion")
        qa = self.category("Вопросы", "qa")
        with self.assertRaises(discussions.DiscussionConflict):
            self.category("ВОПРОСЫ")
        self.assertNotEqual(general["number"], qa["number"])
        for category in (general, qa, general):
            self.topic(category["number"])
        first = self.discuss.list(SLUG, self.sessions["viewer"][0], limit=2)
        self.assertEqual([x["number"] for x in first["items"]], [3, 2])
        self.assertEqual(first["next_before"], 2)
        self.topic(general["number"])
        old = self.discuss.list(SLUG, self.sessions["viewer"][0], before=first["next_before"], limit=2)
        self.assertEqual([x["number"] for x in old["items"]], [1])
        self.assertIsNone(old["next_before"])
        section = self.discuss.list(SLUG, self.sessions["viewer"][0], category_number=general["number"], limit=2)
        self.assertEqual([x["number"] for x in section["items"]], [4, 3])
        self.assertEqual(section["next_before"], 3)
        self.assertEqual([x["name"] for x in section["categories"]], ["Обсуждения", "Вопросы"])
        with self.assertRaises(FileNotFoundError):
            self.discuss.list(SLUG, self.sessions["viewer"][0], category_number=150)

    def test_topic_ids_are_not_reused_by_concurrent_writers(self):
        category = self.category()["number"]
        with ThreadPoolExecutor(max_workers=4) as pool:
            numbers = list(pool.map(lambda i: self.topic(category, title=f"parallel {i}")["number"], range(8)))
        self.assertEqual(sorted(numbers), list(range(1, 9)))
        self.discuss.hide_topic(SLUG, 4, actor=self.sessions["owner"])
        self.assertEqual(self.topic(category)["number"], 9)
        self.assertEqual(len(self.read()["items"]), 9)

    def test_nested_order_parent_scope_and_depth(self):
        category = self.category()["number"]
        first, sibling = (self.topic(category)["number"] for _ in range(2))
        default = {"actor": self.sessions["viewer"]}
        root = self.discuss.reply(SLUG, first, "A", **default)
        child = self.discuss.reply(SLUG, first, "B", parent_number=root["number"], **default)
        third = self.discuss.reply(SLUG, first, "C", **default)
        self.assertEqual([x["depth"] for x in (root, child, third)], [0, 1, 0])
        self.assertEqual(child["parent_number"], root["number"])
        with self.assertRaises(FileNotFoundError):
            self.discuss.reply(SLUG, sibling, "foreign parent", parent_number=child["number"], **default)
        page = self.discuss.detail(SLUG, first, self.sessions["viewer"][0], limit=2)
        self.assertEqual([x["number"] for x in page["replies"]], [1, 2])
        self.assertEqual(page["next_after"], 2)
        for _ in range(discussions.MAX_REPLY_DEPTH - 1):
            child = self.discuss.reply(SLUG, first, "deep", parent_number=child["number"], **default)
        self.assertEqual(child["depth"], discussions.MAX_REPLY_DEPTH)
        with self.assertRaises(discussions.DiscussionConflict):
            self.discuss.reply(SLUG, first, "over depth", parent_number=child["number"], **default)
        after = self.discuss.detail(SLUG, first, self.sessions["viewer"][0], after=2, limit=1)
        self.assertEqual([x["number"] for x in after["replies"]], [3])
        self.assertEqual(after["next_after"], 3)

    def test_answer_only_same_visible_qa_topic_by_author_or_owner(self):
        qa = self.category()["number"]
        general = self.category("Ideas", "discussion")["number"]
        wanted, other = (self.topic(qa)["number"] for _ in range(2))
        normal = self.topic(general)["number"]
        actor = self.sessions["viewer"]
        first = self.discuss.reply(SLUG, wanted, "valid answer", actor=actor)
        self.discuss.reply(SLUG, other, "other topic 1", actor=actor)
        foreign = self.discuss.reply(SLUG, other, "other topic 2", actor=actor)
        disallowed = self.discuss.reply(SLUG, normal, "not a question", actor=actor)
        with self.assertRaises(auth.ActorDenied):
            self.discuss.set_answer(SLUG, wanted, actor=self.sessions["another-writer"], reply_number=first["number"])
        with self.assertRaises(FileNotFoundError):
            self.discuss.set_answer(SLUG, wanted, actor=self.sessions["writer"], reply_number=foreign["number"])
        with self.assertRaises(discussions.DiscussionConflict):
            self.discuss.set_answer(SLUG, normal, actor=self.sessions["writer"], reply_number=disallowed["number"])
        yes = self.discuss.set_answer(SLUG, wanted, actor=self.sessions["writer"], reply_number=first["number"])
        self.assertEqual(yes["accepted_reply"], first["number"])
        self.assertIsNone(self.discuss.set_answer(SLUG, wanted, actor=self.sessions["owner"])["accepted_reply"])
        self.discuss.hide_reply(SLUG, wanted, first["number"], actor=self.sessions["owner"])
        with self.assertRaises(discussions.DiscussionConflict):
            self.discuss.set_answer(SLUG, wanted, actor=self.sessions["owner"], reply_number=first["number"])

    def test_moderation_tombstones_audit_and_no_op(self):
        row = self.topic(self.category()["number"], title="private title hidden later")
        number = row["number"]
        actor = self.sessions["owner"]
        first = self.discuss.reply(SLUG, number, "private reply hidden later", actor=self.sessions["viewer"])
        second = self.discuss.reply(SLUG, number, "child stays visible", parent_number=first["number"],
                                    actor=self.sessions["viewer"])
        self.discuss.set_answer(SLUG, number, actor=self.sessions["writer"], reply_number=first["number"])
        with self.assertRaises(auth.ActorDenied):
            self.discuss.set_locked(SLUG, number, actor=self.sessions["writer"], locked=True)
        self.assertTrue(self.discuss.set_locked(SLUG, number, actor=actor, locked=True, reason="Pause")["locked"])
        self.discuss.set_locked(SLUG, number, actor=actor, locked=True, reason="No new action")
        with self.assertRaises(discussions.DiscussionConflict):
            self.discuss.reply(SLUG, number, "no reply while locked", actor=self.sessions["viewer"])
        self.assertFalse(self.discuss.set_locked(SLUG, number, actor=actor, locked=False)["locked"])
        self.discuss.hide_reply(SLUG, number, first["number"], actor=actor, reason="Moderator audit")
        detail = self.discuss.detail(SLUG, number, self.sessions["viewer"][0])
        self.assertIsNone(detail["accepted_reply"])
        self.assertIsNone(detail["replies"][0]["body"])
        self.assertIsNone(detail["replies"][0]["author"])
        self.assertEqual(detail["replies"][1]["parent_number"], first["number"])
        self.assertEqual(detail["replies"][1]["body"], second["body"])
        with self.assertRaises(discussions.DiscussionConflict):
            self.discuss.reply(SLUG, number, "no reply to tombstone", actor=self.sessions["viewer"],
                               parent_number=first["number"])
        self.discuss.hide_topic(SLUG, number, actor=actor, reason="Private audit only")
        self.discuss.hide_topic(SLUG, number, actor=actor, reason="No new action")
        for person in ("viewer", "owner"):
            detail = self.discuss.detail(SLUG, number, self.sessions[person][0])
            self.assertTrue(detail["hidden"])
            self.assertEqual(detail["replies"], [])
            self.assertTrue(all(detail[key] is None for key in ("author", "body", "title", "accepted_reply")))
        with self.assertRaises(FileNotFoundError):
            self.discuss.audit(SLUG, self.sessions["writer"][0])
        audit = self.discuss.audit(SLUG, actor[0], limit=2)
        self.assertEqual([x["action"] for x in audit["items"]], ["topic-hidden", "reply-hidden"])
        self.assertEqual(audit["items"][0]["reason"], "Private audit only")
        older = self.discuss.audit(SLUG, actor[0], before=audit["next_before"])
        self.assertEqual([x["action"] for x in older["items"]], ["unlocked", "locked"])
        with self.store._connection(snapshot=True) as conn:
            self.assertEqual(conn.execute("SELECT title FROM discussion_topics").fetchone()[0],
                             "private title hidden later")
            self.assertEqual(conn.execute("SELECT body FROM discussion_replies WHERE hidden=1").fetchone()[0],
                             "private reply hidden later")
        payloads = self._event_rows()
        for content in ("private title", "private reply", "Private audit only", "No new action"):
            self.assertNotIn(content, json.dumps(payloads, ensure_ascii=False))
        self.assertEqual([x[0] for x in payloads].count("discussion.lock.changed"), 2)
        self.assertEqual([x[0] for x in payloads].count("discussion.content.hidden"), 2)

    def _event_rows(self):
        with self.store._connection(snapshot=True) as conn:
            return conn.execute("SELECT kind,actor,entity,payload FROM forge_events ORDER BY sequence").fetchall()

    def test_event_failure_rolls_back_domain_event_and_subscribed_job(self):
        section = self.category()["number"]
        _, principal = self.machine(("wake.consume",))
        _, foreign = self.machine(("wake.consume",), slug=OTHER)
        with self.store._connection(write=True) as conn:
            events.subscribe(conn, slug=SLUG, actor=self.sessions["owner"], agent_id=principal.credential_id,
                             kinds=("discussion.topic.created",))
            events.subscribe(conn, slug=OTHER, actor=self.sessions["owner"], agent_id=foreign.credential_id,
                             kinds=("discussion.topic.created",))
        before = self._event_rows()
        original = events.emit

        def fail_after_writing(*args, **kwargs):
            original(*args, **kwargs)
            raise RuntimeError("deliberate transaction failure")

        with patch.object(events, "emit", side_effect=fail_after_writing):
            with self.assertRaisesRegex(RuntimeError, "deliberate"):
                self.topic(section)
        self.assertEqual(self.read()["items"], [])
        self.assertEqual(self._event_rows(), before)
        with self.store._connection(snapshot=True) as conn:
            self.assertEqual(conn.execute("SELECT id FROM forge_wake_jobs").fetchall(), [])
        topic = self.topic(section)
        self.assertEqual(topic["number"], 1)
        self.assertEqual(len(self._event_rows()), len(before) + 1)
        self.assertEqual(self._event_rows()[-1][:3], ("discussion.topic.created", "writer", "topic:1"))
        with self.store._connection(snapshot=True) as conn:
            self.assertEqual(conn.execute("""SELECT j.slug,j.agent_id,j.state,e.kind,e.entity FROM forge_wake_jobs j
                                             JOIN forge_events e USING(event_id)""").fetchall(),
                             [(SLUG, principal.credential_id, "pending", "discussion.topic.created", "topic:1")])

    def test_machine_scope_audience_repo_revoke_and_no_human_roles(self):
        section = self.category()["number"]
        human_topic = self.topic(section)["number"]
        reader, principal = self.machine(("discussion.read",))
        writer, writer_principal = self.machine(("discussion.write",))
        moderator, mod_principal = self.machine(("discussion.moderate",))
        self.assertNotIn(reader.token, repr(reader))
        self.assertEqual(len(self.discuss.list(SLUG, reader)["items"]), 1)
        with self.assertRaises(auth.ActorDenied):
            self.discuss.reply(SLUG, human_topic, "read-only cannot reply", actor=reader)
        for credential in (reader.token, principal, discussions.MachineCredentials(reader.token, "forge-mcp"), writer):
            with self.subTest(credential_type=type(credential)), self.assertRaises(FileNotFoundError):
                self.discuss.list(SLUG, credential)
        with self.assertRaises(FileNotFoundError):
            self.discuss.list(OTHER, reader)
        with self.assertRaises(auth.ActorDenied):
            self.topic(section, actor=writer_principal)
        item = self.topic(section, actor=writer)
        self.assertEqual(item["author"], writer_principal.author)
        reply = self.discuss.reply(SLUG, item["number"], "machine response", actor=writer)
        self.assertEqual(reply["author"], writer_principal.author)
        with self.assertRaises(auth.ActorDenied):
            self.discuss.set_answer(SLUG, human_topic, actor=writer)
        self.assertEqual(self.discuss.set_answer(SLUG, item["number"], actor=writer,
                                                reply_number=reply["number"])["accepted_reply"], reply["number"])
        with self.assertRaises(auth.ActorDenied):
            self.discuss.hide_topic(SLUG, item["number"], actor=writer)
        with self.assertRaises(auth.ActorDenied):
            self.discuss.create_category(SLUG, actor=moderator, name="No machine admin", kind="qa")
        self.assertTrue(self.discuss.set_locked(SLUG, human_topic, actor=moderator, locked=True)["locked"])
        audit = self.discuss.audit(SLUG, moderator)
        self.assertEqual(audit["items"][0]["actor"], mod_principal.author)
        with self.store._connection(write=True) as conn:
            self.assertTrue(identity.revoke(conn, actor=self.sessions["owner"], slug=SLUG,
                                            credential_id=writer_principal.credential_id))
        with self.assertRaises(auth.ActorDenied):
            self.discuss.reply(SLUG, item["number"], "revoked", actor=writer)
        outbox = json.dumps(self._event_rows())
        for credential in (reader, writer, moderator):
            self.assertNotIn(credential.token, outbox)

    def test_subscribed_agent_mutation_needs_current_lease_and_dispatches_without_self_wake(self):
        category = self.category()["number"]
        unrelated = self.topic(category, title="Not the wake topic")["number"]
        agent, principal = self.machine(("wake.consume", "discussion.write"))
        _, peer = self.machine(("wake.consume",))
        with self.store._connection(write=True) as conn:
            events.subscribe(conn, slug=SLUG, actor=self.sessions["owner"], agent_id=principal.credential_id,
                             kinds=("discussion.topic.created", "discussion.reply.created"))
            events.subscribe(conn, slug=SLUG, actor=self.sessions["owner"], agent_id=peer.credential_id,
                             kinds=("discussion.reply.created",))
        topic = self.topic(category)["number"]
        with self.assertRaises((events.EventError, auth.ActorDenied)):
            self.discuss.reply(SLUG, topic, "unattributed", actor=agent)
        with self.store._connection(write=True) as conn:
            lease = events.claim(conn, slug=SLUG, agent_id=principal.credential_id, token=agent.token,
                                 audience=agent.audience)
        self.assertEqual(lease.wake["entity"], f"topic:{topic}")
        with self.assertRaises((events.EventError, auth.ActorDenied)):
            self.discuss.reply(SLUG, topic, "wrong proof", actor=discussions.MachineCredentials(
                agent.token, agent.audience, lease.job_id, "0" * 32))
        attributed = discussions.MachineCredentials(agent.token, agent.audience, lease.job_id, lease.lease_token)
        self.assertNotIn(lease.lease_token, repr(attributed))
        with self.assertRaises((events.EventError, auth.ActorDenied)):
            self.discuss.reply(SLUG, unrelated, "wrong topic", actor=attributed)
        ok = self.discuss.reply(SLUG, topic, "verified", actor=attributed)
        self.assertEqual(ok["number"], 1)
        with self.store._connection(write=True) as conn:
            self.assertEqual(conn.execute(
                """SELECT e.causation_id,e.origin_agent,e.hop,j.state,j.agent_id FROM forge_events e
                   JOIN forge_wake_jobs j USING (event_id) WHERE e.kind='discussion.reply.created'"""
                ).fetchall(), [(lease.wake["event_id"], principal.credential_id, 1, "pending", peer.credential_id)])
            self.assertEqual(events.finish(conn, slug=SLUG, agent_id=principal.credential_id, token=agent.token,
                                           audience=agent.audience, job_id=lease.job_id, lease_token=lease.lease_token,
                                           outcome="completed"), "completed")
        with self.assertRaises((events.EventError, auth.ActorDenied)):
            self.discuss.reply(SLUG, topic, "expired lease", actor=attributed)
        self.assertEqual(len(self.discuss.detail(SLUG, topic, self.sessions["viewer"][0])["replies"]), 1)

    def test_bounds_and_sql_ref_integrity(self):
        with patch.object(discussions, "MAX_CATEGORIES_PER_REPO", 1):
            section = self.category()["number"]
            with self.assertRaises(discussions.DiscussionConflict):
                self.category("Over cap")
        with patch.object(discussions, "MAX_TOPICS_PER_REPO", 1):
            topic = self.topic(section)["number"]
            with self.assertRaises(discussions.DiscussionConflict):
                self.topic(section)
        foreign = self.category(slug=OTHER)["number"]
        self.assertEqual(foreign, section)  # identifiers belong to one repo
        with patch.object(discussions, "MAX_REPLIES_PER_TOPIC", 1):
            self.discuss.reply(SLUG, topic, "bounded", actor=self.sessions["writer"])
            with self.assertRaises(discussions.DiscussionConflict):
                self.discuss.reply(SLUG, topic, "over cap", actor=self.sessions["writer"])
        for title in ("x" * 121, "行" * 81, "text\u0000", " "):
            with self.subTest(title_len=len(title)), self.assertRaises(ValueError):
                self.topic(section, title=title)
        with self.assertRaises(ValueError):
            self.discuss.detail(SLUG, True, self.sessions["viewer"][0])
        with self.assertRaises(ValueError):
            self.discuss.list(SLUG, self.sessions["viewer"][0], limit=51)
        with self.store._connection(write=True) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE discussion_topics SET accepted_reply=12 WHERE slug=? AND number=?", (SLUG, topic))
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE discussion_replies SET depth=2 WHERE slug=? AND topic_number=?", (SLUG, topic))
            self.assertIsNone(conn.execute("PRAGMA foreign_key_check").fetchone())


if __name__ == "__main__":
    unittest.main()
