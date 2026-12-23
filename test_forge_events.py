"""Offline wake workflow tests; no socket, subprocess or live repository.

Run: python3 -B -m unittest -v test_forge_events
"""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing,contextmanager
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import forge_agent_identity as identity
import forge_auth as auth
import forge_events as events


ALPHA = "synthetic-project"
OTHER = "synthetic-sibling"
PASSWORD = "local disposable events fixture only"
A = "disposable example agent"


class EventTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-wake-event-")))
        self.store = auth.Store(self.home/"auth")
        with patch.object(auth, "_KDF_ITERATIONS", 1000):
            self.store.bootstrap("owner", PASSWORD)
            self.store.add_user("reader", PASSWORD, "reader")
            self.owner = self.store.login("owner", PASSWORD)
            self.reader = self.store.login("reader", PASSWORD)
        for slug in (ALPHA, OTHER):
            self.store.register_repo(slug)
        self.store.grant(ALPHA, "reader", "viewer")
        with self.store._connection(write=True) as conn:
            if auth._SCHEMA_VERSION == 4:
                for stmt in identity.AGENT_SCHEMA_SQL + events.EVENT_SCHEMA_SQL:
                    conn.execute(stmt)
            self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
        self.connection = self.store._connection

    def reconnect(self):
        if auth._SCHEMA_VERSION >= 5:
            self.store = auth.Store(self.home/"auth")
            self.connection = self.store._connection
        else:
            db_path = self.store.path
            @contextmanager
            def connect(*, write=False, snapshot=False):
                # Old Store constructor correctly rejects lab-only schema
                # overlays. Reopen through the actual SQLite connector.
                with closing(auth._sqlite(db_path)) as conn:
                    if write or snapshot:
                        conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                    with conn:
                        yield conn
            self.connection = connect

    def issue(self, *, slug=ALPHA, audience="forge-api", scopes=("wake.consume",)):
        with self.connection(write=True) as conn:
            issued = identity.issue(conn, actor=self.owner, audience=audience, slug=slug,
                                    scopes=scopes, label=A)
        return issued.principal.credential_id, issued.take_token()

    def subscribe(self, agent, *kinds, slug=ALPHA, entity=None):
        with self.connection(write=True) as conn:
            return events.subscribe(conn, slug=slug, actor=self.owner, agent_id=agent[0],
                                    kinds=kinds or ("issue.opened",), entity=entity)

    def publish(self, number=1, **overrides):
        args = dict(slug=ALPHA, kind="issue.opened", actor="reader", entity=f"issue:{number}",
                    payload={"issue": number})
        args.update(overrides)
        with self.connection(write=True) as conn:
            return events.emit(conn, **args)

    def query(self, sql, *params):
        with self.connection(snapshot=True) as conn:
            return conn.execute(sql, params).fetchall()

    def pick(self, agent, *, slug=ALPHA, audience="forge-api", lease_seconds=30):
        with self.connection(write=True) as conn:
            return events.claim(conn, slug=slug, token=agent[1], agent_id=agent[0],
                                audience=audience, lease_seconds=lease_seconds)

    def finish(self, agent, claim, outcome="completed", *, slug=ALPHA):
        with self.connection(write=True) as conn:
            return events.finish(conn, slug=slug, token=agent[1], agent_id=agent[0], audience="forge-api",
                                 job_id=claim.job_id, lease_token=claim.lease_token, outcome=outcome)

    def test_domain_event_and_job_commit_or_rollback_together(self):
        agent = self.issue()
        sid = self.subscribe(agent)
        stable = "0345aacc" * 4
        with self.assertRaises(RuntimeError), self.connection(write=True) as conn:
            conn.execute("UPDATE repo_grants SET level='contributor' WHERE slug=? AND username='reader'", (ALPHA,))
            self.assertEqual(events.emit(conn, slug=ALPHA, kind="issue.opened", actor="reader",
                                         entity="issue:1", payload={"issue": 1}, event_id=stable), stable)
            # A different DB handle cannot observe the event or wake before
            # the unit of work commits; runner isn't being run under this lock.
            other = auth._sqlite(self.store.path)
            try:
                self.assertEqual(other.execute("SELECT count(*) FROM forge_events").fetchone()[0], 0)
                self.assertEqual(other.execute("SELECT count(*) FROM forge_wake_jobs").fetchone()[0], 0)
            finally:
                other.close()
            raise RuntimeError("domain operation failed")
        self.assertEqual(self.query("SELECT level FROM repo_grants WHERE slug=?", ALPHA), [("viewer",)])
        self.assertEqual(self.query("SELECT event_id FROM forge_events"), [])
        self.assertIsNone(self.pick(agent))
        with self.connection(write=True) as conn:
            conn.execute("UPDATE repo_grants SET level='contributor' WHERE slug=? AND username='reader'", (ALPHA,))
            events.emit(conn, slug=ALPHA, kind="issue.opened", actor="reader", entity="issue:1",
                        payload={"issue": 1}, event_id=stable)
        self.assertEqual(self.publish(event_id=stable), stable)
        with self.assertRaises(events.EventConflict):
            self.publish(2, event_id=stable)
        self.assertEqual(self.query("SELECT level FROM repo_grants WHERE slug=?", ALPHA), [("contributor",)])
        self.assertEqual(self.query("SELECT event_id,subscription_id FROM forge_wake_jobs"), [(stable, sid)])
        self.assertEqual(self.query("PRAGMA foreign_key_check"), [])

    def test_default_wake_omits_actor_payload_and_identifies_only_exact_entity(self):
        a, b = self.issue(), self.issue()
        self.subscribe(a, "discussion.mention.created", entity="reply:1:2")
        self.subscribe(b, "discussion.mention.created")
        self.publish(kind="discussion.mention.created", actor="private-team-member", entity="reply:1:3",
                     payload={"topic": 1, "reply": 3, "mentioned_agent": a[0]})
        expected = self.publish(kind="discussion.mention.created", actor="private-team-member", entity="reply:1:2",
                                payload={"topic": 1, "reply": 2, "mentioned_agent": a[0]})
        self.assertIsNone(self.pick(b))
        claimed = self.pick(a)
        exact = {"event_id": expected, "slug": ALPHA, "kind": "discussion.mention.created", "entity": "reply:1:2"}
        self.assertEqual(claimed.wake, exact)
        serialized = json.dumps(claimed.wake)
        for private in (a[0], a[1], b[0], b[1], "private-team-member", claimed.lease_token):
            self.assertNotIn(private, serialized)
        database = self.store.path.read_bytes()
        for private in (a[1], b[1], claimed.lease_token):
            self.assertNotIn(private.encode(), database)
        self.assertNotIn(claimed.lease_token, repr(claimed))
        with self.connection(snapshot=True) as conn:
            listed = events.read_after(conn, slug=ALPHA)
            self.assertEqual(listed[-1].wake(), exact)
            self.assertEqual(listed[-1].actor, "private-team-member")  # internal only

    def test_filters_durable_order_and_repo_scope(self):
        a, other = self.issue(), self.issue(slug=OTHER)
        self.subscribe(a, "issue.opened", "issue.closed")
        self.subscribe(other, "issue.opened", slug=OTHER)
        first = self.publish(3)
        sibling = self.publish(77, slug=OTHER)
        self.publish(4, kind="issue.reply.created", payload={"issue": 4, "reply": 1})
        last = self.publish(2, kind="issue.closed")
        self.reconnect()
        claimed = self.pick(a)
        self.assertEqual(claimed.wake["event_id"], first)
        self.assertIsNone(self.pick(a))  # strict FIFO; do not jump the in-flight job
        self.assertEqual(self.finish(a, claimed), "completed")
        self.assertEqual(self.finish(a, claimed), "completed")
        with self.assertRaises(events.EventConflict):
            self.finish(a, claimed, "failed")
        self.assertEqual(self.pick(a).wake["event_id"], last)
        self.assertEqual(self.pick(other, slug=OTHER).wake["event_id"], sibling)
        with self.connection(snapshot=True) as conn:
            row = events.read_after(conn, slug=ALPHA, limit=1)[0]
            self.assertEqual(row.event_id, first)
            after = events.read_after(conn, slug=ALPHA, after=row.sequence)
            self.assertEqual([evt.kind for evt in after], ["issue.reply.created", "issue.closed"])
            self.assertEqual(events.watermark(conn, slug=ALPHA), after[-1].sequence)
            self.assertEqual([evt.event_id for evt in events.read_after(conn, slug=OTHER)], [sibling])

    def test_owner_explicit_no_implicit_scope_wrong_agent_repo_and_audience(self):
        a, b, foreign = self.issue(), self.issue(), self.issue(slug=OTHER)
        reading_only = self.issue(scopes=("repo.read", "discussion.read"))
        self.publish()
        self.assertIsNone(self.pick(a))  # explicit subscription, not a role implication
        with self.connection(write=True) as conn:
            for bad_actor in (None, self.reader, (a[1], self.owner[1])):
                with self.assertRaises(auth.ActorDenied):
                    events.subscribe(conn, slug=ALPHA, actor=bad_actor, agent_id=a[0], kinds=("issue.opened",))
        for denied in (reading_only, foreign):
            with self.assertRaises(auth.ActorDenied):
                self.subscribe(denied)
        sid = self.subscribe(a)
        self.assertEqual(self.subscribe(a), sid)
        with self.assertRaises(events.EventConflict):
            self.subscribe(a, "issue.closed")
        self.publish(2)
        for wrong in ((a, OTHER, "forge-api"), (a, ALPHA, "forge-mcp"),
                      ((b[0], a[1]), ALPHA, "forge-api"), (reading_only, ALPHA, "forge-api"),
                      ((a[0], self.owner[0]), ALPHA, "forge-api")):
            with self.subTest(wrong=wrong[1:]), self.assertRaises(auth.ActorDenied):
                self.pick(wrong[0], slug=wrong[1], audience=wrong[2])
        claimed = self.pick(a)
        with self.assertRaises(events.EventConflict):
            self.finish(b, claimed)
        with self.assertRaises(auth.ActorDenied):
            self.finish(a, claimed, slug=OTHER)

    def test_leases_recover_after_reconnect_and_rotation_old_receipt_never_finishes(self):
        agent = self.issue()
        self.subscribe(agent)
        eid = self.publish()
        now = int(time.time())
        with patch.object(events.time, "time", return_value=now):
            old = self.pick(agent, lease_seconds=5)
        with self.connection(write=True) as conn:
            new = identity.rotate(conn, actor=self.owner, slug=ALPHA, credential_id=agent[0])
        replaced = (new.principal.credential_id, new.take_token())
        with self.assertRaises(auth.ActorDenied):
            self.finish(agent, old)
        with self.assertRaises(events.EventConflict):
            self.finish(replaced, old)
        self.reconnect()
        with patch.object(events.time, "time", return_value=now+5):
            current = self.pick(replaced)
            self.assertEqual((current.job_id, current.attempt), (old.job_id, 2))
            self.assertEqual(current.wake["event_id"], eid)
            self.assertNotEqual(current.lease_token, old.lease_token)
            self.assertEqual(self.finish(replaced, current), "completed")
        self.assertIsNone(self.pick(replaced))

    def test_expired_attempts_are_bounded_and_do_not_starve_next_job(self):
        agent = self.issue()
        self.subscribe(agent)
        early, late = self.publish(), self.publish(2)
        now = int(time.time())
        for index in range(events.MAX_ATTEMPTS):
            with patch.object(events.time, "time", return_value=now+index*5):
                c = self.pick(agent, lease_seconds=5)
                self.assertEqual((c.wake["event_id"], c.attempt), (early, index+1))
        with patch.object(events.time, "time", return_value=now+events.MAX_ATTEMPTS*5):
            after = self.pick(agent)
            self.assertEqual((after.wake["event_id"], after.attempt), (late, 1))
            with self.assertRaises(events.EventConflict):
                self.finish(agent, c, "failed")
        self.assertEqual(self.query("SELECT state,attempts FROM forge_wake_jobs ORDER BY id"), [
            ("failed", events.MAX_ATTEMPTS), ("leased", 1)])

    def test_cancel_unsubscribe_revocation_and_no_late_signal(self):
        a, b = self.issue(), self.issue()
        sa, sb = self.subscribe(a), self.subscribe(b)
        self.publish()
        c, other = self.pick(a), self.pick(b)
        with self.connection(write=True) as conn:
            with self.assertRaises(auth.ActorDenied):
                events.cancel(conn, slug=ALPHA, actor=self.reader, job_id=c.job_id)
            with self.assertRaises(events.EventConflict):
                events.cancel(conn, slug=OTHER, actor=self.owner, job_id=c.job_id)
            self.assertEqual(events.cancel(conn, slug=ALPHA, actor=self.owner, job_id=c.job_id), "cancelled")
            self.assertEqual(events.cancel(conn, slug=ALPHA, actor=self.owner, job_id=c.job_id), "cancelled")
            self.assertTrue(events.unsubscribe(conn, slug=ALPHA, actor=self.owner, subscription_id=sb))
            self.assertFalse(events.unsubscribe(conn, slug=ALPHA, actor=self.owner, subscription_id=sb))
            self.assertTrue(identity.revoke(conn, actor=self.owner, slug=ALPHA, credential_id=a[0]))
        with self.assertRaises(auth.ActorDenied):
            self.finish(a, c)
        with self.assertRaises(events.EventConflict):
            self.finish(b, other)
        self.publish(2)
        self.assertEqual(self.query("SELECT subscription_id,state FROM forge_wake_jobs ORDER BY id"),
                         [(sa, "cancelled"), (sb, "cancelled")])

    def mutate_from(self, agent, lease, number, *, issue=1):
        with self.connection(write=True) as conn:
            cause = events.causation_for(conn, slug=ALPHA, agent_id=agent[0], token=agent[1], audience="forge-api",
                                         job_id=lease.job_id, lease_token=lease.lease_token)
            return events.emit(conn, slug=ALPHA, kind="issue.reply.created", actor=f"agent:{agent[0]}",
                               entity=f"issue:{issue}", payload={"issue": issue, "reply": number}, causation=cause)

    def test_actor_and_ancestor_loop_suppression_with_bounded_hop(self):
        # Five eventual recipients; target exactly the first via a mention.
        agents = [self.issue() for _ in range(5)]
        for idx, agent in enumerate(agents):
            self.subscribe(agent, *(("issue.reply.created", "issue.mention.created") if idx == 0 else ("issue.reply.created",)))
        parent = self.publish(kind="issue.mention.created", payload={"issue": 1, "mentioned_agent": agents[0][0]})
        self.assertIsNone(self.pick(agents[1]))
        last = parent
        for hop, agent in enumerate(agents[:events.MAX_HOP], 1):
            lease = self.pick(agent)
            # FIFO: for agents 2/3/4, the earliest prior event also matched.
            # Finish those earlier notifications, then act on the proven cause.
            while lease.wake["event_id"] != last:
                self.finish(agent, lease)
                lease = self.pick(agent)
            prev = last
            last = self.mutate_from(agent, lease, hop+1)
            self.finish(agent, lease)
            self.assertIsNone(self.pick(agent))
            self.assertEqual(self.query("SELECT hop,causation_id FROM forge_events WHERE event_id=?", last), [(hop, prev)])
        self.assertEqual(self.query("SELECT agent_id FROM forge_wake_jobs WHERE event_id=?", last), [])
        with self.assertRaises(auth.ActorDenied):
            self.publish(20, actor=f"agent:{agents[0][0]}", causation=parent)
        with self.assertRaises(auth.ActorDenied):
            self.publish(20, actor="reader", causation=parent)
        # A subscribed agent cannot bypass this by starting an unrelated
        # operation without parent context, despite holding domain write scope.
        with self.assertRaises(auth.ActorDenied):
            self.publish(20, actor=f"agent:{agents[0][0]}")
        oneoff = self.issue(scopes=("discussion.write",))
        self.assertIsNotNone(self.publish(20, actor=f"agent:{oneoff[0]}"))

    def test_cause_requires_exact_live_lease_and_repository(self):
        a, b = self.issue(), self.issue()
        self.subscribe(a)
        self.subscribe(b)
        eid = self.publish()
        lease = self.pick(a)
        with self.connection(write=True) as conn:
            for aid, token, lease_token in ((a[0], a[1], "aa"*16), (b[0], b[1], lease.lease_token)):
                with self.assertRaises(events.EventConflict):
                    events.causation_for(conn, slug=ALPHA, agent_id=aid, token=token, audience="forge-api",
                                         job_id=lease.job_id, lease_token=lease_token)
        with self.assertRaises(auth.ActorDenied):
            self.publish(4, slug=OTHER, actor=f"agent:{a[0]}", causation=eid)
        with self.assertRaises(auth.ActorDenied):
            self.mutate_from(a, lease, 2, issue=2)
        with self.connection(write=True) as conn:
            saved = events.causation_for(conn, slug=ALPHA, agent_id=a[0], token=a[1], audience="forge-api",
                                          job_id=lease.job_id, lease_token=lease.lease_token)
        with self.assertRaises(auth.ActorDenied):
            self.publish(1, actor=f"agent:{a[0]}", causation=saved)
        self.assertEqual(self.mutate_from(a, lease, 2), self.query(
            "SELECT event_id FROM forge_events WHERE kind='issue.reply.created'")[0][0])
        with patch.object(events, "MAX_CHILD_EVENTS", 1), self.assertRaises(events.EventLimit):
            self.mutate_from(a, lease, 3)

    def test_queue_limit_rolls_back_even_when_emitter_error_is_caught(self):
        a, b = self.issue(), self.issue()
        self.subscribe(a, "issue.opened")
        self.subscribe(b, "issue.opened", "issue.closed")
        self.publish(kind="issue.closed")  # b fills first; a would get next job
        with patch.object(events, "MAX_PENDING_AGENT", 1):
            with self.connection(write=True) as conn:
                with self.assertRaises(events.EventLimit):
                    events.emit(conn, slug=ALPHA, kind="issue.opened", actor="reader",
                                entity="issue:2", payload={"issue": 2})
                self.assertEqual(conn.execute("SELECT count(*) FROM forge_events").fetchone()[0], 1)
                self.assertEqual(conn.execute("SELECT count(*) FROM forge_wake_jobs").fetchone()[0], 1)
        self.assertIsNone(self.pick(a))
        self.assertEqual(self.pick(b).wake["kind"], "issue.closed")

    def test_concurrent_claim_and_dedup_have_one_winner(self):
        a = self.issue()
        self.subscribe(a)
        stable = "1b92" * 8
        barrier = threading.Barrier(2)
        def drive(_):
            barrier.wait(timeout=10)
            e = self.publish(event_id=stable)
            return e, self.pick(a)
        with ThreadPoolExecutor(max_workers=2) as pool:
            result = list(pool.map(drive, range(2)))
        self.assertEqual([e for e, _ in result], [stable, stable])
        self.assertEqual(sum(c is not None for _, c in result), 1)
        self.assertEqual(self.query("SELECT event_id FROM forge_wake_jobs"), [(stable,)])

    def test_no_free_content_arbitrary_dedup_or_unverified_event_family(self):
        invalid = (
            dict(payload={"issue": True}),
            dict(payload={"issue": "1"}),
            dict(payload={"issue": 2}),
            dict(payload={"issue": 1, "password": PASSWORD}),
            dict(payload={"issue": 1, "title": "content"}),
            dict(actor="invalid user"),
            dict(origin_agent="a"*22),
            dict(entity="issue:01"),
            dict(entity="issue:1:2"),
            dict(kind="git.ref.updated"),
            dict(kind="webhook.test"),
            dict(event_id="the-user-provided free text"),
        )
        for wrong in invalid:
            with self.subTest(wrong=tuple(wrong)), self.assertRaises(events.EventError):
                self.publish(**wrong)
        with self.connection() as conn:
            with self.assertRaises(events.EventStorageError):
                events.emit(conn, slug=ALPHA, kind="issue.opened", actor="reader",
                            entity="issue:1", payload={"issue": 1})
        self.assertEqual(self.query("SELECT event_id FROM forge_events"), [])


if __name__ == "__main__":
    unittest.main()
