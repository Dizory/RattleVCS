"""Experimental, transaction-local pending PR merge event gate.

No raw capability or wake lease is saved. A successful native receipt releases
one already capacity-checked event and its wakes in the PR result transaction.
"""
import time
import secrets

import forge_auth as auth
import forge_agent_identity as identity
import forge_discussions as discussions
import forge_events as events


GATE_SCHEMA_SQL = (
    """CREATE TABLE forge_merge_event_gates (
        slug TEXT NOT NULL,
        pr_number INTEGER NOT NULL CHECK(pr_number BETWEEN 1 AND 2147483647),
        attempt TEXT NOT NULL CHECK(length(attempt)=22),
        event_id TEXT NOT NULL UNIQUE,
        PRIMARY KEY(slug,pr_number),
        FOREIGN KEY(slug,pr_number) REFERENCES pull_request_merges(slug,pr_number) ON DELETE RESTRICT,
        FOREIGN KEY(slug,event_id) REFERENCES forge_events(slug,event_id) ON DELETE RESTRICT
    )""",
)


def _causation(conn, slug, actor, name):
    if (type(actor) is discussions.MachineCredentials and
            (actor.wake_job_id is not None or actor.wake_lease_token is not None)):
        return events.causation_for(conn, slug=slug, agent_id=name[6:],
                                    token=actor.token, audience=actor.audience,
                                    job_id=actor.wake_job_id, lease_token=actor.wake_lease_token)
    return None


def machine_actor(conn, slug, actor):
    """Use one explicit exact-repo operation scope, never a browser role."""
    if type(actor) is not discussions.MachineCredentials:
        raise auth.ActorDenied("a current scoped service credential is required")
    principal = identity.authenticate(conn, actor.token, audience=actor.audience, slug=slug, scope="pr.merge")
    if principal is None:
        raise auth.ActorDenied("a current scoped service credential is required")
    return principal.author


def reserve(conn, *, slug, number, attempt, actor, name):
    """Make capacity-checked normal rows invisible until publication is proven."""
    entity = f"pr:{number}"
    proof = _causation(conn, slug, actor, name)
    eid = events.emit(conn, slug=slug, kind="pr.merged", actor=name, entity=entity,
                      payload={"pr": number}, causation=proof, event_id=secrets.token_hex(16))
    conn.execute(
        "INSERT INTO forge_merge_event_gates(slug,pr_number,attempt,event_id) VALUES(?,?,?,?)",
        (slug, number, attempt, eid),
    )
    return eid


def _gate(conn, slug, number, attempt, name):
    from forge_pr import MergeUncertain
    row = conn.execute("""SELECT g.event_id,e.kind,e.actor,e.entity,e.payload,e.causation_id,e.hop
        FROM forge_merge_event_gates g JOIN forge_events e ON e.slug=g.slug AND e.event_id=g.event_id
        WHERE g.slug=? AND g.pr_number=? AND g.attempt=?""", (slug, number, attempt)).fetchone()
    if row is None or row[1:5] != ("pr.merged", name, f"pr:{number}", '{"pr":' + str(number) + '}'):
        raise MergeUncertain("publication event reservation unavailable")
    return row


def verify_live(conn, *, slug, number, attempt, actor, name):
    """Revalidate causal authority under the SQLite writer lock before rename."""
    _, kind, _, entity, _, expected_cause, expected_hop = _gate(conn, slug, number, attempt, name)
    proof = _causation(conn, slug, actor, name)
    cause = None if proof is None else proof._event_id
    hop, _ = events._causal_chain(conn, slug, proof, events._origin(name, None), int(time.time()),
                                  kind, entity, {"pr": number})
    if (cause, hop) != (expected_cause, expected_hop):
        raise auth.ActorDenied("the requesting wake context changed")


def resolve(conn, *, slug, number, attempt, name, published):
    """Call only under repository guard after checking the exact Git receipt."""
    eid = _gate(conn, slug, number, attempt, name)[0]
    conn.execute("DELETE FROM forge_merge_event_gates WHERE slug=? AND pr_number=? AND attempt=?",
                 (slug, number, attempt))
    if not published:
        conn.execute("DELETE FROM forge_wake_jobs WHERE slug=? AND event_id=?", (slug, eid))
        conn.execute("DELETE FROM forge_events WHERE slug=? AND event_id=?", (slug, eid))
