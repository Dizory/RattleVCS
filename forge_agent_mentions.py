"""One explicit, repo-scoped agent mention per committed comment.

Untrusted comment text is never read, matched, unescaped or interpreted here.
Authorization and receipt validation reuse the maintained Forge event and
credential stores. Existing subscriptions, not a configured external service,
determine where a minimal wake job can be claimed.
"""

import hashlib
import json
import re

import forge_auth as auth
import forge_agent_identity as identity
import forge_events as events
from forge_pr import _Missing, _db, _read_access


FAMILIES = frozenset(("discussion", "issue", "pr"))
_LABELS = {
    "discussion.mention.created": "Агента позвали в обсуждении",
    "issue.mention.created": "Агента позвали в задаче",
    "pr.mention.created": "Агента позвали в запросе",
}
_PUBLIC_ID = re.compile(r"[A-Za-z0-9_-]{22}", re.ASCII)
_MAX_NUMBER = (1 << 31) - 1


class MentionConflict(events.EventConflict):
    """The explicit recipient could not receive this comment's wake."""


def available(service):
    return (service is not None and getattr(service, "mentions_enabled", False) is True
            and getattr(service, "wake_enabled", False) is True)


def _args(slug, family, number):
    if (not auth.good_slug(slug) or type(family) is not str or family not in FAMILIES
            or type(number) is not int or not 1 <= number <= _MAX_NUMBER):
        raise ValueError("invalid mention subject")


def _valid(value):
    return type(value) is str and _PUBLIC_ID.fullmatch(value) is not None


def form_target(service, value):
    """The posted selector value only; never infer a target from body text."""
    if value is None or value == "":
        return None
    if not available(service) or not _valid(value):
        raise ValueError("invalid explicit agent selection")
    return value


def alias(agent_id):
    if not _valid(agent_id):
        raise ValueError("invalid public agent ID")
    # This is an opaque repository participant label derived from the separate
    # public ID, not a bearer prefix, secret fingerprint, or owner-only label.
    digest = hashlib.sha256(b"Forge public agent alias v1\0" + agent_id.encode("ascii")).hexdigest()
    return "@agent-" + digest[:12]


def _topic_entity(family, number):
    return f"{'topic' if family == 'discussion' else family}:{number}"


def _event_entity(family, number, reply):
    return f"reply:{number}:{reply}" if family == "discussion" else _topic_entity(family, number)


def _bindings(conn, slug, kind, entity, *, selected=None):
    params = [slug, kind, entity]
    query = """SELECT s.id,s.agent_id,s.audience FROM forge_wake_subscriptions s
        JOIN forge_wake_filters f ON f.subscription_id=s.id
        WHERE s.slug=? AND s.disabled_at IS NULL AND f.kind=? AND (s.entity IS NULL OR s.entity=?)"""
    if selected is not None:
        query += " AND s.agent_id=?"
        params.append(selected)
    rows = conn.execute(query + " ORDER BY s.id LIMIT ?", (*params, events.MAX_SUBSCRIPTIONS_REPO + 1)).fetchall()
    if len(rows) > events.MAX_SUBSCRIPTIONS_REPO:
        raise MentionConflict("agent selection is unavailable")
    for sub, agent_id, audience in rows:
        if identity.active_principal(conn, slug=slug, credential_id=agent_id,
                                     audience=audience, scope="wake.consume") is not None:
            yield sub, agent_id, audience


def _choices(conn, slug, family, number):
    _args(slug, family, number)
    # A Discussion reply ID doesn't exist while the form is being rendered.
    # Only an explicit broad owner subscription is discoverable there. A PR
    # or Issue already has the exact event key needed to discover its binding.
    key = None if family == "discussion" else _topic_entity(family, number)
    values = (_bindings(conn, slug, family + ".mention.created", key))
    return sorted((dict(agent_id=agent_id, alias=alias(agent_id), audience=audience)
                   for _, agent_id, audience in values), key=lambda item: item["alias"])


def publish(conn, *, slug, family, number, reply, author, target, causation):
    """Same-connection comment, mention event and exactly one queued wake."""
    if target is None:
        return None
    _args(slug, family, number)
    if not _valid(target) or type(reply) is not int or not 1 <= reply <= _MAX_NUMBER:
        raise ValueError("invalid explicit agent selection")
    if author == "agent:" + target:
        raise MentionConflict("agent selection is unavailable")
    lookup = {
        "issue": "SELECT author FROM issue_comments WHERE slug=? AND issue_number=? AND number=?",
        "pr": "SELECT author FROM pull_request_comments WHERE slug=? AND pr_number=? AND number=?",
        "discussion": "SELECT author FROM discussion_replies WHERE slug=? AND topic_number=? AND number=? AND hidden=0",
    }
    if conn.execute(lookup[family], (slug, number, reply)).fetchone() != (author,):
        raise MentionConflict("notification requires an accepted comment")
    kind = family + ".mention.created"
    entity = _event_entity(family, number, reply)
    # Use the exact same discoverability rule both while listing and writing.
    selector = None if family == "discussion" else entity
    target_rows = tuple(_bindings(conn, slug, kind, selector, selected=target))
    if len(target_rows) != 1:
        raise MentionConflict("agent selection is unavailable")
    subscription_id, _, _ = target_rows[0]
    payload = {("topic" if family == "discussion" else family): number, "reply": reply, "mentioned_agent": target}
    dedupe = hashlib.sha256(
        f"Forge mention v1\0{slug}\0{kind}\0{number}\0{reply}\0{target}".encode("ascii")
    ).hexdigest()[:32]
    try:
        event_id = events.emit(conn, slug=slug, kind=kind, actor=author, entity=entity,
                               payload=payload, causation=causation, event_id=dedupe)
    except events.EventLimit:
        raise MentionConflict("agent notification capacity reached") from None
    jobs = conn.execute(
        """SELECT subscription_id,agent_id FROM forge_wake_jobs WHERE slug=? AND event_id=? LIMIT 2""",
        (slug, event_id),
    ).fetchall()
    if jobs != [(subscription_id, target)]:
        # A suppressed self/ancestor notification or expired causal chain
        # must not look like a successful explicit send. The caller's write
        # transaction will also roll back the normal comment and its event.
        raise MentionConflict("the agent notification could not be queued")
    return target


def _history(conn, slug, family, number, rows):
    visible = {row["number"] for row in rows if type(row.get("number")) is int and not row.get("hidden")}
    if not visible:
        return {}
    entity_keys = tuple(_event_entity(family, number, reply) for reply in sorted(visible)) if family == "discussion" else (
        _topic_entity(family, number),)
    slot = ",".join("?" for _ in entity_keys)
    found = {}
    for payload, target in conn.execute(
        """SELECT e.payload,j.agent_id FROM forge_events e JOIN forge_wake_jobs j ON j.slug=e.slug AND j.event_id=e.event_id
           WHERE e.slug=? AND e.kind=? AND e.entity IN (""" + slot + """)
           ORDER BY e.sequence DESC LIMIT 512""", (slug, family + ".mention.created", *entity_keys)
    ):
        raw = json.loads(payload)
        reply = raw.get("reply")
        if type(reply) is int and reply in visible and raw.get("mentioned_agent") == target and _valid(target):
            found.setdefault(reply, alias(target))
    return found


def context(service, slug, family, number, session_token, replies, *, open_for_replies):
    if not available(service):
        return {}
    _args(slug, family, number)
    with _db(service.store, snapshot=True) as conn:
        _read_access(conn, slug, session_token)
        return dict(mention_targets=_choices(conn, slug, family, number) if open_for_replies else [],
                    reply_mentions=_history(conn, slug, family, number, replies))


def agent_choices(domain, token, audience, *, family, number):
    from forge_agent_domain import BadRequest, Denied
    service = domain.server
    slug = domain.slug
    if not available(service):
        raise BadRequest("agent mentions disabled")
    _args(slug, family, number)
    def authorize(conn):
        if identity.authenticate(conn, token, audience=audience, slug=slug, scope=family + ".read") is None:
            raise Denied("not permitted")
    with service.transaction(slug):
        with _db(domain.store, snapshot=True) as conn:
            authorize(conn)
            if family == "discussion":
                row = conn.execute("SELECT hidden,locked FROM discussion_topics WHERE slug=? AND number=?",
                                   (slug, number)).fetchone()
                if row is None or row[0]:
                    raise _Missing("thread unavailable")
                open_for_replies = not row[1]
            elif family == "issue":
                row = conn.execute("SELECT status FROM issues WHERE slug=? AND number=?", (slug, number)).fetchone()
                if row is None:
                    raise _Missing("thread unavailable")
                open_for_replies = row[0] == "open"
            else:
                import forge_git, forge_large_mode
                from forge_pull_routes import large_available
                repo = forge_git.repo_path(service.root, slug)
                if forge_large_mode.mode(repo) and not large_available(service, repo):
                    raise _Missing("thread unavailable")
                from forge_pr import _record
                row = _record(conn, slug, number)
                open_for_replies = row["status"] == "open" and row["merge_state"] == "none"
            return {"targets": _choices(conn, slug, family, number) if open_for_replies else []}
