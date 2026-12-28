"""Authenticated browser routes for private repository discussions.

The caller's shared server owns cookie/origin/POST envelope validation. We
strictly validate route data and the transactional store rechecks the supplied
live session and actual submitted CSRF. Machine clients use a separate bridge.
"""

import re
from urllib.parse import urlencode

import forge_auth as auth
import forge_thread
import forge_discussions as discussion


ROUTE = re.compile(r"/r/([a-z0-9][a-z0-9-]{0,62})/discussions(?:/([1-9][0-9]{0,9}|audit))?")
_FIELDS = {
    "/discussions/category": ({"name", "kind"}, set()),
    "/discussions/create": ({"category", "title", "body"}, set()),
    "/discussions/reply": ({"id", "body"}, {"parent", "mention_agent"}),
    "/discussions/answer": ({"id", "reply"}, set()),
    "/discussions/lock": ({"id"}, {"reason"}),
    "/discussions/unlock": ({"id"}, {"reason"}),
    "/discussions/hide-topic": ({"id"}, {"reason"}),
    "/discussions/hide-reply": ({"id", "reply"}, {"reason"}),
}
MUTATIONS = frozenset(_FIELDS)
_NUMBER = re.compile(r"[1-9][0-9]{0,9}", re.ASCII)


def positive(value):
    if not isinstance(value, str) or not _NUMBER.fullmatch(value) or int(value) > discussion.MAX_NUMBER:
        raise ValueError("invalid discussion identifier")
    return int(value)


def available(service):
    return getattr(service, "discussions_enabled", False) is True and isinstance(
        getattr(service, "discussions", None), discussion.DiscussionStore)


def base_url(slug):
    if not auth.good_slug(slug):
        raise ValueError("invalid discussion repository")
    return "/r/" + slug + "/discussions"


def reply_url(slug, topic, number):
    return base_url(slug) + "/" + str(topic) + forge_thread.comment_suffix("discussions", number)


def _repo_context(service, slug, name):
    import forge_git
    import forge_large_mode
    repo = forge_git.repo_path(service.root, slug)
    large = forge_large_mode.mode(repo)
    options = dict(slug=slug, permission=service.store.access(name, slug), discussions_enabled=True,
                   large_mode_enabled=large)
    if large:
        from forge_pull_routes import large_available
        options["large_pr_enabled"] = large_available(service, repo)
        if getattr(service, "large_tags_enabled", False):
            from forge_large_tag_routes import flags
            options.update(flags(service, repo))
    return options


def get(handler, match, query, session, token):
    service = handler.server
    slug, item = match.groups()
    if not available(service) or not session or not auth.good_slug(slug):
        raise FileNotFoundError()
    allowed = {"before"} if item == "audit" else {"after", "quote"} if item else {"before", "category", "q", "sort"}
    if set(query) - allowed:
        raise ValueError("invalid discussion page")
    parsed = {k: positive(v) for k, v in query.items() if k in {"before", "category"}}
    if item and item != "audit":
        offset, quoted = forge_thread.page_cursor(query, positive)
    with service.transaction(slug, session[0], session_token=token):
        if item == "audit":
            options = service.discussions.audit(slug, token, before=parsed.get("before"))
            view = "discussion_audit"
        elif item:
            topic = service.discussions.detail(slug, positive(item), token, after=offset)
            can_reply = not (topic["locked"] or topic["hidden"])
            quote = forge_thread.from_thread(topic["replies"], quoted, enabled=can_reply)
            options, view = {"topic": topic, "quote": quote}, "discussion"
            from forge_agent_mentions import context as mention_context
            options.update(mention_context(service, slug, "discussion", topic["number"], token, topic["replies"],
                                           open_for_replies=can_reply))
        else:
            options = service.discussions.browser_list(slug, token, category_number=parsed.get("category"),
                                                       before=parsed.get("before"), q=query.get("q", ""),
                                                       sort=query.get("sort", ""))
            options["selected_category"] = parsed.get("category")
            view = "discussions"
        options.update(_repo_context(service, slug, session[0]))
    return handler.page(view, session, **options)


def post(handler, path, data, session, token):
    service = handler.server
    if not available(service) or not session or path not in MUTATIONS:
        raise FileNotFoundError()
    required, optional = _FIELDS[path]
    required = required | {"slug", "csrf"}
    if not required <= set(data) <= (required | optional):
        raise ValueError("invalid discussion form")
    slug = data["slug"]
    base = base_url(slug)
    actor = token, data["csrf"]
    domain = service.discussions
    number = positive(data["id"]) if "id" in data else None
    write = path in ("/discussions/category", "/discussions/create", "/discussions/lock",
                     "/discussions/unlock", "/discussions/hide-topic", "/discussions/hide-reply")
    try:
        with service.transaction(slug, session[0], write=write, session_token=token):
            if path == "/discussions/category":
                row = domain.create_category(slug, actor=actor, name=data["name"], kind=data["kind"])
                dest = base + "?" + urlencode({"category": row["number"]})
            elif path == "/discussions/create":
                row = domain.create_topic(slug, actor=actor, category_number=positive(data["category"]),
                                          title=data["title"], body=data["body"])
                dest = base + "/" + str(row["number"])
            else:
                dest = base + "/" + str(number)
                if path == "/discussions/reply":
                    parent = positive(data["parent"]) if "parent" in data else None
                    from forge_agent_mentions import form_target
                    row = domain.reply(slug, number, data["body"], actor=actor, parent_number=parent,
                                       mention_agent=form_target(service, data.get("mention_agent")))
                    dest = reply_url(slug, number, row["number"])
                elif path == "/discussions/answer":
                    answer = positive(data["reply"]) if data["reply"] else None
                    domain.set_answer(slug, number, actor=actor, reply_number=answer)
                    if answer is not None:
                        dest = reply_url(slug, number, answer)
                elif path in ("/discussions/lock", "/discussions/unlock"):
                    domain.set_locked(slug, number, actor=actor, locked=path == "/discussions/lock",
                                      reason=data.get("reason", ""))
                elif path == "/discussions/hide-topic":
                    domain.hide_topic(slug, number, actor=actor, reason=data.get("reason", ""))
                elif path == "/discussions/hide-reply":
                    reply = positive(data["reply"])
                    domain.hide_reply(slug, number, reply, actor=actor, reason=data.get("reason", ""))
                    dest = reply_url(slug, number, reply)
    except discussion.DiscussionConflict:
        return handler.page("error", session, status=409,
                            message="Обсуждение не изменилось: состояние обновилось или достигнут лимит. Откройте страницу заново.")
    return handler.redirect(dest)
