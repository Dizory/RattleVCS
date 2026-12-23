"""Owner-only HTML management for existing durable wake bindings.

The page never issues or displays credentials or job leases, executes jobs, or
makes outbound connections. Mutations delegate to the same protected functions
as the owner JSON API. This module adds no persistence schema or worker.
"""

import re
import time
from urllib.parse import parse_qsl

import forge_auth as auth
import forge_agent_identity as identity
import forge_events as events
import forge_i18n as i18n
from forge_wake_routes import owner_call
from forge_agent_mentions import available as mentions_available, _LABELS as _MENTION_LABELS
from forge_ui import _csrf, _e, _empty, _icon, _tr, repo_document, repo_header


ROUTE = re.compile(r"/r/([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)/settings/wake(?:/(subscribe|unsubscribe|cancel-job))?", re.ASCII)
_FORM_CAP = 4096
_FORM_SECONDS = 10
_MAX_JOBS = 20
_AUDIENCE = {"forge-api": "Forge API", "forge-mcp": "Forge MCP"}
_STATES = {"pending": "Ожидает", "leased": "Получено агентом", "completed": "Завершено",
           "failed": "Не выполнено", "cancelled": "Отменено"}
_GROUPS = (
    ("Запросы на слияние", (
        ("pr.opened", "Открыт запрос"),
        ("pr.closed", "Закрыт запрос"),
        ("pr.reply.created", "Новый комментарий к запросу"),
        ("pr.merged", "Запрос успешно слит"),
    )),
    ("Задачи", (
        ("issue.opened", "Открыта задача"),
        ("issue.closed", "Закрыта задача"),
        ("issue.reopened", "Задача открыта снова"),
        ("issue.reply.created", "Новый комментарий к задаче"),
    )),
    ("Обсуждения", (
        ("discussion.category.created", "Создана категория"),
        ("discussion.topic.created", "Создана тема"),
        ("discussion.reply.created", "Новый ответ в теме"),
        ("discussion.answer.changed", "Изменена отметка принятого ответа"),
        ("discussion.lock.changed", "Изменена блокировка темы"),
        ("discussion.content.hidden", "Скрыта тема или ответ"),
    )),
)
_LABELS = {kind: label for _, group in _GROUPS for kind, label in group}
if not _LABELS.keys() <= events.EVENT_KINDS:
    raise RuntimeError("wake UI has an unsupported event kind")


def available(service):
    return getattr(service, "wake_enabled", False) is True


def base_url(slug):
    if not auth.good_slug(slug):
        raise FileNotFoundError()
    return "/r/" + slug + "/settings/wake"


def settings_link(ctx):
    """Trusted fragment for the repo Settings integrations panel."""
    if (ctx.get("wake_settings_available") is not True or ctx.get("role") != "owner"
            or ctx.get("permission") != "owner" or not auth.good_slug(ctx.get("slug"))):
        return ""
    return f'<a href="{_e(base_url(ctx["slug"]))}">{_tr("owner.wake.title")}</a>'


def _positive(value):
    if type(value) is not str or re.fullmatch(r"[1-9][0-9]{0,18}", value, re.ASCII) is None:
        raise ValueError("invalid wake identifier")
    result = int(value)
    if result > (1 << 63) - 1:
        raise ValueError("invalid wake identifier")
    return result


def _read_form(handler):
    headers = handler.headers
    if headers.get_all("Origin", []) != [handler.server.origin] or headers.get_all("Authorization", []):
        raise auth.ActorDenied("wake settings require the owner browser origin")
    lengths = headers.get_all("Content-Length", [])
    if (headers.get_all("Content-Type", []) != ["application/x-www-form-urlencoded"]
            or headers.get_all("Transfer-Encoding", []) or headers.get_all("Content-Encoding", [])
            or len(lengths) != 1 or re.fullmatch(r"[1-9][0-9]{0,3}", lengths[0], re.ASCII) is None):
        raise ValueError("invalid wake form")
    size = int(lengths[0])
    if size > _FORM_CAP:
        raise ValueError("invalid wake form")
    deadline = time.monotonic() + _FORM_SECONDS
    data = bytearray()
    original = handler.connection.gettimeout()
    try:
        while len(data) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("wake form deadline")
            handler.connection.settimeout(min(5, remaining))
            chunk = handler.rfile.read1(size - len(data))
            if not chunk:
                raise ValueError("invalid wake form")
            data.extend(chunk)
    finally:
        handler.connection.settimeout(original)
    raw = data.decode("ascii", "strict")
    if re.search(r"%(?![0-9a-fA-F]{2})", raw):
        raise ValueError("invalid wake form")
    pairs = parse_qsl(raw, keep_blank_values=True, strict_parsing=True, errors="strict",
                    max_num_fields=4 + len(_LABELS) + len(_MENTION_LABELS))
    fields, kinds = {}, []
    for key, value in pairs:
        if key == "kind":
            kinds.append(value)
        elif key in fields:
            raise ValueError("ambiguous wake form")
        else:
            fields[key] = value
    if len(set(kinds)) != len(kinds):
        raise ValueError("duplicate wake events")
    return fields, tuple(kinds)


def _environment(server, slug):
    import forge_git
    import forge_large_mode
    repo = forge_git.repo_path(server.root, slug)
    large = forge_large_mode.mode(repo)
    options = dict(slug=slug, permission="owner", large_mode_enabled=large,
                   discussions_enabled=getattr(server, "discussions_enabled", False) is True,
                   wake_settings_available=True, mentions_enabled=mentions_available(server))
    if large:
        from forge_pull_routes import large_available
        options["large_pr_enabled"] = bool(large_available(server, repo))
        if getattr(server, "large_tags_enabled", False):
            from forge_large_tag_routes import flags
            options.update(flags(server, repo))
    return options


def _event_label(kind, fallback="owner.wake.event_unknown"):
    return i18n.translate("owner.wake.event." + kind if kind in _LABELS or kind in _MENTION_LABELS else fallback)


def _groups(ctx):
    for (section, group), family in zip(_GROUPS, ("pr","issue","discussion"), strict=True):
        if (family=="pr" and ctx["large_mode_enabled"] and not ctx.get("large_pr_enabled")
                or family=="discussion" and not ctx["discussions_enabled"]):
            continue
        if ctx.get("mentions_enabled"):
            kind=family+".mention.created"
            group=(*group,(kind,_MENTION_LABELS[kind]))
        text_key={"pr":"repo.pulls","issue":"repo.issues","discussion":"repo.discussions"}[family]
        yield i18n.translate(text_key),tuple((kind,_event_label(kind)) for kind,_ in group)


def _live_owner(conn, slug, session, token):
    if not isinstance(session, tuple) or len(session) != 3 or auth._token_digest(token) is None:
        raise auth.ActorDenied("wake settings require the current owner session")
    row = auth._session_row(conn, auth._token_digest(token), int(time.time()))
    if row is None or row[0] != session[0] or row[1] != "owner":
        raise auth.ActorDenied("wake settings require the current owner session")
    if auth._access(conn, row[0], slug) != "owner":
        raise FileNotFoundError()
    return row


def _status_model(server, slug, session, token):
    with server.store._connection(snapshot=True) as conn:
        current = _live_owner(conn, slug, session, token)
        records = identity.list_credentials(conn, actor=(token, current[2]), slug=slug)
        eligible = {(item.principal.credential_id, item.principal.audience) for item in records
                    if item.active and "wake.consume" in item.principal.scopes}
        bound = set()
        bindings = []
        for number, agent_id, audience, disabled_at, entity in conn.execute(
            """SELECT id,agent_id,audience,disabled_at,entity FROM forge_wake_subscriptions
               WHERE slug=? ORDER BY id DESC LIMIT ?""", (slug, events.MAX_SUBSCRIPTIONS_REPO),
        ):
            active = disabled_at is None
            if active:
                bound.add((agent_id, audience))
            kinds = [row[0] for row in conn.execute(
                "SELECT kind FROM forge_wake_filters WHERE subscription_id=? ORDER BY kind", (number,))]
            bindings.append(dict(number=number, agent_id=agent_id, audience=audience, active=active,
                                 ready=(agent_id, audience) in eligible, kinds=kinds, entity=entity))
        # Never select payloads, actor, leases, credential digest or bearer.
        jobs = [dict(zip(("number", "subscription", "event_id", "state", "attempts", "kind"), row))
                for row in conn.execute(
                    """SELECT j.id,j.subscription_id,j.event_id,j.state,j.attempts,e.kind
                         FROM forge_wake_jobs j JOIN forge_events e ON e.slug=j.slug AND e.event_id=j.event_id
                         WHERE j.slug=? AND """ + events.VISIBLE_EVENT_SQL + " ORDER BY j.id DESC LIMIT ?", (slug, _MAX_JOBS))]
    ctx = _environment(server, slug)
    ctx.update(username=current[0], role=current[1], csrf=current[2])
    return ctx, sorted(eligible - bound), bindings, jobs


def _chip(label):
    return f'<span class="state-chip">{_e(label)}</span>'


def _button_form(ctx, operation, field, value, label):
    action = base_url(ctx["slug"]) + "/" + operation
    return f'''<details class="discussion-action">
      <summary class="button button-neutral">{_e(label)}</summary>
      <form class="discussion-inline" action="{_e(action)}" method="post">
        {_csrf(ctx)}
        <input type="hidden" name="{field}" value="{_e(value)}">
        <label class="role-form"><input type="checkbox" name="confirm" value="cancel" required>
          <span>{_tr("owner.wake.cancel_confirm")}</span></label>
        <button class="button button-neutral" type="submit">{_e(label)}</button>
      </form>
    </details>'''


def _form(ctx, credentials, has_bindings):
    if not credentials:
        copy = i18n.translate("owner.wake.bound" if has_bindings else "owner.wake.token_needed")
        return f'''<section class="panel pull-section" aria-labelledby="wake-create-title">
          <header class="panel-header"><h2 id="wake-create-title">{_tr("owner.wake.new")}</h2></header>
          <div class="pull-description"><p>{_e(copy)}</p>
          <a class="button button-neutral" href="/r/{_e(ctx["slug"])}/settings/agents">{_tr("owner.agent.title")}</a></div>
        </section>'''
    options = "".join(f'<option value="{_e(agent)}">{_e(agent)} · {_e(_AUDIENCE[audience])}</option>'
                      for agent, audience in credentials)
    audiences = "".join(f'<option value="{_e(key)}">{_e(_AUDIENCE[key])}</option>'
                        for key in _AUDIENCE if key in {row[1] for row in credentials})
    groups = []
    for title, group in _groups(ctx):
        choices = "".join(f'''<label class="role-form"><input type="checkbox" name="kind" value="{_e(kind)}">
            <span>{_e(label)}</span></label>''' for kind, label in group)
        groups.append(f'<fieldset class="panel pr-wide"><legend>{_e(title)}</legend>{choices}</fieldset>')
    return f'''<details class="panel pull-section pull-create"{" open" if not has_bindings else ""}>
      <summary>{_icon("plus")}<span>{_tr("owner.wake.new")}</span>{_icon("down")}</summary>
      <form id="wake-subscribe" class="pr-create-form" method="post" action="{_e(base_url(ctx["slug"]) + "/subscribe")}">
        {_csrf(ctx)}
        <label class="pr-wide">{_tr("owner.wake.token_id")}<select name="agent_id" required>
          <option value="">{_tr("owner.wake.choose_token")}</option>{options}</select></label>
        <label>{_tr("owner.wake.token_interface")}<select name="audience" required>
          <option value="">{_tr("owner.agent.choose_audience")}</option>{audiences}</select></label>
        <p class="pr-wide record-meta">{_tr("owner.wake.choose_events")}</p>
        {"".join(groups)}
        <label class="role-form pr-wide"><input type="checkbox" name="confirm" value="subscribe" required>
          <span>{_tr("owner.wake.confirm")}</span></label>
        <button class="button button-primary" type="submit">{_tr("owner.wake.enable")}</button>
      </form>
    </details>'''


def _bindings(ctx, records):
    rows = []
    for row in records:
        status = i18n.translate("owner.wake.cancelled_binding" if not row["active"] else
                                "owner.wake.active_binding" if row["ready"] else "owner.wake.token_unavailable")
        kinds = [_event_label(kind,"owner.wake.other_event") for kind in row["kinds"]]
        kind_list = " · ".join(dict.fromkeys(kinds))
        entity = f'<p class="record-meta">{_tr("owner.wake.only_entity")} <code>{_e(row["entity"])}</code></p>' if row["entity"] else ""
        cancel = (_button_form(ctx, "unsubscribe", "subscription_id", row["number"], i18n.translate("owner.wake.cancel_binding"))
                  if row["active"] else "")
        rows.append(f'''<li><div class="comment-meta"><strong>{_tr("owner.wake.subscription_num", number=row["number"])}</strong>
          <code>{_e(row["agent_id"])}</code><span>{_e(_AUDIENCE.get(row["audience"], ""))}</span>{_chip(status)}</div>
          <p class="pr-text">{_e(kind_list)}</p>{entity}{cancel}</li>''')
    listing = '<ul id="wake-bindings" class="comment-list">' + "".join(rows) + "</ul>" if rows else (
        _empty("comment", i18n.translate("owner.wake.no_subscriptions"), i18n.translate("owner.wake.no_subscriptions_hint")))
    return f'<section class="panel pull-section" aria-labelledby="wake-bindings-title"><header class="panel-header"><h2 id="wake-bindings-title">{_tr("owner.wake.subscriptions")}</h2></header>{listing}</section>'


def _jobs(ctx, records):
    rows = []
    for row in records:
        cancel = (_button_form(ctx, "cancel-job", "job_id", row["number"], i18n.translate("owner.wake.cancel_job"))
                  if row["state"] in ("pending", "leased") else "")
        rows.append(f'''<li id="wake-job-{row["number"]}"><div class="comment-meta">
          <strong>{_tr("owner.wake.job_num", number=row["number"])}</strong>{_chip(i18n.translate("owner.wake.state_" + (row["state"] if row["state"] in _STATES else "unknown")))}
          <span>{_tr("owner.wake.subscription_num", number=row["subscription"])}</span><span>{_tr("owner.wake.attempts", count=row["attempts"])}</span></div>
          <p class="pr-text">{_e(_event_label(row["kind"]))} · <code>{_e(row["event_id"])}</code></p>
          {cancel}</li>''')
    listing = '<ul id="wake-jobs" class="comment-list">' + "".join(rows) + "</ul>" if rows else (
        _empty("comment", i18n.translate("owner.wake.no_jobs"), i18n.translate("owner.wake.no_jobs_hint")))
    return f'<section class="panel pull-section" aria-labelledby="wake-jobs-title"><header class="panel-header"><h2 id="wake-jobs-title">{_tr("owner.wake.latest")}</h2><span class="count">{_tr("owner.wake.max_jobs", count=_MAX_JOBS)}</span></header>{listing}</section>'


def render(ctx, credentials, bindings, jobs):
    instructions = i18n.translate("owner.wake.lede")
    title = i18n.translate("owner.wake.title")
    header = repo_header(ctx, "settings", title, subtitle=instructions)
    return repo_document({**ctx, "_ui_localized": True}, title, title,
                         header + _form(ctx, credentials, any(row["active"] and row["ready"] for row in bindings))
                         + _bindings(ctx, bindings) + _jobs(ctx, jobs))


def _mutate(handler, slug, action, actor):
    fields, kinds = _read_form(handler)
    server = handler.server
    if action == "subscribe":
        if (set(fields) != {"csrf", "agent_id", "audience", "confirm"} or fields["confirm"] != "subscribe"
                or not kinds or fields["audience"] not in _AUDIENCE):
            raise ValueError("invalid wake subscription form")
        enabled = {kind for _, group in _groups(_environment(server, slug)) for kind, _ in group}
        if set(kinds) - enabled:
            raise ValueError("wake event is not available in this repository")
        owner_call(server.store, slug, "subscriptions/create", actor=(actor, fields["csrf"]),
                   data={"agent_id": fields["agent_id"], "audience": fields["audience"], "kinds": kinds})
    else:
        key, operation = (("subscription_id", "subscriptions/cancel") if action == "unsubscribe"
                          else ("job_id", "jobs/cancel"))
        if set(fields) != {"csrf", "confirm", key} or fields["confirm"] != "cancel" or kinds:
            raise ValueError("invalid wake cancellation form")
        owner_call(server.store, slug, operation, actor=(actor, fields["csrf"]), data={key: _positive(fields[key])})


def serve(handler, slug, action, session, token):
    """Exact shared Forge Handler entry point, after normal cookie lookup."""
    server = handler.server
    parts = handler.requestline.split()
    match = ROUTE.fullmatch(handler.path)
    if (not available(server) or match is None or match.groups() != (slug, action)
            or len(parts) < 2 or parts[1] != handler.path):
        return handler.page("error", session, status=404, message="Страница не найдена.")
    if not isinstance(session, tuple) or len(session) != 3 or session[1] != "owner":
        return handler.page("error", status=403, message="Нужна действующая сессия владельца.")
    methods = ("GET", "HEAD") if action is None else ("POST",)
    if handler.command not in methods:
        return handler.reply(405, i18n.translate("owner.feedback.method").encode("utf-8"), extra=(("Allow", ", ".join(methods)),))
    try:
        if action is None:
            if (handler.headers.get_all("Content-Length", []) not in ([], ["0"])
                    or handler.headers.get_all("Transfer-Encoding", [])):
                raise ValueError("unexpected body on wake view")
            ctx, credentials, bindings, jobs = _status_model(server, slug, session, token)
            return handler.reply(200, render(ctx, credentials, bindings, jobs).encode("utf-8"), "text/html; charset=utf-8")
        with server.transaction(slug, session[0], session_token=token):
            _mutate(handler, slug, action, token)
        return handler.redirect(base_url(slug))
    except PermissionError:
        return handler.page("error", status=403, message="Нужна действующая сессия владельца и подтверждение формы.")
    except FileNotFoundError:
        return handler.page("error", status=404, message="Страница не найдена.")
    except (events.EventConflict, events.EventLimit):
        return handler.page("error", session, status=409,
                            message="Не удалось изменить запись. Проверьте состояние подписки и токена.")
    except (ValueError, TypeError):
        return handler.page("error", session, status=400,
                            message="Проверьте выбранный токен, интерфейс, события и подтверждение.")
    except TimeoutError:
        return handler.page("error", session, status=408, message="Время ожидания истекло.")
    except auth.StoreError:
        return handler.page("error", session, status=503, message="Хранилище подписок временно недоступно.")
