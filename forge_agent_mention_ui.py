"""Escaped explicit picker and badges; no body parsing or remote resources."""
from forge_ui import _e, _tr

_AUDIENCE = {"forge-api": "Forge API", "forge-mcp": "Forge MCP"}


def picker(ctx, key='agent-mention', *, localized=False):
    items = ctx.get("mention_targets")
    if not items:
        return ""
    choices = "".join(
        f'<option value="{_e(row["agent_id"])}">{_e(row["alias"])} · {_e(_AUDIENCE[row["audience"]])}</option>'
        for row in items if row.get("audience") in _AUDIENCE)
    if not choices:
        return ""
    ident = _e(key + "-help")
    label = _tr("issue.mention.picker") if localized else "Позвать агента"
    none = _tr("issue.mention.none") if localized else "Не уведомлять"
    help_text = (_tr("issue.mention.help") if localized else
                 "Поставит сигнал в очередь для выбранного агента. Текст ответа не отправляется.")
    return (f'<div class="pr-wide"><label>{label}<select name="mention_agent" aria-describedby="{ident}">'
            f'<option value="">{none}</option>{choices}</select></label>'
            f'<small id="{ident}">{help_text}</small></div>')


def badge(ctx, reply, *, localized=False):
    name = (ctx.get("reply_mentions") or {}).get(reply)
    if not name:
        return ""
    message = _tr("issue.mention.badge", agent=name) if localized else f"Позван {_e(name)}"
    return f'<span class="state-chip">{message}</span>'
