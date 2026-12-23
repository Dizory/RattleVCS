"""Escaped explicit picker and badges; no body parsing or remote resources."""
from forge_ui import _e

_AUDIENCE = {"forge-api": "Forge API", "forge-mcp": "Forge MCP"}


def picker(ctx, key='agent-mention'):
    items = ctx.get("mention_targets")
    if not items:
        return ""
    choices = "".join(
        f'<option value="{_e(row["agent_id"])}">{_e(row["alias"])} · {_e(_AUDIENCE[row["audience"]])}</option>'
        for row in items if row.get("audience") in _AUDIENCE)
    if not choices:
        return ""
    ident = _e(key + "-help")
    return (f'<div class="pr-wide"><label>Позвать агента<select name="mention_agent" aria-describedby="{ident}">'
            f'<option value="">Не уведомлять</option>{choices}</select></label>'
            f'<small id="{ident}">Поставит сигнал в очередь для выбранного агента. Текст ответа не отправляется.</small></div>')


def badge(ctx, reply):
    name = (ctx.get("reply_mentions") or {}).get(reply)
    return f'<span class="state-chip">Позван {_e(name)}</span>' if name else ""
