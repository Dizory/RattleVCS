"""Bounded, escaped Markdown for repository conversations."""

from html import escape
import re

from forge_readme import MarkdownLimit, _code_indent, _starts_block, render_with

_KINDS = frozenset(("issues", "pulls", "discussions"))
_SLUG = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_TASK = re.compile(r"\[([ xX])\][ \t]+")
_NUMBER = re.compile(r"#[1-9][0-9]{0,9}", re.ASCII)
_HOST = re.compile(r"[A-Za-z0-9.:\[\]-]+", re.ASCII)
_HTTP = re.compile(r"https?://", re.IGNORECASE | re.ASCII)
_START = re.compile(r"https?://|[\\`*_[!~#<]", re.IGNORECASE | re.ASCII)
_ESCAPABLE = frozenset("\\`*_[]()!>#~")
_REF_BEFORE = frozenset("([{,;")
_URL_BEFORE = frozenset("([{,;:\"'")
_URL_TRAILING = ".,:;!?"
_URL_PAIRS = {"(": ")", "[": "]", "{": "}"}
_SEPARATOR = re.compile(r"(:)?-{3,}(:)?")
_ALERTS = {
    "[!NOTE]": ("note", "Note"),
    "[!TIP]": ("tip", "Tip"),
    "[!IMPORTANT]": ("important", "Important"),
    "[!WARNING]": ("warning", "Warning"),
    "[!CAUTION]": ("caution", "Caution"),
}
_MAX_URL_CHARS = 2048
_MAX_WORK = 512 * 1024
_MAX_INLINE_DEPTH = 6
_MAX_NUMBER = (1 << 31) - 1


def _word(char):
    return bool(char) and (char == "_" or char.isalnum())


def _destination(raw):
    value = raw.strip(" \t")
    if not value or any(ch.isspace() or ord(ch) < 32 or 127 <= ord(ch) <= 159
                        or ch in "\\<>\"'" for ch in value):
        return None
    if value.startswith("#"):
        return value, False
    if value[:8].lower().startswith("https://"):
        suffix = value[8:]
    elif value[:7].lower().startswith("http://"):
        suffix = value[7:]
    else:
        return None
    authority = re.split(r"[/#?]", suffix, maxsplit=1)[0]
    return (value, True) if _HOST.fullmatch(authority) else None


def _anchor(caption, target):
    if target is None:
        return caption
    uri, external = target
    rel = ' rel="nofollow noopener noreferrer"' if external else ""
    return f'<a href="{escape(uri)}"{rel}>{caption}</a>'


def _url_stop(char):
    return char.isspace() or ord(char) < 32 or 127 <= ord(char) <= 159 or char in "<>\"'`"


class _Renderer:
    def __init__(self, prefix, task_button=None, alert_title=None):
        self.prefix = prefix
        self.task_button = task_button
        self.alert_title = alert_title
        self.positions = []
        self.done = 0
        self.total = 0
        self.remaining = _MAX_WORK

    def _spend(self, amount):
        self.remaining -= amount
        if self.remaining < 0:
            raise MarkdownLimit()

    def alert(self, marker):
        item = _ALERTS.get(marker.rstrip(" \t"))
        if item and self.alert_title is not None:
            return item[0], escape(self.alert_title(item[0]))
        return item

    def task(self, text, line):
        item = _TASK.match(text)
        if item is None:
            return None
        checked = item[1] != " "
        self.done += checked
        self.total += 1
        self.positions.append((line, len(text)))
        copy = text[item.end():]
        if self.task_button is not None:
            marker = self.task_button(self.total, checked, copy)
        else:
            marker = ('<span class="task-checkbox checked">☑</span>' if checked else
                      '<span class="task-checkbox">☐</span>')
        return marker, copy

    def _table_row(self, line, *, require_pipe=True):
        text = line.strip(" \t")
        if require_pipe and "|" not in text:
            return None
        self._spend(len(text.encode("utf-8")))
        cells, parts = [], []
        start = 0
        escaped = False
        has_pipe = False
        for at, char in enumerate(text):
            if char == "|":
                if escaped:
                    parts.extend((text[start:at - 1], "|"))
                else:
                    if at != 0:
                        parts.append(text[start:at])
                        cells.append("".join(parts).strip(" \t"))
                        parts.clear()
                    has_pipe = True
                start = at + 1
            escaped = char == "\\" and not escaped
        if start < len(text) or not has_pipe or parts:
            parts.append(text[start:])
            cells.append("".join(parts).strip(" \t"))
        return cells if has_pipe or not require_pipe else None

    def _table_cells(self, cells, alignment, tag):
        # A short body row may expand to many empty cells under a wide header.
        self._spend(32 * len(alignment))
        scope = ' scope="col"' if tag == "th" else ""
        out = ["<tr>"]
        for index, direction in enumerate(alignment):
            attrs = f' class="align-{direction}"' if direction else ""
            text = self.inline(cells[index]) if index < len(cells) else ""
            out.append(f"<{tag}{scope}{attrs}>{text}</{tag}>")
        out.append("</tr>")
        return "".join(out)

    def table(self, lines, begin):
        if begin + 1 >= len(lines) or _code_indent(lines[begin + 1]) or "|" not in lines[begin]:
            return None
        header = self._table_row(lines[begin])
        separator = self._table_row(lines[begin + 1], require_pipe=False)
        if not header or len(header) != len(separator):
            return None
        alignment = []
        for cell in separator:
            match = _SEPARATOR.fullmatch(cell)
            if match is None:
                return None
            left, right = match.groups()
            alignment.append("center" if left and right else "left" if left else "right" if right else "")

        out = ['<div class="comment-table" tabindex="0"><table><thead>',
               self._table_cells(header, alignment, "th"), "</thead>"]
        i = begin + 2
        while i < len(lines) and not (_starts_block(lines[i]) or _code_indent(lines[i])):
            cells = self._table_row(lines[i])
            if cells is None:
                break
            if i == begin + 2:
                out.append("<tbody>")
            out.append(self._table_cells(cells, alignment, "td"))
            i += 1
        if i > begin + 2:
            out.append("</tbody>")
        out.append("</table></div>")
        return "".join(out), i

    def _run(self, line, at, symbol, stop):
        end = at + 1
        while end < stop and line[end] == symbol:
            end += 1
        self._spend(end - at)
        return end - at

    def _balanced(self, line, at, opening, closing, limit):
        depth = 1
        start = at
        stop = min(len(line), start + limit + 1)
        while at < stop:
            char = line[at]
            self._spend(len(char.encode("utf-8")))
            if char == "\\" and at + 1 < stop and line[at + 1] in _ESCAPABLE:
                at += 2
                continue
            if char == closing:
                depth -= 1
                if depth == 0:
                    return at + 1, line[start:at]
            elif char == opening:
                depth += 1
            at += 1
        return None

    def _paired(self, line, start, symbol, count):
        stop = min(len(line), start + 2048 + count)
        at = start
        while at < stop:
            found = line.find(symbol, at, stop)
            self._spend(len(line[at:stop if found < 0 else found + 1].encode("utf-8")))
            if found < 0:
                break
            run = self._run(line, found, symbol, stop)
            at = found + run
            if symbol == "`":
                if run == count:
                    return at, line[start:found]
            elif (run >= count and not (count == 1 and run == 2) and found > start
                  and not line[found - 1].isspace()):
                slash = found
                while slash > start and line[slash - 1] == "\\":
                    slash -= 1
                self._spend(found - slash)
                if (found - slash) % 2 == 0:
                    return at, line[start:at - count]
        return None

    def _link(self, line, pos, depth, links):
        image = line.startswith("![", pos)
        if line[pos] != "[" and not image:
            return None
        label = self._balanced(line, pos + (2 if image else 1), "[", "]", 192)
        if label is None:
            return None
        after, text = label
        if line.startswith("(", after):
            end = self._balanced(line, after + 1, "(", ")", 2048)
            if end is None:
                return None
            after, raw = end
            target = _destination(raw) if links and not image else None
        elif line.startswith("[", after):
            end = self._balanced(line, after + 1, "[", "]", 192)
            if end is None:
                return None
            after, _ = end
            target = None
        else:
            return None
        caption = self.inline(text, depth + 1, links=False)
        return after, _anchor(caption, target)

    def _autolink(self, line, begin, links):
        before = line[begin - 1] if begin else ""
        linkable = links and (not before or before.isspace() or before in _URL_BEFORE)
        stop = min(len(line), begin + _MAX_URL_CHARS + 1)
        at = begin
        closing = []
        while at < stop and not _url_stop(line[at]):
            char = line[at]
            if char in _URL_PAIRS:
                closing.append(_URL_PAIRS[char])
            elif char in ")]}" and (not closing or closing.pop() != char):
                break
            at += 1
        if at - begin > _MAX_URL_CHARS:
            raise MarkdownLimit()
        self._spend(len(line[begin:at].encode("utf-8")))
        raw = line[begin:at].rstrip(_URL_TRAILING)
        target = _destination(raw) if linkable else None
        return at, _anchor(escape(raw), target) + escape(line[begin + len(raw):at])

    def _angle(self, line, begin, links):
        stop = min(len(line), begin + _MAX_URL_CHARS + 2)
        end = line.find(">", begin + 1, stop)
        self._spend(len(line[begin:stop if end < 0 else end + 1].encode("utf-8")))
        if end < 0:
            return None
        raw = line[begin + 1:end]
        target = _destination(raw) if links and _HTTP.match(raw) and raw == raw.rstrip(" \t") else None
        return end + 1, _anchor(escape(raw), target) if target else escape(line[begin:end + 1])

    def _reference(self, line, at):
        before = line[at - 1] if at else ""
        if self.prefix is None or (before and not (before.isspace() or before in _REF_BEFORE)):
            return None
        match = _NUMBER.match(line, at)
        if match is None:
            return None
        end = match.end()
        after = line[end:end + 1]
        if _word(after) or after in ("-", "/", "#") or int(match[0][1:]) > _MAX_NUMBER:
            return None
        number = match[0][1:]
        return end, f'<a class="comment-reference" href="{self.prefix}{number}">#{number}</a>'

    def inline(self, line, depth=0, *, links=True):
        if depth > _MAX_INLINE_DEPTH:
            raise MarkdownLimit()
        self._spend(len(line.encode("utf-8")))
        out = []
        i = 0
        while i < len(line):
            char = line[i]
            match = None
            if line.startswith("\\<", i):
                match = self._angle(line, i + 1, False) or (i + 2, "&lt;")
            elif char == "\\" and i + 1 < len(line) and line[i + 1] in _ESCAPABLE:
                match = i + 2, escape(line[i + 1])
            elif char == "`":
                run = self._run(line, i, char, len(line))
                value = self._paired(line, i + run, char, run)
                if value is not None:
                    end, code = value
                    if code.startswith(" ") and code.endswith(" ") and code.strip(" "):
                        code = code[1:-1]
                    match = end, "<code>" + escape(code) + "</code>"
                else:
                    match = i + run, line[i:i + run]
            elif char in "[!":
                match = self._link(line, i, depth, links)
            elif char == "#" and links:
                match = self._reference(line, i)
            elif char == "<":
                match = self._angle(line, i, links)
            elif char in "hH" and _HTTP.match(line, i):
                match = self._autolink(line, i, links)
            elif char in "*_~":
                run = self._run(line, i, char, len(line))
                if ((run == 2 if char == "~" else run <= 3) and i + run < len(line)
                        and not line[i + run].isspace()
                        and (char != "_" or not i or not _word(line[i - 1]))):
                    paired = self._paired(line, i + run, char, run)
                    if paired is not None:
                        end, text = paired
                        if char != "_" or not _word(line[end:end + 1]):
                            span = self.inline(text, depth + 1, links=links)
                            opening, closing = (("<del>", "</del>") if char == "~" else {
                                1: ("<em>", "</em>"), 2: ("<strong>", "</strong>"),
                                3: ("<strong><em>", "</em></strong>"),
                            }[run])
                            match = end, opening + span + closing
                if match is None:
                    match = i + run, line[i:i + run]
            if match is None:
                next_marker = _START.search(line, i + 1)
                end = len(line) if next_marker is None else next_marker.start()
                match = end, escape(line[i:end])
            i, rendered = match
            out.append(rendered)
        return "".join(out)


def _fallback(text):
    text = re.sub(r"[\ud800-\udfff]", "\ufffd", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return "<p>" + escape(text).replace("\n", "<br>") + "</p>"


def render_comment(text, slug, kind, *, task_button=None, alert_title=None):
    """Render a safe fragment for an issue, pull request or discussion."""
    if not isinstance(text, str):
        return ""
    valid = (isinstance(slug, str) and _SLUG.fullmatch(slug)
             and isinstance(kind, str) and kind in _KINDS)
    prefix = f"/r/{slug}/{kind}/" if valid else None
    rendered = render_with(text, _Renderer(prefix, task_button, alert_title))
    return _fallback(text) if rendered is None else rendered


def toggle_task(text, slug, item):
    """Change one parsed task marker while preserving every other character."""
    if type(item) is not int or item < 1 or not isinstance(text, str) or not _SLUG.fullmatch(slug):
        raise ValueError("Invalid checklist item")
    # Use the same parse as the visible description. Code blocks, escaped
    # markers, table cells and ordinary prose cannot become toggle targets.
    renderer = _Renderer(f"/r/{slug}/issues/")
    if render_with(text, renderer) is None or item > len(renderer.positions):
        raise ValueError("Unknown checklist item")
    line, tail = renderer.positions[item - 1]
    raw = text.splitlines()[line]
    start = len(raw) - tail
    if start < 0 or not _TASK.match(raw[start:]):
        raise ValueError("Invalid checklist location")
    column = start + 1
    lines = text.splitlines(keepends=True)
    source = lines[line]
    mark = "x" if source[column] == " " else " "
    lines[line] = source[:column] + mark + source[column + 1:]
    return "".join(lines)


def task_progress(text):
    """Count only checkboxes in a successfully rendered Markdown fragment."""
    if not isinstance(text, str) or not any(marker in text for marker in ("[ ]", "[x]", "[X]")):
        return 0, 0
    # Size the check against the longest legal reference URL so a count is
    # never displayed when rendering at a real repository exceeds the cap.
    renderer = _Renderer("/r/" + "x" * 63 + "/discussions/")
    if render_with(text, renderer) is None:
        return 0, 0
    return renderer.done, renderer.total
