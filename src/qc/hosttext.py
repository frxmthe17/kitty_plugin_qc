"""Text-level reading and editing of the login fields of `[hosts.<name>]` tables, comments and layout untouched.

The fields are user / password / sudo_password / identity (see config.Host). A value can be a basic string, a literal
string or a multi-line string (an armored age cipher is one). Everything here works on offsets of the whole file text, so
a change replaces exactly the value and nothing around it.
"""
from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass

FIELDS = ("user", "password", "sudo_password", "identity")
SECRETS = ("password", "sudo_password")
ARMOR = "-----BEGIN AGE"

_TABLE_RE = re.compile(r"""^[ \t]*\[\s*hosts\s*\.\s*(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9._-]+))\s*\][ \t]*(?:#.*)?$""", re.M)
_ANY_TABLE_RE = re.compile(r"^[ \t]*\[", re.M)
_ASSIGN_RE = re.compile(rf"^([ \t]*)({'|'.join(FIELDS)})[ \t]*=[ \t]*", re.M)


@dataclass
class Assign:
    server: str
    key: str
    line: int      # offset of the start of the line
    start: int     # offset where the value starts
    end: int       # offset right after the value
    value: object  # the parsed value (a str, or something odd)


def q(s: str) -> str:
    """A TOML basic string."""
    out = s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    return f'"{out}"'


def is_armored(value) -> bool:
    return isinstance(value, str) and ARMOR in value


def armored_value(cipher: str) -> str:
    """The cipher as a multi-line TOML string."""
    return '"""\n' + cipher.strip() + '\n"""'


def _value_end(text: str, pos: int) -> int:
    for q3 in ('"""', "'''"):
        if text.startswith(q3, pos):
            i = pos + 3
            while i < len(text):
                if q3 == '"""' and text[i] == "\\":
                    i += 2
                    continue
                if text.startswith(q3, i):
                    j = i + 3
                    while j < len(text) and text[j] == q3[0] and j - i < 5:  # up to two quotes belong to the value
                        j += 1
                    return j
                i += 1
            return len(text)
    c = text[pos:pos + 1]
    if c in ('"', "'"):
        i = pos + 1
        while i < len(text) and text[i] != "\n":
            if c == '"' and text[i] == "\\":
                i += 2
                continue
            if text[i] == c:
                return i + 1
            i += 1
        return i
    i = pos
    while i < len(text) and text[i] not in "#\n":
        i += 1
    while i > pos and text[i - 1] in " \t":
        i -= 1
    return i


def tables(text: str) -> list[tuple[str | None, int, int]]:
    """[(server or None, start, end)] — every table of the file in order; server is the name of a [hosts.<name>]."""
    marks = sorted({m.start() for m in _ANY_TABLE_RE.finditer(text)})
    named = {m.start(): (m.group(1) or m.group(2) or m.group(3)) for m in _TABLE_RE.finditer(text)}
    out = []
    for k, s in enumerate(marks):
        out.append((named.get(s), s, marks[k + 1] if k + 1 < len(marks) else len(text)))
    return out


def scan(text: str) -> list[Assign]:
    """Every user / password / sudo_password / identity line inside a [hosts.<name>] table."""
    spans = [(srv, s, e) for srv, s, e in tables(text) if srv]
    out = []
    for m in _ASSIGN_RE.finditer(text):
        srv = next((n for n, s, e in spans if s <= m.start() < e), None)
        if srv is None:
            continue
        end = _value_end(text, m.end())
        try:
            value = tomllib.loads(f"v = {text[m.end():end]}")["v"]
        except (tomllib.TOMLDecodeError, KeyError):
            value = None
        out.append(Assign(srv, m.group(2), m.start(), m.end(), end, value))
    return out


def values(text: str) -> dict[str, dict[str, object]]:
    """{server: {field: value}}"""
    res: dict[str, dict[str, object]] = {}
    for a in scan(text):
        res.setdefault(a.server, {})[a.key] = a.value
    return res


def replace_value(text: str, a: Assign, new: str) -> str:
    """`new` is TOML text of a value."""
    return text[:a.start] + new + text[a.end:]


def set_field(text: str, server: str, key: str, value: str) -> str:
    """Set `key = "value"` in [hosts.<server>]: the old line's value is replaced in place, a new key goes after the
    last line of the table with content (a missing table is appended). Comments stay."""
    found = [a for a in scan(text) if a.server == server and a.key == key]
    if found:
        return replace_value(text, found[0], q(value))
    for srv, s, e in tables(text):
        if srv != server:
            continue
        block = text[s:e]
        lines = block.splitlines(keepends=True)
        last = 0
        for i, ln in enumerate(lines):
            if ln.strip() and not ln.lstrip().startswith("#"):
                last = i
        if not lines[last].endswith("\n"):
            lines[last] += "\n"
        lines.insert(last + 1, f"{key} = {q(value)}\n")
        return text[:s] + "".join(lines) + text[e:]
    head = text if not text or text.endswith("\n") else text + "\n"
    return head + ("\n" if head else "") + f"[hosts.{server}]\n{key} = {q(value)}\n"


def remove_field(text: str, server: str, key: str) -> str:
    found = [a for a in scan(text) if a.server == server and a.key == key]
    if not found:
        return text
    a = found[0]
    end = text.find("\n", a.end)
    end = len(text) if end < 0 else end + 1
    return text[:a.line] + text[end:]


# ---------- sections, for merging after a git conflict ----------

def sections(text: str) -> list[tuple[str, str]]:
    """The file as [(key, text)]: key "" — everything before the first [hosts.<name>]; the others are [hosts.<name>]
    tables with the tables that follow them up to the next one (hosts.<name>.options…)."""
    marks = [(m.start(), m.group(1) or m.group(2) or m.group(3)) for m in _TABLE_RE.finditer(text)]
    if not marks:
        return [("", text)]
    out = [("", text[:marks[0][0]])]
    for k, (s, name) in enumerate(marks):
        out.append((name, text[s:marks[k + 1][0] if k + 1 < len(marks) else len(text)]))
    return out


def drop_empty_section(text: str, server: str) -> str:
    """Remove [hosts.<server>] if nothing but blank lines and comments is left in it."""
    for srv, s, e in tables(text):
        if srv != server:
            continue
        body = text[s:e].splitlines()[1:]
        if all(not ln.strip() or ln.lstrip().startswith("#") for ln in body):
            return (text[:s].rstrip("\n") + "\n\n" + text[e:].lstrip("\n")).strip("\n") + "\n" \
                if (text[:s].strip() or text[e:].strip()) else ""
    return text
