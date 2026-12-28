"""Turn a bounded, single-recipient Jinja builder job into a Static job."""
import re


LIMIT = 256 * 1024
FIELDS = ("subject", "text_body", "html_body")
IDENTIFIER = r"[A-Za-z_][A-Za-z_0-9]{0,63}"
RESERVED = {"true", "false", "none", "not", "and", "or", "is", "in", "if", "else", "self"}
# The fallback makes even a lone brace an error, never a partial expansion.
TOKEN = re.compile(r"\{\{[ \t]*(" + IDENTIFIER + r")[ \t]*\}\}|[{}]")
INVALID = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff]|\r(?!\n)")

# MiniJinja 2.24.0 HtmlEscape, used by Kumo's html_body.html template.
HTML_ESCAPE = str.maketrans({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;",
                             "'": "&#x27;", "/": "&#x2f;"})
# Allow interpolation in ordinary HTML text only. Each tag and quoted
# attribute must be wholly literal. No raw text elements, comments or code.
TAG = re.compile(
    r"<!doctype html>|</?(?:html|head|title|body|div|p|span|a|strong|em|b|i|u|s|small|h[1-6]|"
    r"br|hr|img|ol|ul|li|blockquote|pre|code|table|thead|tbody|tfoot|tr|th|td)"
    r"""(?:\s+[a-z_:][a-z0-9_.:-]*=(?:"[^<>{}"]*"|'[^<>{}']*'))*\s*/?>""", re.I | re.ASCII)


def _require(condition):
    if not condition:
        raise ValueError("unsupported substitutions")


def _size(value, limit):
    _require(isinstance(value, str) and len(value) <= limit and not INVALID.search(value))
    size = len(value.encode())
    _require(size <= limit)
    return size


def _mailbox(value):
    _require(isinstance(value, str) and len(value) <= 254 and value.isascii())
    local, _, domain = value.partition("@")
    _require(len(local) <= 64 and all(re.fullmatch(r"[a-zA-Z0-9_+-]+", atom) for atom in local.split(".")))
    _require("." in domain and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                  for label in domain.lower().split(".")))


def _address(row):
    _require(isinstance(row, dict) and {"email"} <= row.keys() <= {"email", "name"})
    _mailbox(row["email"])
    name = row.get("name", "")
    _size(name, 255)
    _require(name.isprintable() and not TOKEN.search(name))
    return row.copy()


def _to_header(recipient):
    # Kumo mailparsing's Mailbox::encode_value for an unfolded ASCII mailbox.
    # An unsupported default can still be overridden by a recipient value.
    address = "<" + recipient["email"] + ">"
    if "name" not in recipient:
        return address
    name = recipient["name"]
    if not name or not name.isascii():
        return None
    if not re.fullmatch(r"[a-zA-Z0-9!#$%&'*+/=?^_`|~-]+", name):
        name = '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'
    value = name + " " + address
    return value if len(value) <= 75 else None


def _substitutions(row):
    values = row.get("substitutions", {})
    _require(isinstance(values, dict) and len(values) <= 64)
    remaining = 64 * 1024
    for key, value in values.items():
        _require(isinstance(key, str) and re.fullmatch(IDENTIFIER, key)
                 and key.lower() not in RESERVED and not key.startswith("__"))
        remaining -= _size(value, min(4096, remaining))
        _require(not TOKEN.search(value))
    return values


def _expand(content, values, used):
    source_left = output_left = LIMIT
    slots = 1024
    output = {}
    for field in FIELDS:
        if field not in content:
            continue
        source = content[field]
        source_left -= _size(source, source_left)
        if field == "subject":
            _require("\n" not in source)
        else:
            # MiniJinja trims one final line ending from the source only.
            source = source.removesuffix("\n").removesuffix("\r")
        if field == "html_body" and "{{" in source:
            _require(all(TAG.match(source, pos.start()) for pos in re.finditer("<", source)))

        parts = []
        start = 0
        for token in TOKEN.finditer(source):
            key = token[1]
            value = values.get(key)
            _require(slots and key and value is not None)
            slots -= 1
            used.add(key)
            if field == "html_body":
                value = value.translate(HTML_ESCAPE)
            literal = source[start:token.start()]
            output_left -= len(literal.encode()) + len(value.encode())
            _require(output_left >= 0)
            parts.extend((literal, value))
            start = token.end()
        tail = source[start:]
        output_left -= len(tail.encode())
        _require(output_left >= 0)
        parts.append(tail)
        rendered = "".join(parts)
        if field == "subject":
            _require(rendered.isprintable() and "=?" not in rendered and len(rendered.encode()) <= 989)
        output[field] = rendered
    return output


def render(job):
    """Return a fresh Static builder job or raise ValueError before submission."""
    required = {"template_dialect", "recipients", "envelope_sender", "content"}
    _require(isinstance(job, dict) and required <= job.keys() <= required | {
        "deferred_generation", "deferred_spool", "substitutions"})
    _require(job["template_dialect"] == "Jinja" and type(job.get("deferred_generation", False)) is bool
             and job.get("deferred_spool", False) is False)
    _mailbox(job["envelope_sender"])
    rows = job["recipients"]
    _require(isinstance(rows, list) and len(rows) == 1)
    row = rows[0]
    _require(isinstance(row, dict) and row.keys() <= {"email", "name", "substitutions"})
    recipient = _address({k: v for k, v in row.items() if k != "substitutions"})
    content = job["content"]
    _require(isinstance(content, dict) and "from" in content and content.keys() <= {"from", "reply_to", *FIELDS}
             and ("text_body" in content or "html_body" in content))
    builder = {key: _address(content[key]) for key in ("from", "reply_to") if key in content}

    # Compiled::expand_for_recip overlays the real mailbox on globals, then
    # overlays recipient substitutions. Overrides never change the mailbox.
    shared = _substitutions(job)
    personal = _substitutions(row)
    values = {**shared, **recipient, "to_header": _to_header(recipient), **personal}
    used = set()
    builder.update(_expand(content, values, used))
    _require(shared.keys() <= used and personal.keys() <= used)
    result = {k: v for k, v in job.items() if k != "substitutions"}
    result.update(template_dialect="Static", recipients=[recipient], content=builder)
    return result
