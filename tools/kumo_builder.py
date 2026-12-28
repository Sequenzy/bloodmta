"""Render one static KumoMTA Content::Builder as deterministic ASCII MIME."""
import base64
from email.charset import BASE64, Charset
from email.header import Header
import re
from urllib.parse import quote


LIMIT = 1 << 20
BODY_TYPES = (("text_body", "plain"), ("amp_html_body", "x-amp-html"), ("html_body", "html"))
FIELDS = {"from", "reply_to", "subject", "headers", "attachments"} | {key for key, _ in BODY_TYPES}
EXTRA = {"x-tenant", "x-campaign", "x-campaign-id", "x-request-id", "x-tag", "x-test",
         "list-unsubscribe", "list-unsubscribe-post"}


class BodyTooLarge(ValueError):
    """The generated MIME cannot fit the adapter's body limit."""


def _check_size(size, maximum=LIMIT):
    if size > maximum:
        raise BodyTooLarge("body_size")


def _require(condition):
    if not condition:
        raise ValueError("unsupported builder content")


def _domain(value):
    _require("." in value and len(value) <= 253 and all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in value.lower().split(".")))


def _mailbox(value):
    _require(isinstance(value, str) and value.isascii() and len(value) <= 254)
    local, _, domain = value.partition("@")
    _require(len(local) <= 64 and all(re.fullmatch(r"[a-zA-Z0-9_+-]+", atom) for atom in local.split(".")))
    _domain(domain)
    return value


def _printable(value, limit):
    _require(isinstance(value, str) and len(value) <= limit and value.isprintable()
             and len(value.encode()) <= limit)


def _words(value):
    # Encode as data even if it looks like an encoded-word or an address list.
    charset = Charset("utf-8")
    charset.header_encoding = BASE64
    return Header(value, charset, maxlinelen=64).encode(linesep="\r\n")


def _address(row):
    _require(isinstance(row, dict) and {"email"} <= row.keys() <= {"email", "name"})
    email = _mailbox(row["email"])
    name = row.get("name", "")
    _printable(name, 255)
    return f"{_words(name)} <{email}>" if name else email


def _unstructured(value):
    _printable(value, 989)
    if value.isascii() and len(value) <= 64 and value == value.strip() and "=?" not in value:
        return value
    return _words(value)


def _headers(values):
    _require(isinstance(values, dict) and len(values) <= len(EXTRA))
    headers = {}
    for key, value in values.items():
        _require(isinstance(key, str) and key.isascii() and key.lower() in EXTRA and key.lower() not in headers)
        headers[key.lower()] = value
    for key, value in sorted(headers.items()):
        if key == "list-unsubscribe":
            # Structured URLs must stay literal on one line. No encoded words,
            # userinfo, lists of targets, folded whitespace or quoted fields.
            _require(isinstance(value, str) and value.isascii() and len(value) <= 978)
            if value.startswith("<mailto:") and value.endswith(">"):
                _mailbox(value[8:-1])
            else:
                url = re.fullmatch(r"<https://([A-Za-z0-9.-]+)/[A-Za-z0-9._~+/?=&-]*>", value)
                _require(url and "=?" not in value)
                _domain(url[1])
        elif key == "list-unsubscribe-post":
            _require(value == "List-Unsubscribe=One-Click"
                     and headers.get("list-unsubscribe", "").startswith("<https://"))
        else:
            value = _unstructured(value)
        yield f"{key.title()}: {value}"


def _part(headers, data):
    _check_size(len(data), LIMIT * 3 // 4)
    payload = base64.encodebytes(data).decode("ascii").replace("\n", "\r\n")
    return headers + "\r\nContent-Transfer-Encoding: base64\r\n\r\n" + payload


def _multipart(kind, parts):
    # Each container type occurs at most once. Base64 cannot start with
    # "--", and all part headers and continuation prefixes are generated.
    boundary = "=_bloodmta_" + kind
    return (f'Content-Type: multipart/{kind}; boundary="{boundary}"\r\n\r\n'
            + "".join(f"--{boundary}\r\n{part}\r\n" for part in parts) + f"--{boundary}--\r\n")


def _attachment(item, ids):
    _require(isinstance(item, dict) and {"data", "content_type"} <= item.keys()
             <= {"data", "content_type", "content_id", "file_name", "base64"})
    media = item["content_type"]
    _require(isinstance(media, str) and re.fullmatch(
        r"(application|audio|font|image|model|text|video)/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}", media, re.I | re.ASCII))
    data = item["data"]
    encoded = item.get("base64", False)
    _require(type(encoded) is bool and isinstance(data, str) and len(data) <= LIMIT)
    headers = "Content-Type: " + media
    if not encoded and media.lower().startswith("text/"):
        headers += "; charset=utf-8"
    if "content_id" in item:
        cid = item["content_id"]
        _require(isinstance(cid, str) and len(cid) <= 254 and cid.lower() not in ids)
        if "@" in cid:
            _mailbox(cid)
        else:
            _require(re.fullmatch(r"[A-Za-z0-9_+-]+(?:\.[A-Za-z0-9_+-]+)*", cid))
        ids.add(cid.lower())
        headers += f"\r\nContent-ID: <{cid}>\r\nContent-Disposition: inline"
    else:
        headers += "\r\nContent-Disposition: attachment"
    if "file_name" in item:
        name = item["file_name"]
        _printable(name, 255)
        _require(name and name == name.strip() and name not in (".", "..") and not re.search(r"[/\\:]", name))
        headers += ";\r\n filename*=utf-8''" + quote(name, safe="")
    if encoded:
        decoded = base64.b64decode(data, validate=True)
        _require(base64.b64encode(decoded).decode("ascii") == data)
    else:
        decoded = data.encode()
    return _part(headers, decoded)


def build(content, recipient):
    """Return one CRLF message or raise ValueError. BloodMTA adds Date and Message-ID."""
    _require(isinstance(content, dict) and "from" in content and content.keys() <= FIELDS
             and ("text_body" in content or "html_body" in content))
    headers = ["From: " + _address(content["from"]), "To: " + _address(recipient)]
    if "reply_to" in content:
        headers.append("Reply-To: " + _address(content["reply_to"]))
    if "subject" in content:
        headers.append("Subject: " + _unstructured(content["subject"]))
    headers.extend(_headers(content.get("headers", {})))
    headers.append("MIME-Version: 1.0")

    bodies = []
    for key, subtype in BODY_TYPES:
        if key in content:
            text = content[key]
            _require(isinstance(text, str) and len(text) <= LIMIT)
            text = text.replace("\r\n", "\n")
            _require("\r" not in text and "\x00" not in text)
            bodies.append(_part(f"Content-Type: text/{subtype}; charset=utf-8", text.replace("\n", "\r\n").encode()))
    body = bodies[0] if len(bodies) == 1 else _multipart("alternative", bodies)

    files = content.get("attachments", [])
    _require(isinstance(files, list) and len(files) <= 16)
    inline, attached, ids = [], [], set()
    size = len(body)
    for item in files:
        part = _attachment(item, ids)
        size += len(part)
        _check_size(size)
        (inline if "content_id" in item else attached).append(part)
    if inline:
        body = _multipart("related", [body, *inline])
    if attached:
        body = _multipart("mixed", [body, *attached])
    message = "\r\n".join(headers) + "\r\n" + body
    _check_size(len(message))
    _require(all(len(line) <= 998 for line in message.split("\r\n")))
    return message
