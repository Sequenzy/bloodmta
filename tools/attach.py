#!/usr/bin/env python3
"""Build a raw JSON submission from a subject/text request and explicit local files."""
import argparse
import base64
from contextlib import ExitStack
from email.header import Header
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from urllib.parse import quote


LIMIT = 1 << 20
MAX_FILES = 16
LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
ATOM = re.compile(r"[A-Za-z0-9!#$%&'*/+=?^_\x60{|}~-]|[^\x00-\x7f]")


class Failure(Exception):
    def __init__(self, code, field):
        self.result = {"code": code, "field": field, "retryable": False}


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Failure("invalid_arguments", "arguments")


def unique(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise Failure("duplicate_field", "request")
    return record


def mailbox(value, field):
    # Only the sender is copied into a header. Recipients stay in the
    # envelope, so leave full SMTP and IDN validation to the API.
    if not isinstance(value, str) or len(value) > 1024 or not value.isprintable():
        raise Failure("invalid_address", field)
    local, _, domain = value.rpartition("@")
    if not local or not domain or len(value.encode()) > 1024:
        raise Failure("invalid_address", field)
    if field == "recipients":
        # Python's built-in IDNA codec can merge distinct names, e.g.
        # straße and strasse. Never transform recipient bytes here.
        return local, domain.lower() if domain.isascii() else domain
    if (not value.isascii() or "=?" in local or any(not word for word in local.split("."))
            or any(c != "." and not ATOM.fullmatch(c) for c in local)):
        raise Failure("invalid_address", field)
    if (len(domain) > 253 or not all(LABEL.fullmatch(label) for label in domain.split("."))
            or len(local.encode()) + 1 + len(domain) > 320):
        raise Failure("invalid_address", field)
    return local, domain


def read_request():
    try:
        data = sys.stdin.buffer.read(LIMIT + 1) if sys.stdin else None
    except (OSError, ValueError):
        data = None
    if data is None:
        raise Failure("input_failed", "request")
    if len(data) > LIMIT:
        raise Failure("body_too_large", "request")
    obj = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    if not isinstance(obj, dict) or set(obj) != {"envelope_sender", "recipients", "content"}:
        raise Failure("invalid_schema", "request")
    mailbox(obj["envelope_sender"], "envelope_sender")
    recipients = obj["recipients"]
    if not isinstance(recipients, list) or not 1 <= len(recipients) <= 100:
        raise Failure("invalid_recipient_count", "recipients")
    seen = set()
    for entry in recipients:
        if not isinstance(entry, dict) or set(entry) != {"email"}:
            raise Failure("invalid_schema", "recipients")
        address = mailbox(entry["email"], "recipients")
        if address in seen:
            raise Failure("duplicate_recipient", "recipients")
        seen.add(address)
    content = obj["content"]
    if (not isinstance(content, dict) or set(content) != {"subject", "text"}
            or not all(isinstance(v, str) for v in content.values())):
        raise Failure("invalid_schema", "content")
    subject = content["subject"]
    if len(subject.encode()) > 989 or re.search(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", subject):
        raise Failure("invalid_subject", "content.subject")
    text = content["text"].replace("\r\n", "\n").encode()
    if b"\r" in text or b"\0" in text or any(len(line) > 998 for line in text.split(b"\n")):
        raise Failure("invalid_content", "content.text")
    return obj, subject, text.replace(b"\n", b"\r\n")


def read_file(value, remaining):
    if not value.isprintable() or len(value.encode()) > 4096:
        raise Failure("invalid_path", "attachment")
    path = Path(value)
    if (not path.name or path.name.strip() != path.name or value.endswith(("/", "/."))
            or "\\" in value or ":" in path.name or ".." in path.parts
            or len(path.parts) > 64 or len(path.name.encode()) > 255):
        raise Failure("invalid_path", "attachment")
    # Open each component relative to the preceding directory. A symlink
    # swapped in between checking a name and opening it must never be followed.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    with ExitStack() as stack:
        parent = None
        for part in path.parts[:-1]:
            parent = os.open(part, flags | os.O_DIRECTORY, dir_fd=parent)
            stack.callback(os.close, parent)
        before = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode):
            raise Failure("invalid_file", "attachment")
        fd = os.open(path.name, flags, dir_fd=parent)
        stack.callback(os.close, fd)
        info = os.fstat(fd)
        if not os.path.samestat(info, before) or not stat.S_ISREG(info.st_mode):
            raise Failure("file_changed", "attachment")
        if not 0 <= info.st_size <= remaining:
            raise Failure("body_too_large", "attachment")
        with open(fd, "rb", closefd=False) as stream:
            data = stream.read(info.st_size + 1)
        if len(data) != info.st_size or os.fstat(fd).st_ctime_ns != info.st_ctime_ns:
            raise Failure("file_changed", "attachment")
        return path.name, data


def part(headers, data):
    encoded = base64.encodebytes(data).decode("ascii").rstrip("\n").replace("\n", "\r\n")
    return headers + "\r\nContent-Transfer-Encoding: base64\r\n\r\n" + encoded


def build(paths):
    obj, subject, text = read_request()
    remaining = LIMIT * 3 // 4 - len(text)
    if remaining < 0:
        raise Failure("body_too_large", "request")
    parts = [part("Content-Type: text/plain; charset=utf-8", text)]
    for path in paths:
        name, data = read_file(path, remaining)
        remaining -= len(data)
        parts.append(part("Content-Type: application/octet-stream\r\n"
                          "Content-Disposition: attachment;\r\n filename*=utf-8''" + quote(name, safe=""), data))

    # Only the generated delimiters can start with "--". All payloads use
    # standard base64 and the filename appears on a folded parameter line.
    boundary = "=_blodmta_" + hashlib.sha256("".join(parts).encode("ascii")).hexdigest()[:32]
    title = Header(subject, charset="utf-8", header_name="Subject", maxlinelen=76).encode(linesep="\r\n")
    raw = (f'From: {obj["envelope_sender"]}\r\nTo: undisclosed-recipients:;\r\n'
           f'Subject: {title}\r\nMIME-Version: 1.0\r\n'
           f'Content-Type: multipart/mixed; boundary="{boundary}"\r\n\r\n')
    raw += "".join(f"--{boundary}\r\n{piece}\r\n" for piece in parts) + f"--{boundary}--\r\n"
    obj["content"] = raw
    output = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
    if len(output) > LIMIT:
        raise Failure("body_too_large", "request")
    # The API charges each copy after prepending its fixed-width Date field.
    date_size = len("Date: Thu, 01 Jan 1970 00:00:00 +0000\r\n")
    if (len(raw) + date_size) * len(obj["recipients"]) > (32 << 20):
        raise Failure("fanout_too_large", "recipients")
    return output


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--attach", action="append", required=True, metavar="FILE",
                        help="include one local regular file, repeat up to 16 times")
    try:
        if len(sys.argv) > 2 * MAX_FILES + 1:
            raise Failure("too_many_files", "attachment")
        paths = parser.parse_args().attach
        if len(paths) > MAX_FILES:
            raise Failure("too_many_files", "attachment")
        output = build(paths)
    except Failure as exc:
        error = exc
    except (ValueError, RecursionError):
        error = Failure("invalid_json", "request")
    except OSError as exc:
        error = Failure("invalid_file" if exc.errno in (errno.ELOOP, errno.ENOTDIR) else "input_failed", "attachment")
    else:
        # A buffered write could still fail during interpreter shutdown,
        # after a successful exit status had already been chosen.
        try:
            pending = memoryview(output)
            while pending:
                n = os.write(1, pending)
                if not n:
                    raise OSError("short write")
                pending = pending[n:]
            return 0
        except OSError:
            error = Failure("output_failed", "request")
    print(json.dumps(error.result, separators=(",", ":")), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
