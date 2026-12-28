#!/usr/bin/env python3
"""Forward committed events from one local retained journal to a signed loopback inbox."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import sys
import time

if __package__:
    from . import notify, sync_events
else:
    import notify, sync_events


EMPTY = hashlib.sha256(b"BloodMTA live events v1").digest()
ONCE_PAGES = 64
MAX_HEAD = 8192
STATUS_LINE = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [ \t\x21-\x7e]*)?")
STATUS_PREFIX = re.compile(rb"HTTP/1\.[01] [1-5](?:[0-9](?:[0-9](?: [ \t\x21-\x7e]*)?)?)?")
HEADER_NAME = re.compile(rb"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
HEADER_LINE = re.compile(rb"[!#$%&'*+\-.^_`|~0-9A-Za-z]+:[ \t\x21-\x7e]*")


class LostCursor(Exception):
    pass


class Unavailable(Exception):
    pass


class Reclaimed(Exception):
    def __init__(self, stream, floor, reclaimed_events):
        self.stream = stream
        self.floor = floor
        self.reclaimed_events = reclaimed_events


def extend(checksum, event):
    # Bind event order and every field without depending on JSON object key order.
    notify.require(isinstance(event, dict))
    line = notify.encode(dict(sorted(event.items()))) + b"\n"
    notify.require(len(line) <= notify.MAX_LINE, "event_too_large")
    return hashlib.sha256(checksum + line).digest()


def is_truncated_head(buf):
    if not buf:
        return True
    lines = buf.split(b"\r\n")
    if len(lines) == 1:
        head = lines[0]
        if head.endswith(b"\r"):
            return bool(STATUS_LINE.fullmatch(head[:-1]))
        return (b"HTTP/1.1 ".startswith(head) or b"HTTP/1.0 ".startswith(head)
                or bool(STATUS_PREFIX.fullmatch(head)))
    if not STATUS_LINE.fullmatch(lines[0]):
        return False
    if not all(HEADER_LINE.fullmatch(line) for line in lines[1:-1]):
        return False
    tail = lines[-1]
    if tail in (b"", b"\r"):
        return True
    if tail.endswith(b"\r"):
        return bool(HEADER_LINE.fullmatch(tail[:-1]))
    return bool(HEADER_NAME.fullmatch(tail) or HEADER_LINE.fullmatch(tail))


def fetch(port, token, cursor):
    request = (f"GET /api/admin/events/v1/{cursor} HTTP/1.1\r\n"
               f"Host: 127.0.0.1:{port}\r\n"
               f"Authorization: Bearer {token}\r\n"
               f"Connection: close\r\n\r\n").encode("ascii")
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=15) as sock:
            sock.sendall(request)
            buf = bytearray()
            while True:
                end = buf.find(b"\r\n\r\n")
                if end != -1:
                    notify.require(end <= MAX_HEAD, "invalid_api_response")
                    break
                notify.require(len(buf) < MAX_HEAD + 4, "invalid_api_response")
                chunk = sock.recv(min(4096, MAX_HEAD + 4 - len(buf)))
                if not chunk:
                    if is_truncated_head(bytes(buf)):
                        raise Unavailable()
                    raise notify.Invalid("invalid_api_response")
                buf.extend(chunk)
            lines = bytes(buf[:end]).split(b"\r\n")
            status_match = STATUS_LINE.fullmatch(lines[0])
            notify.require(status_match is not None, "invalid_api_response")
            headers = {}
            for line in lines[1:]:
                notify.require(HEADER_LINE.fullmatch(line), "invalid_api_response")
                name, value = line.decode("ascii").split(":", 1)
                headers.setdefault(name.lower(), []).append(value.strip(" \t"))
            status = int(status_match.group(1))
            if status == 409:
                raise LostCursor()
            if status == 503:
                raise Unavailable()
            if status == 422:
                raise notify.Invalid("event_projection_limit")
            lengths = headers.get("content-length", [])
            notify.require(status in (200, 410) and "transfer-encoding" not in headers
                           and "content-encoding" not in headers
                           and headers.get("content-type") == ["application/json"]
                           and len(lengths) == 1 and re.fullmatch(r"[1-9][0-9]{0,5}", lengths[0])
                           and int(lengths[0]) <= notify.MAX_BATCH, "invalid_api_response")
            expected = int(lengths[0])
            raw = bytearray(buf[end + 4:])
            notify.require(len(raw) <= expected, "invalid_api_response")
            while len(raw) < expected:
                chunk = sock.recv(min(65536, expected - len(raw)))
                if not chunk:
                    raise Unavailable()
                raw.extend(chunk)
    except OSError:
        raise Unavailable() from None
    page = notify.decode(bytes(raw).decode("utf-8"))
    if status == 410:
        notify.require(page.get("code") == "events_reclaimed"
                       and isinstance(page.get("stream"), str)
                       and re.fullmatch(r"[0-9a-f]{64}", page["stream"])
                       and type(page.get("floor")) is int and 0 < page["floor"] < 2**64 - 1
                       and type(page.get("reclaimed_events")) is int
                       and 0 <= page["reclaimed_events"] < 2**64 - 1, "invalid_api_response")
        raise Reclaimed(page["stream"], page["floor"], page["reclaimed_events"])
    notify.require(page.keys() == {"stream", "start", "next", "more", "events"}
                   and isinstance(page["stream"], str) and re.fullmatch(r"[0-9a-f]{64}", page["stream"])
                   and type(page["start"]) is int and page["start"] == cursor
                   and type(page["next"]) is int and page["next"] < 2**64 - 1
                   and type(page["more"]) is bool and isinstance(page["events"], list)
                   and len(page["events"]) <= 128 and len(page["events"]) <= page["next"] - cursor <= 256
                   and (page["next"] > cursor or not page["more"]), "invalid_event_page")
    return page


def acknowledge(port, token, stream, cursor, consumer):
    body = notify.encode({"stream": stream, "cursor": cursor, "consumer": consumer})
    request = (f"POST /api/admin/events/v1/ack HTTP/1.1\r\n"
               f"Host: 127.0.0.1:{port}\r\n"
               f"Authorization: Bearer {token}\r\n"
               f"Content-Type: application/json\r\n"
               f"Content-Length: {len(body)}\r\n"
               f"Connection: close\r\n\r\n").encode("ascii") + body
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=15) as sock:
            sock.sendall(request)
            buf = bytearray()
            while True:
                end = buf.find(b"\r\n\r\n")
                if end != -1:
                    notify.require(end <= MAX_HEAD, "invalid_api_response")
                    break
                notify.require(len(buf) < MAX_HEAD + 4, "invalid_api_response")
                chunk = sock.recv(min(4096, MAX_HEAD + 4 - len(buf)))
                if not chunk:
                    if is_truncated_head(bytes(buf)):
                        raise Unavailable()
                    raise notify.Invalid("invalid_api_response")
                buf.extend(chunk)
            lines = bytes(buf[:end]).split(b"\r\n")
            status_match = STATUS_LINE.fullmatch(lines[0])
            notify.require(status_match is not None, "invalid_api_response")
            headers = {}
            for line in lines[1:]:
                notify.require(HEADER_LINE.fullmatch(line), "invalid_api_response")
                name, value = line.decode("ascii").split(":", 1)
                headers.setdefault(name.lower(), []).append(value.strip(" \t"))
            status = int(status_match.group(1))
            if status == 503:
                raise Unavailable()
            lengths = headers.get("content-length", [])
            notify.require(status == 200 and "transfer-encoding" not in headers
                           and "content-encoding" not in headers
                           and headers.get("content-type") == ["application/json"]
                           and len(lengths) == 1 and re.fullmatch(r"[1-9][0-9]{0,5}", lengths[0])
                           and int(lengths[0]) <= notify.MAX_BATCH, "ack_rejected")
            expected = int(lengths[0])
            raw = bytearray(buf[end + 4:])
            notify.require(len(raw) <= expected, "invalid_api_response")
            while len(raw) < expected:
                chunk = sock.recv(min(65536, expected - len(raw)))
                if not chunk:
                    raise Unavailable()
                raw.extend(chunk)
    except OSError:
        raise Unavailable() from None
    reply = notify.decode(bytes(raw).decode("utf-8"))
    notify.require(reply.get("stream") == stream and isinstance(reply.get("acknowledged"), int),
                   "invalid_api_response")
    return reply


def initialize(db, args):
    if args.init:
        with db:
            notify.create_outbox(db, None, args.port, EMPTY)
            db.execute("CREATE TABLE feed(api_port INTEGER PRIMARY KEY, cursor TEXT NOT NULL)")
            db.execute("INSERT INTO feed VALUES (?, '0')", (args.api_port,))
    rows = db.execute("SELECT api_port,port,source,cursor,pos,checksum FROM feed,progress").fetchall()
    notify.require(len(rows) == 1, "invalid_checkpoint")
    api_port, port, stream, cursor, count, checksum = rows[0]
    state = notify.status(db)
    notify.require(0 <= state["sent"] <= count == state["sent"] + state["pending"]
                   and 0 <= state["active"] <= count <= int(cursor) < 2**64 - 1
                   and isinstance(checksum, bytes) and len(checksum) == len(EMPTY)
                   and (count or checksum == EMPTY)
                   and ((stream is None and cursor == "0") or re.fullmatch(r"[0-9a-f]{64}", stream or "")),
                   "invalid_checkpoint")
    if not args.status:
        notify.require(port == args.port and api_port == args.api_port, "changed_destination")


def unacknowledged(db):
    """Stream the exact suffix still held locally, including the frozen retry."""
    node, sent = db.execute("SELECT node,sent FROM progress").fetchone()
    for body, count in db.execute("SELECT body,n FROM outgoing"):
        notify.require(isinstance(body, bytes) and len(body) <= notify.MAX_BATCH, "changed_outbox")
        batch = notify.decode(body.decode("utf-8"))
        records = batch["events"]
        notify.require(isinstance(records, list) and 0 < len(records) == count <= 128
                       and body == notify.encode(dict(node=node, start=sent, events=records)),
                       "changed_outbox")
        yield from records
    for (record,) in db.execute("SELECT record FROM pending ORDER BY seq"):
        notify.require(isinstance(record, bytes) and len(record) < notify.MAX_LINE, "changed_outbox")
        saved = notify.decode(record.decode("utf-8"))
        notify.require(record == notify.encode(saved), "changed_outbox")
        yield saved


def verified_event(checksum, event, index, sent, pending):
    if index >= sent:
        saved = next(pending, None)
        notify.require(saved is not None and extend(EMPTY, saved) == extend(EMPTY, event),
                       "changed_outbox")
    return extend(checksum, event)


def read_new(db, port, token, rewind):
    """On restart, prove the complete retained prefix before returning any suffix."""
    source, mark, count, expected, sent = db.execute(
        "SELECT source,cursor,pos,checksum,sent FROM feed,progress").fetchone()
    mark = int(mark)
    pending = unacknowledged(db)
    cursor, seen, checksum = (0, 0, EMPTY) if rewind else (mark, count, expected)
    reclaimed_rewind = False
    while True:
        try:
            page = fetch(port, token, cursor)
        except Reclaimed as gone:
            notify.require(rewind and cursor == 0 and not reclaimed_rewind, "shorter_history")
            notify.require(source is not None and gone.stream == source, "changed_stream")
            notify.require(gone.floor <= mark and gone.reclaimed_events <= sent, "shorter_history")
            cursor = gone.floor
            seen = gone.reclaimed_events
            reclaimed_rewind = True
            continue
        notify.require(source is None or page["stream"] == source, "changed_stream")
        cursor = page["next"]
        records = page["events"]
        old = min(len(records), count - seen)
        for event in records[:old]:
            checksum = verified_event(checksum, event, seen, sent, pending)
            seen += 1
        # The cursor counts raw records. A receipt or padding can advance
        # it without yielding an event. Page boundaries may change on replay.
        if cursor < mark:
            notify.require(page["more"] and old == len(records) and count - seen <= mark - cursor,
                           "shorter_history")
            continue
        notify.require(seen == count and (reclaimed_rewind or checksum == expected)
                       and len(records) - old <= cursor - mark, "changed_history")
        if rewind:
            notify.require(next(pending, None) is None, "changed_outbox")
        page["events"] = records[old:]
        return page


def enqueue(db, page, now):
    high, checksum, stream = db.execute("SELECT highest,checksum,source FROM progress").fetchone()
    if page["next"] == page["start"] and stream is not None:
        return
    highest = int(high)
    with db:
        for event in page["events"]:
            highest = notify.validate_event(db, event, highest)
            checksum = extend(checksum, event)
            db.execute("INSERT INTO pending(record,enqueued) VALUES (?,?)", (notify.encode(event), now))
        db.execute("UPDATE progress SET source=?,pos=pos+?,checksum=?,highest=?",
                   (page["stream"], len(page["events"]), checksum, str(highest)))
        db.execute("UPDATE feed SET cursor=?", (str(page["next"]),))


def report(db):
    result = notify.status(db)
    result["events"] = result.pop("offset")
    result["cursor"] = int(db.execute("SELECT cursor FROM feed").fetchone()[0])
    return result


def compare_export(db, path):
    """Read only a private, completed sync_events feed, never a running spool."""
    count, expected, sent = db.execute("SELECT pos,checksum,sent FROM progress").fetchone()
    pending = unacknowledged(db)
    with notify.private_directory(path.parent) as directory, notify.private_log(path) as log:
        fd = log.fileno()
        sync_events.lock(fd)
        before = sync_events.check_sink(path, directory, fd)
        total = sync_events.validate(log, before[1])
        notify.require(total >= count, "shorter_history")
        log.seek(0)
        checksum = EMPTY
        for index in range(count):
            event = notify.decode(log.readline(notify.MAX_LINE + 1).decode("utf-8"))
            checksum = verified_event(checksum, event, index, sent, pending)
        notify.require(next(pending, None) is None, "changed_outbox")
        notify.require(sync_events.check_sink(path, directory, fd) == before, "changed_export")
        notify.require(checksum == expected, "changed_history")
        return total


def forward(db, args, token, secret):
    rewind = True
    recovering = False
    pages = 0
    last = None
    acked = -1
    cutoff = int(time.time())

    def show(**extra):
        nonlocal last
        result = report(db) | extra
        if result != last:
            print(json.dumps(result), flush=True)
            last = result
        return result

    def deliver():
        now = cutoff if args.once else int(time.time())
        notify.prepare(db)
        return notify.deliver(db, args.port, secret, now)

    def maybe_ack():
        nonlocal acked
        if not args.ack:
            return True
        pending_count = db.execute("SELECT count(*) FROM pending").fetchone()[0]
        outgoing_count = db.execute("SELECT count(*) FROM outgoing").fetchone()[0]
        if pending_count or outgoing_count:
            return False
        source, mark = db.execute("SELECT source,cursor FROM feed,progress").fetchone()
        mark = int(mark)
        if source is None or mark <= acked:
            return True
        try:
            acknowledge(args.api_port, token, source, mark, args.ack_consumer)
        except Unavailable:
            return False
        acked = mark
        return True

    while True:
        try:
            page = read_new(db, args.api_port, token, rewind)
        except LostCursor:
            # A second conflict without a successful continuation may
            # indicate another reader. Never spin replaying the same pages.
            notify.require(not rewind and not recovering, "cursor_replay_failed")
            rewind = recovering = True
            continue
        except Unavailable:
            show(caught_up=False, unavailable=True)
            if args.once:
                return 1
            time.sleep(2)
            continue
        if not rewind:
            recovering = False
        rewind = False
        # Hold at most one bounded page in memory while waiting for inbox space.
        room = notify.MAX_PENDING - len(page["events"])
        while page["events"] and db.execute("SELECT count(*) FROM pending").fetchone()[0] > room:
            if deliver():
                continue
            show(caught_up=False)
            if args.once:
                return 1
            time.sleep(.25)
        enqueue(db, page, int(time.time()))
        while deliver():
            pass
        ack_ok = maybe_ack()
        pages += 1
        if page["more"] and (not args.once or pages < ONCE_PAGES):
            continue
        extra = {"caught_up": not page["more"]}
        if args.ack and not ack_ok:
            extra["ack_pending"] = True
        result = show(**extra)
        if args.once:
            return int(bool(result["pending"] or page["more"] or (args.ack and not ack_ok)))
        time.sleep(.25)


def run(args):
    with ExitStack() as stack:
        if args.verify_export:
            args.status = True
        if not args.status:
            secret = notify.credentials(args, 1)
            notify.require(args.api_port and 1 <= args.api_port <= 65535 and args.port != args.api_port,
                           "invalid_api_port")
            token = os.environ.get("BLOODMTA_ADMIN_TOKEN", "")
            notify.require(re.fullmatch(r"bm1_[0-9a-f]{64}", token) and token.encode() != secret, "invalid_admin_token")
            notify.require(re.fullmatch(r"[A-Za-z0-9._-]{1,64}", args.ack_consumer), "invalid_consumer")
        db = notify.database(stack, args, "live.sqlite3")
        if args.status:
            db.execute("BEGIN")
        initialize(db, args)
        if args.status:
            result = report(db)
            if args.verify_export:
                result["export_events"] = compare_export(db, args.verify_export)
                result["missing"] = result["export_events"] - result["events"]
            print(json.dumps(result))
            return int(bool(result.get("missing")))
        return forward(db, args, token, secret)


def main():
    parser = notify.Parser(description=__doc__, allow_abbrev=False, epilog="See docs/live-events.md.")
    parser.add_argument("--state", type=Path, required=True, help="private live outbox directory")
    parser.add_argument("--api-port", type=int, help="loopback relay administrator API port")
    parser.add_argument("--port", type=int, help="loopback signed inbox port")
    parser.add_argument("--once", action="store_true", help="read up to 64 new pages after replay, exit 1 if behind")
    parser.add_argument("--ack", action="store_true", help="record durably delivered cursor on the relay for journal cleanup")
    parser.add_argument("--ack-consumer", default="live", help="consumer name for journal acknowledgment (default: live)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--init", action="store_true", help="create a fresh live outbox on first use only")
    mode.add_argument("--status", action="store_true", help="read outbox counts without connecting")
    mode.add_argument("--verify-export", type=Path, help="compare a completed offline sync feed without connecting")
    os.umask(0o077)
    try:
        return run(parser.parse_args())
    except notify.Invalid as exc:
        error = str(exc)
    except (sqlite3.Error, OSError, ValueError, KeyError, TypeError, RecursionError, OverflowError):
        error = "invalid_input_or_storage_error"
    except KeyboardInterrupt:
        return 130
    print(json.dumps({"error": error}), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
