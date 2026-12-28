#!/usr/bin/env python3
"""Forward retained BloodMTA events to a signed loopback inbox."""
import argparse
from contextlib import closing, contextmanager, ExitStack
import fcntl
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import time
import uuid


PATH = "/v1/events"
# A 32 KiB SMTP reply full of quotes/backslashes can nearly double in
# JSON. Allow room for the rest of the line, including the ready queue.
MAX_LINE = 128 * 1024
MAX_BATCH = 512 * 1024
MAX_PENDING = 100_000
MAX_ATTEMPTS = 65535  # The journal's u16 counter saturates while retries continue.
LOG_BLOCK = 64 * 1024
CHECKPOINT = b"blocks-v1:"
FIELDS = {
    "accepted": {"to", "from"},
    "delivered": {"to", "reply"},
    "deferred": {"to", "why", "attempts", "until"},
    "bounced": {"to", "why"},
    "expired": {"to", "why"},
    "admin_bounce": {"to", "why"},
    "dropped": {"to", "why"},
}


class Invalid(Exception):
    """Only constant diagnostics. Never include log contents, secrets or server replies."""


def require(condition, reason="invalid_event"):
    if not condition:
        raise Invalid(reason)


def encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result), "duplicate_field")
    return result


def decode(raw):
    obj = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(obj, dict), "expected_object")
    return obj


def check_file(info):
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and info.st_mode & 0o077 == 0 and info.st_nlink == 1, "private_regular_file_required")
    return f"{info.st_dev}:{info.st_ino}"


@contextmanager
def private_directory(path):
    """Open every component without following links and pin the final directory."""
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW
    fd = os.open(path.anchor or ".", flags)
    try:
        for component in path.parts[1 if path.anchor else 0:]:
            parent = fd
            fd = os.open(component, flags, dir_fd=parent)
            os.close(parent)
        info = os.fstat(fd)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                "private_directory_required")
        yield fd
    finally:
        os.close(fd)


def mailbox(address):
    require(isinstance(address, str), "invalid_address")
    local, separator, domain = address.rpartition("@")
    require(local and separator and domain, "invalid_address")
    return local, domain.lower()


def validate_event(db, event, highest):
    require(isinstance(event, dict))
    kind = event.get("event")
    require(isinstance(kind, str) and kind in FIELDS)
    required = {"id", "ms", "event"} | FIELDS[kind]
    optional = {"source", "site"} if kind in ("delivered", "deferred", "bounced") else set()
    require(required <= event.keys() <= required | optional)
    for key in event.keys() - {"ms", "attempts", "until"}:
        require(isinstance(event[key], str))
        event[key].encode("utf-8")  # Reject unpaired surrogates in JSON escapes.

    ident, ms = event["id"], event["ms"]
    require(re.fullmatch(r"[1-9][0-9]{0,19}", ident) and int(ident) < 2**64, "invalid_id")
    require(type(ms) is int and 0 <= ms < 2**32 * 1000 and ms % 1000 == 0)
    for key in ("to", "from"):
        if key in event and not (key == "from" and event[key] == ""):
            address = event[key]
            require(0 < len(address.encode()) <= 320 and not re.search(r"[\x00-\x1f\x7f]", address))
            mailbox(address)
    if "source" in event:
        require(re.fullmatch(r"[a-zA-Z0-9_-]{1,63}", event["source"]))
    if "site" in event:
        site = event["site"]
        prefix = event.get("source", "unspecified") + "->"
        require(site.startswith(prefix) and site.endswith("@smtp_client")
                and len(prefix) + len("@smtp_client") < len(site) <= 512
                and site.isascii() and site.isprintable())

    if kind == "accepted":
        # Original envelopes have increasing IDs in segment order. This
        # also rules out reusing an ID after its terminal left the index.
        require(int(ident) > highest, "invalid_acceptance_order")
        db.execute("INSERT INTO active VALUES (?,?,?,0)", (ident, event["to"], event["from"] == ""))
        return int(ident)
    row = db.execute("SELECT recipient,dsn,attempts FROM active WHERE id=?", (ident,)).fetchone()
    require(row and event["to"] == row[0], "inconsistent_history")
    if kind == "deferred":
        previous = row[2]
        require(type(previous) is int and 0 <= previous <= MAX_ATTEMPTS, "inconsistent_history")
        attempts, until = event["attempts"], event["until"]
        require(type(attempts) is int and attempts == min(previous + 1, MAX_ATTEMPTS)
                and type(until) is int and 0 <= until < 2**32)
        db.execute("UPDATE active SET attempts=? WHERE id=?", (attempts, ident))
    else:
        require(kind != "dropped" or row[1], "inconsistent_history")
        db.execute("DELETE FROM active WHERE id=?", (ident,))
    return highest


def read_at(log, offset, size):
    data = os.pread(log.fileno(), size, offset)
    require(len(data) == size, "truncated_log")
    return data


def checkpoint(pos, partial, tail):
    header = CHECKPOINT + partial.to_bytes(4, "big")
    return header + hashlib.sha256(header + pos.to_bytes(8, "big") + tail).digest()


def verify_tail(log, pos, checksum):
    header_size = len(CHECKPOINT) + 4
    require(len(checksum) == header_size + 32 and checksum.startswith(CHECKPOINT), "invalid_checkpoint")
    partial = int.from_bytes(checksum[len(CHECKPOINT):header_size], "big")
    require(partial <= MAX_LINE and pos >= 0, "invalid_checkpoint")
    size = pos % LOG_BLOCK
    tail = read_at(log, pos - size, size + partial)
    require(checkpoint(pos, partial, tail) == checksum, "changed_log")
    return tail[:size], tail[size:]


def verify_blocks(db, log, pos, poll=None):
    count = pos // LOG_BLOCK
    if poll is None:
        # Restarts check the entire file
        # up to the cursor. Never accept a missing block as a fresh baseline.
        rows = db.execute("SELECT start,digest FROM log_blocks ORDER BY start")
        for start in range(0, count * LOG_BLOCK, LOG_BLOCK):
            require(rows.fetchone() == (start, hashlib.sha256(read_at(log, start, LOG_BLOCK)).digest()),
                    "changed_log")
        require(rows.fetchone() is None, "invalid_checkpoint")
    elif count:
        # Check both ends and sweep the interior, even while idle or full.
        blocks = {0, count - 1}
        if count > 2:
            blocks.add(1 + poll % (count - 2))
        for block in blocks:
            start = block * LOG_BLOCK
            row = db.execute("SELECT digest FROM log_blocks WHERE start=?", (start,)).fetchone()
            require(row == (hashlib.sha256(read_at(log, start, LOG_BLOCK)).digest(),), "changed_log")


def record_blocks(db, log, pos, end, partial):
    """Seal whole blocks and checkpoint the remaining bytes, including any fragment."""
    actual = hashlib.sha256()
    stop = end - end % LOG_BLOCK
    for start in range(pos - pos % LOG_BLOCK, stop, LOG_BLOCK):
        data = read_at(log, start, LOG_BLOCK)
        actual.update(data)
        db.execute("INSERT INTO log_blocks VALUES (?,?)", (start, hashlib.sha256(data).digest()))
    tail = read_at(log, stop, end - stop + partial)
    actual.update(tail)
    db.execute("UPDATE progress SET pos=?,checksum=?", (end, checkpoint(end, partial, tail)))
    return actual.digest()


def source_size(log, path):
    info = os.fstat(log.fileno())
    if path is not None:
        require(check_file(path.lstat()) == check_file(info), "changed_log")
    return info.st_size


def read_batch(db, log, limit, now, poll=0, path=None):
    pos, checksum, high = db.execute("SELECT pos,checksum,highest FROM progress").fetchone()
    highest = int(high)
    tail, fragment = verify_tail(log, pos, checksum)
    require(limit >= pos + len(fragment), "truncated_log")
    available = 0
    if limit > pos + len(fragment):
        available = MAX_PENDING - db.execute("SELECT count(*) FROM pending").fetchone()[0]
    if available <= 0:
        verify_blocks(db, log, pos, poll)
        return False
    log.seek(pos)
    expected = hashlib.sha256(tail)
    partial = 0
    with db:
        for i in range(min(available, 256)):
            line = log.readline(min(MAX_LINE + 1, limit - log.tell()))
            require(len(line) <= MAX_LINE, "event_too_large")
            if i == 0:
                require(line.startswith(fragment), "changed_log")
            expected.update(line)
            if not line.endswith(b"\n"):
                require(log.tell() == limit, "truncated_log")
                partial = len(line)
                break
            require(b"\r" not in line, "invalid_line")
            event = decode(line.decode("utf-8"))
            highest = validate_event(db, event, highest)
            db.execute("INSERT INTO pending(record,enqueued) VALUES (?,?)", (encode(event), now))
        db.execute("UPDATE progress SET highest=?", (str(highest),))
        end = log.tell() - partial
        os.fsync(log.fileno())
        # Re-read the synced range and compare it with the exact bytes
        # parsed above. Roll back even if a buffered read hid a rewrite.
        synced = record_blocks(db, log, pos, end, partial)
        require(synced == expected.digest(), "changed_log")
        verify_blocks(db, log, pos, poll)
        require(source_size(log, path) >= limit, "truncated_log")
    return end > pos


def private_log(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        check_file(os.fstat(fd))
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def check_database(path):
    for suffix in ("", "-shm", "-wal", "-journal"):
        item = path.with_name(path.name + suffix)
        if item.exists() or item.is_symlink():
            check_file(item.lstat())


def readonly(path):
    conn = sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True)
    conn.execute("PRAGMA trusted_schema=OFF")
    return conn


def signed_ack(secret, stamp, digest, body):
    message = f"ack.{stamp}.{digest}.".encode("ascii") + body
    return "sha256=" + hmac.new(secret, message, "sha256").hexdigest()


def database(stack, args, name):
    """Create state only on explicit first use. A missing database on restart is fatal."""
    state = args.state
    if args.init:
        with private_directory(state.parent) as parent:
            os.mkdir(state.name, 0o700, dir_fd=parent)
            os.fsync(parent)
    directory = stack.enter_context(private_directory(state))
    path = state / name
    if not args.status:
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
    check_database(path)
    if args.init:
        require(not os.listdir(directory), "state_not_empty")
    else:
        check_file(path.lstat())
    if args.status:
        return stack.enter_context(closing(readonly(path)))
    mode = "rwc" if args.init else "rw"
    db = stack.enter_context(closing(sqlite3.connect(path.absolute().as_uri() + "?mode=" + mode, uri=True)))
    db.execute("PRAGMA trusted_schema=OFF")
    require(db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",), "wal_unavailable")
    db.execute("PRAGMA synchronous=FULL")
    check_database(path)
    os.fsync(directory)
    return db


def create_outbox(db, source, port, checksum):
    """Begin the outbox transaction. The caller adds its source-specific checkpoint and commits."""
    db.executescript("""
        BEGIN IMMEDIATE;
        CREATE TABLE progress (
            node TEXT PRIMARY KEY, source TEXT, port INTEGER, pos INTEGER DEFAULT 0,
            checksum BLOB, highest TEXT DEFAULT '0', sent INTEGER DEFAULT 0,
            failed_posts INTEGER DEFAULT 0, last_failure_at INTEGER);
        CREATE TABLE active(id TEXT PRIMARY KEY, recipient TEXT, dsn INTEGER, attempts INTEGER);
        CREATE TABLE pending(seq INTEGER PRIMARY KEY, record BLOB, enqueued INTEGER);
        CREATE TABLE outgoing(
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), body BLOB, n INTEGER,
            enqueued INTEGER, tries INTEGER DEFAULT 0, due INTEGER DEFAULT 0);
    """)
    db.execute("INSERT INTO progress(node,source,port,checksum) VALUES (?,?,?,?)",
               (str(uuid.uuid4()), source, port, checksum))


def initialize(db, log, port, init):
    source = check_file(os.fstat(log.fileno()))
    if init:
        with db:
            create_outbox(db, source, port, checkpoint(0, 0, b""))
            db.execute("CREATE TABLE log_blocks(start INTEGER PRIMARY KEY, digest BLOB NOT NULL)")
    else:
        rows = db.execute("SELECT source,port,pos,checksum FROM progress").fetchall()
        require(len(rows) == 1, "invalid_checkpoint")
        original, destination, pos, checksum = rows[0]
        require(original == source, "changed_log")
        require(destination == port, "changed_destination")
        verify_blocks(db, log, pos)
        verify_tail(log, pos, checksum)


def prepare(db):
    """Freeze a single batch in file order. Rebuild only after its signed receipt."""
    if db.execute("SELECT 1 FROM outgoing").fetchone():
        return False
    node, sent = db.execute("SELECT node,sent FROM progress").fetchone()
    header = encode(dict(node=node, start=sent))[:-1] + b',"events":['
    size, payload = len(header) + 2, []
    rows = db.execute("SELECT seq,record,enqueued FROM pending ORDER BY seq LIMIT 128")
    for seq, record, enqueued in rows:
        size += len(record) + bool(payload)
        if size > MAX_BATCH:
            require(payload, "record_too_large")
            break
        if not payload:
            oldest = enqueued
        last = seq
        payload.append(record)
    if not payload:
        return False
    body = header + b",".join(payload) + b"]}"
    with db:
        db.execute("INSERT INTO outgoing(singleton,body,n,enqueued) VALUES(1,?,?,?)",
                   (body, len(payload), oldest))
        db.execute("DELETE FROM pending WHERE seq<=?", (last,))
    return True


def post(port, secret, body, count):
    stamp = str(int(time.time()))
    digest = hashlib.sha256(body).hexdigest()
    mac = hmac.new(secret, stamp.encode() + b"." + body, "sha256").hexdigest()
    headers = {"Content-Type": "application/json", "Idempotency-Key": digest,
               "X-BloodMTA-Timestamp": stamp, "X-BloodMTA-Signature": f"sha256={mac}"}
    # Literal loopback only. No proxy settings, redirects or envelope-provided URL.
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        conn.request("POST", PATH, body=body, headers=headers)
        with conn.getresponse() as response:
            expected = encode(dict(stored=count))
            fields = response.headers
            require(response.status == 200 and not fields.defects and "Transfer-Encoding" not in fields
                    and "Content-Encoding" not in fields and fields.get_all("Content-Type") == ["application/json"]
                    and fields.get_all("Content-Length") == [str(len(expected))])
            macs = fields.get_all("X-BloodMTA-Ack", [])
            require(len(macs) == 1 and macs[0].isascii() and hmac.compare_digest(
                    macs[0], signed_ack(secret, stamp, digest, expected)))
            return response.read() == expected
    except (OSError, http.client.HTTPException, Invalid, ValueError):
        return False
    finally:
        conn.close()


def deliver(db, port, secret, now):
    row = db.execute("SELECT body,n,tries FROM outgoing WHERE due<=?", (now,)).fetchone()
    if not row:
        return False
    body, count, tries = row
    success = post(port, secret, body, count)
    with db:
        if success:
            db.execute("DELETE FROM outgoing")
            db.execute("UPDATE progress SET sent=sent+?", (count,))
        else:
            failed = int(time.time())
            delay = min(1200, 30 * 2**min(tries, 6))
            db.execute("UPDATE outgoing SET tries=tries+1,due=?", (failed + delay,))
            db.execute("UPDATE progress SET failed_posts=failed_posts+1,last_failure_at=?", (failed,))
    return True


def status(db):
    pos, sent, failures, failed = db.execute("SELECT pos,sent,failed_posts,last_failure_at FROM progress").fetchone()
    count, tries, due = db.execute("SELECT n,tries,due FROM outgoing").fetchone() or (0, 0, None)
    waiting = db.execute("SELECT count(*) FROM pending").fetchone()[0]
    active = db.execute("SELECT count(*) FROM active").fetchone()[0]
    return dict(offset=pos, sent=sent, active=active, pending=count+waiting, attempts=tries,
                retry_at=due, failed_posts=failures, last_failure_at=failed)


def credentials(args, minimum):
    require(args.port is not None and minimum <= args.port <= 65535, "invalid_port")
    secret = os.environ.get("BLOODMTA_NOTIFY_SECRET", "").encode()
    require(len(secret) >= 32, "invalid_notify_secret")
    return secret


def run(args):
    with ExitStack() as stack:
        if args.status:
            db = database(stack, args, "notify.sqlite3")
            db.execute("BEGIN")
            print(json.dumps(status(db)))
            return 0
        secret = credentials(args, 1)
        require(args.events and args.events.name, "events_required")
        stack.enter_context(private_directory(args.events.parent))
        log = stack.enter_context(private_log(args.events))
        fcntl.flock(log, fcntl.LOCK_EX | fcntl.LOCK_NB)
        db = database(stack, args, "notify.sqlite3")
        initialize(db, log, args.port, args.init)
        last = None
        cutoff = int(time.time())
        end = source_size(log, args.events)
        poll = 0
        while True:
            size = source_size(log, args.events)
            require(size >= end, "truncated_log")
            if not args.once:
                end = size
            now = cutoff if args.once else int(time.time())
            busy = read_batch(db, log, end, now, poll, args.events)
            poll += 1
            busy |= prepare(db)
            busy |= deliver(db, args.port, secret, now)
            if busy:
                continue
            summary = status(db)
            size = source_size(log, args.events)
            require(size >= end, "truncated_log")
            summary["unread_bytes"] = size - summary["offset"]
            if last != summary:
                print(json.dumps(summary), flush=True)
                last = summary
            if args.once:
                return int(bool(summary["pending"] or summary["unread_bytes"]))
            time.sleep(.25)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Invalid("invalid_arguments")


def main():
    parser = Parser(description=__doc__, allow_abbrev=False, epilog="See docs/notifications.md.")
    parser.add_argument("--events", type=Path, help="private append-only BloodMTA export file")
    parser.add_argument("--state", type=Path, required=True, help="private outbox directory")
    parser.add_argument("--port", type=int, help="loopback event receiver port")
    parser.add_argument("--once", action="store_true", help="process available work, then exit 1 if work remains")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--status", action="store_true", help="report outbox counts without sending anything")
    mode.add_argument("--init", action="store_true", help="create a fresh state directory on first use only")
    os.umask(0o077)
    try:
        return run(parser.parse_args())
    except Invalid as exc:
        error = str(exc)
    except (sqlite3.Error, OSError, ValueError, KeyError, TypeError, RecursionError, OverflowError):
        error = "invalid_input_or_storage_error"
    except KeyboardInterrupt:
        return 130
    print(json.dumps({"error": error}), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
