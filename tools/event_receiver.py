#!/usr/bin/env python3
"""Authenticated loopback notification receiver with a private durable inbox."""
from contextlib import ExitStack
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import time
import uuid

if __package__:
    from . import notify
else:
    import notify

MAX_SKEW = 300


class Conflict(Exception):
    """The inbox already contains an incompatible event for this ID."""


def header(headers, name):
    values = headers.get_all(name, [])
    notify.require(len(values) == 1 and values[0].isascii(), "invalid_header")
    return values[0]


def body_size(headers):
    notify.require(not headers.defects and "Transfer-Encoding" not in headers and
                   "Content-Encoding" not in headers and "Expect" not in headers and
                   header(headers, "Content-Type") == "application/json", "invalid_framing")
    length = header(headers, "Content-Length")
    notify.require(re.fullmatch(r"[1-9][0-9]{0,5}", length) and int(length) <= notify.MAX_BATCH, "invalid_size")
    return int(length)


def verify(headers, raw, secret):
    """Authenticate the exact bytes before parsing. Callers must also deduplicate before applying effects."""
    notify.require(len(secret) >= 32 and body_size(headers) == len(raw), "invalid_request")
    stamp = header(headers, "X-BloodMTA-Timestamp")
    notify.require(re.fullmatch(r"[1-9][0-9]{0,10}", stamp) and abs(int(time.time()) - int(stamp)) <= MAX_SKEW,
                   "invalid_timestamp")
    digest = hashlib.sha256(raw).hexdigest()
    mac = "sha256=" + hmac.new(secret, stamp.encode() + b"." + raw, "sha256").hexdigest()
    notify.require(hmac.compare_digest(header(headers, "X-BloodMTA-Signature"), mac) and
                   hmac.compare_digest(header(headers, "Idempotency-Key"), digest), "invalid_authentication")
    batch = notify.decode(raw.decode("utf-8"))
    notify.require(batch.keys() == {"node", "start", "events"} and isinstance(batch["node"], str)
                   and batch["node"] == str(uuid.UUID(batch["node"]))
                   and type(batch["start"]) is int and 0 <= batch["start"] < 2**63 - 128
                   and isinstance(batch["events"], list) and 1 <= len(batch["events"]) <= 128,
                   "invalid_batch")
    return stamp, digest, batch


def store(db, digest, batch):
    """Commit a contiguous extension or verify a byte-identical retry before signing."""
    records, start, node = batch["events"], batch["start"], batch["node"]
    reply = notify.encode(dict(stored=len(records)))
    with db:
        db.execute("BEGIN IMMEDIATE")
        stream, received, high = db.execute("SELECT node,received,highest FROM progress").fetchone()
        if stream is not None and stream != node:
            raise Conflict()
        stored = db.execute("SELECT start,reply FROM batches WHERE digest=?", (digest,)).fetchone()
        if stored:
            notify.require(stored == (start, reply) and start + len(records) <= received, "stale_acknowledgment")
            for seq, event in enumerate(records, start):
                prior = db.execute("SELECT digest,record FROM events WHERE seq=?", (seq,)).fetchone()
                notify.require(prior == (digest, notify.encode(event)), "missing_inbox_record")
            return reply
        if start != received:
            raise Conflict()
        highest = int(high)
        for seq, event in enumerate(records, start):
            highest = notify.validate_event(db, event, highest)
            record = notify.encode(event)
            notify.require(len(record) + 1 <= notify.MAX_LINE, "event_too_large")
            db.execute("INSERT INTO events VALUES(?,?,?,?)", (seq, event["id"], digest, record))
        db.execute("INSERT INTO batches VALUES(?,?,?,?)", (digest, start, int(time.time()), reply))
        db.execute("UPDATE progress SET node=?,received=?,highest=?", (node, start + len(records), str(highest)))
    return reply


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, *args):
        pass

    def send_error(self, code, *args, **kwargs):
        self.close_connection = True
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        if self.path != notify.PATH:
            self.send_error(404)
            return
        try:
            secret = self.server.secret
            stamp, digest, batch = verify(self.headers, self.rfile.read(body_size(self.headers)), secret)
            reply = store(self.server.db, digest, batch)
        except (notify.Invalid, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
            self.send_error(403)
            return
        except (Conflict, sqlite3.IntegrityError):
            self.send_error(409)
            return
        except (OSError, sqlite3.Error):
            self.send_error(503)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.send_header("X-BloodMTA-Ack", notify.signed_ack(secret, stamp, digest, reply))
        self.end_headers()
        self.wfile.write(reply)


class Receiver(HTTPServer):
    def handle_error(self, request, client_address):
        print('{"error":"request_failed"}', file=sys.stderr)


def initialize(db, init):
    if init:
        db.executescript("""
            BEGIN IMMEDIATE;
            CREATE TABLE progress(node TEXT, received INTEGER, highest TEXT);
            INSERT INTO progress VALUES(NULL, 0, '0');
            CREATE TABLE batches(digest TEXT PRIMARY KEY, start INTEGER UNIQUE, received INTEGER, reply BLOB);
            CREATE TABLE events(seq INTEGER PRIMARY KEY, id TEXT, digest TEXT, record BLOB);
            CREATE TABLE active(id TEXT PRIMARY KEY, recipient TEXT, dsn INTEGER, attempts INTEGER);
            COMMIT;
        """)
    row = db.execute("SELECT received FROM progress").fetchone()
    notify.require(row and row[0] == db.execute("SELECT count(*) FROM events").fetchone()[0], "incomplete_inbox")


def run(args):
    with ExitStack() as stack:
        if not args.status:
            secret = notify.credentials(args, 0)
            server = stack.enter_context(Receiver(("127.0.0.1", args.port), Handler))
        db = notify.database(stack, args, "receiver.sqlite3")
        if args.status:
            db.execute("BEGIN")
        initialize(db, args.init)
        if args.status:
            batches, events, active = db.execute("""SELECT (SELECT count(*) FROM batches),count(*),
                (SELECT count(*) FROM active) FROM events""").fetchone()
            print(json.dumps(dict(batches=batches, events=events, active=active)))
            return 0
        server.db, server.secret = db, secret
        print(json.dumps(dict(port=server.server_port)), flush=True)
        server.serve_forever()


def main():
    parser = notify.Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--state", type=Path, required=True, help="private inbox directory")
    parser.add_argument("--port", type=int, help="loopback listening port (0 selects a free port)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--status", action="store_true", help="report durable inbox counts and exit")
    mode.add_argument("--init", action="store_true", help="create a fresh state directory on first use only")
    os.umask(0o077)
    try:
        return run(parser.parse_args())
    except notify.Invalid as exc:
        error = str(exc)
    except (OSError, sqlite3.Error, ValueError):
        error = "invalid_input_or_storage_error"
    except KeyboardInterrupt:
        return 130
    print(json.dumps({"error": error}), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
