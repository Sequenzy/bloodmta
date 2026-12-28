#!/usr/bin/env python3
"""Import one collector-signed DSN or ARF locally, review claims or propose suppressions."""
from contextlib import ExitStack
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import time
from types import SimpleNamespace
import uuid

if __package__:
    from . import mail_reports as reports, notify
else:
    import mail_reports as reports
    import notify


HEADER = re.compile(rb"(feedback-v1 ([1-9][0-9]{0,10}) ([0-9a-f-]{36}) "
                    rb"([1-9][0-9]{0,19}) ([!-~]{3,254})) ([0-9a-f]{64})\n")
CANDIDATES = {"dsn:failed:5.1.1", "arf:abuse"}
MAX_SELECTION = 10_000


def authenticate(stream, secret):
    notify.require(len(secret) >= 32, "invalid_feedback_secret")
    header = HEADER.fullmatch(stream.readline(512))
    notify.require(header, "invalid_header")
    prefix, stamp, node, ident, sender, signature = header.groups()
    raw = stream.read(reports.MAX_BYTES + 1)
    notify.require(0 < len(raw) <= reports.MAX_BYTES, "invalid_size")
    expected = hmac.digest(secret, prefix + b"\n" + raw, "sha256").hex().encode()
    notify.require(hmac.compare_digest(expected, signature), "invalid_signature")
    notify.require(abs(int(time.time()) - int(stamp)) <= 300, "invalid_timestamp")
    return node.decode(), ident.decode(), sender.decode(), raw


def mailbox(address):
    # The event reader also permits mailboxes outside the report parser's subset.
    reports.recipient({}, f"<{address}>", path=True)
    return notify.mailbox(address)


def classify(raw, ident, sender, recipient):
    summary = reports.parse_report(raw)
    # The public summary deliberately hides addresses. Reuse the same MIME
    # boundaries and field parser to check just the validated machine part.
    _, options, _, body = reports.entity(raw.replace(b"\r\n", b"\n"))
    machine = reports.entity(reports.parts(body, options["boundary"])[1])[3]
    blocks = machine.rstrip(b"\n").split(b"\n\n")
    general = reports.fields(blocks[0])
    notify.require(reports.one(general, "original-envelope-id", ident) == ident, "unrelated_report")
    if summary["kind"] == "dsn":
        notify.require(len(summary["recipients"]) == 1, "ambiguous_report")
        row = summary["recipients"][0]
        final = row["final_recipient"]
        notify.require(row.get("original_recipient", final) == final, "unrelated_report")
        details = reports.fields(blocks[1])
        notify.require("original-mail-from" not in general and "original-mail-from" not in details, "misplaced_field")
        address = reports.one(details, "final-recipient").partition(";")[2].strip()
        outcome = f'dsn:{row["action"]}:{row["status"]}'
    else:
        notify.require(len(summary["original_rcpt_to"]) == 1 and summary["incidents"] == 1,
                       "ambiguous_report")
        if "original-mail-from" in general:
            path = reports.one(general, "original-mail-from")
            reports.recipient({}, path, path=True)
            notify.require(mailbox(path[1:-1]) == mailbox(sender), "unrelated_report")
        address = reports.one(general, "original-rcpt-to")[1:-1]
        outcome = "arf:" + summary["feedback_type"]
    notify.require(mailbox(address) == mailbox(recipient), "unrelated_report")
    return outcome


def envelope(inbox, ident, sender):
    # A trusted event_receiver inbox enforces ordering and one terminal verdict.
    rows = inbox.execute("SELECT record FROM events WHERE id=? ORDER BY seq", (ident,))
    first = last = None
    for (record,) in rows:
        current = notify.decode(record)
        notify.require(current["id"] == ident, "inconsistent_history")
        if first is None:
            first = current
        else:
            notify.require(last["event"] in ("accepted", "deferred") and current["event"] != "accepted"
                           and current["to"] == first["to"], "inconsistent_history")
        last = current
    notify.require(first and first["event"] == "accepted" and first["from"]
                   and last["event"] == "delivered" and mailbox(first["from"]) == mailbox(sender),
                   "unknown_delivery")
    return first["to"]


def ingest(db, inbox, ident, sender, raw):
    recipient = envelope(inbox, ident, sender)
    outcome = classify(raw, ident, sender, recipient)
    digest = hashlib.sha256(raw).hexdigest()
    with db:
        inserted = db.execute("INSERT INTO reports VALUES (?,?,?,?,?) ON CONFLICT(digest) DO NOTHING",
                              (digest, ident, recipient, outcome, int(time.time()))).rowcount
        if not inserted:
            previous = db.execute("SELECT id,recipient,outcome FROM reports WHERE digest=?", (digest,)).fetchone()
            notify.require(previous == (ident, recipient, outcome), "conflicting_replay")
    return dict(imported=bool(inserted), outcome=outcome, sha256=digest)


def review_line(node, row):
    digest, ident, recipient, outcome, received = row
    return notify.encode(dict(node=node, id=ident, recipient=recipient, outcome=outcome,
                              received=received, sha256=digest, eligible=outcome in CANDIDATES)) + b"\n"


def proposal(db, node, selection):
    addresses = set()
    for _ in range(MAX_SELECTION + 1):
        line = selection.readline(1024)
        if not line:
            notify.require(addresses, "empty_selection")
            return dict(node=node, proposed_suppressions=sorted(addresses))
        notify.require(line.endswith(b"\n"), "invalid_selection")
        digest = notify.decode(line.decode("utf-8")).get("sha256")
        notify.require(isinstance(digest, str), "invalid_selection")
        row = db.execute("SELECT * FROM reports WHERE digest=?", (digest,)).fetchone()
        notify.require(row and line == review_line(node, row), "invalid_selection")
        notify.require(row[3] in CANDIDATES, "ineligible_selection")
        addresses.add(row[2].lower())  # HTTP policy folds ASCII case on both sides.
    raise notify.Invalid("selection_too_large")


def stream_node(cursor):
    rows = cursor.fetchmany(2)
    notify.require(len(rows) == 1, "invalid_stream")
    node = rows[0][0]
    notify.require(isinstance(node, str) and node == str(uuid.UUID(node)), "invalid_stream")
    return node


def run(args):
    with ExitStack() as stack:
        args.init = args.command == "init"
        args.status = args.command in ("review", "export")
        notify.require(args.status == (args.inbox is None), "invalid_arguments")
        if args.command == "import":
            signed_node, ident, sender, raw = authenticate(
                sys.stdin.buffer, os.environ.get("BLOODMTA_FEEDBACK_SECRET", "").encode())
        if args.inbox:
            source = SimpleNamespace(state=args.inbox, init=False, status=True)
            inbox = notify.database(stack, source, "receiver.sqlite3")
            inbox.execute("BEGIN")
            node = stream_node(inbox.execute("SELECT node FROM progress"))
        db = notify.database(stack, args, "feedback.sqlite3")
        if args.init:
            with db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("CREATE TABLE stream(node TEXT PRIMARY KEY)")
                db.execute("INSERT INTO stream VALUES (?)", (node,))
                db.execute("CREATE TABLE reports(digest TEXT PRIMARY KEY, id TEXT, recipient TEXT, "
                           "outcome TEXT, received INTEGER)")
            return dict(node=node)
        saved = stream_node(db.execute("SELECT node FROM stream"))
        if args.command == "review":
            for row in db.execute("SELECT * FROM reports ORDER BY rowid"):
                sys.stdout.buffer.write(review_line(saved, row))
            return
        if args.command == "export":
            return proposal(db, saved, sys.stdin.buffer)
        notify.require(signed_node == saved == node, "wrong_stream")
        return ingest(db, inbox, ident, sender, raw)


def main():
    parser = notify.Parser(description=__doc__, allow_abbrev=False, epilog="See docs/feedback.md.")
    parser.add_argument("command", choices=["init", "import", "review", "export"])
    parser.add_argument("state", type=Path)
    parser.add_argument("inbox", type=Path, nargs="?", help="notification inbox for init and import")
    os.umask(0o077)
    try:
        result = run(parser.parse_args())
        if result is not None:
            print(json.dumps(result))
        return 0
    except (notify.Invalid, reports.InvalidReport) as exc:
        error = str(exc)
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, RecursionError, OverflowError):
        error = "invalid_input_or_storage_error"
    print(json.dumps({"error": error}), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
