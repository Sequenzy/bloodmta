"""Private temporary SQLite inbox, synthetic envelopes and local stdin only."""
from contextlib import ExitStack, closing
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from tools import event_receiver, feedback, notify
from test_mail_reports import arf, dsn, GENERAL, ROW


NODE = str(uuid.uuid4())
KEY = "synthetic-collector-test-only-fixture"
SENDER = "bounce@sender.test"
TO = "secret@receiver.test"
ABUSE = arf(b"\nOriginal-Rcpt-To: <secret@RECEIVER.TEST>\nOriginal-Mail-From: <bounce@sender.test>")


def signed(body, *, ident="1", sender=SENDER, node=NODE, stamp=None, key=KEY):
    if stamp is None:
        stamp = int(time.time())
    prefix = f"feedback-v1 {stamp} {node} {ident} {sender}".encode()
    mac = hmac.new(key.encode(), prefix + b"\n" + body, "sha256").hexdigest().encode()
    return prefix + b" " + mac + b"\n" + body


def make_inbox(directory, node=NODE):
    events = []
    for ident, sender, result in (("1", SENDER, "delivered"), ("2", "", "delivered"),
                                  ("3", SENDER, "bounced"), ("4", SENDER, "delivered"),
                                  ("5", SENDER, None)):
        events.append({"id": ident, "ms": 1000, "event": "accepted", "to": TO, "from": sender})
        if result:
            info = {"reply": "250 ok"} if result == "delivered" else {"why": "550 rejected"}
            events.append(dict(id=ident, ms=2000, event=result, to=TO, **info))
    with ExitStack() as stack:
        args = SimpleNamespace(state=directory, init=True, status=False)
        db = notify.database(stack, args, "receiver.sqlite3")
        event_receiver.initialize(db, True)
        batch = dict(node=node, start=0, events=events)
        event_receiver.store(db, hashlib.sha256(notify.encode(batch)).hexdigest(), batch)


class FeedbackTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.state, self.inbox = self.root / "feedback", self.root / "inbox"
        make_inbox(self.inbox)
        self.assertEqual(self.cli("init"), [{"node": NODE}])

    def cli(self, command, data=b"", *, error=None, key=KEY, inbox=None):
        args = [sys.executable, "-B", "-O", feedback.__file__, command, self.state]
        if command in ("import", "init"):
            args.append(inbox or self.inbox)
        result = subprocess.run(args, input=data, timeout=5, capture_output=True,
                                env={"BLOODMTA_FEEDBACK_SECRET": key})
        if error:
            self.assertEqual(result.returncode, 2, result)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(json.loads(result.stderr), {"error": error})
            return
        self.assertEqual(result.returncode, 0, result)
        self.assertFalse(result.stderr)
        if command in ("import", "init"):
            self.assertNotIn(b"secret", result.stdout)
            self.assertNotIn(SENDER.encode(), result.stdout)
        return [json.loads(line) for line in result.stdout.splitlines()]

    def test_import_restart_review_and_explicit_selection(self):
        wire = dsn().replace(GENERAL, GENERAL + b"\nOriginal-Envelope-Id: 1").replace(b"\n", b"\r\n")
        first = self.cli("import", signed(wire))[0]
        self.assertEqual(first, dict(imported=True, outcome="dsn:failed:5.1.1", sha256=hashlib.sha256(wire).hexdigest()))
        again = self.cli("import", signed(wire, stamp=int(time.time()) - 60))[0]
        self.assertEqual(again, dict(first, imported=False))
        second = self.cli("import", signed(ABUSE))[0]
        self.assertEqual(second["outcome"], "arf:abuse")
        self.cli("import", signed(ABUSE, ident="4"), error="conflicting_replay")
        rows = self.cli("review")
        self.assertEqual([row["sha256"] for row in rows], [first["sha256"], second["sha256"]])
        self.assertTrue(all(r["eligible"] and r["id"] == "1" and r["recipient"] == TO and r["node"] == NODE for r in rows))
        self.assertNotIn("confidential", str(rows))
        selected = b"".join(notify.encode(row) + b"\n" for row in rows)
        self.assertEqual(self.cli("export", selected), [dict(node=NODE, proposed_suppressions=[TO])])
        self.cli("export", error="empty_selection")
        for key in ("node", "recipient", "sha256", "outcome", "id"):
            forged = notify.encode(dict(rows[0], **{key: "x"})) + b"\n"
            self.cli("export", selected + forged, error="invalid_selection")
        self.cli("export", selected[:-1], error="invalid_selection")
        self.cli("export", selected * 5001, error="selection_too_large")
        self.assertEqual(self.cli("review"), rows)

    def test_reject_unauthenticated_or_wrong_envelope(self):
        wire = signed(dsn())
        for data, error in (
            (dsn(), "invalid_header"),
            (wire.replace(b" 1 bounce", b" 4 bounce"), "invalid_signature"),
            (wire.replace(b"failed", b"delayed"), "invalid_signature"),
            (signed(dsn(), key="wrong"), "invalid_signature"),
            (signed(dsn(), stamp=int(time.time()) - 310), "invalid_timestamp"),
            (signed(dsn(), stamp=int(time.time()) + 310), "invalid_timestamp"),
            (signed(dsn(), node=str(uuid.uuid4())), "wrong_stream"),
            (signed(dsn(), sender="other@test"), "unknown_delivery"),
            (signed(dsn().replace(b"secret", b"Secret")), "unrelated_report"),
            (signed(dsn().replace(GENERAL, GENERAL + b"\nOriginal-Envelope-Id: 2")), "unrelated_report"),
            (signed(dsn(b"Original-Recipient: rfc822; other@test\n" + ROW)), "unrelated_report"),
            (signed(ABUSE.replace(b"bounce", b"other")), "unrelated_report"),
            (signed(ABUSE.replace(b"secret@", b"other@")), "unrelated_report"),
            (signed(dsn(ROW + b"\n\n" + ROW)), "ambiguous_report"),
            (signed(arf()), "ambiguous_report"),
            (signed(ABUSE.replace(b"Version:", b"Incidents: 2\nVersion:")), "ambiguous_report"),
            (signed(ABUSE.replace(b"Version:", b"Original-Rcpt-To: <other@test>\nVersion:")), "ambiguous_report"),
            (signed(dsn(ROW + b"\nStatus: 5.2.1")), "missing_or_duplicate_field"),
            (signed(dsn(ROW + b"\nOriginal-Mail-From: <other@test>")), "misplaced_field"),
            (signed(b"x" * ((1 << 20) + 1)), "invalid_size"),
        ):
            with self.subTest(error=error):
                self.cli("import", data, error=error)
        for ident in ("2", "3", "5", "6"):
            self.cli("import", signed(dsn(), ident=ident), error="unknown_delivery")
        self.cli("import", wire, key="", error="invalid_feedback_secret")
        self.assertEqual(self.cli("review"), [])

    def test_non_candidates_never_export_even_with_valid_selection(self):
        self.cli("import", signed(ABUSE))
        for report in (dsn().replace(b"5.1.1", b"4.4.7"), dsn().replace(b"5.1.1", b"5.7.1"),
                       ABUSE.replace(b"abuse", b"not-spam")):
            self.cli("import", signed(report))
            rows = self.cli("review")
            selected = notify.encode(rows[0]) + b"\n" + notify.encode(rows[-1]) + b"\n"
            self.cli("export", selected, error="ineligible_selection")
        self.assertEqual([r["eligible"] for r in self.cli("review")], [True, False, False, False])

    def test_reject_ambiguous_stream_identity(self):
        with closing(sqlite3.connect(self.inbox / "receiver.sqlite3")) as db, db:
            db.execute("INSERT INTO progress SELECT * FROM progress")
        self.cli("import", signed(dsn()), error="invalid_stream")
        self.assertEqual(self.cli("review"), [])
        with closing(sqlite3.connect(self.state / "feedback.sqlite3")) as db, db:
            db.execute("INSERT INTO stream VALUES (?)", (str(uuid.uuid4()),))
        self.cli("review", error="invalid_stream")

    def test_reject_another_stream_and_public_storage(self):
        other = self.root / "other"
        node = str(uuid.uuid4())
        make_inbox(other, node)
        self.cli("import", signed(dsn(), node=node), inbox=other, error="wrong_stream")
        self.cli("init", error="invalid_input_or_storage_error")
        self.state.chmod(0o755)
        self.cli("review", error="private_directory_required")


if __name__ == "__main__":
    unittest.main()
