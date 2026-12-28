"""Private temporary files and synthetic loopback only. No running MTA required."""
from contextlib import closing
from email.message import Message
import fcntl
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import secrets
import select
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools import event_receiver as receiver, notify


ACCEPTED = {"ms": 1000, "event": "accepted", "id": "1", "to": "alice@mx.test", "from": "bob@example.org"}
DEFERRED = dict(ms=2000, event="deferred", id="1", to=ACCEPTED["to"], why="451 déjà vu", attempts=1,
                until=4, source="east", site="east->mx.test@smtp_client")
DELIVERED = dict(ms=4000, event="delivered", id="1", to=ACCEPTED["to"], reply="250 ok")
BOUNCED = dict(ms=4000, event="bounced", id="1", to=ACCEPTED["to"], why="550 5.1.1 rejected")
SECRET = secrets.token_hex(32).encode()
NODE = str(uuid.uuid4())


def lines(*records):
    return b"".join(notify.encode(r) + b"\n" for r in records)


def batch(*records, start=0, node=NODE):
    return dict(node=node, start=start, events=list(records))


def headers(raw, stamp=None):
    msg = Message()
    stamp = str(int(time.time()) if stamp is None else stamp)
    msg["Content-Type"] = "application/json"
    msg["Content-Length"] = str(len(raw))
    msg["Idempotency-Key"] = hashlib.sha256(raw).hexdigest()
    msg["X-BloodMTA-Timestamp"] = stamp
    msg["X-BloodMTA-Signature"] = "sha256=" + hmac.new(SECRET, stamp.encode() + b"." + raw, "sha256").hexdigest()
    return msg


class Inbox(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        receiver.initialize(self.db, True)

    def commit(self, value):
        raw = notify.encode(value)
        _, digest, parsed = receiver.verify(headers(raw), raw, SECRET)
        return receiver.store(self.db, digest, parsed)

    def test_signed_batch_framing_identity_and_expiry(self):
        raw = notify.encode(batch(ACCEPTED))
        for name in headers(raw).keys():
            msg = headers(raw)
            msg[name] = msg[name]
            with self.assertRaises(notify.Invalid):
                receiver.verify(msg, raw, SECRET)
        for name, value in (("Content-Encoding", "gzip"), ("Transfer-Encoding", "chunked"),
                            ("Expect", "100-continue"), ("Idempotency-Key", "0" * 64)):
            msg = headers(raw)
            if name in msg:
                del msg[name]
            msg[name] = value
            with self.assertRaises(notify.Invalid):
                receiver.verify(msg, raw, SECRET)
        for stamp in (0, int(time.time()) - 302, int(time.time()) + 305):
            with self.assertRaises(notify.Invalid):
                receiver.verify(headers(raw, stamp), raw, SECRET)
        with self.assertRaises(notify.Invalid):
            receiver.verify(headers(raw), raw.replace(b"alice", b"ALICE"), SECRET)
        for bad in (raw.replace(b'"start":0', b'"start":0,"start":0'), notify.encode(batch()),
                    notify.encode(batch(*([ACCEPTED] * 129))), notify.encode(batch(ACCEPTED, start=False)),
                    notify.encode(batch(ACCEPTED, node="malformed")), notify.encode(batch(ACCEPTED) | {"extra": 0})):
            with self.assertRaises((notify.Invalid, ValueError)):
                receiver.verify(headers(bad), bad, SECRET)

    def test_replay_conflict_missing_acceptance_and_terminal_order(self):
        initial = batch(ACCEPTED)
        self.assertEqual(self.commit(initial), b'{"stored":1}')
        for wrong in (batch(DELIVERED), batch(DEFERRED, start=2),
                      batch(DEFERRED, start=1, node=str(uuid.uuid4()))):
            with self.assertRaises(receiver.Conflict):
                self.commit(wrong)
        for wrong in (ACCEPTED, dict(DEFERRED, attempts=2), dict(DELIVERED, id="2"),
                      dict(DELIVERED, to="other@mx.test"), dict(DEFERRED, source="north")):
            with self.assertRaises(notify.Invalid):
                self.commit(batch(wrong, start=1))
        self.commit(batch(DEFERRED, start=1))
        with self.assertRaises(notify.Invalid):
            self.commit(batch(DEFERRED, start=2))
        self.commit(batch(DELIVERED, start=2))
        for wrong in (ACCEPTED, BOUNCED, DELIVERED, dict(DEFERRED, attempts=2)):
            with self.assertRaises(notify.Invalid):
                self.commit(batch(wrong, start=3))
        self.assertEqual(self.commit(initial), b'{"stored":1}')
        self.assertEqual(self.db.execute("SELECT count(*) FROM events").fetchone(), (3,))

    def test_deferral_count_saturates_across_signed_batches(self):
        self.commit(batch(ACCEPTED))
        # Start near the native u16 limit without sending 65,533 fixture events.
        with self.db:
            self.db.execute("UPDATE active SET attempts=65533 WHERE id='1'")
        last = dict(DEFERRED, attempts=65535, ms=4000, until=6)
        with self.assertRaises(notify.Invalid):
            self.commit(batch(last, start=1))  # Skips 65534.
        prior = dict(DEFERRED, attempts=65534)
        self.commit(batch(prior, start=1))
        with self.assertRaises(notify.Invalid):
            self.commit(batch(prior, start=2))
        self.commit(batch(last, start=2))
        for change in ({"attempts": 65534}, {"attempts": 65536}, {"attempts": 65535.0},
                       {"attempts": 0}, {"until": 2**32}):
            with self.subTest(change=change), self.assertRaises(notify.Invalid):
                self.commit(batch(last | change, start=3))
        again = dict(last, ms=6000, until=8)
        done = dict(DELIVERED, ms=8000)
        tail = batch(again, done, start=3)
        self.assertEqual(self.commit(tail), b'{"stored":2}')
        self.assertEqual(self.commit(tail), b'{"stored":2}')
        rows = self.db.execute("SELECT record FROM events ORDER BY seq")
        self.assertEqual([json.loads(row[0]) for row in rows], [ACCEPTED, prior, last, again, done])
        self.assertIsNone(self.db.execute("SELECT 1 FROM active").fetchone())

    def test_batch_is_atomic_and_replay_cannot_sign_missing_evidence(self):
        with self.assertRaises(notify.Invalid):
            self.commit(batch(ACCEPTED, DELIVERED, BOUNCED))
        for table in ("active", "events", "batches"):
            self.assertEqual(self.db.execute(f"SELECT count(*) FROM {table}").fetchone(), (0,))
        value = batch(ACCEPTED, DELIVERED)
        self.commit(value)
        with self.db:
            self.db.execute("UPDATE batches SET reply=?", (b'{"stored":1}',))
        with self.assertRaisesRegex(notify.Invalid, "stale_acknowledgment"):
            self.commit(value)
        with self.db:
            self.db.execute("UPDATE batches SET reply=?", (b'{"stored":2}',))
            self.db.execute("DELETE FROM events WHERE seq=0")
        with self.assertRaisesRegex(notify.Invalid, "missing_inbox_record"):
            self.commit(value)
        with self.assertRaisesRegex(notify.Invalid, "incomplete_inbox"):
            receiver.initialize(self.db, False)


class Peer(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        stamp, digest, value = receiver.verify(self.headers, raw, SECRET)
        self.server.captured.append(raw)
        mode = self.server.mode
        body = notify.encode(dict(stored=len(value["events"]) + (mode == "count")))
        self.send_response(204 if mode == "empty" else 200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if mode == "framing":
            self.send_header("Content-Length", str(len(body)))
        if mode != "unsigned":
            mac = notify.signed_ack(SECRET, "1" if mode == "stamp" else stamp,
                                    "0" * 64 if mode == "digest" else digest, body)
            self.send_header("X-BloodMTA-Ack", mac)
            if mode == "duplicate":
                self.send_header("X-BloodMTA-Ack", mac)
        self.end_headers()
        if mode != "empty":
            self.wfile.write(body.replace(b"2", b"1") if mode == "rewrite" else body)


class Notify(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.log = self.root / "events.jsonl"
        self.log.touch(mode=0o600)
        self.inbox = self.root / "inbox"
        self.outbox = self.root / "outbox"
        self.port = 0
        self.env = dict(os.environ, BLOODMTA_NOTIFY_SECRET=SECRET.decode())

    def start_receiver(self, crash=False):
        if crash:
            script = """
import os, signal
from tools import event_receiver
store = event_receiver.store
def kill_after_commit(*args):
    store(*args)
    os.kill(os.getpid(), signal.SIGKILL)
event_receiver.store = kill_after_commit
raise SystemExit(event_receiver.main())
"""
            command = ["-c", script]
        else:
            command = [receiver.__file__]
        process = subprocess.Popen([sys.executable, "-B", *command, "--state", self.inbox, "--port", str(self.port),
                                    *([] if self.port else ["--init"])], cwd=ROOT, env=self.env,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        def stop():
            if process.poll() is None:
                process.kill()
            process.communicate(timeout=5)

        self.addCleanup(stop)
        self.assertTrue(select.select([process.stdout], [], [], 5)[0])
        ready = process.stdout.readline()
        if not ready:
            self.fail(process.communicate(timeout=2))
        self.port = json.loads(ready)["port"]
        return process

    def cli(self, *args, code=0, command=None, env=None):
        command = command or [notify.__file__, "--state", self.outbox, "--events", self.log,
                              "--once", "--port", str(self.port)]
        result = subprocess.run([sys.executable, "-B", *command, *args], env=env or self.env, cwd=ROOT,
                                capture_output=True, timeout=8)
        self.assertEqual(result.returncode, code, result)
        for value in (SECRET, b"alice@", b"bob@", b"451", b"SECRET"):
            self.assertNotIn(value, result.stdout + result.stderr)
        self.assertEqual(result.stdout if code == 2 else result.stderr, b"")
        return json.loads(result.stderr if code == 2 else result.stdout)

    def inbox_status(self):
        return self.cli(command=[receiver.__file__, "--status", "--state", self.inbox])

    def test_kill_receiver_after_commit_retry_original_batch_on_restart(self):
        process = self.start_receiver(crash=True)
        self.log.write_bytes(lines(ACCEPTED, DEFERRED, DELIVERED))
        out = self.cli("--init", code=1)
        self.assertEqual((out["pending"], out["attempts"], out["sent"]), (3, 1, 0))
        self.assertEqual(process.wait(timeout=5), -signal.SIGKILL)
        self.assertEqual(self.inbox_status(), dict(batches=1, events=3, active=0))
        self.start_receiver()
        self.assertEqual(self.cli(code=1)["retry_at"], out["retry_at"])
        with self.log.open("ab") as log:
            log.write(lines(dict(ACCEPTED, id="2"), dict(BOUNCED, id="2")))
        with closing(sqlite3.connect(self.outbox / "notify.sqlite3")) as db, db:
            body, = db.execute("SELECT body FROM outgoing").fetchone()
            db.execute("UPDATE outgoing SET due=0")  # Advance just the test fixture's retry deadline.
        out = self.cli()
        self.assertEqual((out["pending"], out["failed_posts"], out["sent"]), (0, 1, 5))
        self.assertEqual(self.inbox_status(), dict(batches=2, events=5, active=0))
        with closing(sqlite3.connect(self.inbox / "receiver.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT digest FROM batches WHERE start=0").fetchone(),
                             (hashlib.sha256(body).hexdigest(),))
            actual = [json.loads(row[0]) for row in db.execute("SELECT record FROM events ORDER BY seq")]
            self.assertEqual(actual, [json.loads(line) for line in self.log.read_bytes().splitlines()])
        self.assertEqual(self.cli()["sent"], 5)

    def test_kill_sender_after_signed_reply_before_retirement(self):
        self.start_receiver()
        self.log.write_bytes(lines(ACCEPTED, BOUNCED))
        script = """
import os, signal
from tools import notify
post = notify.post
def kill_after_reply(*args):
    if post(*args):
        os.kill(os.getpid(), signal.SIGKILL)
    raise RuntimeError()
notify.post = kill_after_reply
raise SystemExit(notify.main())
"""
        killed = subprocess.run([sys.executable, "-B", "-c", script, "--state", self.outbox, "--init", "--once",
                                 "--events", self.log, "--port", str(self.port)],
                                env=self.env, cwd=ROOT, capture_output=True, timeout=8)
        self.assertEqual(killed.returncode, -signal.SIGKILL, killed)
        self.assertEqual(self.cli("--status")["pending"], 2)
        self.assertEqual(self.cli()["sent"], 2)
        self.assertEqual(self.inbox_status(), dict(batches=1, events=2, active=0))

    def test_bad_acknowledgments_cannot_retire_frozen_batch(self):
        self.log.write_bytes(lines(ACCEPTED, DELIVERED))
        with HTTPServer(("127.0.0.1", 0), Peer) as peer, notify.private_log(self.log) as log, \
                closing(sqlite3.connect(":memory:")) as db:
            thread = threading.Thread(target=peer.serve_forever, kwargs=dict(poll_interval=.01), daemon=True)
            peer.captured = []
            thread.start()
            try:
                notify.initialize(db, log, peer.server_port, True)
                notify.read_batch(db, log, self.log.stat().st_size, 1)
                self.assertTrue(notify.prepare(db))
                for n, mode in enumerate(("unsigned", "empty", "count", "stamp", "digest", "duplicate",
                                          "framing", "rewrite", "ok"), 1):
                    peer.mode = mode
                    self.assertTrue(notify.deliver(db, peer.server_port, SECRET, int(time.time()) + 3600))
                    summary = notify.status(db)
                    if mode == "ok":
                        self.assertEqual((summary["pending"], summary["sent"]), (0, 2))
                    else:
                        self.assertEqual((summary["pending"], summary["sent"], summary["attempts"]), (2, 0, n))
                        self.assertFalse(notify.prepare(db))
                self.assertEqual(len(peer.captured), 9)
                self.assertEqual(len(set(peer.captured)), 1)
            finally:
                peer.shutdown()
                thread.join(2)

    def test_multi_batch_limits_dsn_and_null_sender(self):
        self.start_receiver()
        events = [dict(ACCEPTED, id=str(i)) for i in range(1, 299)]
        events.extend(dict(DELIVERED, id=str(i), reply="250 " + "x" * (80000 if i <= 8 else 1))
                      for i in range(1, 299))
        ident = str(2**64 - 1)
        events.extend([dict(ACCEPTED, id=ident, **{"from": ""}), dict(BOUNCED, id=ident, event="dropped")])
        self.log.write_bytes(lines(*events))
        self.assertEqual(self.cli("--init")["sent"], len(events))
        self.assertEqual(self.inbox_status()["events"], len(events))
        with closing(sqlite3.connect(self.inbox / "receiver.sqlite3")) as db:
            rows = db.execute("SELECT seq,record FROM events ORDER BY seq")
            self.assertEqual([(i, json.loads(record)) for i, record in rows], list(enumerate(events)))
            self.assertEqual(db.execute("SELECT highest FROM progress").fetchone(), (ident,))

    def test_restart_rejects_rewritten_interior_even_after_regrowth(self):
        self.start_receiver()
        data = lines(*(dict(ACCEPTED, id=str(i)) for i in range(1, 3001)))
        self.log.write_bytes(data)
        self.assertEqual(self.cli("--init")["active"], 3000)
        index = data.index(b"alice", notify.LOG_BLOCK + 500)
        self.log.write_bytes(data[:index] + b"ALICE" + data[index+5:] + lines(DELIVERED))
        self.assertEqual(self.cli(code=2), {"error": "changed_log"})
        self.assertEqual(self.inbox_status()["events"], 3000)
        self.log.write_bytes(data)
        with closing(sqlite3.connect(self.outbox / "notify.sqlite3")) as db, db:
            db.execute("DELETE FROM log_blocks WHERE start=?", (notify.LOG_BLOCK,))
        self.assertEqual(self.cli(code=2), {"error": "changed_log"})

    def test_partial_utf8_is_checkpointed_and_requires_exact_continuation(self):
        self.start_receiver()
        full = lines(ACCEPTED, DEFERRED)
        prefix = full[:full.index("é".encode()) + 1]
        self.log.write_bytes(prefix)
        report = self.cli("--init", code=1)
        self.assertEqual((report["sent"], report["offset"]), (1, len(lines(ACCEPTED))))
        self.log.write_bytes(lines(ACCEPTED))
        self.assertEqual(self.cli(code=2), {"error": "truncated_log"})
        self.log.write_bytes(full.replace(b"451", b"452"))
        self.assertEqual(self.cli(code=2), {"error": "changed_log"})
        self.log.write_bytes(full)
        self.assertEqual(self.cli()["sent"], 2)

    def test_rollback_on_rewrite_during_sync(self):
        self.log.write_bytes(lines(ACCEPTED, DELIVERED))
        with closing(sqlite3.connect(":memory:")) as db, notify.private_log(self.log) as log:
            notify.initialize(db, log, 1, True)
            with patch.object(os, "fsync", lambda fd: self.log.write_bytes(lines(ACCEPTED, BOUNCED))):
                with self.assertRaises(notify.Invalid):
                    notify.read_batch(db, log, self.log.stat().st_size, 1)
            state = notify.status(db)
            self.assertEqual((state["active"], state["pending"], state["offset"]), (0, 0, 0))

    def test_fail_closed_missing_state_changed_source_or_destination(self):
        self.start_receiver()
        self.cli(code=2)
        self.assertFalse(self.outbox.exists())
        self.log.write_bytes(lines(ACCEPTED))
        self.cli("--init")
        self.cli("--init", code=2)
        port = self.port
        self.port = port - 1
        self.assertEqual(self.cli(code=2), {"error": "changed_destination"})
        self.port = port
        old = self.root / "previous"
        self.log.rename(old)
        self.log.touch(mode=0o600)
        self.log.write_bytes(lines(ACCEPTED))
        self.assertEqual(self.cli(code=2), {"error": "changed_log"})
        old.replace(self.log)
        path = self.outbox / "notify.sqlite3"
        path.rename(self.outbox / "hidden")
        self.cli(code=2)
        self.assertFalse(path.exists())

    def test_private_modes_locks_and_bad_lines(self):
        self.start_receiver()
        self.cli("--init", code=2, env=dict(self.env, BLOODMTA_NOTIFY_SECRET="bad"))
        self.log.chmod(0o644)
        self.cli("--init", code=2)
        self.log.chmod(0o600)
        with self.log.open() as handle:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.cli("--init", code=2)
        self.assertFalse(self.outbox.exists())
        self.log.write_bytes(lines(ACCEPTED) + b'{"SECRET":1}\n')
        self.cli("--init", code=2)
        self.assertEqual(self.cli("--status")["pending"], 0)
        self.assertEqual(self.inbox_status()["events"], 0)
        self.outbox.chmod(0o750)
        self.cli("--status", code=2)
        self.outbox.chmod(0o700)
        path = self.outbox / "notify.sqlite3"
        path.chmod(0o640)
        self.cli("--status", code=2)
        path.chmod(0o600)
        path.with_name("notify.sqlite3-journal").symlink_to("missing")
        self.cli("--status", code=2)


if __name__ == "__main__":
    unittest.main()
