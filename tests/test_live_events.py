"""Synthetic journal pages, temporary outbox and a signed IPv4 loopback inbox."""
from collections import deque
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools import event_receiver, live_events, notify


TOKEN = "bm1_" + secrets.token_hex(32)
SECRET = secrets.token_hex(32)
STREAM = secrets.token_hex(32)
ACCEPT = {"ms": 1000, "event": "accepted", "to": "alice@mx.test", "from": "bob@example.org", "id": "1"}
RETRY = dict(ms=2000, event="deferred", to=ACCEPT["to"], id="1", why="451 déjà vu", attempts=1, until=4)
DONE = dict(ms=4000, event="delivered", to=ACCEPT["to"], id="1", reply="250 ok")


def page(start, end, *events, more=False):
    return {"start": start, "next": end, "events": list(events), "stream": STREAM, "more": more}


class Feed(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.requests.append(self.path)
        if self.headers.get_all("Authorization") != ["Bearer " + TOKEN] or not self.server.steps:
            self.send_error(403)
            return
        step = self.server.steps.popleft()
        if isinstance(step, bytes):
            if step:
                self.wfile.write(step)
            self.close_connection = True
            return
        if isinstance(step, int):
            self.send_error(step)
            return
        if isinstance(step, tuple) and isinstance(step[0], int):
            code, payload = step
            raw = notify.encode(payload)
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        raw, extra = step if isinstance(step, tuple) else (notify.encode(step), [])
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        if not any(name == "Content-Length" for name, _ in extra):
            self.send_header("Content-Length", str(len(raw)))
        for name, value in extra:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        self.server.requests.append(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        self.server.acks.append(json.loads(body.decode("utf-8")))
        if self.headers.get_all("Authorization") != ["Bearer " + TOKEN]:
            self.send_error(403)
            return
        if self.server.ack_steps:
            code = self.server.ack_steps.popleft()
            if code != 200:
                self.send_error(code)
                return
        ack = self.server.acks[-1]
        raw = notify.encode({"stream": ack["stream"], "acknowledged": ack["cursor"]})
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class Inbox(event_receiver.Handler):
    def send_header(self, name, value):
        if name == "X-BloodMTA-Ack":
            self.server.receipts += 1
            if self.server.lose_ack:
                return
        super().send_header(name, value)


class LiveEvents(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / "outbox"
        self.env = dict(os.environ, BLOODMTA_NOTIFY_SECRET=SECRET, BLOODMTA_ADMIN_TOKEN=TOKEN)
        self.feed = HTTPServer(("127.0.0.1", 0), Feed)
        self.feed.steps, self.feed.requests, self.feed.acks, self.feed.ack_steps = deque(), [], [], deque()
        self.inbox = event_receiver.Receiver(("127.0.0.1", 0), Inbox)
        self.inbox.db = sqlite3.connect(":memory:", check_same_thread=False)
        self.addCleanup(self.inbox.db.close)
        event_receiver.initialize(self.inbox.db, True)
        self.inbox.secret = SECRET.encode()
        self.inbox.lose_ack = False
        self.inbox.receipts = 0
        for server in [self.feed, self.inbox]:
            worker = threading.Thread(target=server.serve_forever, args=(.01,), daemon=True)
            worker.start()
            self.addCleanup(server.server_close)
            self.addCleanup(worker.join, 2)
            self.addCleanup(server.shutdown)

    def cli(self, *steps, code=0, options=(), env=None, setup=None):
        self.feed.steps.extend(steps)
        command = [live_events.__file__]
        if setup:
            command = ["-c", f"from tools import live_events as live; {setup}; raise SystemExit(live.main())"]
        if not options:
            options = ["--api-port", str(self.feed.server_port), "--port", str(self.inbox.server_port), "--once"]
            if not self.state.exists():
                options.append("--init")
        result = subprocess.run([sys.executable, "-B", *command, "--state", self.state, *options],
                                cwd=ROOT, env=self.env if env is None else env, capture_output=True, timeout=6)
        for value in [TOKEN.encode(), SECRET.encode(), b"alice@", b"bob@", b"451", b"PRIVATE", STREAM.encode()]:
            self.assertNotIn(value, result.stdout + result.stderr)
        self.assertEqual(result.returncode, code, result)
        self.assertFalse(self.feed.steps)
        self.assertEqual(result.stdout if code == 2 else result.stderr, b"")
        return json.loads(result.stderr if code == 2 else result.stdout)

    def records(self):
        return [json.loads(row[0]) for row in self.inbox.db.execute("SELECT record FROM events ORDER BY seq")]

    def test_receipts_and_padding_advance_cursor_not_sent_then_repage_across_checkpoint(self):
        report = self.cli(page(0, 2, ACCEPT, more=True), page(2, 3, more=True), page(3, 5, RETRY))
        self.assertEqual((report["cursor"], report["events"], report["active"]), (5, 2, 1))
        first = dict(reversed(list(ACCEPT.items())))
        report = self.cli(page(0, 1, first, more=True), page(1, 7, RETRY, DONE))
        self.assertEqual((report["cursor"], report["sent"], report["pending"], report["active"]), (7, 3, 0, 0))
        self.assertEqual(self.cli(page(0, 7, ACCEPT, RETRY, DONE))["sent"], 3)
        self.assertEqual(self.records(), [ACCEPT, RETRY, DONE])
        self.assertEqual(self.inbox.receipts, 3)
        self.assertEqual(self.feed.requests, [f"/api/admin/events/v1/{i}" for i in [0, 2, 3, 0, 1, 0]])

    def test_relay_restart_409_rewinds_without_duplicating_or_skipping(self):
        self.cli(page(0, 2, ACCEPT, more=True), 409, page(0, 3, ACCEPT, RETRY, more=True), page(3, 4, DONE))
        self.assertEqual(self.records(), [ACCEPT, RETRY, DONE])
        self.assertEqual(self.cli(409, code=2), {"error": "cursor_replay_failed"})
        self.assertEqual(self.cli(page(0, 2, ACCEPT, more=True), 409, code=2), {"error": "cursor_replay_failed"})
        full = page(0, 4, ACCEPT, RETRY, DONE, more=True)
        self.assertEqual(self.cli(full, 409, full, 409, code=2), {"error": "cursor_replay_failed"})

    def test_idle_poll_restart_then_changed_stream_stops_before_posting(self):
        self.feed.steps.extend([page(0, 2, ACCEPT), page(2, 2), 409, page(0, 2, ACCEPT), page(2, 3, RETRY),
                                page(3, 4, DONE) | {"stream": secrets.token_hex(32)}])
        result = subprocess.run([sys.executable, "-B", live_events.__file__, "--init", "--state", self.state,
                                 "--api-port", str(self.feed.server_port), "--port", str(self.inbox.server_port)],
                                cwd=ROOT, env=self.env, capture_output=True, timeout=6)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stderr), {"error": "changed_stream"})
        self.assertEqual([json.loads(line)["sent"] for line in result.stdout.splitlines()], [1, 2])
        self.assertEqual(self.records(), [ACCEPT, RETRY])
        self.assertEqual(self.cli(page(0, 4, ACCEPT, RETRY, DONE))["sent"], 3)

    def test_lost_ack_and_restart_verify_every_field_before_retry(self):
        self.inbox.lose_ack = True
        report = self.cli(page(0, 4, ACCEPT, RETRY), code=1)
        self.assertEqual((report["pending"], report["sent"], report["attempts"]), (2, 0, 1))
        self.inbox.lose_ack = False
        db = sqlite3.connect(self.state / "live.sqlite3")
        with db:
            body, = db.execute("SELECT body FROM outgoing").fetchone()
            db.execute("UPDATE outgoing SET due=0")  # Advance only this fixture's retry deadline.
        db.close()
        for bad in (page(0, 3, ACCEPT, RETRY), page(0, 4, ACCEPT),
                    page(0, 5, dict(ACCEPT, ms=0), RETRY, DONE),
                    page(0, 5, ACCEPT, dict(RETRY, why="changed"), DONE),
                    page(0, 4, ACCEPT, RETRY) | {"stream": secrets.token_hex(32)},
                    page(0, 4, ACCEPT, RETRY, DONE)):
            self.cli(bad, code=2)
        self.assertEqual(self.cli(options=["--status"], env={})["pending"], 2)
        self.assertEqual(self.inbox.receipts, 1)
        report = self.cli(page(0, 5, ACCEPT, RETRY, DONE))
        self.assertEqual((report["sent"], report["pending"], report["failed_posts"]), (3, 0, 1))
        self.assertEqual(self.inbox.db.execute("SELECT digest FROM batches WHERE start=0").fetchone(),
                         (hashlib.sha256(body).hexdigest(),))
        self.assertEqual(self.records(), [ACCEPT, RETRY, DONE])
        self.assertEqual(self.inbox.receipts, 3)

    def test_restart_rejects_changed_frozen_batch_and_changed_waiting_event(self):
        self.inbox.lose_ack = True
        self.cli(page(0, 2, ACCEPT, more=True), page(2, 4, RETRY), code=1)
        self.inbox.lose_ack = False
        db = sqlite3.connect(self.state / "live.sqlite3")
        self.addCleanup(db.close)
        body, = db.execute("SELECT body FROM outgoing").fetchone()
        with db:
            db.execute("UPDATE outgoing SET due=0,body=?", (body.replace(b"alice", b"other"),))
        prefix = page(0, 4, ACCEPT, RETRY)
        self.assertEqual(self.cli(prefix, code=2), {"error": "changed_outbox"})
        with db:
            db.execute("UPDATE outgoing SET body=?", (body,))
            db.execute("UPDATE pending SET record=?", (b" " + notify.encode(RETRY),))
        self.assertEqual(self.cli(prefix, code=2), {"error": "changed_outbox"})
        with db:
            db.execute("UPDATE pending SET record=?", (notify.encode(dict(RETRY, why="changed")),))
        self.assertEqual(self.cli(prefix, code=2), {"error": "changed_outbox"})
        path = self.root / "audit.jsonl"
        path.touch(mode=0o600)
        path.write_bytes(notify.encode(ACCEPT) + b"\n" + notify.encode(RETRY) + b"\n")
        self.assertEqual(self.cli(options=["--verify-export", path], env={}, code=2), {"error": "changed_outbox"})
        self.assertEqual(self.inbox.receipts, 1)
        self.assertEqual(self.records(), [ACCEPT])

    def test_framing_redirects_diagnostics_limits_and_invalid_history_never_advance(self):
        raw = notify.encode(page(0, 2, ACCEPT))
        self.assertTrue(self.cli(503, code=1)["unavailable"])
        self.assertEqual(self.cli(422, code=2), {"error": "event_projection_limit"})
        for bad in (302, 401, 404, (b"PRIVATE", []), (raw, [("Content-Encoding", "gzip")]),
                    (raw, [("Transfer-Encoding", "chunked")]),
                    (raw, [("Content-Length", "1"), ("Content-Length", "2")]),
                    (raw, [("Content-Length", str(notify.MAX_BATCH + 1))]),
                    (raw.replace(b'"start":0', b'"start":0,"start":0'), []),
                    page(0, 2, ACCEPT) | {"PRIVATE": True}, page(0, 0, more=True),
                    page(False, 1, ACCEPT), page(0, True), page(0, 1, ACCEPT, RETRY),
                    page(1, 2, ACCEPT), page(0, 257, ACCEPT), page(0, 129, *([ACCEPT] * 129)),
                    page(0, 2, ACCEPT, dict(RETRY, attempts=2)), page(0, 2, ACCEPT, ACCEPT),
                    page(0, 2, ACCEPT, dict(DONE, reply="x" * notify.MAX_LINE)),
                    page(0, 2, ACCEPT, dict(DONE, ms=4001)), page(0, 2, ACCEPT, dict(DONE, event="disk_trouble"))):
            with self.subTest(bad=str(bad)[:30]):
                self.cli(bad, code=2)
        report = self.cli(options=["--status"], env={})
        self.assertEqual((report["cursor"], report["events"], report["active"], report["pending"]), (0, 0, 0, 0))
        self.assertEqual(self.records(), [])
        self.assertEqual(self.cli(page(0, 2, ACCEPT, DONE))["sent"], 2)

    def test_binding_and_read_only_offline_reconciliation(self):
        self.cli(page(0, 2, ACCEPT))
        self.cli(code=2, env=dict(self.env, BLOODMTA_ADMIN_TOKEN="bad"))
        self.cli(code=2, env=dict(self.env, BLOODMTA_NOTIFY_SECRET=TOKEN))
        self.cli(code=2, options=["--api-port", "1", "--port", str(self.inbox.server_port)])
        self.cli(code=2, options=["--api-port", str(self.feed.server_port), "--port", "1"])
        self.assertEqual(len(self.feed.requests), 1)
        path = self.root / "sync.jsonl"
        path.touch(mode=0o600)
        verify = ["--verify-export", path]
        self.assertEqual(self.cli(options=verify, env={}, code=2), {"error": "shorter_history"})
        path.write_bytes(notify.encode(ACCEPT) + b"\n")
        self.assertEqual(self.cli(options=verify, env={})["missing"], 0)
        with path.open("ab") as log:
            log.write(notify.encode(DONE) + b"\n")
        self.assertEqual(self.cli(options=verify, env={}, code=1)["missing"], 1)
        path.write_bytes(notify.encode(dict(ACCEPT, ms=2000)) + b"\n")
        self.assertEqual(self.cli(options=verify, env={}, code=2), {"error": "changed_history"})
        path.chmod(0o644)
        self.cli(options=verify, env={}, code=2)
        self.assertEqual(self.records(), [ACCEPT])
        self.assertEqual(len(self.feed.requests), 1)

    def test_once_and_backpressure_bound_work_and_preserve_next_page(self):
        report = self.cli(page(0, 1, ACCEPT, more=True), setup="live.ONCE_PAGES=1", code=1)
        self.assertFalse(report["caught_up"])
        self.inbox.lose_ack = True
        report = self.cli(page(0, 2, ACCEPT, RETRY, more=True), page(2, 3, DONE, more=True),
                          page(3, 4, dict(ACCEPT, id="2")),
                          setup="live.notify.MAX_PENDING=1", code=1)
        self.assertEqual((report["pending"], report["cursor"]), (2, 3))
        self.assertEqual(self.records(), [ACCEPT, RETRY])

    def test_truncated_response_pauses_and_recovers_and_u64_max_cursor_is_rejected(self):
        raw = notify.encode(page(0, 2, ACCEPT))
        truncated = (
            (raw, [("Content-Length", str(len(raw) + 1))]),
            b"",
            b"H",
            b"HTTP",
            b"HTTP/1.1 20",
            b"HTTP/1.1 200",
            b"HTTP/1.1 200 OK\r",
            b"HTTP/1.1 200 OK\r\n",
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Len",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n",
        )
        for cut in truncated:
            with self.subTest(cut=cut):
                report = self.cli(cut, code=1)
                self.assertTrue(report["unavailable"])
                self.assertEqual((report["cursor"], report["events"]), (0, 0))
        malformed = (
            b"GARBAGE",
            b"HTTP/1.1 bogus",
            b"HTTP/1.1 bogus\r\n",
            b"HTTP/1.1 bogus\r\n\r\n",
            b"HTTP/1.1 9999 OK\r\n\r\n",
            b"HTTP/1.1 20\r",
            b"HTTP/1.1 200 OK\r\nBad Header\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Len\r",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\n",
            b"HTTP/1.1 200 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX-Pad: " + b"a" * (live_events.MAX_HEAD + 16) + b"\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}x",
        )
        for bad in malformed:
            with self.subTest(bad=bad[:40]):
                self.assertEqual(self.cli(bad, code=2), {"error": "invalid_api_response"})
        # Continuous sender survives mid-header and mid-body kill, then 409 rewind on restart.
        second = notify.encode(page(2, 4, RETRY, DONE))
        self.feed.steps.extend([
            page(0, 2, ACCEPT, more=True),
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n",
            (second[:-4], [("Content-Length", str(len(second)))]),
            409,
            page(0, 4, ACCEPT, RETRY, DONE),
            page(4, 4) | {"stream": secrets.token_hex(32)},
        ])
        result = subprocess.run(
            [sys.executable, "-B", "-c",
             "from tools import live_events as live; live.time.sleep = lambda _: None; raise SystemExit(live.main())",
             "--state", self.state, "--api-port", str(self.feed.server_port), "--port", str(self.inbox.server_port)],
            cwd=ROOT, env=self.env, capture_output=True, timeout=6)
        self.assertEqual(result.returncode, 2, result)
        self.assertEqual(json.loads(result.stderr), {"error": "changed_stream"})
        self.assertEqual(self.records(), [ACCEPT, RETRY, DONE])
        self.assertEqual(self.inbox.receipts, 2)
        db = sqlite3.connect(self.state / "live.sqlite3")
        self.addCleanup(db.close)
        with db:
            db.execute("UPDATE feed SET cursor=?", (str(2**64 - 1),))
        self.assertEqual(self.cli(options=["--status"], env={}, code=2), {"error": "invalid_checkpoint"})

    def test_ack_and_410_reclaimed_rewind_reject_unacknowledged_truncation(self):
        opts = ["--api-port", str(self.feed.server_port), "--port", str(self.inbox.server_port),
                "--once", "--ack", "--ack-consumer", "sender1", "--init"]
        report = self.cli(page(0, 2, ACCEPT, more=True), page(2, 4, RETRY), options=opts)
        self.assertEqual((report["cursor"], report["sent"]), (4, 2))
        self.assertEqual(self.feed.acks, [
            {"stream": STREAM, "cursor": 2, "consumer": "sender1"},
            {"stream": STREAM, "cursor": 4, "consumer": "sender1"},
        ])
        # A valid 410 Gone at floor=2, reclaimed_events=1 resumes from floor=2 and advances.
        reclaimed = (410, {"code": "events_reclaimed", "field": "cursor", "retryable": False,
                           "stream": STREAM, "floor": 2, "reclaimed_events": 1})
        run_opts = opts[:-1]
        report = self.cli(reclaimed, page(2, 4, RETRY, more=True), page(4, 5, DONE), options=run_opts)
        self.assertEqual((report["cursor"], report["sent"], report["active"]), (5, 3, 0))
        self.assertEqual(self.records(), [ACCEPT, RETRY, DONE])
        self.assertEqual(self.feed.acks[-1], {"stream": STREAM, "cursor": 5, "consumer": "sender1"})
        # Reject 410 claiming floor past mark, reclaimed_events past sent, or wrong stream.
        for bad in (
            (410, {"code": "events_reclaimed", "stream": STREAM, "floor": 6, "reclaimed_events": 1}),
            (410, {"code": "events_reclaimed", "stream": STREAM, "floor": 5, "reclaimed_events": 4}),
            (410, {"code": "events_reclaimed", "stream": secrets.token_hex(32), "floor": 2, "reclaimed_events": 1}),
        ):
            self.cli(bad, options=run_opts, code=2)
        # --once --ack must exit 1 (ack_pending=True) when /ack returns 503, then exit 0 on retry.
        self.feed.ack_steps.append(503)
        failed = self.cli(reclaimed, page(2, 5, RETRY, DONE), options=run_opts, code=1)
        self.assertTrue(failed["ack_pending"] and failed["caught_up"] and failed["pending"] == 0)
        ok = self.cli(reclaimed, page(2, 5, RETRY, DONE), options=run_opts, code=0)
        self.assertNotIn("ack_pending", ok)


if __name__ == "__main__":
    unittest.main()
