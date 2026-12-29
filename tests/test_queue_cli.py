"""Loopback HTTP peer with synthetic credentials. No relay or spool needed."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import subprocess
import sys
import threading
import unittest


CLIENT = Path(__file__).resolve().parents[1] / "tools" / "queue_cli.py"
TOKEN = "bm1_" + "a" * 64
QUEUE = "pool|1:route@target.test"
LOGIN_QUEUE = "Ops+US@example.org@target.test"
READY = "unspecified->mx.test,mx2.test@smtp_client"
UID = "12345678-9abc-4def-8123-456789abcdef"
SUSPEND = "/api/admin/suspend/v1"
HOLD = ("hold", "scheduled", QUEUE, "300", "review")
RESUME = ("resume", "scheduled", QUEUE, UID)
RULE = dict(id=UID, duration="12s", expires="2027-01-01T00:00:00Z", reason="confidential")
EXACT = dict(RULE, queue_names=[QUEUE])
COUNTS = dict(num_scheduled=3, delayed_metric=2, held=1)


class Peer(BaseHTTPRequestHandler):
    def respond(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.server.requests.append((self.command, self.path, self.headers, body))
        if not self.server.responses:
            return
        response = self.server.responses.pop(0)
        if response is None:
            return
        if isinstance(response, bytes):
            self.wfile.write(response)
            return
        status, value = response
        raw = json.dumps(value).encode()
        self.send_response(status)
        if status == 307:
            self.send_header("Location", "/confidential")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_POST = do_DELETE = respond

    def log_message(self, *args):
        pass


class QueueClient(unittest.TestCase):
    def setUp(self):
        peer = self.peer = HTTPServer(("127.0.0.1", 0), Peer)
        peer.requests, peer.responses = [], []
        thread = threading.Thread(target=peer.serve_forever, args=(.01,), daemon=True)
        thread.start()
        self.addCleanup(peer.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(peer.shutdown)

    def cli(self, *args, status=0, token=TOKEN):
        env = {"BLOODMTA_ADMIN_TOKEN": token, "BLOODMTA_TOKEN": TOKEN,
               "http_proxy": "http://127.0.0.1:1", "no_proxy": ""}
        run = subprocess.run([sys.executable, "-B", "-O", CLIENT, "--port", str(self.peer.server_port), *args],
                             env=env, capture_output=True, timeout=12)
        self.assertNotIn(TOKEN.encode(), run.stdout + run.stderr)
        self.assertNotIn(b"confidential", run.stdout + run.stderr)
        self.assertEqual(run.returncode, status, run)
        self.assertEqual(run.stdout if status else run.stderr, b"")
        return json.loads(run.stderr if status else run.stdout)

    def sent(self, expected):
        self.assertEqual(len(expected), len(self.peer.requests))
        for (verb, path, headers, raw), (method, endpoint, data) in zip(self.peer.requests, expected):
            self.assertEqual((verb, path), (method, endpoint))
            self.assertEqual(headers["Authorization"], "Bearer " + TOKEN)
            self.assertEqual(headers["Host"], f"127.0.0.1:{self.peer.server_port}")
            if data is not None:
                self.assertEqual(headers["Content-Type"], "application/json")
                self.assertEqual(int(headers["Content-Length"]), len(raw))
                self.assertEqual(json.loads(raw), data)
            else:
                self.assertFalse(raw)
        self.peer.requests.clear()
        self.assertFalse(self.peer.responses)

    def test_read_only_no_samples_or_reasons(self):
        self.peer.responses = [(200, dict(COUNTS, queue_name=QUEUE, messages=[], now="confidential")),
                               (200, [EXACT, dict(RULE, id="a"+UID[1:], domain="target.test")])]
        self.assertEqual(self.cli("inspect", "scheduled", QUEUE), dict(COUNTS, queue_name=QUEUE))
        rows = self.cli("list", "scheduled")
        self.assertEqual(rows[0], dict(id=UID, duration="12s", selector={"queue_names": [QUEUE]}))
        self.assertEqual(rows[1]["selector"], {"domain": "target.test"})
        self.sent([("GET", "/api/admin/inspect-sched-q/v1?queue_name=pool%7C1%3Aroute%40target.test&limit=0", None),
                   ("GET", SUSPEND, None)])

    def test_reject_unrelated_counts_and_message_samples(self):
        for changes in (dict(queue_name="other.test"), dict(held=True), dict(held=4),
                        dict(messages=[{"recipient": "confidential"}])):
            self.peer.responses = [(200, dict(COUNTS, queue_name=QUEUE, messages=[]) | changes)]
            self.cli("inspect", "scheduled", QUEUE, status=3)
            self.sent([("GET", "/api/admin/inspect-sched-q/v1?queue_name=pool%7C1%3Aroute%40target.test&limit=0", None)])

    def test_login_tenants_do_not_block_other_holds(self):
        names = [LOGIN_QUEUE, "pool|1:" + LOGIN_QUEUE, "a" * 254 + "+@target.test"]
        other = dict(RULE, id="a"+UID[1:], queue_names=names)
        holds = [other, EXACT]
        self.peer.responses = [(200, dict(COUNTS, queue_name=LOGIN_QUEUE, messages=[])),
                               (200, holds), (200, holds), (200, holds), (200, {})]
        self.assertEqual(self.cli("inspect", "scheduled", LOGIN_QUEUE), dict(COUNTS, queue_name=LOGIN_QUEUE))
        self.assertEqual(self.cli("list", "scheduled")[0]["selector"], {"queue_names": names})
        denied = self.cli("resume", "scheduled", LOGIN_QUEUE, other["id"], status=1)
        self.assertEqual(denied["code"], "no_exact_hold")
        self.assertEqual(self.cli(*RESUME), {"removed": UID})
        self.sent([("GET", "/api/admin/inspect-sched-q/v1?queue_name=Ops%2BUS%40example.org%40target.test&limit=0", None),
                   ("GET", SUSPEND, None), ("GET", SUSPEND, None), ("GET", SUSPEND, None),
                   ("DELETE", SUSPEND, {"id": UID})])

    def test_username_syntax_only_in_queue_name_tenant(self):
        for name in ("pool+:route@target.test", "pool@x:route@target.test", "a|b+c@target.test",
                     "pool:a|b@x@target.test", "a" * 255 + "+@target.test", "@target.test"):
            self.cli("hold", "scheduled", name, "60", "review", status=2)
        self.sent([])
        for invalid in (dict(tenant="Ops+US@example.org"), dict(campaign="pool+1"),
                        dict(queue_names=["pool:a|b+c@target.test"])):
            self.peer.responses = [(200, [EXACT, dict(RULE, id="a"+UID[1:], **invalid)])]
            self.cli(*RESUME, status=3)
            self.sent([("GET", SUSPEND, None)])

    def test_maximum_scheduled_name_and_other_limits(self):
        domain = ("a" * 63 + ".") * 3 + "b" * 56 + ".test"
        queue = "|" * 255 + ":" + "+" * 255 + "@" + domain
        self.assertEqual(len(queue), 765)
        name = "%7C" * 255 + "%3A" + "%2B" * 255 + "%40" + domain
        selector = {"queue_names": [queue]}
        self.peer.responses = [(200, {"id": UID}), (200, dict(COUNTS, queue_name=queue, messages=[])),
                               (200, [dict(RULE, **selector)]), (200, {})]
        self.assertEqual(self.cli("hold", "scheduled", queue, "60", "review"), {"id": UID})
        self.assertEqual(self.cli("inspect", "scheduled", queue), dict(COUNTS, queue_name=queue))
        self.assertEqual(self.cli("resume", "scheduled", queue, UID), {"removed": UID})
        self.sent([("POST", SUSPEND, dict(selector, duration="60s", reason="review")),
                   ("GET", f"/api/admin/inspect-sched-q/v1?queue_name={name}&limit=0", None),
                   ("GET", SUSPEND, None), ("DELETE", SUSPEND, {"id": UID})])
        ready = f"s->{domain},{domain[:-9]}@smtp_client"
        self.assertEqual(len(ready), 513)
        self.cli("inspect", "ready", ready, status=2)
        self.cli("inspect", "scheduled", queue + "x", status=2)
        self.cli("hold", "scheduled", queue, "60", "x" * 513, status=2)
        self.sent([])

    def test_hold_and_exact_resume_both_queue_types(self):
        for kind, name, selector, path in (("ready", READY, {"name": READY}, "/api/admin/suspend-ready-q/v1"),
                                           ("scheduled", LOGIN_QUEUE, {"queue_names": [LOGIN_QUEUE]}, SUSPEND),
                                           ("scheduled", QUEUE, {"queue_names": [QUEUE]}, SUSPEND)):
            self.peer.responses = [(200, {"id": UID}), (200, [dict(RULE, **selector)]), (200, {})]
            self.assertEqual(self.cli("hold", kind, name, "86400", "review"), {"id": UID})
            self.assertEqual(self.cli("resume", kind, name, UID), {"removed": UID})
            self.sent([("POST", path, dict(selector, duration="86400s", reason="review")),
                       ("GET", path, None), ("DELETE", path, {"id": UID})])
        state = dict(ready_count=3, connection_count=2, suspended=RULE)
        self.peer.responses = [(200, dict(COUNTS, queue_name=READY, messages=[], state=state))]
        self.assertEqual(self.cli("inspect", "ready", READY), dict(COUNTS, queue_name=READY, connection_count=2))
        self.sent([("GET", "/api/admin/inspect-ready-q/v1?queue_name=unspecified-%3Emx.test%2Cmx2.test%40smtp_client&limit=0", None)])

    def test_never_delete_a_broader_or_different_hold(self):
        for records in ([], [dict(RULE, domain="target.test")], [dict(RULE, queue_names=[QUEUE, "other.test"])],
                        [dict(RULE, queue_names=["other.test"])], [dict(EXACT, id="a"+UID[1:])]):
            self.peer.responses = [(200, records)]
            self.assertEqual(self.cli(*RESUME, status=1)["code"], "no_exact_hold")
            self.sent([("GET", SUSPEND, None)])
        for records in ([EXACT, EXACT], [dict(EXACT, domain="target.test")], [dict(RULE, domain={})],
                        [dict(EXACT, queue_names=[TOKEN+"@target.test"])], [dict(EXACT, duration=True)],
                        [dict(EXACT, expires=None)], [dict(EXACT, reason={"name": "confidential"})]):
            self.peer.responses = [(200, records)]
            self.cli(*RESUME, status=3)
            self.sent([("GET", SUSPEND, None)])

    def test_no_retry_redirect_or_raw_peer_errors(self):
        head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
        duplicate = b'{"id":"confidential","id":"' + UID.encode() + b'"}'
        for bad in (None, (307, TOKEN), (503, {"error": "confidential"}), (200, {"id": TOKEN}),
                    (401, TOKEN), (400, dict(code="outcome_unknown", field="api", retryable=False)),
                    (200, dict(id=UID, body="confidential")), head + b"1048577\r\n\r\n",
                    head + b"2\r\nContent-Length: 2\r\n\r\n{}", head + b"3\r\n\r\n{}",
                    head + str(len(duplicate)).encode() + b"\r\n\r\n" + duplicate):
            self.peer.responses = [bad]
            self.assertEqual(self.cli(*HOLD, status=4)["code"], "outcome_unknown")
            self.sent([("POST", SUSPEND, dict(queue_names=[QUEUE], duration="300s", reason="review"))])
        self.peer.responses = [(200, [EXACT]), None]
        self.cli(*RESUME, status=4)
        self.sent([("GET", SUSPEND, None), ("DELETE", SUSPEND, {"id": UID})])
        self.peer.responses = [(401, dict(code="unauthorized", field=TOKEN, retryable=False))]
        self.assertEqual(self.cli(*HOLD, status=1)["code"], "http_401")
        self.sent([("POST", SUSPEND, dict(queue_names=[QUEUE], duration="300s", reason="review"))])

    def test_reject_unsafe_arguments_before_connect(self):
        for args in (("bounce", "scheduled", QUEUE), ("rebind",), ("--port", "1", *HOLD),
                     ("inspect", "ready", QUEUE), ("hold", "scheduled", READY, "10", "x"),
                     ("hold", "scheduled", "*.test", "60", "x"), ("list", "ready", "confidential"),
                     ("hold", "scheduled", QUEUE, "0", "x"), ("hold", "scheduled", QUEUE, "86401", "x"),
                     ("hold", "scheduled", QUEUE, "2", " "), (*HOLD[:-1], TOKEN), (*HOLD[:-1], "x\r\ny"),
                     ("resume", "scheduled", QUEUE, "confidential"), ("resume", "scheduled", QUEUE)):
            self.cli(*args, status=2)
        self.cli(*HOLD, token="", status=2)
        self.cli(*HOLD, token=TOKEN+"\r\n", status=2)
        self.sent([])

    def test_cancel_by_recipient(self):
        reply = {"cancelled": 2, "ids": ["10", "11"], "by_queue": {"acme@target.test": 2}, "truncated": False}
        self.peer.responses = [(200, reply)]
        got = self.cli("cancel", "alice@target.test", "opt-out", "--tenant", "acme", "--suppress-logging")
        self.assertEqual(got, reply)
        self.sent([("POST", "/api/admin/cancel/v1", {
            "recipient": "alice@target.test", "reason": "opt-out", "tenant": "acme", "suppress_logging": True,
        })])
        # RFC 5321 quoted local parts containing spaces are accepted.
        self.peer.responses = [(200, reply)]
        got_q = self.cli("cancel", '"alice smith"@target.test', "opt-out")
        self.assertEqual(got_q, reply)
        self.sent([("POST", "/api/admin/cancel/v1", {
            "recipient": '"alice smith"@target.test', "reason": "opt-out",
        })])
        for bad in (("cancel", "not-an-email", "reason"), ("cancel", "a@b.test", " "),
                    ("cancel", "alice smith@target.test", "reason"),
                    ("cancel", "a@b.test", TOKEN), ("cancel", "a@b.test", "ok", "--tenant", "bad/tenant")):
            self.cli(*bad, status=2)
        self.sent([])


if __name__ == "__main__":
    unittest.main()
