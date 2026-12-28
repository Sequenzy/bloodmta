#!/usr/bin/env python3
"""Exercise the CLI against an independent HTTP peer. No Blood build or credentials needed."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys
import threading
import unittest


CLIENT = Path(__file__).resolve().parents[1] / "tools" / "submit.py"
TOKEN = "bm1_" + "a" * 64
BODY = ' { "content": "雪\\r\\n", "envelope_sender": "a@test" }\r\n'.encode()
VALID = {"state": "valid", "recipient_count": 1}
QUEUED = {"state": "queued", "message_ids": ["12", "9223372036854775809"],
          "request_sha256": hashlib.sha256(BODY).hexdigest()}
CAPS = {"version": "v1", "max_request_bytes": 1048576, "max_message_bytes": 52428800,
        "max_recipients": 100, "max_fanout_bytes": 33554432, "idempotency_key_required": True,
        "content": ["raw", "text"]}


def error(code, field="idempotency_key", retryable=False):
    return {"code": code, "field": field, "retryable": retryable}


class Peer(BaseHTTPRequestHandler):
    def respond(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.server.requests.append((self.command, self.path, self.headers, body))
        if not self.server.responses:
            self.send_error(500)
            return
        response = self.server.responses.pop(0)
        if response is None:
            return  # consume the request then close without replying
        status, data = response
        if not isinstance(data, bytes):
            data = json.dumps(data).encode()
        self.send_response(status)
        if status == 429:
            self.send_header("Retry-After", "42")
        if status == 307:
            self.send_header("Location", "/leaked")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = respond

    def log_message(self, *args):
        pass


class AgentClient(unittest.TestCase):
    def setUp(self):
        peer = self.peer = HTTPServer(("127.0.0.1", 0), Peer)
        peer.requests, peer.responses = [], []
        thread = threading.Thread(target=peer.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(peer.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(peer.shutdown)

    def cli(self, *args, status=0, token=TOKEN, body=BODY, legacy=None):
        port = str(self.peer.server_port)
        env = {"http_proxy": "http://127.0.0.1:" + port, "no_proxy": ""}
        if token is not None:
            env["BLOODMTA_TOKEN"] = token
        if legacy is not None:
            env["BLODMTA_TOKEN"] = legacy
        run = subprocess.run([sys.executable, "-B", CLIENT, "--port", port, *args],
                             env=env, input=body, capture_output=True, timeout=12)
        self.assertNotIn(TOKEN.encode(), run.stdout + run.stderr)
        self.assertEqual(run.stderr, b"")
        self.assertEqual(run.returncode, status, run.stdout)
        self.assertEqual(len(run.stdout.splitlines()), 1)
        return json.loads(run.stdout)

    def sent(self, expected):
        self.assertEqual(self.peer.responses, [])
        self.assertEqual([(m, p) for m, p, _, _ in self.peer.requests], expected)
        for method, path, headers, body in self.peer.requests:
            self.assertEqual(headers["Host"], f"127.0.0.1:{self.peer.server_port}")
            self.assertEqual(headers.get_all("Authorization"), ["Bearer " + TOKEN])
            self.assertEqual(headers["Idempotency-Key"], "job-1" if path == "/v1/submissions" else None)
            self.assertEqual(headers["Content-Type"], "application/json" if method == "POST" else None)
            self.assertEqual(body, BODY if method == "POST" else b"")

    def test_legacy_token_is_used_only_when_new_name_is_absent(self):
        self.peer.responses = [(200, VALID)]
        self.assertEqual(self.cli(token=None, legacy=TOKEN), VALID)
        self.assertEqual(self.cli(token="", legacy=TOKEN, status=2), error("invalid_token", "BLOODMTA_TOKEN"))
        self.sent([("POST", "/v1/validate")])

    def test_validate_by_default_and_capabilities(self):
        self.peer.responses = [(200, VALID), (200, VALID), (200, {**CAPS, "extra": TOKEN})]
        self.assertEqual(self.cli(), VALID)
        self.assertEqual(self.cli("validate"), VALID)
        self.assertEqual(self.cli("capabilities"), CAPS)
        self.sent([("POST", "/v1/validate")] * 2 + [("GET", "/v1/capabilities")])

    def test_optional_kumo_capability(self):
        for enabled in (True, False):
            capabilities = dict(CAPS, kumo_static=enabled)
            self.peer.responses.append((200, dict(capabilities, extra=TOKEN)))
            self.assertEqual(self.cli("capabilities"), capabilities)
        for invalid in (None, 1, "true", {}):
            self.peer.responses.append((200, dict(CAPS, kumo_static=invalid)))
            self.assertEqual(self.cli("capabilities", status=3), error("invalid_response", "api"))

    def test_receipt_lookup_limit_in_capabilities(self):
        for limit in (0, 128):
            capabilities = dict(CAPS, max_receipt_lookup_keys=limit)
            self.peer.responses.append((200, dict(capabilities, extra=TOKEN)))
            self.assertEqual(self.cli("capabilities"), capabilities)
        invalid = (False, True, None, "128", 128.0, -1, 1, 129)
        for limit in invalid:
            with self.subTest(limit=limit):
                self.peer.responses.append((200, dict(CAPS, max_receipt_lookup_keys=limit)))
                self.assertEqual(self.cli("capabilities", status=3), error("invalid_response", "api"))
        self.sent([("GET", "/v1/capabilities")] * (2 + len(invalid)))

    def test_batch_lookup_requires_order_and_complete_receipts(self):
        body = b'["job","JOB"]'
        first = {"key": "job", "receipt": QUEUED}
        last = {"key": "JOB", "receipt": None}
        self.peer.responses = [(200, {"receipts": [dict(first, extra=TOKEN), last]})]
        self.assertEqual(self.cli("lookup", body=body), {"receipts": [first, last]})
        for rows in ([last, first], [first], [first, first], [first, {"key": "JOB"}],
                     [first, dict(last, receipt=QUEUED)], [first, dict(last, receipt={"state": "pending"})],
                     [dict(first, receipt=dict(QUEUED, request_sha256="wrong")), last]):
            self.peer.responses = [(200, {"receipts": rows})]
            self.assertEqual(self.cli("lookup", body=body, status=3), error("invalid_response", "api"))
        self.peer.responses = [(409, error("outcome_unknown")), None]
        self.assertEqual(self.cli("lookup", body=body, status=4), error("outcome_unknown"))
        self.assertEqual(self.cli("lookup", body=body, status=3), error("unavailable", "api", True))
        self.assertEqual(len(self.peer.requests), 10)
        for method, path, headers, raw in self.peer.requests:
            self.assertEqual((method, path, raw), ("POST", "/v1/receipts/lookup", body))
            self.assertIsNone(headers["Idempotency-Key"])
            self.assertEqual(headers["Authorization"], "Bearer " + TOKEN)

    def test_batch_lookup_local_validation_and_maximum_response(self):
        keys = ["x"*125 + f"{i:03d}" for i in range(128)]
        for invalid in [[], ["a", "a"], ["bad.key"], ["key-" + TOKEN], keys + ["more"], [1], [None], {}]:
            self.assertEqual(self.cli("lookup", body=json.dumps(invalid).encode(), status=2),
                             error("invalid_keys", "request"))
        self.assertEqual(self.cli("lookup", body=b"!", status=2), error("invalid_keys", "request"))
        self.assertEqual(self.cli("lookup", "--key", "a", status=2), error("unexpected_key", "key"))
        self.assertEqual(self.peer.requests, [])
        rows = [{"key": k, "receipt": dict(QUEUED, message_ids=[
            str(2**64 - 1 - 100*i - j) for j in range(100)])} for i, k in enumerate(keys)]
        self.peer.responses = [(200, {"receipts": rows})]
        self.assertEqual(self.cli("lookup", body=json.dumps(keys).encode()), {"receipts": rows})
        self.assertEqual(len(self.peer.requests), 1)

    def test_explicit_submit_replay_status(self):
        self.peer.responses = [(201, QUEUED), (200, QUEUED), (200, QUEUED)]
        for action in ("submit", "submit", "status"):
            self.assertEqual(self.cli(action, "--key", "job-1"), QUEUED)
        self.sent([("POST", "/v1/submissions")] * 2 + [("GET", "/v1/submissions/job-1")])

    def test_queue_is_read_only_scoped_and_filters_extraneous_fields(self):
        queued = {"recipient_index": 0, "message_id": "12", "state": "queued", "attempts": 3, "due_unix": 1800000000}
        absent = {"recipient_index": 1, "message_id": "13", "state": "no_longer_queued_or_unknown",
                  "attempts": None, "due_unix": None}
        result = {"request_sha256": QUEUED["request_sha256"], "lookup_limited": True, "messages": [queued, absent]}
        self.peer.responses = [(200, dict(result, messages=[dict(queued, extra=TOKEN), absent])),
                               (404, error("not_found")), (409, error("queue_state_unknown", "queue")), None]
        self.assertEqual(self.cli("queue", "--key", "job-1"), result)
        self.assertEqual(self.cli("queue", "--key", "job-1", status=1), error("not_found"))
        self.assertEqual(self.cli("queue", "--key", "job-1", status=1), error("queue_state_unknown", "queue"))
        self.assertEqual(self.cli("queue", "--key", "job-1", status=3), error("unavailable", "api", True))
        self.sent([("GET", "/v1/submissions/job-1/queue")] * 4)

    def test_queue_rejects_malformed_or_misleading_states(self):
        queued = {"recipient_index": 0, "message_id": "12", "state": "queued", "attempts": 2, "due_unix": 1800000000}
        cases = [[], [dict(queued, recipient_index=False)], [dict(queued, message_id="0")],
                 [dict(queued, attempts=True)], [dict(queued, due_unix=2**32)], [dict(queued, state="delivered")],
                 [dict(queued, state="no_longer_queued_or_unknown")], [queued, dict(queued, recipient_index=1)]]
        for rows in cases:
            self.peer.responses = [(200, {"request_sha256": QUEUED["request_sha256"], "lookup_limited": False,
                                          "messages": rows})]
            self.assertEqual(self.cli("queue", "--key", "job-1", status=3), error("invalid_response", "api"))
        self.sent([("GET", "/v1/submissions/job-1/queue")] * len(cases))

    def test_lost_reply_looks_up_once(self):
        for lost in (None, (201, b'{"state":"queued"'), (201, {"state": "queued", "message_ids": []})):
            self.peer.requests.clear()
            self.peer.responses = [lost, (200, QUEUED)]
            self.assertEqual(self.cli("submit", "--key", "job-1"), QUEUED)
            self.sent([("POST", "/v1/submissions"), ("GET", "/v1/submissions/job-1")])

    def test_lost_reply_does_not_authorize_another_post(self):
        for lookup in (None, (404, error("not_found")), (409, error("outcome_unknown"))):
            self.peer.requests.clear()
            self.peer.responses = [None, lookup]
            self.assertEqual(self.cli("submit", "--key", "job-1", status=4), error("outcome_unknown"))
            self.sent([("POST", "/v1/submissions"), ("GET", "/v1/submissions/job-1")])

    def test_receipt_must_match_exact_request_bytes(self):
        wrong = {**QUEUED, "request_sha256": hashlib.sha256(BODY.strip()).hexdigest()}
        self.peer.responses = [(200, wrong), None, (200, wrong)]
        for _ in range(2):
            self.assertEqual(self.cli("submit", "--key", "job-1", status=1), error("idempotency_conflict"))
        self.sent([("POST", "/v1/submissions")] * 2 + [("GET", "/v1/submissions/job-1")])

    def test_refused_connection_was_never_submitted(self):
        with socket.socket() as blocked:
            blocked.bind(("127.0.0.1", 0))
            response = self.cli("submit", "--key", "job-1", "--port", str(blocked.getsockname()[1]), status=3)
            self.assertEqual(response, error("unavailable", "api", True))
        self.sent([])

    def test_quota_delay_is_reported_without_resending(self):
        rejected = error("rate_limited", "recipients", True)
        self.peer.responses.append((429, rejected))
        self.assertEqual(self.cli("submit", "--key", "job-1", status=1),
                         dict(rejected, retry_after_seconds=42))
        self.sent([("POST", "/v1/submissions")])

    def test_server_errors_are_not_retried(self):
        for command, http, response, status in (
            ("submit", 409, error("idempotency_conflict"), 1),
            ("submit", 409, error("outcome_unknown"), 4),
            ("submit", 503, error("busy", "request", True), 1),
            ("status", 404, error("not_found"), 1),
            ("validate", 400, error("invalid_schema", "content.text"), 1),
        ):
            self.peer.responses.append((http, {**response, "detail": TOKEN}))
            args = [] if command == "validate" else ["--key", "job-1"]
            self.assertEqual(self.cli(command, *args, status=status), response)
        self.sent([("POST", "/v1/submissions")] * 3 +
                  [("GET", "/v1/submissions/job-1"), ("POST", "/v1/validate")])

    def test_bad_arguments_credentials_and_size_never_connect(self):
        for args in (["submit"], ["status"], ["queue"], ["queue", "--key", "../other"], ["--port", "0"], ["--port", "65536"],
                     ["--token", TOKEN], ["validate", "--key", "job-1"],
                     *(["submit", "--key", k] for k in ("", "a" * 129, "é", "x/y", "x?y", "x\r\ny"))):
            self.assertFalse(self.cli(*args, status=2)["retryable"])
        for token in (None, "", "x\nInject: yes", "bad token", "é", "authorization", "bm1_" + "X" * 64):
            self.assertEqual(self.cli(token=token, status=2), error("invalid_token", "BLOODMTA_TOKEN"))
        self.assertEqual(self.cli(body=b"x" * 1048577, status=2), error("body_too_large", "request"))
        self.sent([])

    def test_reject_redirect_malformed_and_oversize_responses(self):
        for reply in ((307, VALID), (200, QUEUED), (200, b"\xff"), (200, b" " * 65537),
                      (200, b'{"state":"bad","state":"valid","recipient_count":1}'),
                      (200, {"state": "valid", "recipient_count": True}), (401, {"detail": TOKEN})):
            self.peer.responses = [reply]
            self.assertEqual(self.cli(status=3), error("invalid_response", "api"))
        self.peer.responses = [None]
        self.assertEqual(self.cli(status=3), error("unavailable", "api", True))
        self.sent([("POST", "/v1/validate")] * 8)


if __name__ == "__main__":
    unittest.main()
