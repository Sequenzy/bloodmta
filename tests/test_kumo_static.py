"""Loopback HTTP contract using a deterministic native peer, no external dependencies."""
from contextlib import closing, contextmanager
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import socket
import subprocess
import sys
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import kumo_static as adapter


CLIENT = "bm1_" + "a"*64
NATIVE = "bm1_" + "b"*64
JOB = dict(envelope_sender="sender@example.org", template_dialect="Static",
           recipients=[dict(email="a@example.test"), dict(email="b@example.test")],
           content="From: Sender <sender@example.org>\r\nSubject: Notice\r\n\r\nHéllo {{ literal }}\r\n")
BODY = adapter.encode(JOB)
WIRE = adapter.encode({k: v for k, v in JOB.items() if k != "template_dialect"})
DIGEST = hashlib.sha256(WIRE).hexdigest()
RECEIPT = dict(state="queued", request_sha256=DIGEST, message_ids=["7", "8"])
AUTH = {"Authorization": "Bearer " + CLIENT, "Content-Type": "application/json", "Idempotency-Key": "job_1"}
TEMPLATE = dict(template_dialect="Jinja", envelope_sender=JOB["envelope_sender"],
                recipients=[dict(email="a@example.test", name="Alex", substitutions={"city": "R&D"})],
                content={"from": {"email": JOB["envelope_sender"]}, "subject": "Hello {{ name }}",
                         "text_body": "{{ city }}", "html_body": "<p>{{ city }}</p>"})


class Native(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.calls.append((self.path, self.headers, raw))
        code, reply, extra = self.server.answer
        if code is None:
            return  # The request arrived, the response did not.
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        for k, v in extra.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(reply)


@contextmanager
def serve(server):
    with server:
        worker = threading.Thread(target=server.serve_forever, args=(.01,))
        worker.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            worker.join()


class TestStatic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Some interpreters print a host diagnostic even for an empty
        # program. Still require an exact match for all adapter output.
        cls.startup = subprocess.run([sys.executable, "-B", "-c", "pass"], env={},
                                     capture_output=True, timeout=5, check=True).stderr

    def setUp(self):
        self.peer = HTTPServer((adapter.HOST, 0), Native)
        self.peer.calls = []
        self.peer.answer = (201, adapter.encode(RECEIPT), {})
        upstream = self.enterContext(serve(self.peer))
        self.port = self.enterContext(serve(adapter.Server(0, upstream, CLIENT, NATIVE)))

    def send(self, raw=BODY, headers=AUTH):
        with closing(http.client.HTTPConnection(adapter.HOST, self.port, timeout=3)) as client:
            client.request("POST", adapter.INJECT, raw, headers)
            with client.getresponse() as response:
                self.assertEqual(response.getheader("Connection"), "close")
                body = response.read()
                for item in (CLIENT, NATIVE, JOB["envelope_sender"]):
                    self.assertNotIn(item.encode(), body)
                return response.status, adapter.decode(body)

    def test_static_and_deferred_counters_after_confirmation(self):
        for status, mode, count in ((201, False, 2), (200, False, 2), (201, True, 0), (200, True, 0)):
            self.peer.answer = status, adapter.encode(RECEIPT), {}
            data = adapter.encode(dict(JOB, deferred_generation=mode, deferred_spool=False))
            self.assertEqual(self.send(data), (200, dict(success_count=count, fail_count=0,
                                                         failed_recipients=[], errors=[])))
            path, headers, raw = self.peer.calls[-1]
            self.assertEqual((path, raw), ("/v1/submissions", WIRE))
            self.assertEqual(headers["Authorization"], "Bearer " + NATIVE)
            self.assertEqual(headers["Idempotency-Key"], "job_1")
            self.assertNotIn("Prefer", headers)
            self.assertNotIn(CLIENT, str(headers))
        self.assertEqual(len(self.peer.calls), 4)

    def test_digest_command_does_not_inject(self):
        result = subprocess.run([sys.executable, "-B", adapter.__file__, "--digest"], env={}, input=BODY,
                                capture_output=True, timeout=5, check=True)
        self.assertEqual(result.stdout, DIGEST.encode()+b"\n")
        self.assertEqual(result.stderr, self.startup)
        self.assertFalse(self.peer.calls)

    def test_invalid_cli_options_never_echo_values(self):
        for args in (["--token", NATIVE], ["--upstream", CLIENT]):
            result = subprocess.run([sys.executable, "-B", adapter.__file__, *args], env={}, capture_output=True,
                                    timeout=5)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stderr, self.startup + b"invalid options, see --help\n")
            self.assertEqual(result.stdout, b"")

    def test_substitutions_are_opt_in_and_use_the_same_digest_offline(self):
        body = adapter.encode(TEMPLATE)
        self.assertEqual(self.send(body), (422, {"error": "unsupported_request"}))
        static = dict(TEMPLATE, template_dialect="Static", recipients=[dict(email="a@example.test", name="Alex")],
                      content=TEMPLATE["content"] | {"subject": "Hello Alex", "text_body": "R&D",
                                                     "html_body": "<p>R&amp;D</p>"})
        expected, count, deferred = adapter.translate(adapter.encode(static))
        self.assertEqual((count, deferred), (1, False))
        digest = hashlib.sha256(expected).hexdigest()
        for flags in ([], ["--simple-substitutions"]):
            result = subprocess.run([sys.executable, "-B", adapter.__file__, "--digest", *flags],
                                    input=body, env={}, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0 if flags else 1)
            self.assertEqual(result.stdout, digest.encode()+b"\n" if flags else b"")
        self.port = self.enterContext(serve(adapter.Server(0, self.peer.server_port, CLIENT, NATIVE,
                                                          simple_substitutions=True)))
        for job in (dict(TEMPLATE, recipients=TEMPLATE["recipients"]*2),
                    dict(TEMPLATE, content=JOB["content"]), dict(TEMPLATE, deferred_spool=True),
                    *(dict(TEMPLATE, content=TEMPLATE["content"] | {"subject": expr}) for expr in
                      ("{{ missing }}", "{{ name|upper }}", "{{ name }}\r\nBcc: other@example.test"))):
            self.assertEqual(self.send(adapter.encode(job)), (422, {"error": "unsupported_request"}))
        self.assertFalse(self.peer.calls)
        self.peer.answer = (201, adapter.encode(dict(RECEIPT, request_sha256=digest, message_ids=["7"])), {})
        self.assertEqual(self.send(body), (200, dict(success_count=1, fail_count=0, failed_recipients=[], errors=[])))
        self.assertEqual([raw for _, _, raw in self.peer.calls], [expected])

    def test_deny_unsupported_fields_and_body_forms_without_post(self):
        no_dialect = JOB.copy()
        del no_dialect["template_dialect"]
        for change in (dict(deferred_spool=True), dict(deferred_generation=1), dict(deferred_spool=0),
                       dict(template_dialect="Jinja"), dict(substitutions={}), dict(trace_headers={}),
                       dict(queue_tenant="other"), dict(content={"html_body": "hello"}), dict(recipients=[]),
                       dict(recipients=JOB["recipients"]*51), dict(recipients=[{"email": "a@a.test", "metadata": {}}]),
                       dict(recipients=[{"email": "a@a.test", "name": "A"}]),
                       dict(recipients=[dict(email="a@A.test"), dict(email="a@a.test")]),
                       dict(envelope_sender="not a sender"), dict(content="From:\n\nEmpty"),
                       dict(content="From: a@a.test\nFrom: b@b.test\n\nTwo"),
                       dict(content="From: a@a.test\nSubject: Hello\n Bcc: b@a.test\n\nFolded"),
                       dict(content="From: a@a.test\nSubject: Hello\n\tFrom: b@a.test\n\nFolded"),
                       dict(content="From: a@a.test\nReSent-Bcc: b@a.test\n\nHidden"),
                       dict(content="From: a@a.test\n\nnull\x00"), dict(content="From: a@a.test\n\n"+"é"*500)):
            with self.subTest(change=change):
                self.assertEqual(self.send(adapter.encode(JOB | change))[0], 422)
        for raw in (adapter.encode(no_dialect), b'{"content":"x",'+BODY[1:], b'[]', b'NaN', b'\xff',
                    BODY.replace(b"Notice", b"\\ud800"), b"["*5000, b""):
            self.assertIn(self.send(raw)[0], (400, 413, 422))
        self.assertFalse(self.peer.calls)

    def test_mime_and_translated_json_overflow_are_both_413_without_a_post(self):
        # The first MIME fits on its own but JSON escaping pushes it over.
        for size in (750_000, 768_000, 800_000):
            content = {"from": {"email": JOB["envelope_sender"]}, "text_body": "x"*size}
            body = adapter.encode(dict(JOB, recipients=JOB["recipients"][:1], content=content))
            self.assertLess(len(body), adapter.LIMIT)
            self.assertEqual(self.send(body), (413, {"error": "body_size"}))
        self.assertFalse(self.peer.calls)

    def test_only_exact_path_and_unambiguous_framing(self):
        host = f"127.0.0.1:{self.port}"
        base = f"POST /api/inject/v1 HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(BODY)}\r\n"
        base += "".join(f"{key}: {value}\r\n" for key, value in AUTH.items())
        for bad in (base.replace("/v1 ", "/v1?x "), base.replace(host, "localhost"),
                    base.replace("POST ", "GET "), base.replace(str(len(BODY)), "1048577", 1),
                    *(base + h + "\r\n" for h in ("Host: "+host, "content-length: 1", "Transfer-Encoding: chunked",
                                                "Prefer: respond-async", "Content-Encoding: gzip", "Origin: null",
                                                "Idempotency-Key: job_1", "Authorization: Bearer "+CLIENT, " Bad: x",
                                                "Expect: 100-continue", "User-Agent: " + "x"*8192))):
            with socket.create_connection((adapter.HOST, self.port), timeout=3) as sock:
                sock.sendall((bad + "\r\n").encode() + BODY)
                with http.client.HTTPResponse(sock) as response:
                    response.begin()
                    self.assertIn(response.status, (400, 413))
        self.assertFalse(self.peer.calls)

    def test_require_auth_and_stable_key(self):
        for key in ("", "a/", "a"*129, None):
            headers = dict(AUTH)
            if key is None:
                del headers["Idempotency-Key"]
            else:
                headers["Idempotency-Key"] = key
            self.assertEqual(self.send(headers=headers)[0], 400)
        for token in ("", "Bearer "+NATIVE, "Bearer bad"):
            self.assertEqual(self.send(headers=AUTH | {"Authorization": token})[0], 401)
        self.assertFalse(self.peer.calls)

    def test_lost_malformed_or_provisional_reply_is_never_success_or_reposted(self):
        good = adapter.encode(RECEIPT)
        replies = [(None, b"", {}), (202, good, {}), (307, good, {"Location": "/other"}),
                   (201, good, {"Content-Length": str(len(good))}), (201, good, {"Preference-Applied": "respond-async"}),
                   (201, good, {"Content-Encoding": "gzip"}), (201, b"x"*9000, {}),
                   (201, b'{"state":"queued",'+good[1:], {}), (201, b"not-json", {}),
                   (409, adapter.encode({"code": "outcome_unknown", "field": "idempotency_key", "retryable": False}), {})]
        for patch in (dict(request_sha256="0"*64), dict(message_ids=["2", "2"]), dict(message_ids=["1"]),
                      dict(message_ids=["0", "1"]), dict(message_ids=["1", str(2**64)]), dict(message_ids=[True, "1"]),
                      dict(state="pending"), dict(extra=NATIVE)):
            replies.append((201, adapter.encode(RECEIPT | patch), {}))
        for i, reply in enumerate(replies, 1):
            self.peer.answer = reply
            self.assertEqual(self.send(), (503, {"error": "outcome_unknown"}))
            self.assertEqual(len(self.peer.calls), i)

    def test_only_exact_policy_refusals_are_definitive(self):
        data = dict(code="recipient_suppressed", field="recipients", retryable=False)
        self.peer.answer = 403, adapter.encode(data), {}
        self.assertEqual(self.send(), (403, {"error": "recipient_suppressed"}))
        for status, patch in [(503, {}), (403, {"code": "sender_not_permitted"}), (403, {"retryable": 0}),
                              (403, {"retryable": True}), (403, {"field": "request"}), (403, {"extra": CLIENT})]:
            self.peer.answer = status, adapter.encode(data | patch), {}
            self.assertEqual(self.send(), (503, {"error": "outcome_unknown"}))
        self.assertEqual(len(self.peer.calls), 7)

    def test_known_key_conflict(self):
        data = dict(code="idempotency_conflict", field="idempotency_key", retryable=False)
        self.peer.answer = 409, adapter.encode(data), {}
        self.assertEqual(self.send(), (409, {"error": "idempotency_conflict"}))
        self.assertEqual(len(self.peer.calls), 1)

    def test_distinct_tokens_and_ports(self):
        for options in ((1, 1, CLIENT, NATIVE), (0, 1, CLIENT, CLIENT), (0, 1, None, NATIVE),
                        (0, 1, CLIENT, "weak"), (1, 0, CLIENT, NATIVE)):
            with self.assertRaises(adapter.Rejected):
                adapter.Server(*options)


if __name__ == "__main__":
    unittest.main()
