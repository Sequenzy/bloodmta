#!/usr/bin/env python3
"""Exercise durable HTTP transport, signed MIME and shared admission on loopback."""
import base64
import hmac
import http.server
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import threading
import time
from pathlib import Path

import api
import webhooks
from kumo_native import CONFIG, INJECT, JOB, encode
from queue_admin import eventually


class Forward(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        timestamp = self.headers.get("X-BloodMTA-Timestamp", "")
        expected = "sha256=" + hmac.new(self.server.secret, timestamp.encode() + b"." + raw, "sha256").hexdigest()
        if (not hmac.compare_digest(self.headers.get("Authorization", ""), "Bearer " + self.server.token)
                or not timestamp.isdigit() or abs(int(timestamp) - int(time.time())) > 300
                or not hmac.compare_digest(self.headers.get("X-BloodMTA-Signature", ""), expected)):
            self.server.rejected += 1
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        obj = json.loads(raw)
        assert self.path == "/forward" and self.headers["Idempotency-Key"] == obj["id"]
        assert obj["sender"] == JOB["envelope_sender"]
        assert obj["routing_domain"] == "example.org"
        wire = self.server.large if obj["recipient"] == "signed@example.org" else JOB["content"]
        assert base64.b64decode(obj["mime_base64"], validate=True).endswith(wire.encode())
        self.server.calls.append(obj)
        local = obj["recipient"].split("@")[0]
        if local == "slow":
            self.server.release.wait(5)
        self.send_response(self.server.codes.get(local, 200))
        self.send_header("Content-Length", "0")
        self.end_headers()


def delivery():
    secret = secrets.token_hex(32)
    hook = webhooks.WebhookCollector(secret.encode())
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Forward) as dst, api.Receiver(0) as smtp:
        dst.token = secrets.token_urlsafe(32)
        signing_key = secrets.token_hex(32)
        dst.secret = signing_key.encode()
        dst.rejected = 0
        dst.large = JOB["content"] + ("abcd" * 19 + "\r\n") * 1800
        dst.calls = []
        dst.release = threading.Event()
        dst.codes = {"bad": 400, "retry": 503, "limit": 429}
        threading.Thread(target=dst.serve_forever, daemon=True).start()
        extra, _, verify = api.delivery_policy(CONFIG + "kumo_static = true\nevent_journal_bytes = 67108864\n")
        extra += f'''[[http_delivery]]
domain = "example.org"
url = "http://127.0.0.1:{dst.server_port}/forward"
allow_loopback = true
concurrency = 2
timeout_ms = 3000
bearer_token_env = "TEST_FORWARD_TOKEN"
secret_env = "TEST_FORWARD_SECRET"
[[webhook]]
name = "events"
url = "http://127.0.0.1:{hook.port}/events"
secret_env = "TEST_EVENT_SECRET"
batch_timeout_ms = 50
'''
        try:
            m = api.ApiMta("forward", smtp.server_address[1], relay="[]", extra=extra,
                           env={"TEST_EVENT_SECRET": secret, "TEST_FORWARD_TOKEN": dst.token,
                                "TEST_FORWARD_SECRET": signing_key})
            for name in ("TEST_FORWARD_TOKEN", "TEST_FORWARD_SECRET"):
                for value in (None, "", "bad\r\nInjected: yes"):
                    env = m.env.copy()
                    if value is None:
                        del env[name]
                    else:
                        env[name] = value
                    check = subprocess.run([api.BIN, "check", m.config], env=env, capture_output=True, timeout=5)
                    assert check.returncode != 0 and b"http_delivery." in check.stderr
                    assert dst.token.encode() not in check.stderr and dst.secret not in check.stderr
            names = ["slow", "ok", "bad", "retry", "limit"]
            rows = [{"email": f"{n}@example.org", "metadata": {"n": i, "label": n, "ok": True}}
                    for i, n in enumerate(names)]
            expected = {r["email"]: {"n": str(i), "label": names[i], "ok": "true"}
                        for i, r in enumerate(rows)}
            payload = encode(dict(JOB, recipients=rows))
            assert api.request(INJECT, payload, "group")[0] == 200
            eventually(lambda: len(dst.calls) >= len(names))
            assert api.request("/v1/health")[0] == 200
            dst.release.set()
            eventually(lambda: len(m.events("delivered")) == 2 and m.events("bounced")
                       and len(m.events("deferred")) >= 2)
            m.stop(signal.SIGKILL)
            m.log.close()
            dst.codes.clear()
            m.start()
            assert api.request(INJECT, payload, "group")[0] == 200

            def wait_delivered():
                recipients = set(expected) - {"bad@example.org"}
                rows = hook.wait_events(lambda ev: {r["recipient"] for r in ev if r["type"] == "delivered"} == recipients)
                eventually(lambda: {r["to"] for r in m.events("delivered")} == recipients)
                return rows

            wait_delivered()
            # A lone recipient signs on the HTTP worker after the journal sync.
            expected["signed@example.org"] = {"part": "1"}
            single = encode(dict(JOB, content=dst.large, recipients=[{"email": "signed@example.org", "metadata": {"part": 1}}]))
            assert api.request(INJECT, single, "single")[0] == 200
            events = wait_delivered()
            assert dst.rejected == 0
            dst.secret = secrets.token_bytes(32)
            expected["unauthorized@example.org"] = {}
            refused = encode(dict(JOB, recipients=[{"email": "unauthorized@example.org"}]))
            assert api.request(INJECT, refused, "wrong-secret")[0] == 200
            eventually(lambda: any(r["to"] == "unauthorized@example.org" and "401" in r["why"]
                                   for r in m.events("bounced")))
            assert dst.rejected == 1
            assert signing_key not in m.text() and dst.token not in m.text()
            m.stop()
            m.log.close()
            for kind in ("accepted", "delivered", "bounced", "deferred"):
                assert m.events(kind) and any(e["type"] == kind for e in events)
                for e in m.events(kind):
                    assert e.get("meta", {}) == expected[e["to"]]
            for e in events + dst.calls:
                assert e["meta"] == expected[e["recipient"]]
            assert m.events("bounced")[0]["to"] == "bad@example.org"
            for n in ("limit", "retry"):
                attempts = [r for r in dst.calls if r["recipient"] == f"{n}@example.org"]
                assert len(attempts) >= 2 and all(r == attempts[0] for r in attempts)
            signed, = [r for r in dst.calls if r["recipient"] == "signed@example.org"]
            verify(base64.b64decode(signed["mime_base64"]))
            assert not smtp.mail
        finally:
            dst.release.set()
            dst.shutdown()
            hook.close()
    print("ok   authenticated HTTP queue, restart, retries, permanent failures, retained webhook and metadata")


def admission(size):
    def head(n):
        return (f"POST {INJECT} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {api.TOKEN}\r\n"
                f"Content-Type: application/json\r\nContent-Length: {n}\r\nIdempotency-Key: slow\r\n\r\n").encode()

    def used():
        return webhooks.parse_metric(api.request("/v1/metrics")[1].decode(), "blodmta_smtp_buffer_bytes")

    assert api.raw(head(40 * 1024**2 + 1))[0] == 413
    with socket.create_connection(("127.0.0.1", api.PORT), 5) as first:
        first.sendall(head(size))
        eventually(lambda: used() == size * 6)
        assert api.raw(head(size)) == (503, {"code": "inbound_busy", "field": "request", "retryable": True})
        assert api.request("/v1/validate", api.BODY)[0] == 200
    eventually(lambda: used() == 0)


def suppress_dsn():
    secret = secrets.token_hex(32)
    hook = webhooks.WebhookCollector(secret.encode())
    extra = ("give_up_seconds = 2\n" + CONFIG + "kumo_static = true\njournal_receipts = true\n"
             "suppress_dsn = true\n[[webhook]]\nname = \"events\"\n"
             f'url = "http://127.0.0.1:{hook.port}/events"\nsecret_env = "TEST_EVENT_SECRET"\n'
             "batch_timeout_ms = 50\n")
    try:
        with api.Receiver(0) as sink:
            sink.rules = {f"{name}@example.org": ["550 5.1.1 rejected"] for name in ("api", "static", "smtp")}
            sink.rules["expire@example.org"] = ["451 4.2.0 retry"] * 10
            m = api.ApiMta("suppress", sink.server_address[1], extra=extra, env={"TEST_EVENT_SECRET": secret})
            assert api.request(INJECT, encode(dict(JOB, recipients=[{"email": "static@example.org"}])), "static")[0] == 200
            dests = [{"email": "api@example.org"}, {"email": "expire@example.org"}]
            assert api.request(api.POST, encode(dict(api.BASE, recipients=dests)), "api")[0] == 201
            assert m.send("sender@example.org", ["smtp@example.org"], api.message("SMTP")) == {}
            events = hook.wait_events(lambda ev: len([r for r in ev if r["type"] in ("expired", "bounced")]) >= 4)
            assert {r["recipient"] for r in events if r["type"] == "bounced"} == set(sink.rules) - {"expire@example.org"}
            assert [r["recipient"] for r in events if r["type"] == "expired"] == ["expire@example.org"]
            sink.wait_for(1)
            eventually(lambda: b"blodmta_queued_messages 0\n" in api.request("/v1/metrics")[1])
            m.stop()
            m.log.close()
            assert len(m.events("bounced")) == 3 and len(m.events("expired")) == 1
            (sender, to, body), = sink.mail
            assert sender == "" and to == ["sender@example.org"] and b"Final-Recipient: rfc822; smtp@example.org" in body
    finally:
        hook.close()
    print("ok   HTTP bounce and expiry keep WAL webhooks and JSONL while only SMTP mails a DSN")


def transport_expiry():
    # A peer that accepts TCP and never answers must release the scheduler slot.
    with socket.create_server(("127.0.0.1", 0)) as blocked:
        extra = ('give_up_seconds = 2\n' + CONFIG + 'kumo_static = true\njournal_receipts = true\n'
                 '[[http_delivery]]\ndomain = "example.org"\nallow_loopback = true\ntimeout_ms = 200\n'
                 f'url = "http://127.0.0.1:{blocked.getsockname()[1]}/mail"\n')
        m = api.ApiMta("timeout", api.free_port(), relay="[]", extra=extra)
        payload = encode(dict(JOB, recipients=[{"email": "timeout@example.org"}]))
        assert api.request(INJECT, payload, "timeout")[0] == 200
        eventually(lambda: m.events("expired"))
        assert not m.events("delivered")
        assert api.request("/v1/health")[0] == 200
        m.stop()
        m.log.close()
    print("ok   unresponsive HTTP receiver times out and expires")


def attachment(mib, version):
    parallel = version != 12
    settings = CONFIG + "kumo_static = true\nmax_request_bytes = 41943040\n"
    if parallel:
        settings += "parallel_dkim = true\n"
    if version in (10, 11, 15, 16):
        settings += "event_journal_bytes = 134217728\n"
    extra, _, verify = api.delivery_policy(settings, reserved=version in (11, 14, 16))
    if not parallel:
        extra = extra.replace("sign_on_delivery = true", "sign_on_delivery = false")
    wire = ("From: ann@example.org\r\nSubject: File\r\nMIME-Version: 1.0\r\n"
            'Content-Type: multipart/mixed; boundary="file"\r\n\r\n--file\r\n'
            "Content-Type: application/octet-stream\r\nContent-Disposition: attachment\r\n"
            "Content-Transfer-Encoding: base64\r\n\r\n"
            + ("QUJD" * 19 + "\r\n") * (mib * 1024**2 // 57) + "--file--\r\n")
    body = encode(dict(JOB, content=wire, recipients=[{"email": "file@example.org", "metadata": {"part": mib}}]))
    name = f"file-v{version}"
    marker = Path(api.WORK, name, "spool", "LOCK", f"v{version}")
    if version in (10, 11):
        marker.parent.mkdir(parents=True)
        marker.touch()
    with api.Receiver(0) as sink:
        sink.rules["file@example.org"] = ["451 try later"] * 100
        m = api.ApiMta(name, sink.server_address[1], relay="[]", extra=extra,
                       top=f"max_message_size = 36700160\nmax_inbound_bytes = {7 * len(body)}\n",
                       env={"BLOOD_THREADS": "3"})
        assert api.request("/v1/capabilities")[1]["max_request_bytes"] == 41943040
        assert marker.is_file()
        admission(len(body))
        response = api.request(INJECT, body, "file")
        assert response[0] == 200, response
        eventually(lambda: m.events("deferred"))
        m.stop(signal.SIGKILL)
        m.log.close()
        with sink.lock:
            sink.rules.clear()
        m.start()
        (_, _, raw), = sink.wait_for(1, seconds=30)
        eventually(lambda: m.events("delivered"))
        assert m.events("delivered")[0]["meta"] == {"part": str(mib)}
        pairs = 0
        if parallel:
            metrics = api.request("/v1/metrics")[1].decode()
            pairs = webhooks.parse_metric(metrics, "blodmta_parallel_dkim_pairs")
        m.stop()
        m.log.close()
        assert raw.endswith(wire.encode())
        verify(raw)
    print(f"ok   v{version} {mib} MiB attachment, backpressure, retry, restart and two DKIM signatures")
    return pairs


if __name__ == "__main__":
    try:
        os.umask(0o077)
        delivery()
        transport_expiry()
        suppress_dsn()
        pairs = sum(attachment(25 if version == 12 else 10, version) for version in range(10, 17))
        assert pairs > 0, "no parallel signing observed for attachments"
    finally:
        api.cleanup_servers()
        shutil.rmtree(api.WORK)
        shutil.rmtree(webhooks.WORK)
