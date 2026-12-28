#!/usr/bin/env python3
"""End-to-end tests for native BloodMTA remote webhook delivery."""
from contextlib import contextmanager
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import smtplib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

from e2e import BIN, FakeDns, Receiver, free_port
from api import BASE, DIGEST, TOKEN, delivery_policy, request as api_request
from queue_admin import ADMIN, ADMIN_HASH, admin

WORK = tempfile.mkdtemp(prefix="bloodmta-webhooks-")


def make_cert(name, san):
    key = Path(WORK, f"{name}.key")
    cert = Path(WORK, f"{name}.cert")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-keyout", key, "-out", cert, "-days", "1", "-nodes",
            "-subj", f"/CN={name}", "-addext", f"subjectAltName={san}",
        ],
        check=True, capture_output=True,
    )
    return key, cert


def verify_webhook_sig(headers, raw, secret_bytes):
    ts = headers.get("X-BloodMTA-Timestamp", "")
    sig = headers.get("X-BloodMTA-Signature", "")
    idem = headers.get("Idempotency-Key", "")
    assert ts.isdigit(), f"bad timestamp: {ts!r}"
    assert abs(int(time.time()) - int(ts)) <= 300, f"timestamp skew: {ts}"
    expected_idem = hashlib.sha256(raw).hexdigest()
    assert hmac.compare_digest(idem, expected_idem), (idem, expected_idem)
    expected_sig = "sha256=" + hmac.new(secret_bytes, ts.encode() + b"." + raw, "sha256").hexdigest()
    assert hmac.compare_digest(sig, expected_sig), (sig, expected_sig)


class WebhookCollector:
    """Thread-safe local HTTP/HTTPS webhook receiver with programmable faults."""

    def __init__(self, secret_bytes, tls_context=None):
        self.secret = secret_bytes
        self.lock = threading.Lock()
        self.requests = []
        self.events_by_id = {}
        self.ordered_events = []
        self.responses = []  # optional queue of (status, extra_headers, delay_s)
        self.default_status = 200
        self.default_delay = 0.0
        self.sig_errors = []
        self.on_request = None
        collector = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                received_at = time.monotonic()
                try:
                    verify_webhook_sig(self.headers, raw, collector.secret)
                    body = json.loads(raw.decode("utf-8"))
                except Exception as exc:
                    with collector.lock:
                        collector.sig_errors.append(str(exc))
                    self.send_response(400)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                with collector.lock:
                    if collector.responses:
                        status, extra_hdrs, delay = collector.responses.pop(0)
                    else:
                        status, extra_hdrs, delay = collector.default_status, {}, collector.default_delay
                    rec = {
                        "path": self.path,
                        "headers": dict(self.headers),
                        "raw": raw,
                        "body": body,
                        "status": status,
                        "time": received_at,
                    }
                    collector.requests.append(rec)
                    if 200 <= status <= 299:
                        for ev in body["events"]:
                            eid = ev["event_id"]
                            if eid not in collector.events_by_id:
                                collector.events_by_id[eid] = ev
                                collector.ordered_events.append(ev)
                    cb = collector.on_request

                if cb:
                    cb(rec)
                if delay > 0:
                    time.sleep(delay)
                reply = b'{"ok":true}'
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(reply)))
                for k, v in extra_hdrs.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(reply)

        class QuietServer(ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                pass

        self.server = QuietServer(("127.0.0.1", 0), Handler)
        if tls_context is not None:
            self.server.socket = tls_context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def wait_events(self, predicate, timeout=15.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.lock:
                assert not self.sig_errors, self.sig_errors
                if predicate(list(self.ordered_events)):
                    return list(self.ordered_events)
            time.sleep(0.03)
        with self.lock:
            raise AssertionError(f"timed out waiting for webhook events; got {len(self.ordered_events)}: {self.ordered_events[:5]}")

    def wait_requests(self, count, timeout=15.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.lock:
                if len(self.requests) >= count:
                    return list(self.requests)
            time.sleep(0.03)
        with self.lock:
            raise AssertionError(f"timed out waiting for {count} requests; got {len(self.requests)}")


@contextmanager
def run_mta(config_path, env=None):
    merged = os.environ.copy()
    if env:
        merged.update(env)
    proc = subprocess.Popen(
        [BIN, "serve", str(config_path)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        env=merged,
    )
    try:
        # Wait until stderr prints listening line.
        deadline = time.monotonic() + 10.0
        lines = []
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                rest = proc.stderr.read().decode("utf-8", "replace")
                raise RuntimeError(f"bloodmta exited early ({proc.returncode}): {''.join(lines)}{rest}")
            line = proc.stderr.readline().decode("utf-8", "replace")
            if line:
                lines.append(line)
                if "listening on" in line:
                    break
        else:
            raise RuntimeError(f"bloodmta did not start listening: {''.join(lines)}")
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        proc.stderr.close()


def send_smtp(port, sender, recipients, subject="test"):
    with smtplib.SMTP("127.0.0.1", port, timeout=10) as client:
        msg = f"From: {sender}\r\nTo: {', '.join(recipients)}\r\nSubject: {subject}\r\n\r\nHello webhook test.\r\n"
        client.sendmail(sender, recipients, msg)


def fetch_metrics(api_port, token=TOKEN, path="/v1/metrics"):
    req = urllib.request.Request(
        f"http://127.0.0.1:{api_port}{path}",
        headers={"Authorization": f"Bearer {token}"},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.read().decode("utf-8")


def parse_metric(text, name, **labels):
    for line in text.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        if not line.startswith(name):
            continue
        rest = line[len(name):]
        if labels:
            if not rest.startswith("{"):
                continue
            ok = all(f'{k}="{v}"' in rest for k, v in labels.items())
            if not ok:
                continue
        val = line.rsplit(" ", 1)[-1]
        return int(val)
    return None


def test_https_verification_and_loopback_rule():
    root = Path(WORK, "https-verify")
    root.mkdir()
    secret = secrets.token_hex(32)
    secret_file = root / "secret.key"
    secret_file.write_text(secret + "\n")

    # 1. Non-loopback plain HTTP must be rejected by check.
    bad_cfg = root / "bad.toml"
    bad_cfg.write_text(
        f'hostname = "mx.example.org"\nlisten = ["127.0.0.1:{free_port()}"]\n'
        f'relay_from = ["127.0.0.1"]\nspool = "{root / "s0"}"\n'
        f'[[webhook]]\nname = "bad"\nurl = "http://hooks.example.org/events"\nsecret_file = "{secret_file}"\n'
    )
    res = subprocess.run([BIN, "check", str(bad_cfg)], capture_output=True, text=True)
    assert res.returncode == 1 and "loopback" in res.stderr, res.stderr

    # 2. HTTPS with valid cert + DNS hostname + custom ca_file, AND HTTPS with IP SAN.
    good_key, good_cert = make_cert("hooks.example.test", "DNS:hooks.example.test")
    wrong_key, wrong_cert = make_cert("wrong.example.test", "DNS:wrong.example.test")
    ip_key, ip_cert = make_cert("loopback-ip", "IP:127.0.0.1")

    good_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    good_ctx.load_cert_chain(str(good_cert), str(good_key))
    wrong_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    wrong_ctx.load_cert_chain(str(wrong_cert), str(wrong_key))
    ip_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ip_ctx.load_cert_chain(str(ip_cert), str(ip_key))

    dns_srv = FakeDns({("hooks.example.test", "A"): ["127.0.0.1"]})
    good_rx = WebhookCollector(secret.encode(), good_ctx)
    wrong_rx = WebhookCollector(secret.encode(), wrong_ctx)
    ip_rx = WebhookCollector(secret.encode(), ip_ctx)
    smtp_sink = Receiver(free_port())
    try:
        smtp_port = free_port()
        api_port = free_port()
        cfg = root / "https.toml"
        cfg.write_text(
            f'hostname = "mx.example.org"\nlisten = ["127.0.0.1:{smtp_port}"]\n'
            f'relay_from = ["127.0.0.1"]\nspool = "{root / "spool"}"\n'
            f'smart_host = "127.0.0.1"\nremote_port = {smtp_sink.server_address[1]}\n'
            f'[dns]\nservers = ["127.0.0.1:{dns_srv.port}"]\n'
            f'[api]\nport = {api_port}\nusername = "demo"\ntoken_sha256 = "{DIGEST}"\n'
            f'sender_domains = ["example.org"]\n'
            f'[[webhook]]\nname = "good_dns"\nurl = "https://hooks.example.test:{good_rx.port}/v1/events"\n'
            f'secret_file = "{secret_file}"\nca_file = "{good_cert}"\nbatch_timeout_ms = 50\n'
            f'[[webhook]]\nname = "good_ip"\nurl = "https://127.0.0.1:{ip_rx.port}/events"\n'
            f'secret_file = "{secret_file}"\nca_file = "{ip_cert}"\nbatch_timeout_ms = 50\n'
            f'[[webhook]]\nname = "wrong_host"\nurl = "https://hooks.example.test:{wrong_rx.port}/v1/events"\n'
            f'secret_file = "{secret_file}"\nca_file = "{wrong_cert}"\nbatch_timeout_ms = 50\nretry_first_ms = 200\n'
        )
        with run_mta(cfg):
            send_smtp(smtp_port, "alice@example.org", ["bob@recipient.example"])
            smtp_sink.wait_for(1)

            evs_dns = good_rx.wait_events(lambda e: len(e) >= 2)
            assert [e["type"] for e in evs_dns] == ["accepted", "delivered"]
            evs_ip = ip_rx.wait_events(lambda e: len(e) >= 2)
            assert [e["type"] for e in evs_ip] == ["accepted", "delivered"]

            # Wrong hostname cert MUST fail verification and deliver zero events!
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                m = fetch_metrics(api_port)
                fails = parse_metric(m, "blodmta_webhook_deliveries_total", endpoint="wrong_host", outcome="temporary_failure")
                if fails and fails >= 1:
                    break
                time.sleep(0.05)
            assert fails and fails >= 1, m
            assert len(wrong_rx.ordered_events) == 0
    finally:
        good_rx.close()
        wrong_rx.close()
        ip_rx.close()
        smtp_sink.shutdown()
        dns_srv.close()
    print("ok   HTTPS certificate + DNS/IP verification, wrong-host rejection, loopback HTTP check")


def test_all_event_types_fields_filtering_and_metrics():
    root = Path(WORK, "all-events")
    root.mkdir()
    secret = secrets.token_hex(32)
    rx_all = WebhookCollector(secret.encode())
    rx_filtered = WebhookCollector(secret.encode())
    smtp_sink = Receiver(free_port())
    try:
        smtp_port = free_port()
        api_port = free_port()
        cfg = root / "config.toml"
        cfg.write_text(
            f'hostname = "mx.example.org"\nlisten = ["127.0.0.1:{smtp_port}"]\n'
            f'relay_from = ["127.0.0.1"]\nspool = "{root / "spool"}"\n'
            f'smart_host = "127.0.0.1"\nremote_port = {smtp_sink.server_address[1]}\n'
            f'[retry]\nfirst_seconds = 1\nlongest_seconds = 2\ngive_up_seconds = 3600\n'
            f'[[source]]\nname = "pool-a"\nipv4 = "127.0.0.1"\nehlo = "a.mx.example.org"\n'
            f'[[pool]]\nsources = {{ pool-a = 1 }}\n'
            f'[api]\nport = {api_port}\nusername = "demo"\ntoken_sha256 = "{DIGEST}"\n'
            f'admin_token_sha256 = "{ADMIN_HASH}"\nexpire_campaign = "expire-now"\nqueue_labels = true\n'
            f'sender_domains = ["example.org"]\n'
            f'[[webhook]]\nname = "all"\nurl = "http://127.0.0.1:{rx_all.port}/all"\n'
            f'secret_env = "WH_SECRET"\nbatch_size = 5\nbatch_timeout_ms = 80\n'
            f'[[webhook]]\nname = "outcomes"\nurl = "http://127.0.0.1:{rx_filtered.port}/out"\n'
            f'secret_env = "WH_SECRET"\nevents = ["delivered", "bounced", "expired", "admin_bounce", "admin_rebind"]\n'
            f'batch_size = 5\nbatch_timeout_ms = 80\n'
        )
        # Program SMTP replies: defer once then deliver for defer@; permanent 550 for bounce@.
        smtp_sink.rules = {
            "defer@recipient.example": ["451 4.7.1 Try again later"],
            "bounce@recipient.example": ["550 5.1.1 No such user"],
        }

        def http_call(method, path, payload, token=TOKEN, key=None):
            hdrs = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            if key:
                hdrs["Idempotency-Key"] = key
            data = json.dumps(payload).encode() if payload is not None else None
            req = urllib.request.Request(f"http://127.0.0.1:{api_port}{path}", data=data, headers=hdrs, method=method)
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode())

        with run_mta(cfg, env={"WH_SECRET": secret}):
            # 1. Normal delivery via HTTP with tenant & campaign labels.
            http_call("POST", "/v1/submissions", {
                "envelope_sender": "sender@example.org",
                "recipients": [{"email": "ok@recipient.example"}],
                "queue_tenant": "acme",
                "queue_campaign": "welcome",
                "content": {"subject": "hello", "text": "body"},
            }, key="k-ok")

            # 2. Temporary deferral followed by successful retry delivery.
            http_call("POST", "/v1/submissions", {
                "envelope_sender": "sender@example.org",
                "recipients": [{"email": "defer@recipient.example"}],
                "content": {"subject": "defer", "text": "body"},
            }, key="k-defer")

            # 3. Permanent 550 bounce.
            http_call("POST", "/v1/submissions", {
                "envelope_sender": "sender@example.org",
                "recipients": [{"email": "bounce@recipient.example"}],
                "content": {"subject": "bounce", "text": "body"},
            }, key="k-bounce")

            # 4. Suspend hold.example so we can test admin_rebind, admin_bounce, and expired!
            http_call("POST", "/api/admin/suspend/v1", {
                "domain": "hold.example",
                "reason": "pause for admin test",
                "duration": "60s",
            }, token=ADMIN)
            http_call("POST", "/v1/submissions", {
                "envelope_sender": "sender@example.org",
                "recipients": [{"email": "rebind@hold.example"}],
                "queue_tenant": "acme",
                "queue_campaign": "camp1",
                "content": {"subject": "rebind", "text": "body"},
            }, key="k-rebind")
            http_call("POST", "/v1/submissions", {
                "envelope_sender": "sender@example.org",
                "recipients": [{"email": "exp@hold.example"}],
                "queue_tenant": "acme",
                "queue_campaign": "camp2",
                "content": {"subject": "expire", "text": "body"},
            }, key="k-exp")

            # Wait for the 3 active messages to finish delivering before admin queue ops on hold.example.
            smtp_sink.wait_for(2, 10.0)
            time.sleep(0.1)

            # Admin rebind camp1 -> camp1b
            def admin_post(path, payload):
                for _ in range(20):
                    try:
                        return http_call("POST", path, payload, token=ADMIN)
                    except urllib.error.HTTPError as exc:
                        if exc.code == 503:
                            time.sleep(0.05)
                            continue
                        raise
                raise AssertionError(f"{path} stayed 503")

            admin_post("/api/admin/rebind/v1", {
                "campaign": "camp1", "tenant": "acme", "domain": "hold.example",
                "data": {"campaign": "camp1b"},
                "reason": "re-label test",
            })
            # Admin bounce camp1b
            admin_post("/api/admin/bounce/v1", {
                "campaign": "camp1b", "tenant": "acme", "domain": "hold.example",
                "reason": "admin cancelled",
                "duration": "30s",
            })
            # Admin expire camp2 via expire_campaign
            admin_post("/api/admin/rebind/v1", {
                "campaign": "camp2", "tenant": "acme", "domain": "hold.example",
                "data": {"campaign": "expire-now"},
                "reason": "campaign expired",
            })

            want_types = {"accepted", "delivered", "deferred", "bounced", "admin_rebind", "admin_bounce", "expired"}
            evs = rx_all.wait_events(lambda e: want_types <= {x["type"] for x in e}, timeout=15.0)

            # Verify rich fields on the delivered event for ok@recipient.example.
            deliv = next(x for x in evs if x["type"] == "delivered" and x["recipient"] == "ok@recipient.example")
            assert deliv["sender"] == "sender@example.org", deliv
            assert deliv["queue"] == {
                "name": "welcome:acme@recipient.example",
                "tenant": "acme",
                "campaign": "welcome",
                "domain": "recipient.example",
            }, deliv
            assert deliv["source"] == {"name": "pool-a", "address": "127.0.0.1"}, deliv
            assert deliv["destination"]["site"] == "smart-host", deliv
            assert deliv["destination"]["server"] == "smart-host", deliv
            assert deliv["destination"]["address"] == f"127.0.0.1:{smtp_sink.server_address[1]}", deliv
            assert deliv["response"]["code"] == 250 and deliv["response"]["text"], deliv
            assert deliv["attempt"] == 1 and deliv["created_ms"] > 0 and deliv["timestamp_ms"] >= deliv["created_ms"]
            assert deliv["meta"] == {} and deliv["event_id"].startswith("evt_")

            # Verify deferred + retry delivered attempt numbers & next_attempt_ms.
            def_ev = next(x for x in evs if x["type"] == "deferred" and x["recipient"] == "defer@recipient.example")
            assert def_ev["response"]["code"] == 451 and def_ev["response"]["enhanced_code"] == "4.7.1"
            assert def_ev["attempt"] == 1 and def_ev["next_attempt_ms"] > def_ev["timestamp_ms"]

            # Verify bounced event.
            bnc_ev = next(x for x in evs if x["type"] == "bounced" and x["recipient"] == "bounce@recipient.example")
            assert bnc_ev["response"]["code"] == 550 and bnc_ev["response"]["enhanced_code"] == "5.1.1"

            # Verify filtered endpoint received only subscribed types and caught up to 0 backlog.
            f_evs = rx_filtered.wait_events(
                lambda e: {"delivered", "bounced", "admin_rebind", "admin_bounce", "expired"} <= {x["type"] for x in e},
                timeout=10.0,
            )
            assert all(x["type"] not in ("accepted", "deferred") for x in f_evs)

            # Verify Prometheus metrics!
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                m = fetch_metrics(api_port)
                if (parse_metric(m, "blodmta_webhook_backlog_events", endpoint="all") == 0 and
                        parse_metric(m, "blodmta_webhook_backlog_events", endpoint="outcomes") == 0):
                    break
                time.sleep(0.05)
            assert parse_metric(m, "blodmta_webhook_backlog_events", endpoint="all") == 0, m
            assert parse_metric(m, "blodmta_webhook_backlog_events", endpoint="outcomes") == 0, m
            assert parse_metric(m, "blodmta_webhook_events_delivered_total", endpoint="all") >= 10, m
            assert parse_metric(m, "blodmta_webhook_deliveries_total", endpoint="all", outcome="success") >= 1, m
            assert "blodmta_webhook_oldest_unsent_age_seconds" in m
            assert "blodmta_webhook_acknowledged_segment" in m
    finally:
        rx_all.close()
        rx_filtered.close()
        smtp_sink.shutdown()
    print("ok   all event types, rich fields, event filtering, source/destination/reply metadata, and Prometheus metrics")


def test_batching_count_size_time_and_retry_after():
    root = Path(WORK, "batch-retry")
    root.mkdir()
    secret = secrets.token_hex(32)
    rx = WebhookCollector(secret.encode())
    smtp_sink = Receiver(free_port())
    try:
        # 1. Retry-After (429 with Retry-After: 2, then 503, then 200) + identical Idempotency-Key & event_ids.
        rx.responses = [
            (429, {"Retry-After": "2"}, 0.0),
            (503, {}, 0.0),
        ]
        smtp_port = free_port()
        cfg = root / "retry.toml"
        cfg.write_text(
            f'hostname = "mx.example.org"\nlisten = ["127.0.0.1:{smtp_port}"]\n'
            f'relay_from = ["127.0.0.1"]\nspool = "{root / "spool1"}"\n'
            f'smart_host = "127.0.0.1"\nremote_port = {smtp_sink.server_address[1]}\n'
            f'[[webhook]]\nname = "retry_test"\nurl = "http://127.0.0.1:{rx.port}/hook"\n'
            f'secret_env = "WH_SECRET"\nbatch_size = 4\nbatch_bytes = 4096\nbatch_timeout_ms = 120\n'
            f'retry_first_ms = 150\nretry_max_ms = 5000\n'
        )
        with run_mta(cfg, env={"WH_SECRET": secret}):
            send_smtp(smtp_port, "a@example.org", ["u1@recipient.example", "u2@recipient.example"])
            smtp_sink.wait_for(2)
            rx.wait_events(lambda e: len(e) >= 4, timeout=15.0)
            reqs = rx.wait_requests(3, timeout=15.0)
            assert reqs[0]["status"] == 429 and reqs[1]["status"] == 503 and reqs[2]["status"] == 200
            # Elapsed time between 429 and second attempt must honor Retry-After: 2.
            delta = reqs[1]["time"] - reqs[0]["time"]
            assert delta >= 1.8, f"Retry-After: 2 was not honored (delta={delta:.2f}s)"
            # Retried batch must have identical Idempotency-Key and event_ids!
            assert reqs[0]["headers"]["Idempotency-Key"] == reqs[1]["headers"]["Idempotency-Key"] == reqs[2]["headers"]["Idempotency-Key"]
            assert [e["event_id"] for e in reqs[0]["body"]["events"]] == [e["event_id"] for e in reqs[2]["body"]["events"]]

            # 2. Batching by count: send 4 messages (8 events) -> batches <= 4 events each.
            before_reqs = len(rx.requests)
            for i in range(4):
                send_smtp(smtp_port, "a@example.org", [f"b{i}@recipient.example"])
            smtp_sink.wait_for(6)
            rx.wait_events(lambda e: len(e) >= 12, timeout=10.0)
            assert all(len(r["body"]["events"]) <= 4 for r in rx.requests[before_reqs:])
    finally:
        rx.close()
        smtp_sink.shutdown()
    print("ok   Retry-After honoring, backoff retries with stable Idempotency-Key/event_id, and batching")


def test_permanent_errors_quarantine_and_halt():
    root = Path(WORK, "perm-errors")
    root.mkdir()
    secret = secrets.token_hex(32)
    rx_q = WebhookCollector(secret.encode())
    rx_h = WebhookCollector(secret.encode())
    smtp_sink = Receiver(free_port())
    try:
        rx_q.responses = [(400, {}, 0.0)]  # reject first batch permanently, accept subsequent batches
        rx_h.default_status = 404          # reject everything permanently while halted
        smtp_port = free_port()
        api_port = free_port()
        spool = root / "spool"
        cfg = root / "perm.toml"
        cfg.write_text(
            f'hostname = "mx.example.org"\nlisten = ["127.0.0.1:{smtp_port}"]\n'
            f'relay_from = ["127.0.0.1"]\nspool = "{spool}"\n'
            f'smart_host = "127.0.0.1"\nremote_port = {smtp_sink.server_address[1]}\n'
            f'[api]\nport = {api_port}\nusername = "demo"\ntoken_sha256 = "{DIGEST}"\n'
            f'sender_domains = ["example.org"]\n'
            f'[[webhook]]\nname = "quar"\nurl = "http://127.0.0.1:{rx_q.port}/q"\n'
            f'secret_env = "WH_SECRET"\nbatch_size = 2\nbatch_timeout_ms = 80\npermanent_error_action = "quarantine"\n'
            f'[[webhook]]\nname = "halted"\nurl = "http://127.0.0.1:{rx_h.port}/h"\n'
            f'secret_env = "WH_SECRET"\nbatch_size = 2\nbatch_timeout_ms = 80\npermanent_error_action = "halt"\n'
        )
        with run_mta(cfg, env={"WH_SECRET": secret}):
            send_smtp(smtp_port, "a@example.org", ["first@recipient.example"])
            smtp_sink.wait_for(1)
            rx_q.wait_requests(1, timeout=10.0)
            rx_h.wait_requests(1, timeout=10.0)

            # Wait for metrics to reflect quarantine + halt.
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                m = fetch_metrics(api_port)
                if (parse_metric(m, "blodmta_webhook_events_dead_letter_total", endpoint="quar") and
                        parse_metric(m, "blodmta_webhook_halted", endpoint="halted") == 1):
                    break
                time.sleep(0.05)
            assert parse_metric(m, "blodmta_webhook_events_dead_letter_total", endpoint="quar") >= 1, m
            assert parse_metric(m, "blodmta_webhook_halted", endpoint="halted") == 1, m

            # Verify dead-letter file contains the quarantined batch!
            dl_path = spool / "webhooks" / "dead-letter" / "quar.jsonl"
            assert dl_path.is_file()
            dl_row = json.loads(dl_path.read_text().splitlines()[0])
            assert dl_row["status"] == 400 and dl_row["endpoint"] == "quar" and len(dl_row["batch"]["events"]) >= 1

            # Verify halted endpoint did NOT advance its durable position!
            pos_h = json.loads((spool / "webhooks" / "consumers" / "halted.json").read_text())
            assert pos_h["acknowledged_event_seq"] == 0, pos_h

            # Second message should still be delivered to `quar`!
            send_smtp(smtp_port, "a@example.org", ["second@recipient.example"])
            smtp_sink.wait_for(2)
            rx_q.wait_events(lambda e: any(x["recipient"] == "second@recipient.example" for x in e), timeout=10.0)

        # Fix the halted receiver and restart BloodMTA: halted endpoint must recover and deliver ALL events!
        rx_h.default_status = 200
        with run_mta(cfg, env={"WH_SECRET": secret}):
            evs = rx_h.wait_events(
                lambda e: {"first@recipient.example", "second@recipient.example"} <= {x["recipient"] for x in e} and len(e) >= 4,
                timeout=10.0,
            )
            assert len(evs) == 4
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                pos_h2 = json.loads((spool / "webhooks" / "consumers" / "halted.json").read_text())
                if pos_h2["acknowledged_event_seq"] == 4:
                    break
                time.sleep(0.05)
            assert pos_h2["acknowledged_event_seq"] == 4, pos_h2
    finally:
        rx_q.close()
        rx_h.close()
        smtp_sink.shutdown()
    print("ok   permanent errors: dead-letter quarantine and halt + recovery after restart")


def test_sigkill_journal_and_outage_durability(reserved=False):
    layout = "v11" if reserved else "v10"
    root = Path(WORK, f"{layout}-sigkill")
    root.mkdir()
    secret = secrets.token_hex(32)
    secret_file = root / "wh.secret"
    secret_file.write_text(secret)
    smtp_sink = Receiver(free_port())
    dead_port = free_port()  # nothing listening during first run -> outage!
    rx = WebhookCollector(secret.encode())
    try:
        api_port = free_port()
        smtp_port = free_port()
        spool = root / "spool"
        budget = 32 * 1024 * 1024 if reserved else 1048576
        api_block = (
            f'[api]\nport = {api_port}\nusername = "demo"\ntoken_sha256 = "{DIGEST}"\n'
            f'admin_token_sha256 = "{ADMIN_HASH}"\n'
            f'sender_domains = ["example.org"]\nevent_journal_bytes = {budget}\n'
        )
        extra, _, _ = delivery_policy(api_block, reserved=reserved)

        def write_cfg(wh_port):
            cfg = root / f"{layout}.toml"
            cfg.write_text(
                f'hostname = "mx.example.org"\nlisten = ["127.0.0.1:{smtp_port}"]\n'
                f'relay_from = []\nspool = "{spool}"\n'
                f'smart_host = "127.0.0.1"\nremote_port = {smtp_sink.server_address[1]}\n'
                + extra
                + f'\n[[webhook]]\nname = "journal_hook"\nurl = "http://127.0.0.1:{wh_port}/{layout}"\n'
                f'secret_file = "{secret_file}"\nbatch_size = 5\nbatch_timeout_ms = 50\nretry_first_ms = 100\n'
            )
            return cfg

        def submit_http(key, rcpt):
            payload = json.dumps({
                "envelope_sender": "a@example.org",
                "recipients": [{"email": rcpt}],
                "content": f"From: a@example.org\r\nSubject: {key}\r\n\r\nhello {key}\r\n",
            }).encode()
            req = urllib.request.Request(
                f"http://127.0.0.1:{api_port}/v1/submissions",
                data=payload,
                headers={
                    "Authorization": f"Bearer {TOKEN}",
                    "Content-Type": "application/json",
                    "Idempotency-Key": key,
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                assert resp.status == 201
                return json.loads(resp.read().decode())

        # Phase 1: Webhook endpoint is completely unreachable; submit 6 messages, wait for SMTP delivery, then SIGKILL!
        cfg_dead = write_cfg(dead_port)
        with run_mta(cfg_dead) as proc:
            for i in range(6):
                submit_http(f"outage-{i}", f"u{i}@recipient.example")
            smtp_sink.wait_for(6)
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                m = fetch_metrics(api_port)
                if parse_metric(m, "blodmta_queued_messages") == 0:
                    break
                time.sleep(0.05)
            assert parse_metric(m, "blodmta_webhook_backlog_events", endpoint="journal_hook") == 12, m
            proc.kill()
            assert proc.wait(timeout=5) == -signal.SIGKILL

        # Phase 2: The first batch can arrive before run_mta yields the
        # process handle. Hold its HTTP response until the relay is dead.
        first_batch = threading.Event()
        release_response = threading.Event()
        cfg_live = write_cfg(rx.port)

        def hold_response(rec):
            first_batch.set()
            release_response.wait()

        rx.on_request = hold_response
        try:
            with run_mta(cfg_live) as proc:
                assert first_batch.wait(timeout=10.0)
                proc.kill()
                assert proc.wait(timeout=5) == -signal.SIGKILL
        finally:
            rx.on_request = None
            release_response.set()

        # Phase 3: Restart cleanly with receiver healthy; submit 2 more messages and verify ALL 16 unique events arrive!
        with run_mta(cfg_live):
            for i in range(6, 8):
                submit_http(f"after-{i}", f"u{i}@recipient.example")
            smtp_sink.wait_for(8)
            evs = rx.wait_events(lambda e: len(e) >= 16, timeout=15.0)
            assert len(evs) == 16
            accepted = {e["recipient"] for e in evs if e["type"] == "accepted"}
            delivered = {e["recipient"] for e in evs if e["type"] == "delivered"}
            expected_rcpts = {f"u{i}@recipient.example" for i in range(8)}
            assert accepted == expected_rcpts and delivered == expected_rcpts

            # Inspect explicit durable consumer position file (for automatic journal cleanup integration).
            pos_path = spool / "webhooks" / "consumers" / "journal_hook.json"
            assert pos_path.is_file()
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                pos = json.loads(pos_path.read_text())
                if pos["acknowledged_event_seq"] == 16:
                    break
                time.sleep(0.05)
            assert pos["version"] == 1
            assert pos["endpoint"] == "journal_hook"
            assert pos["consumer"] == "webhook.journal_hook"
            assert pos["source"] == "event_journal"
            assert len(pos["stream"]) == 64
            assert pos["acknowledged_segment"] >= 1
            assert pos["acknowledged_offset"] > 0
            assert pos["acknowledged_event_seq"] == 16, pos

            # Verify webhook consumer ack is joined into `/api/admin/events/v1/ack` and matches exact cursor parity.
            deadline = time.monotonic() + 5.0
            ack_state = None
            while time.monotonic() < deadline:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{api_port}/api/admin/events/v1/ack",
                    headers={"Authorization": f"Bearer {ADMIN}"},
                )
                with urllib.request.urlopen(req, timeout=10) as resp:
                    ack_state = json.loads(resp.read().decode())
                by_name = {c["name"]: c["cursor"] for c in ack_state["consumers"]}
                if by_name.get("webhook.journal_hook") == pos["acknowledged_cursor"]:
                    break
                time.sleep(0.05)
            assert ack_state is not None and ack_state["acknowledged"] == pos["acknowledged_cursor"], (ack_state, pos)

            cur = ack_state["floor"]
            reclaimed_at_read = ack_state["reclaimed_events"]
            api_events = []
            while True:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{api_port}/api/admin/events/v1/{cur}",
                    headers={"Authorization": f"Bearer {ADMIN}"},
                )
                try:
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        assert resp.status == 200
                        page = json.loads(resp.read().decode())
                except urllib.error.HTTPError as err:
                    assert err.code == 410, err
                    gone = json.loads(err.read().decode())
                    cur = gone["floor"]
                    reclaimed_at_read = gone["reclaimed_events"]
                    api_events.clear()
                    continue
                api_events.extend(page["events"])
                cur = page["next"]
                if not page["more"]:
                    break
            assert pos["acknowledged_cursor"] == cur, (pos, cur)
            assert len(api_events) + reclaimed_at_read == 16, (len(api_events), reclaimed_at_read)

        # Verify offline `export-events` succeeds and retained + intentionally reclaimed events total exactly 16!
        exp = subprocess.run([BIN, "export-events", str(cfg_live)], capture_output=True, text=True, check=True)
        exported_lines = [json.loads(line) for line in exp.stdout.splitlines()]
        reclaimed = json.loads(exp.stderr)["reclaimed_events"] if exp.stderr.strip() else 0
        assert len(exported_lines) + reclaimed == 16, (len(exported_lines), reclaimed, exp.stderr)
    finally:
        rx.close()
        smtp_sink.shutdown()
    print(f"ok   {layout} retained journal + endpoint outage + SIGKILL mid-delivery + explicit consumer position + export-events intact")


def test_wal_sigkill_durability():
    root = Path(WORK, "wal-sigkill")
    root.mkdir()
    secret = secrets.token_hex(32)
    smtp_sink = Receiver(free_port())
    dead_port = free_port()
    rx = WebhookCollector(secret.encode())
    try:
        smtp_port = free_port()
        spool = root / "spool"

        def write_cfg(wh_port):
            cfg = root / "wal.toml"
            cfg.write_text(
                f'hostname = "mx.example.org"\nlisten = ["127.0.0.1:{smtp_port}"]\n'
                f'relay_from = ["127.0.0.1"]\nspool = "{spool}"\n'
                f'smart_host = "127.0.0.1"\nremote_port = {smtp_sink.server_address[1]}\n'
                f'[[webhook]]\nname = "wal_hook"\nurl = "http://127.0.0.1:{wh_port}/wal"\n'
                f'secret_env = "WH_SECRET"\nbatch_size = 4\nbatch_timeout_ms = 50\nretry_first_ms = 100\n'
            )
            return cfg

        # Send 5 SMTP messages while endpoint is down, wait for SMTP delivery, then SIGKILL!
        with run_mta(write_cfg(dead_port), env={"WH_SECRET": secret}) as proc:
            for i in range(5):
                send_smtp(smtp_port, "a@example.org", [f"w{i}@recipient.example"])
            smtp_sink.wait_for(5)
            time.sleep(0.1)
            proc.kill()
            assert proc.wait(timeout=5) == -signal.SIGKILL

        # Restart with live receiver; all 10 committed events (5 accepted + 5 delivered) must arrive!
        with run_mta(write_cfg(rx.port), env={"WH_SECRET": secret}):
            evs = rx.wait_events(lambda e: len(e) >= 10, timeout=15.0)
            assert len(evs) == 10
            assert {e["recipient"] for e in evs if e["type"] == "accepted"} == {f"w{i}@recipient.example" for i in range(5)}
            assert {e["recipient"] for e in evs if e["type"] == "delivered"} == {f"w{i}@recipient.example" for i in range(5)}
    finally:
        rx.close()
        smtp_sink.shutdown()
    print("ok   SMTP WAL outage + SIGKILL recovery delivers all committed events")


def test_slow_endpoint_does_not_slow_mail():
    root = Path(WORK, "slow-endpoint")
    root.mkdir()
    secret = secrets.token_hex(32)
    stalled = WebhookCollector(secret.encode())
    stalled.default_delay = 10.0  # stall every HTTP response for 10s
    smtp_sink = Receiver(free_port())
    try:
        smtp_port = free_port()
        cfg = root / "slow.toml"
        cfg.write_text(
            f'hostname = "mx.example.org"\nlisten = ["127.0.0.1:{smtp_port}"]\n'
            f'relay_from = ["127.0.0.1"]\nspool = "{root / "spool"}"\n'
            f'smart_host = "127.0.0.1"\nremote_port = {smtp_sink.server_address[1]}\n'
            f'[[webhook]]\nname = "stalled"\nurl = "http://127.0.0.1:{stalled.port}/slow"\n'
            f'secret_env = "WH_SECRET"\nbatch_size = 50\nbatch_timeout_ms = 50\ntimeout_ms = 5000\n'
        )
        with run_mta(cfg, env={"WH_SECRET": secret}):
            t0 = time.monotonic()
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as client:
                for i in range(40):
                    msg = f"From: a@example.org\r\nTo: u{i}@recipient.example\r\nSubject: s{i}\r\n\r\nfast\r\n"
                    client.sendmail("a@example.org", [f"u{i}@recipient.example"], msg)
            smtp_sink.wait_for(40, 5.0)
            elapsed = time.monotonic() - t0
            assert elapsed < 4.0, f"slow webhook slowed mail delivery: {elapsed:.2f}s"
    finally:
        stalled.default_delay = 0.0
        stalled.close()
        smtp_sink.shutdown()
    print(f"ok   40 messages accepted and delivered in {elapsed:.2f}s despite 10s-stalled webhook endpoint")


def test_journal_batch_bytes_split_filter_and_rebind():
    root = Path(WORK, "journal-split-filter")
    root.mkdir()
    secret = secrets.token_hex(32)
    rx_small = WebhookCollector(secret.encode())
    rx_filt = WebhookCollector(secret.encode())
    smtp_sink = Receiver(free_port())
    try:
        api_port = free_port()
        smtp_port = free_port()
        spool = root / "spool"
        api_block = (
            f'[api]\nport = {api_port}\nusername = "demo"\ntoken_sha256 = "{DIGEST}"\n'
            f'admin_token_sha256 = "{ADMIN_HASH}"\nqueue_labels = true\n'
            f'sender_domains = ["example.org"]\nevent_journal_bytes = 2097152\n'
        )
        extra, _, _ = delivery_policy(api_block, reserved=False)
        cfg = root / "split.toml"
        cfg.write_text(
            f'hostname = "mx.example.org"\nlisten = ["127.0.0.1:{smtp_port}"]\n'
            f'relay_from = []\nspool = "{spool}"\n'
            f'smart_host = "127.0.0.1"\nremote_port = {smtp_sink.server_address[1]}\n'
            + extra
            + f'\n[[webhook]]\nname = "small_bytes"\nurl = "http://127.0.0.1:{rx_small.port}/small"\n'
            f'secret_env = "WH_SECRET"\nbatch_size = 100\nbatch_bytes = 4096\nbatch_timeout_ms = 5000\n'
            f'[[webhook]]\nname = "filtered_only"\nurl = "http://127.0.0.1:{rx_filt.port}/filt"\n'
            f'secret_env = "WH_SECRET"\nevents = ["admin_bounce", "admin_rebind"]\nbatch_size = 10\nbatch_timeout_ms = 60\n'
        )
        def submit_http(key, rcpt, tenant="acme"):
            payload = json.dumps({
                "envelope_sender": "a@example.org",
                "recipients": [{"email": rcpt}],
                "queue_tenant": tenant,
                "content": f"From: a@example.org\r\nSubject: {key}\r\n\r\nhello {key}\r\n",
            }).encode()
            req = urllib.request.Request(
                f"http://127.0.0.1:{api_port}/v1/submissions",
                data=payload,
                headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json", "Idempotency-Key": key},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                assert resp.status == 201

        def post_admin(path, body):
            req = urllib.request.Request(
                f"http://127.0.0.1:{api_port}{path}",
                data=json.dumps(body).encode(),
                headers={"Authorization": f"Bearer {ADMIN}", "Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                assert resp.status == 200
                return json.loads(resp.read().decode())

        with run_mta(cfg, env={"WH_SECRET": secret}):
            # Suspend one domain to exercise admin_rebind and admin_bounce in retained journal mode.
            post_admin("/api/admin/suspend/v1", {"domain": "held.example", "reason": "hold", "duration": "60s"})
            submit_http("rebind-1", "r1@held.example", tenant="t1")
            submit_http("abounce-1", "b1@held.example", tenant="t2")
            post_admin("/api/admin/rebind/v1", {"domain": "held.example", "tenant": "t1", "data": {"tenant": "t1_new"}, "reason": "relabel"})
            post_admin("/api/admin/bounce/v1", {"domain": "held.example", "tenant": "t2", "reason": "operator cancelled", "duration": "60s"})
            # Submit 24 delivered messages so batch_bytes=4096 splits across multiple batches & Receipt records.
            for i in range(24):
                submit_http(f"msg-{i}", f"user{i}@recipient.example")
            smtp_sink.wait_for(24)

            # 24*2 (accepted+delivered) + 2 (accepted held) + 1 (admin_bounce) = 51 journal events + 1 admin_rebind = 52 total.
            # Full byte-capped batches must flush immediately (not wait 5s batch_timeout_ms per batch).
            t_flush0 = time.monotonic()
            rx_small.wait_requests(5, timeout=3.0)
            assert time.monotonic() - t_flush0 < 3.0
            evs_small = rx_small.wait_events(lambda e: len(e) >= 52, timeout=15.0)
            assert len(evs_small) == 52, len(evs_small)
            # Every batch to small_bytes must obey batch_bytes=4096 (NOT clamped up to 128 KiB!).
            assert len(rx_small.requests) >= 5, len(rx_small.requests)
            for req in rx_small.requests:
                assert len(req["raw"]) <= 4096, f"batch exceeded batch_bytes=4096: {len(req['raw'])}"
            # Non-admin journal events must have strictly consecutive seq 1..51 (no skipped ordinals).
            j_seqs = sorted(e["seq"] for e in evs_small if e["type"] != "admin_rebind")
            assert j_seqs == list(range(1, 52)), j_seqs
            # admin_bounce in journal mode must have response == None (matching WAL mode).
            ab_ev = next(e for e in evs_small if e["type"] == "admin_bounce")
            assert ab_ev["response"] is None, ab_ev

            # Filtered endpoint must receive admin_bounce + admin_rebind and catch up quickly to backlog 0.
            f_evs = rx_filt.wait_events(lambda e: {"admin_bounce", "admin_rebind"} <= {x["type"] for x in e}, timeout=10.0)
            assert {x["type"] for x in f_evs} == {"admin_bounce", "admin_rebind"}

            # Verify exact cursor parity with `/api/admin/events/v1/` on BOTH endpoints!
            cur = 0
            while True:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{api_port}/api/admin/events/v1/{cur}",
                    headers={"Authorization": f"Bearer {ADMIN}"},
                )
                with urllib.request.urlopen(req, timeout=10) as resp:
                    page = json.loads(resp.read().decode())
                cur = page["next"]
                if not page["more"]:
                    break

            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                p_small = json.loads((spool / "webhooks" / "consumers" / "small_bytes.json").read_text())
                p_filt = json.loads((spool / "webhooks" / "consumers" / "filtered_only.json").read_text())
                if p_small["acknowledged_cursor"] == cur and p_filt["acknowledged_cursor"] == cur:
                    break
                time.sleep(0.05)
            assert p_small["acknowledged_cursor"] == cur, (p_small, cur)
            assert p_filt["acknowledged_cursor"] == cur, (p_filt, cur)
            m = fetch_metrics(api_port)
            assert parse_metric(m, "blodmta_webhook_backlog_events", endpoint="filtered_only") == 0, m
    finally:
        rx_small.close()
        rx_filt.close()
        smtp_sink.shutdown()
    print("ok   journal batch_bytes=4096 split + exact cursor parity + filtered catch-up + admin_rebind/admin_bounce")


def test_https_until_close_and_tls_close_notify():
    root = Path(WORK, "https-until-close")
    root.mkdir()
    secret = secrets.token_hex(32)
    key, cert = make_cert("127.0.0.1", "IP:127.0.0.1")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    received = []
    done = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]

    def serve_loop():
        srv.settimeout(0.2)
        while not done.is_set():
            try:
                raw_sock, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with ctx.wrap_socket(raw_sock, server_side=True) as tls_sock:
                    data = b""
                    while b"\r\n\r\n" not in data:
                        chunk = tls_sock.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    head, _, rest = data.partition(b"\r\n\r\n")
                    cl = 0
                    for line in head.decode("ascii", "replace").split("\r\n")[1:]:
                        if line.lower().startswith("content-length:"):
                            cl = int(line.split(":", 1)[1].strip())
                    while len(rest) < cl:
                        chunk = tls_sock.recv(4096)
                        if not chunk:
                            break
                        rest += chunk
                    received.append(json.loads(rest[:cl].decode()))
                    # Close-delimited HTTP/1.1 response (no Content-Length) + immediate TLS close_notify!
                    tls_sock.sendall(b"HTTP/1.1 200 OK\r\n\r\nok")
                    try:
                        tls_sock.unwrap()
                    except OSError:
                        pass
            except OSError:
                pass

    t = threading.Thread(target=serve_loop, daemon=True)
    t.start()
    smtp_sink = Receiver(free_port())
    try:
        smtp_port = free_port()
        spool = root / "spool"
        cfg = root / "until_close.toml"
        cfg.write_text(
            f'hostname = "mx.example.org"\nlisten = ["127.0.0.1:{smtp_port}"]\n'
            f'relay_from = ["127.0.0.1"]\nspool = "{spool}"\n'
            f'smart_host = "127.0.0.1"\nremote_port = {smtp_sink.server_address[1]}\n'
            f'[[webhook]]\nname = "until_close"\nurl = "https://127.0.0.1:{port}/hook"\n'
            f'secret_env = "WH_SECRET"\nca_file = "{cert}"\nbatch_size = 2\nbatch_timeout_ms = 50\ntimeout_ms = 8000\n'
        )
        with run_mta(cfg, env={"WH_SECRET": secret}):
            t0 = time.monotonic()
            send_smtp(smtp_port, "a@example.org", ["uc@recipient.example"])
            smtp_sink.wait_for(1)
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                pos_path = spool / "webhooks" / "consumers" / "until_close.json"
                if pos_path.is_file() and json.loads(pos_path.read_text())["acknowledged_event_seq"] >= 2:
                    break
                time.sleep(0.05)
            elapsed = time.monotonic() - t0
            pos = json.loads((spool / "webhooks" / "consumers" / "until_close.json").read_text())
            assert pos["acknowledged_event_seq"] == 2 and elapsed < 4.0, (pos, elapsed)
            assert sum(len(b["events"]) for b in received) == 2
    finally:
        done.set()
        srv.close()
        t.join(timeout=2)
        smtp_sink.shutdown()
    print(f"ok   HTTPS UntilClose response + TLS close_notify completed in {elapsed:.2f}s without timeout")


if __name__ == "__main__":
    try:
        os.umask(0o077)
        test_https_verification_and_loopback_rule()
        test_all_event_types_fields_filtering_and_metrics()
        test_batching_count_size_time_and_retry_after()
        test_permanent_errors_quarantine_and_halt()
        test_sigkill_journal_and_outage_durability(reserved=False)
        test_sigkill_journal_and_outage_durability(reserved=True)
        test_wal_sigkill_durability()
        test_slow_endpoint_does_not_slow_mail()
        test_journal_batch_bytes_split_filter_and_rebind()
        test_https_until_close_and_tls_close_notify()
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
