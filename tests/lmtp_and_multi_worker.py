#!/usr/bin/env python3
"""Live loopback integration tests for PR #26:
1. RFC 2033 LMTP delivery (LHLO, STARTTLS, lmtps:// implicit TLS, lmtp+unix:// Unix socket,
   multi-recipient mixed 250/451/550 per-recipient replies, mid-reply disconnect recovery,
   SIGKILL crash recovery, Prometheus lmtp_client metrics).
2. Full multi-worker (`workers = 2`) feature parity (concurrent SMTP + HTTP intake,
   deterministic Idempotency-Key routing/replay/409, Kumo Static + templates, aggregated
   /metrics & /v1/health, admin suspend/resume/cancel-by-recipient/suppression/reload via
   POST /api/admin/reload/v1 and SIGHUP, webhooks + NATS log sink with zero double-firing,
   shaping, PROXY protocol, inbound_auth, and clean SIGTERM + SIGKILL recovery).

Usage: python3 tests/lmtp_and_multi_worker.py PATH_TO_BLOODMTA
"""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import signal
import smtplib
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e2e import BIN, Receiver, certificate, free_port, server_context

WORK = Path(tempfile.mkdtemp(prefix="bloodmta-lmtp-mw.", dir="/tmp"))

API_TOKEN = "bm1_" + "a1" * 32
API_HASH = hashlib.sha256(API_TOKEN.encode()).hexdigest()
ADMIN_TOKEN = "bm1_" + "b2" * 32
ADMIN_HASH = hashlib.sha256(ADMIN_TOKEN.encode()).hexdigest()


def wait_for(pred, timeout=15.0, msg="timed out"):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return
        time.sleep(0.03)
    raise AssertionError(msg)


def http_req(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        hdrs = dict(headers or {})
        raw = None
        if body is not None:
            raw = body.encode() if isinstance(body, str) else body
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        return resp.status, data
    finally:
        conn.close()


class LmtpHandler(socketserver.StreamRequestHandler):
    def say(self, line: str):
        self.wfile.write(line.encode("ascii") + b"\r\n")
        self.wfile.flush()

    def finish(self):
        try:
            super().finish()
        finally:
            if self.connection is not self.request:
                self.connection.close()

    def handle(self):
        srv = self.server
        with srv.lock:
            srv.connections += 1
        secured = False
        if srv.implicit_tls:
            self.connection = srv.tls_ctx.wrap_socket(self.request, server_side=True)
            self.rfile = self.connection.makefile("rb")
            self.wfile = self.connection.makefile("wb")
            secured = True
            with srv.lock:
                srv.tls_handshakes += 1

        self.say("220 lmtp.example.org LMTP ready")
        sender = None
        rcpts = []
        while True:
            raw_line = self.rfile.readline()
            if not raw_line:
                return
            line = raw_line.rstrip(b"\r\n").decode("utf-8", errors="replace")
            parts = line.split(" ", 1)
            verb = parts[0].upper()
            arg = parts[1] if len(parts) > 1 else ""

            if verb in ("EHLO", "HELO"):
                with srv.lock:
                    srv.bad_greetings.append(verb)
                self.say("500 5.5.1 LMTP requires LHLO")
            elif verb == "LHLO":
                with srv.lock:
                    srv.lhlo_count += 1
                exts = ["250-lmtp.example.org"]
                if srv.tls_ctx and not srv.implicit_tls and not secured:
                    exts.append("250-STARTTLS")
                exts.extend(["250-PIPELINING", "250-CHUNKING", "250-8BITMIME", "250 SIZE 50000000"])
                self.wfile.write(("\r\n".join(exts) + "\r\n").encode("ascii"))
                self.wfile.flush()
            elif verb == "STARTTLS":
                self.say("220 2.0.0 Ready to start TLS")
                self.connection = srv.tls_ctx.wrap_socket(self.request, server_side=True)
                self.rfile = self.connection.makefile("rb")
                self.wfile = self.connection.makefile("wb")
                secured = True
                sender = None
                rcpts = []
                with srv.lock:
                    srv.tls_handshakes += 1
            elif verb == "MAIL":
                sender = arg
                rcpts = []
                self.say("250 2.1.0 OK")
            elif verb == "RCPT":
                lt = arg.find("<")
                gt = arg.find(">")
                addr = arg[lt + 1:gt] if lt >= 0 and gt > lt else arg
                rcpts.append(addr)
                self.say("250 2.1.5 OK")
            elif verb == "DATA":
                self.say("354 Start mail input")
                body = bytearray()
                while True:
                    chunk = self.rfile.readline()
                    if not chunk:
                        return
                    if chunk == b".\r\n":
                        break
                    if chunk.startswith(b".."):
                        chunk = chunk[1:]
                    body.extend(chunk)
                if not self._finish_transaction(sender, rcpts, bytes(body), secured):
                    return
                sender = None
                rcpts = []
            elif verb == "BDAT":
                tokens = arg.split()
                size = int(tokens[0])
                is_last = len(tokens) > 1 and tokens[1].upper() == "LAST"
                data = self.rfile.read(size)
                if len(data) < size:
                    return
                if not hasattr(self, "_bdat_buf"):
                    self._bdat_buf = bytearray()
                self._bdat_buf.extend(data)
                if not is_last:
                    self.say("250 2.0.0 Chunk received")
                else:
                    body = bytes(self._bdat_buf)
                    self._bdat_buf.clear()
                    if not self._finish_transaction(sender, rcpts, body, secured):
                        return
                    sender = None
                    rcpts = []
            elif verb == "RSET":
                sender = None
                rcpts = []
                self.say("250 2.0.0 OK")
            elif verb == "NOOP":
                self.say("250 2.0.0 OK")
            elif verb == "QUIT":
                self.say("221 2.0.0 Bye")
                return
            else:
                self.say("502 5.5.1 Unknown command")

    def _finish_transaction(self, sender, rcpts, body, secured):
        srv = self.server
        with srv.lock:
            srv.transactions.append((sender, list(rcpts), len(body), secured))
            drop_after = srv.drop_after_replies.pop(0) if srv.drop_after_replies else None
        for idx, rcpt in enumerate(rcpts):
            with srv.lock:
                rule_q = srv.rcpt_replies.get(rcpt.lower())
                reply = rule_q.pop(0) if rule_q else "250 2.1.5 Delivered"
                if reply.startswith("250"):
                    srv.delivered.append((rcpt.lower(), body, secured))
                elif reply.startswith("4"):
                    srv.deferred.append((rcpt.lower(), reply))
                else:
                    srv.bounced.append((rcpt.lower(), reply))
            self.say(reply)
            if drop_after is not None and (idx + 1) >= drop_after:
                return False
        return True


class TcpLmtpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port, tls_ctx=None, implicit_tls=False):
        self.lock = threading.Lock()
        self.tls_ctx = tls_ctx
        self.implicit_tls = implicit_tls
        self.connections = 0
        self.lhlo_count = 0
        self.tls_handshakes = 0
        self.bad_greetings = []
        self.transactions = []
        self.rcpt_replies = {}
        self.drop_after_replies = []
        self.delivered = []
        self.deferred = []
        self.bounced = []
        super().__init__(("127.0.0.1", port), LmtpHandler)
        threading.Thread(target=self.serve_forever, daemon=True).start()


class UnixLmtpServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, sock_path, tls_ctx=None, implicit_tls=False):
        self.lock = threading.Lock()
        self.tls_ctx = tls_ctx
        self.implicit_tls = implicit_tls
        self.connections = 0
        self.lhlo_count = 0
        self.tls_handshakes = 0
        self.bad_greetings = []
        self.transactions = []
        self.rcpt_replies = {}
        self.drop_after_replies = []
        self.delivered = []
        self.deferred = []
        self.bounced = []
        if os.path.exists(sock_path):
            os.unlink(sock_path)
        super().__init__(sock_path, LmtpHandler)
        threading.Thread(target=self.serve_forever, daemon=True).start()


class WebhookCollector:
    def __init__(self, secret_bytes):
        self.secret = secret_bytes
        self.lock = threading.Lock()
        self.events = []
        self.event_ids = []
        self.sig_errors = []
        collector = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n)
                ts = self.headers.get("X-BloodMTA-Timestamp", "")
                sig = self.headers.get("X-BloodMTA-Signature", "")
                expected = "sha256=" + hmac.new(collector.secret, ts.encode() + b"." + raw, "sha256").hexdigest()
                if not hmac.compare_digest(sig, expected):
                    with collector.lock:
                        collector.sig_errors.append((sig, expected))
                payload = json.loads(raw.decode())
                with collector.lock:
                    for ev in payload.get("events", []):
                        collector.events.append(ev)
                        collector.event_ids.append(ev.get("event_id"))
                body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.port = free_port()
        self.srv = ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class MockNatsServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self):
        self.lock = threading.Lock()
        self.published = []
        self.port = free_port()
        super().__init__(("127.0.0.1", self.port), self._make_handler())
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def _make_handler(self):
        srv = self

        class NatsHandler(socketserver.StreamRequestHandler):
            def handle(self):
                info = json.dumps({
                    "server_id": "NATS-TEST",
                    "version": "2.10.0",
                    "proto": 1,
                    "host": "127.0.0.1",
                    "port": srv.port,
                    "max_payload": 1048576,
                    "headers": True,
                })
                self.wfile.write(f"INFO {info}\r\n".encode())
                self.wfile.flush()
                while True:
                    line = self.rfile.readline()
                    if not line:
                        return
                    text = line.decode("utf-8", errors="replace").strip()
                    upper = text.upper()
                    if upper.startswith("CONNECT"):
                        pass
                    elif upper == "PING":
                        self.wfile.write(b"PONG\r\n")
                        self.wfile.flush()
                    elif upper.startswith("PUB "):
                        parts = text.split()
                        subj = parts[1]
                        nbytes = int(parts[-1])
                        payload = self.rfile.read(nbytes)
                        _crlf = self.rfile.read(2)
                        with srv.lock:
                            srv.published.append((subj, payload))
                    elif upper.startswith("HPUB "):
                        parts = text.split()
                        subj = parts[1]
                        hdr_len = int(parts[-2])
                        tot_len = int(parts[-1])
                        raw = self.rfile.read(tot_len)
                        _crlf = self.rfile.read(2)
                        with srv.lock:
                            srv.published.append((subj, raw[hdr_len:]))
        return NatsHandler


class MtaProc:
    def __init__(self, name, config_text):
        self.dir = WORK / name
        self.dir.mkdir(parents=True, exist_ok=True)
        self.cfg_path = self.dir / "config.toml"
        self.cfg_path.write_text(config_text)
        self.log_path = self.dir / "events.jsonl"
        self.err_path = self.dir / "stderr.log"
        self.log_f = open(self.log_path, "ab")
        self.err_f = open(self.err_path, "ab")
        self.proc = subprocess.Popen([BIN, "serve", str(self.cfg_path)], stdout=self.log_f, stderr=self.err_f)

    def wait_tcp(self, port, timeout=10.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self.proc.poll() is not None:
                raise AssertionError(f"BloodMTA exited early ({self.proc.returncode}):\n{self.stderr_text()}")
            try:
                with socket.create_connection(("127.0.0.1", port), 0.2):
                    return
            except OSError:
                time.sleep(0.03)
        raise AssertionError(f"port {port} did not open:\n{self.stderr_text()}")

    def events(self):
        self.log_f.flush()
        raw = self.log_path.read_text(errors="replace")
        out = []
        for line in raw.splitlines():
            if line.startswith("{"):
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
        return out

    def stderr_text(self):
        self.err_f.flush()
        return self.err_path.read_text(errors="replace")

    def stop(self, sig=signal.SIGTERM):
        if self.proc.poll() is None:
            self.proc.send_signal(sig)
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.log_f.close()
        self.err_f.close()
        return self.proc.returncode


def send_smtp(port, sender, rcpts, body, proxy_v1=None):
    if proxy_v1:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
            s.sendall(proxy_v1.encode("ascii"))
            f = s.makefile("rwb")
            assert f.readline().startswith(b"220")
            f.write(b"EHLO client.example.org\r\n")
            f.flush()
            while True:
                line = f.readline()
                if line.startswith(b"250 "):
                    break
            f.write(f"MAIL FROM:<{sender}>\r\n".encode())
            for r in rcpts:
                f.write(f"RCPT TO:<{r}>\r\n".encode())
            f.write(b"DATA\r\n")
            f.flush()
            assert f.readline().startswith(b"250")
            for _ in rcpts:
                resp = f.readline()
                if not resp.startswith(b"250"):
                    return resp.decode().strip()
            assert f.readline().startswith(b"354")
            f.write(body.encode() + b"\r\n.\r\nQUIT\r\n")
            f.flush()
            resp = f.readline().decode().strip()
            return resp
    with smtplib.SMTP("127.0.0.1", port, timeout=10) as c:
        c.ehlo("client.example.org")
        c.sendmail(sender, rcpts, body)
    return "250 OK"


# ---------------------------------------------------------------------------
# Test 1: Live RFC 2033 LMTP (TCP + STARTTLS, mixed 250/451/550, mid-reply drop, SIGKILL)
# ---------------------------------------------------------------------------
def test_lmtp_tcp_mixed_and_recovery():
    print("running test_lmtp_tcp_mixed_and_recovery...")
    lmtp_tls = server_context("lmtp-mixed")
    lmtp_port = free_port()
    lmtp = TcpLmtpServer(lmtp_port, tls_ctx=lmtp_tls, implicit_tls=False)
    lmtp.rcpt_replies = {
        "ok@local.example.org": ["250 2.1.5 Delivered ok"],
        "temp@local.example.org": ["451 4.2.2 Mailbox temporarily full", "250 2.1.5 Delivered on retry"],
        "perm@local.example.org": ["550 5.1.1 No such local user"],
    }

    smtp_port = free_port()
    api_port = free_port()
    spool = WORK / "lmtp-mixed" / "spool"
    cfg = f"""
hostname = "mx.example.org"
listen = ["127.0.0.1:{smtp_port}"]
relay_from = ["127.0.0.1"]
spool = "{spool}"
smart_host = "127.0.0.1"
remote_port = {free_port()}

[limits]
backoff_seconds = 1

[retry]
first_seconds = 1
longest_seconds = 2
give_up_seconds = 30

[api]
port = {api_port}
username = "sender"
token_sha256 = "{API_HASH}"
sender_domains = ["example.org"]
admin_token_sha256 = "{ADMIN_HASH}"

[[lmtp_delivery]]
domain = "local.example.org"
target = "lmtp://127.0.0.1:{lmtp_port}"
tls = "opportunistic"
max_recipients = 10
connections = 4
"""
    mta = MtaProc("lmtp-mixed", cfg)
    try:
        mta.wait_tcp(smtp_port)
        mta.wait_tcp(api_port)

        msg = (
            "From: sender@example.org\r\n"
            "To: ok@local.example.org, temp@local.example.org, perm@local.example.org\r\n"
            "Subject: RFC 2033 mixed per-recipient reply test\r\n"
            "Message-ID: <lmtp-mixed-1@example.org>\r\n\r\n"
            "Hello LMTP multi-recipient world!\r\n"
        )
        send_smtp(
            smtp_port,
            "sender@example.org",
            ["ok@local.example.org", "temp@local.example.org", "perm@local.example.org"],
            msg,
        )

        # Wait for ok + retry of temp to both be delivered, and perm to bounce.
        wait_for(
            lambda: len(lmtp.delivered) >= 2 and len(lmtp.bounced) >= 1,
            timeout=15.0,
            msg=f"LMTP mixed replies incomplete: del={lmtp.delivered} def={lmtp.deferred} bnc={lmtp.bounced}",
        )
        time.sleep(0.5)

        with lmtp.lock:
            assert not lmtp.bad_greetings, f"LMTP client sent non-LHLO: {lmtp.bad_greetings}"
            assert lmtp.lhlo_count >= 2, f"expected LHLO before+after STARTTLS, got {lmtp.lhlo_count}"
            assert lmtp.tls_handshakes >= 1, "expected STARTTLS handshake on LMTP"
            del_rcpts = [r for (r, _, _) in lmtp.delivered]
            assert del_rcpts.count("ok@local.example.org") == 1, f"ok duplicated/missing: {del_rcpts}"
            assert del_rcpts.count("temp@local.example.org") == 1, f"temp duplicated/missing: {del_rcpts}"
            assert "perm@local.example.org" not in del_rcpts
            assert all(sec for (_, _, sec) in lmtp.delivered), "expected TLS-protected LMTP delivery"
            assert len(lmtp.deferred) == 1 and lmtp.deferred[0][0] == "temp@local.example.org"
            assert len(lmtp.bounced) == 1 and lmtp.bounced[0][0] == "perm@local.example.org"
            # Verify all 3 recipients were batched in the first LMTP transaction!
            assert len(lmtp.transactions[0][1]) == 3, f"expected 3 rcpts in first LMTP tx, got {lmtp.transactions}"

        # Check Prometheus LMTP metrics.
        status, metrics = http_req(api_port, "GET", "/metrics", headers={"Authorization": f"Bearer {ADMIN_TOKEN}"})
        assert status == 200, (status, metrics)
        assert 'blodmta_lmtp_deliveries_total{outcome="delivered"} 2' in metrics, metrics
        assert 'blodmta_lmtp_deliveries_total{outcome="deferred"} 1' in metrics, metrics
        assert 'blodmta_lmtp_deliveries_total{outcome="bounced"} 1' in metrics, metrics
        assert 'service="lmtp_client"' in metrics, metrics

        # Now test mid-reply disconnect: 3 recipients, server replies 250 for r1 then drops TCP!
        with lmtp.lock:
            lmtp.delivered.clear()
            lmtp.drop_after_replies = [1]
        msg2 = (
            "From: sender@example.org\r\n"
            "To: r1@local.example.org, r2@local.example.org, r3@local.example.org\r\n"
            "Subject: Mid-reply drop test\r\n"
            "Message-ID: <lmtp-drop-2@example.org>\r\n\r\n"
            "Partial LMTP reply recovery.\r\n"
        )
        send_smtp(
            smtp_port,
            "sender@example.org",
            ["r1@local.example.org", "r2@local.example.org", "r3@local.example.org"],
            msg2,
        )
        wait_for(
            lambda: len(lmtp.delivered) >= 3,
            timeout=15.0,
            msg=f"expected r1+r2+r3 delivered after mid-reply drop, got {lmtp.delivered}",
        )
        time.sleep(0.5)
        with lmtp.lock:
            got = sorted(r for (r, _, _) in lmtp.delivered)
            assert got == ["r1@local.example.org", "r2@local.example.org", "r3@local.example.org"], (
                f"r1 must NOT duplicate and r2/r3 must retry cleanly, got {got}"
            )

        # SIGKILL crash recovery: defer a recipient, kill -9, restart, verify delivery!
        with lmtp.lock:
            lmtp.delivered.clear()
            lmtp.rcpt_replies = {"crash@local.example.org": ["451 4.3.0 defer before kill"]}
        send_smtp(
            smtp_port,
            "sender@example.org",
            ["crash@local.example.org"],
            "From: sender@example.org\r\nTo: crash@local.example.org\r\nSubject: Crash\r\n\r\nSurvive SIGKILL.\r\n",
        )
        wait_for(lambda: any(r == "crash@local.example.org" for (r, _) in lmtp.deferred), timeout=10.0)
        mta.stop(signal.SIGKILL)

        # Restart and confirm recovery delivers crash@local.example.org exactly once.
        mta = MtaProc("lmtp-mixed", cfg)
        mta.wait_tcp(smtp_port)
        wait_for(
            lambda: any(r == "crash@local.example.org" for (r, _, _) in lmtp.delivered),
            timeout=15.0,
            msg=f"SIGKILL recovery failed to deliver LMTP message: {lmtp.delivered}",
        )
        assert mta.stop(signal.SIGTERM) == 0
    finally:
        mta.stop(signal.SIGTERM)
        lmtp.shutdown()
        lmtp.server_close()
    print("  PASS test_lmtp_tcp_mixed_and_recovery")


# ---------------------------------------------------------------------------
# Test 2: LMTP over Unix Domain Socket (lmtp+unix://) & Implicit TLS (lmtps://)
# ---------------------------------------------------------------------------
def test_lmtp_unix_and_implicit_tls():
    print("running test_lmtp_unix_and_implicit_tls...")
    lmtps_ctx = server_context("lmtps")
    lmtps_port = free_port()
    lmtps_srv = TcpLmtpServer(lmtps_port, tls_ctx=lmtps_ctx, implicit_tls=True)

    unix_path = str(WORK / "dovecot-lmtp.sock")
    unix_srv = UnixLmtpServer(unix_path)

    smtp_port = free_port()
    spool = WORK / "lmtp-transports" / "spool"
    cfg = f"""
hostname = "mx.example.org"
listen = ["127.0.0.1:{smtp_port}"]
relay_from = ["127.0.0.1"]
spool = "{spool}"
smart_host = "lmtp+unix://{unix_path}"

[[lmtp_delivery]]
domain = "secure.example.org"
target = "lmtps://127.0.0.1:{lmtps_port}"
tls = "opportunistic"
"""
    mta = MtaProc("lmtp-transports", cfg)
    try:
        mta.wait_tcp(smtp_port)
        send_smtp(
            smtp_port,
            "sender@example.org",
            ["u1@unix.example.org", "u2@unix.example.org"],
            "From: sender@example.org\r\nSubject: Unix LMTP\r\n\r\nOver AF_UNIX!\r\n",
        )
        send_smtp(
            smtp_port,
            "sender@example.org",
            ["tls@secure.example.org"],
            "From: sender@example.org\r\nSubject: LMTPS\r\n\r\nOver implicit TLS!\r\n",
        )
        wait_for(
            lambda: len(unix_srv.delivered) == 2 and len(lmtps_srv.delivered) == 1,
            timeout=15.0,
            msg=f"unix={unix_srv.delivered} lmtps={lmtps_srv.delivered}",
        )
        assert not unix_srv.bad_greetings and unix_srv.lhlo_count >= 1
        assert not lmtps_srv.bad_greetings and lmtps_srv.lhlo_count >= 1 and lmtps_srv.tls_handshakes >= 1
        assert lmtps_srv.delivered[0][2] is True
        assert mta.stop(signal.SIGTERM) == 0
    finally:
        mta.stop(signal.SIGTERM)
        unix_srv.shutdown()
        unix_srv.server_close()
        lmtps_srv.shutdown()
        lmtps_srv.server_close()
    print("  PASS test_lmtp_unix_and_implicit_tls")


# ---------------------------------------------------------------------------
# Test 3: Live workers = 2 full feature parity cluster
# ---------------------------------------------------------------------------
def test_multi_worker_full_parity():
    print("running test_multi_worker_full_parity...")
    sink_port = free_port()
    sink = Receiver(sink_port)
    wh_secret = b"0123456789abcdef0123456789abcdef"
    wh_secret_file = WORK / "mw-wh.secret"
    wh_secret_file.write_bytes(wh_secret + b"\n")
    os.chmod(wh_secret_file, 0o600)
    wh = WebhookCollector(wh_secret)
    nats = MockNatsServer()

    shaping_file = WORK / "mw-shaping.toml"
    shaping_file.write_text('["default"]\nconnection_limit = 6\n')

    smtp_plain_port = free_port()
    smtp_proxy_port = free_port()
    api_port = free_port()
    spool = WORK / "mw-parity" / "spool"

    def make_cfg(static_suppressed=None):
        supp_line = f'suppressed_recipients = {static_suppressed}\n' if static_suppressed else ""
        return f"""
workers = 2
hostname = "mx.example.org"
listen = ["127.0.0.1:{smtp_plain_port}", "127.0.0.1:{smtp_proxy_port}"]
relay_from = ["127.0.0.1", "192.0.2.0/24"]
spool = "{spool}"
smart_host = "127.0.0.1"
remote_port = {sink_port}
shaping_files = ["{shaping_file}"]
max_outbound = 16
max_outbound_bytes = 268435456

[limits]
connections = 8
message_rate = "200/s"

[api]
port = {api_port}
username = "sender"
token_sha256 = "{API_HASH}"
sender_domains = ["example.org"]
admin_token_sha256 = "{ADMIN_HASH}"
kumo_static = true
templates = true
journal_receipts = true
{supp_line}

[[proxy_protocol]]
listen = "127.0.0.1:{smtp_proxy_port}"
trusted_proxies = ["127.0.0.1/32"]

[[inbound_auth]]
listen = "127.0.0.1:{smtp_plain_port}"
mode = "check"

[[webhook]]
name = "events"
url = "http://127.0.0.1:{wh.port}/hook"
secret_file = "{wh_secret_file}"
batch_size = 10
batch_timeout_ms = 50
events = ["accepted", "delivered", "bounced"]

[[log_sink]]
name = "nats1"
kind = "nats"
url = "nats://127.0.0.1:{nats.port}"
subject = "bloodmta.events"
batch_size = 10
flush_ms = 50
events = ["accepted", "delivered"]

[suppression]
action = "reject"

[memory]
soft_limit = 268435456
hard_limit = 536870912
"""

    mta = MtaProc("mw-parity", make_cfg())
    api_hdrs = {"Authorization": f"Bearer {API_TOKEN}"}
    admin_hdrs = {"Authorization": f"Bearer {ADMIN_TOKEN}"}

    try:
        mta.wait_tcp(smtp_plain_port)
        mta.wait_tcp(smtp_proxy_port)
        mta.wait_tcp(api_port)

        # 1. Health & liveness checks.
        st, body = http_req(api_port, "GET", "/v1/health", headers=api_hdrs)
        assert st == 200, (st, body)
        h = json.loads(body)
        assert h["live"] is True and h["ready"] is True and h["workers"] == 2, h

        st, body = http_req(api_port, "GET", "/api/check-liveness/v1", headers=admin_hdrs)
        assert st == 200, (st, body)

        # 2. HTTP /v1/validate + /v1/submissions + deterministic Idempotency-Key replay & 409 conflict.
        def mk_sub(rcpt, subj, text):
            return json.dumps({
                "envelope_sender": "alice@example.org",
                "recipients": [{"email": rcpt}],
                "content": {"subject": subj, "text": text},
            })

        sub_payload = mk_sub("bob@example.net", "Multi-worker HTTP submission", "Hello from coordinator API!")
        st, body = http_req(api_port, "POST", "/v1/validate", sub_payload, api_hdrs)
        assert st == 200, (st, body)

        idem_hdrs = dict(api_hdrs, **{"Idempotency-Key": "mw-idem-key-001"})
        st1, b1 = http_req(api_port, "POST", "/v1/submissions", sub_payload, idem_hdrs)
        assert st1 in (200, 201, 202), (st1, b1)
        # Replay with identical payload MUST succeed idempotently without duplicating delivery!
        st2, b2 = http_req(api_port, "POST", "/v1/submissions", sub_payload, idem_hdrs)
        assert st2 in (200, 201, 202), (st2, b2)
        assert json.loads(b1)["message_ids"] == json.loads(b2)["message_ids"], (b1, b2)
        # Same Idempotency-Key with different payload MUST return 409 Conflict!
        diff_payload = mk_sub("other@example.net", "Conflict", "Different body")
        st3, b3 = http_req(api_port, "POST", "/v1/submissions", diff_payload, idem_hdrs)
        assert st3 == 409, (st3, b3)
        # Receipt lookup routes deterministically to the owning shard.
        st4, b4 = http_req(api_port, "GET", "/v1/submissions/mw-idem-key-001", headers=api_hdrs)
        assert st4 == 200, (st4, b4)

        # 3. Kumo Static /api/inject/v1 with Jinja templates!
        kumo_payload = json.dumps({
            "template_dialect": "Jinja",
            "envelope_sender": "alice@example.org",
            "recipients": [
                {"email": "k1@example.net", "name": "K1", "substitutions": {"code": "A1"}},
                {"email": "k2@example.net", "name": "K2", "substitutions": {"code": "B2"}},
            ],
            "content": {
                "from": {"email": "alice@example.org"},
                "subject": "Code {{ code }}",
                "text_body": "Hi {{ name }}, code={{ code }}",
            },
        })
        st, body = http_req(api_port, "POST", "/api/inject/v1", kumo_payload, dict(api_hdrs, **{"Idempotency-Key": "mw-kumo-001"}))
        assert st == 200, (st, body)

        # 4. Concurrent SMTP (plain + PROXY v1 header) & HTTP submissions across both workers!
        def send_batch(idx):
            if idx % 3 == 0:
                send_smtp(
                    smtp_proxy_port,
                    "alice@example.org",
                    [f"proxy{idx}@example.net"],
                    f"From: alice@example.org\r\nTo: proxy{idx}@example.net\r\nSubject: Proxy {idx}\r\n\r\nVia PROXY v1.\r\n",
                    proxy_v1="PROXY TCP4 192.0.2.42 127.0.0.1 40000 2525\r\n",
                )
            elif idx % 3 == 1:
                send_smtp(
                    smtp_plain_port,
                    "alice@example.org",
                    [f"smtp{idx}@example.net"],
                    f"From: alice@example.org\r\nTo: smtp{idx}@example.net\r\nSubject: SMTP {idx}\r\n\r\nVia SMTP.\r\n",
                )
            else:
                p = mk_sub(f"http{idx}@example.net", f"HTTP {idx}", f"HTTP body {idx}")
                s, b = http_req(api_port, "POST", "/v1/submissions", p, dict(api_hdrs, **{"Idempotency-Key": f"mw-conc-{idx}"}))
                assert s in (200, 201, 202), (s, b)

        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(send_batch, range(12)))

        # Total expected deliveries: 1 (mw-idem-key-001) + 2 (kumo static) + 12 (concurrent) = 15!
        sink.wait_for(15, seconds=15)
        time.sleep(0.4)
        with sink.lock:
            assert len(sink.mail) == 15, f"expected exact 15 deliveries (no duplicates), got {len(sink.mail)}"
            # Check template rendering worked!
            bodies = [m[2].decode("utf-8", errors="replace") for m in sink.mail]
            assert any("code=A1" in b for b in bodies) and any("code=B2" in b for b in bodies), "template substitution missing"

        # Verify inbound_auth ran on listener 0 (Authentication-Results header present on smtp messages).
        events = mta.events()
        assert any(e.get("event") == "inbound_auth" for e in events), "expected inbound_auth event in workers=2"

        # 5. Verify webhooks and NATS log sink received events with ZERO double-firing!
        wait_for(lambda: len(wh.events) >= 30, timeout=10.0, msg=f"webhook events: {len(wh.events)}")
        wait_for(lambda: len(nats.published) >= 1, timeout=10.0, msg="expected NATS log_sink publishes")
        with wh.lock:
            assert not wh.sig_errors, f"webhook signature errors: {wh.sig_errors}"
            assert len(wh.event_ids) == len(set(wh.event_ids)), "DUPLICATE webhook event IDs detected!"
            wh_delivered = [e for e in wh.events if e.get("type") == "delivered"]
            assert len(wh_delivered) == 15, f"expected exact 15 webhook delivered events, got {len(wh_delivered)}"
        nats_events = []
        with nats.lock:
            for subj, payload in nats.published:
                assert subj == "bloodmta.events"
                for line in payload.decode().splitlines():
                    if line.startswith("{"):
                        nats_events.append(json.loads(line))
        nats_ids = [e.get("event_id") for e in nats_events]
        assert all(eid and eid.startswith("evt_") for eid in nats_ids), nats_ids
        assert len(nats_ids) == len(set(nats_ids)), "DUPLICATE NATS log_sink event IDs detected!"
        assert sum(1 for e in nats_events if e.get("type") == "delivered") == 15

        # 6. Admin suspend / list / cancel-by-recipient / resume fan-out across BOTH workers!
        st, body = http_req(
            api_port, "POST", "/api/admin/suspend/v1",
            json.dumps({"domain": "hold.example.net", "reason": "mw-test", "duration": "5m"}),
            admin_hdrs,
        )
        assert st == 200, (st, body)
        rule_id = json.loads(body)["id"]

        st, body = http_req(api_port, "GET", "/api/admin/suspend/v1", headers=admin_hdrs)
        assert st == 200, (st, body)
        rules = json.loads(body)
        assert len(rules) == 1 and rules[0]["id"] == rule_id, f"expected deduplicated single rule, got {rules}"

        # Queue 4 messages across both workers to hold.example.net (2 cancel targets, 2 survivors).
        for idx, rcpt in enumerate(["drop@hold.example.net", "drop@hold.example.net", "keep1@hold.example.net", "keep2@hold.example.net"]):
            p = mk_sub(rcpt, f"Held {idx}", "held")
            s, b = http_req(api_port, "POST", "/v1/submissions", p, dict(api_hdrs, **{"Idempotency-Key": f"mw-hold-{idx}"}))
            assert s in (200, 201, 202), (s, b)

        # Inspect scheduled queue, worker-qualified inspect-message, & ready-q-states across BOTH workers!
        st, body = http_req(api_port, "GET", "/api/admin/inspect-sched-q/v1?queue_name=sender@hold.example.net&want_body=false", headers=admin_hdrs)
        assert st == 200, (st, body)
        qinsp = json.loads(body)
        assert qinsp["num_scheduled"] == 4, f"expected merged num_scheduled=4 across workers, got {qinsp}"
        assert qinsp["messages"], qinsp
        first_mid = qinsp["messages"][0]["id"]
        assert first_mid.startswith("w") and ":" in first_mid, first_mid
        st, mbody = http_req(api_port, "GET", f"/api/admin/inspect-message/v1?id={first_mid}&want_body=false", headers=admin_hdrs)
        assert st == 200, (st, mbody)
        st, body = http_req(api_port, "GET", "/api/admin/ready-q-states/v1", headers=admin_hdrs)
        assert st == 200 and "states_by_ready_queue" in json.loads(body), (st, body)

        # Cancel drop@hold.example.net across BOTH workers!
        st, body = http_req(
            api_port, "POST", "/api/admin/cancel/v1",
            json.dumps({"domain": "hold.example.net", "recipient": "drop@hold.example.net", "reason": "cancelled-in-mw"}),
            admin_hdrs,
        )
        assert st == 200, (st, body)
        cres = json.loads(body)
        assert cres["cancelled"] == 2, f"expected 2 cancelled across workers, got {cres}"

        # Resume hold.example.net and verify only keep1 & keep2 deliver (15 + 2 = 17)!
        st, body = http_req(api_port, "DELETE", "/api/admin/suspend/v1", json.dumps({"id": rule_id}), admin_hdrs)
        assert st == 200, (st, body)
        sink.wait_for(17, seconds=15)
        time.sleep(0.3)
        with sink.lock:
            assert len(sink.mail) == 17, f"expected 17 total deliveries, got {len(sink.mail)}"
            rcpts_seen = [m[1][0].lower() for m in sink.mail]
            assert "drop@hold.example.net" not in rcpts_seen

        # 7. Dynamic suppression shared across both workers (SMTP + HTTP reject!).
        st, body = http_req(
            api_port, "POST", "/api/admin/suppression/v1",
            json.dumps({"recipient": "blocked@example.net", "reason": "complaint"}),
            admin_hdrs,
        )
        assert st == 200, (st, body)
        st, body = http_req(
            api_port, "POST", "/v1/submissions",
            mk_sub("blocked@example.net", "No", "no"),
            dict(api_hdrs, **{"Idempotency-Key": "mw-supp-1"}),
        )
        assert st == 403, f"expected HTTP 403 for suppressed recipient, got {st} {body}"
        smtp_refused = False
        try:
            send_smtp(smtp_plain_port, "alice@example.org", ["blocked@example.net"], "From: alice@example.org\r\nSubject: No\r\n\r\nNo\r\n")
        except smtplib.SMTPRecipientsRefused:
            smtp_refused = True
        assert smtp_refused, "expected SMTP 550 refusal for suppressed recipient in workers=2"

        # 8. Live reload via POST /api/admin/reload/v1 AND SIGHUP (plus 422 rollback!).
        shaping_file.write_text('["default"]\nconnection_limit = 4\n')
        mta.cfg_path.write_text(make_cfg(static_suppressed='["static-ban@example.net"]'))
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", "{}", admin_hdrs)
        assert st == 200, (st, body)
        r1 = json.loads(body)
        assert r1["epoch"] == 1 and r1["shaping_reloaded"] is True, r1

        # Verify reloaded static suppression applies via coordinator HTTP API.
        st, body = http_req(
            api_port, "POST", "/v1/submissions",
            mk_sub("static-ban@example.net", "No", "no"),
            dict(api_hdrs, **{"Idempotency-Key": "mw-static-supp-1"}),
        )
        assert st == 403, f"expected 403 after reload, got {st} {body}"

        # Restart-only change (workers = 3) MUST fail closed with HTTP 422 and keep running!
        mta.cfg_path.write_text(make_cfg().replace("workers = 2", "workers = 3"))
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", "{}", admin_hdrs)
        assert st == 422, (st, body)

        # Valid config + SIGHUP increments epoch to 2.
        mta.cfg_path.write_text(make_cfg())
        mta.proc.send_signal(signal.SIGHUP)
        wait_for(
            lambda: "bloodmta_config_reload_epoch 2" in http_req(api_port, "GET", "/metrics", headers=admin_hdrs)[1],
            timeout=10.0,
            msg="expected SIGHUP reload epoch 2 in /metrics",
        )

        # 9. Aggregated /metrics check (aligned with single-worker metric names).
        st, metrics = http_req(api_port, "GET", "/metrics", headers=admin_hdrs)
        assert st == 200
        for expected_metric in [
            "blodmta_workers 2",
            "blodmta_proxy_protocol_accepted_total 4",
            "blodmta_proxy_protocol_rejected_invalid_total",
            "blodmta_suppression_entries 1",
            "bloodmta_shaping_loaded_rules",
            "blodmta_memory_tracked_bytes",
            "blodmta_memory_inbound_bytes",
            "bloodmta_config_reload_epoch 2",
            "bloodmta_config_reload_errors_total 1",
            'blodmta_log_sink_events_sent_total{sink="nats1",kind="nats"}',
            'blodmta_webhook_events_delivered_total{endpoint="events"}',
        ]:
            assert expected_metric in metrics, f"missing {expected_metric!r} in /metrics:\n{metrics}"

        # 10. Clean SIGTERM drain + SIGKILL restart recovery!
        assert mta.stop(signal.SIGTERM) == 0

        # Restart, suspend a domain, submit 2 messages, SIGKILL, restart, resume, verify delivery!
        mta = MtaProc("mw-parity", make_cfg())
        mta.wait_tcp(api_port)
        st, body = http_req(
            api_port, "POST", "/api/admin/suspend/v1",
            json.dumps({"domain": "crash.example.net", "reason": "sigkill-test", "duration": "5m"}),
            admin_hdrs,
        )
        assert st == 200
        rid = json.loads(body)["id"]
        for i in range(2):
            p = mk_sub(f"c{i}@crash.example.net", "Crash", "survive")
            s, b = http_req(api_port, "POST", "/v1/submissions", p, dict(api_hdrs, **{"Idempotency-Key": f"mw-crash-{i}"}))
            assert s in (200, 201, 202), (s, b)
        mta.stop(signal.SIGKILL)

        mta = MtaProc("mw-parity", make_cfg())
        mta.wait_tcp(api_port)
        st, _ = http_req(api_port, "DELETE", "/api/admin/suspend/v1", json.dumps({"id": rid}), admin_hdrs)
        assert st == 200
        sink.wait_for(19, seconds=15)
        assert mta.stop(signal.SIGTERM) == 0
    finally:
        mta.stop(signal.SIGTERM)
        wh.close()
        nats.shutdown()
        nats.server_close()
        sink.shutdown()
        sink.server_close()
    print("  PASS test_multi_worker_full_parity")


def main():
    try:
        test_lmtp_tcp_mixed_and_recovery()
        test_lmtp_unix_and_implicit_tls()
        test_multi_worker_full_parity()
        print("ALL lmtp_and_multi_worker integration tests PASSED!")
    finally:
        shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    main()
