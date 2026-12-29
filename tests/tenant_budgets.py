#!/usr/bin/env python3
"""Live loopback integration suite for header-selected tenants, per-tenant budgets,
global memory accounting (soft/hard pressure), and crash-safe cancel-by-recipient."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import smtplib
import socket
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlencode

BIN = sys.argv[1] if len(sys.argv) > 1 else ".blood/bloodmta"
CLI = Path(__file__).resolve().parents[1] / "tools" / "queue_cli.py"


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.03)
    raise AssertionError(f"port {port} did not open in time")


def eventually(fn, timeout=10.0, msg="timed out"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if fn():
            return
        time.sleep(0.04)
    raise AssertionError(msg)


class ControllableSink:
    """Loopback SMTP receiver with optional per-recipient hold/delay and concurrency tracking."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop_ev = threading.Event()
        self.lock = threading.Lock()
        self.mail = []  # list of (mail_from, rcpt_to, raw_bytes)
        self.hold_rcpt_prefix = None
        self.release_ev = threading.Event()
        self.release_ev.set()
        self.in_flight = {}
        self.max_in_flight = {}
        self.refuse_temp = False
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    def _accept_loop(self):
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        conn.settimeout(10.0)
        try:
            f = conn.makefile("rwb", buffering=0)
            f.write(b"220 sink.example.test ESMTP\r\n")
            mail_from = ""
            rcpt_to = ""
            while not self.stop_ev.is_set():
                line = f.readline()
                if not line:
                    break
                upper = line.upper()
                if upper.startswith(b"EHLO ") or upper.startswith(b"HELO "):
                    f.write(b"250-sink.example.test\r\n250 SIZE 52428800\r\n")
                elif upper.startswith(b"MAIL FROM:"):
                    mail_from = line.decode("utf-8", "replace").strip()
                    f.write(b"250 2.1.0 OK\r\n")
                elif upper.startswith(b"RCPT TO:"):
                    rcpt_to = line.decode("utf-8", "replace").split(":", 1)[1].strip().strip("<>")
                    f.write(b"250 2.1.5 OK\r\n")
                elif upper.startswith(b"DATA"):
                    f.write(b"354 Go ahead\r\n")
                    chunks = []
                    while True:
                        dline = f.readline()
                        if not dline or dline == b".\r\n":
                            break
                        if dline.startswith(b".."):
                            dline = dline[1:]
                        chunks.append(dline)
                    raw = b"".join(chunks)
                    bucket = rcpt_to.split("@")[0].split("-")[0] if "@" in rcpt_to else "other"
                    with self.lock:
                        cur = self.in_flight.get(bucket, 0) + 1
                        self.in_flight[bucket] = cur
                        if cur > self.max_in_flight.get(bucket, 0):
                            self.max_in_flight[bucket] = cur
                    try:
                        if self.hold_rcpt_prefix and rcpt_to.startswith(self.hold_rcpt_prefix):
                            self.release_ev.wait(timeout=8.0)
                    finally:
                        with self.lock:
                            self.in_flight[bucket] = max(0, self.in_flight.get(bucket, 1) - 1)
                    if self.refuse_temp:
                        f.write(b"451 4.3.0 Try later\r\n")
                    else:
                        with self.lock:
                            self.mail.append((mail_from, rcpt_to, raw))
                        f.write(b"250 2.0.0 OK\r\n")
                elif upper.startswith(b"RSET"):
                    mail_from = rcpt_to = ""
                    f.write(b"250 OK\r\n")
                elif upper.startswith(b"QUIT"):
                    f.write(b"221 Bye\r\n")
                    break
                else:
                    f.write(b"500 Unknown\r\n")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.release_ev.set()
        self.stop_ev.set()
        try:
            self.sock.close()
        except OSError:
            pass


class LiveServer:
    def __init__(self, workdir, smtp_port, api_port, sink_port, extra_toml):
        self.dir = Path(workdir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.smtp_port = smtp_port
        self.api_port = api_port
        self.api_token = "bm1_" + secrets.token_hex(32)
        self.admin_token = "bm1_" + secrets.token_hex(32)
        api_hash = hashlib.sha256(self.api_token.encode()).hexdigest()
        admin_hash = hashlib.sha256(self.admin_token.encode()).hexdigest()
        self.config = self.dir / "bloodmta.toml"
        self.spool = self.dir / "spool"
        self.config.write_text(f"""
hostname = "mx.example.org"
listen = ["127.0.0.1:{smtp_port}"]
relay_from = ["127.0.0.1"]
smart_host = "127.0.0.1"
remote_port = {sink_port}
outbound_tls = "off"
spool = "{self.spool}"

[retry]
first_seconds = 60
longest_seconds = 120
give_up_seconds = 3600

[api]
port = {api_port}
username = "demo"
token_sha256 = "{api_hash}"
sender_domains = ["example.org"]
journal_receipts = true
admin_token_sha256 = "{admin_hash}"
queue_labels = true
expire_campaign = "expire-fast"
{extra_toml}
""")
        self.proc = None
        self.stdout_path = self.dir / "events.jsonl"
        self.stderr_path = self.dir / "stderr.log"

    def start(self):
        self.out_f = open(self.stdout_path, "ab")
        self.err_f = open(self.stderr_path, "ab")
        self.proc = subprocess.Popen(
            [BIN, "serve", str(self.config)],
            stdout=self.out_f,
            stderr=self.err_f,
        )
        wait_port(self.smtp_port)
        wait_port(self.api_port)

    def stop(self, sig=signal.SIGTERM):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.send_signal(sig)
            try:
                self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.proc = None
        for f in (getattr(self, "out_f", None), getattr(self, "err_f", None)):
            if f:
                f.close()

    def events(self):
        if not self.stdout_path.exists():
            return []
        out = []
        for line in self.stdout_path.read_text(errors="replace").splitlines():
            line = line.strip()
            if line.startswith("{"):
                out.append(json.loads(line))
        return out

    def http(self, method, path, body=None, *, admin=False, key=None):
        token = self.admin_token if admin else self.api_token
        headers = {"Authorization": "Bearer " + token, "Connection": "close"}
        if key is not None:
            headers["Idempotency-Key"] = key
        raw = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        conn = http.client.HTTPConnection("127.0.0.1", self.api_port, timeout=5)
        try:
            conn.request(method, path, body=raw, headers=headers)
            with conn.getresponse() as r:
                data = r.read()
                return r.status, data
        finally:
            conn.close()


def send_smtp(port, sender, rcpts, raw_msg):
    with smtplib.SMTP("127.0.0.1", port, timeout=5) as c:
        c.ehlo("client.example.org")
        c.sendmail(sender, rcpts, raw_msg)


def test_header_tenants_and_stripping():
    tmp = tempfile.mkdtemp(prefix="bm-hdr-")
    sink = ControllableSink()
    srv = LiveServer(tmp, free_port(), free_port(), sink.port, """
[tenant_headers]
enabled = true
tenant_header = "X-Tenant"
campaign_header = "X-Campaign"
strip_headers = true
allowlist = ["acme", "beta"]
default_tenant = "acme"
strict = true
""")
    try:
        srv.start()
        # Hold queue c1:beta@target.test so we can inspect header-selected labels in queue!
        st, raw = srv.http("POST", "/api/admin/suspend/v1", {
            "tenant": "beta", "campaign": "c1", "domain": "target.test",
            "duration": "60s", "reason": "inspect",
        }, admin=True)
        assert st == 200, (st, raw)
        hold_id = json.loads(raw)["id"]

        # SMTP message with X-Tenant: beta, X-Campaign: c1
        send_smtp(srv.smtp_port, "s@example.org", ["u1@target.test"],
                  "From: s@example.org\r\nX-Tenant: beta\r\nX-Campaign: c1\r\nSubject: hdr\r\n\r\nBody\r\n")
        st, raw = srv.http("GET", "/api/admin/inspect-sched-q/v1?queue_name=" + urlencode({"q": "c1:beta@target.test"})[2:], admin=True)
        assert st == 200, (st, raw)
        assert json.loads(raw)["num_scheduled"] == 1

        # Strict mode rejects unlisted tenant via SMTP (550) and HTTP (422)
        try:
            send_smtp(srv.smtp_port, "s@example.org", ["u2@target.test"],
                      "From: s@example.org\r\nX-Tenant: intruder\r\nSubject: bad\r\n\r\nBody\r\n")
            raise AssertionError("expected SMTP 550 for unlisted tenant")
        except smtplib.SMTPDataError as e:
            assert e.smtp_code == 550, e

        st, raw = srv.http("POST", "/v1/submissions", {
            "envelope_sender": "s@example.org",
            "recipients": [{"email": "u2@target.test"}],
            "content": "From: s@example.org\r\nX-Tenant: intruder\r\nSubject: bad\r\n\r\nBody\r\n",
        }, key="bad-hdr-1")
        assert st == 422 and json.loads(raw)["code"] == "tenant_not_allowed", (st, raw)

        # Resume hold and verify outbound wire stripped X-Tenant and X-Campaign!
        st, _ = srv.http("DELETE", "/api/admin/suspend/v1", {"id": hold_id}, admin=True)
        assert st == 200
        eventually(lambda: len(sink.mail) == 1, msg="expected stripped message delivery")
        _, rcpt, wire = sink.mail[0]
        assert rcpt == "u1@target.test"
        head = wire.split(b"\r\n\r\n", 1)[0].lower()
        assert b"x-tenant:" not in head and b"x-campaign:" not in head, wire
    finally:
        srv.stop()
        sink.close()
        shutil.rmtree(tmp, ignore_errors=True)


def test_per_tenant_budgets_and_noisy_isolation():
    tmp = tempfile.mkdtemp(prefix="bm-budgets-")
    sink = ControllableSink()
    srv = LiveServer(tmp, free_port(), free_port(), sink.port, """
[limits]
connections = 6

[tenant_headers]
enabled = true
tenant_header = "X-Tenant"

[tenant_defaults]
max_queued = 20
max_connections = 2

[[tenant]]
name = "noisy"
max_queued = 3
max_queued_bytes = 50000
max_ready = 2
max_connections = 1
weight = 1

[[tenant]]
name = "quiet"
max_queued = 20
max_connections = 3
weight = 3
""")
    try:
        srv.start()
        # Hold noisy deliveries at the sink so noisy's 1 allowed connection stays busy.
        sink.hold_rcpt_prefix = "noisy-"
        sink.release_ev.clear()

        # Enqueue 3 messages for noisy (reaches max_queued = 3).
        for i in range(3):
            send_smtp(srv.smtp_port, "s@example.org", [f"noisy-{i}@target.test"],
                      f"From: s@example.org\r\nX-Tenant: noisy\r\nSubject: n{i}\r\n\r\nBody {i}\r\n")

        # 4th message for noisy must be rejected (SMTP 452 & HTTP 429)!
        try:
            send_smtp(srv.smtp_port, "s@example.org", ["noisy-over@target.test"],
                      "From: s@example.org\r\nX-Tenant: noisy\r\nSubject: over\r\n\r\nBody\r\n")
            raise AssertionError("expected SMTP 452 for noisy max_queued")
        except smtplib.SMTPDataError as e:
            assert e.smtp_code == 452, e

        st, raw = srv.http("POST", "/v1/submissions", {
            "envelope_sender": "s@example.org",
            "recipients": [{"email": "noisy-http@target.test"}],
            "content": {"subject": "over", "text": "body"},
            "queue_tenant": "noisy",
        }, key="noisy-over-http")
        assert st == 429 and json.loads(raw)["code"] == "tenant_queue_limit", (st, raw)

        # Wait until noisy has 1 message in-flight at the sink.
        eventually(lambda: sink.in_flight.get("noisy", 0) == 1, msg="noisy did not start 1 in-flight")
        time.sleep(0.15)
        # Verify noisy NEVER exceeded its max_connections = 1!
        assert sink.max_in_flight.get("noisy", 0) == 1, sink.max_in_flight

        # Now submit 4 messages for quiet on the SAME shared smart-host: quiet must deliver IMMEDIATELY!
        for i in range(4):
            send_smtp(srv.smtp_port, "s@example.org", [f"quiet-{i}@target.test"],
                      f"From: s@example.org\r\nX-Tenant: quiet\r\nSubject: q{i}\r\n\r\nBody {i}\r\n")
        eventually(lambda: sum(1 for _, r, _ in sink.mail if r.startswith("quiet-")) == 4,
                   msg="quiet tenant was starved by noisy tenant!")

        # Check Prometheus metrics include tenant gauges and rejection counter!
        st, metrics = srv.http("GET", "/metrics", admin=True)
        assert st == 200
        mtxt = metrics.decode()
        assert 'blodmta_tenant_queued_messages{tenant="noisy"}' in mtxt, mtxt
        assert 'blodmta_tenant_rejected_total{tenant="noisy",reason="max_queued"} 2' in mtxt, mtxt

        # Release noisy deliveries and confirm all 3 noisy messages deliver cleanly!
        sink.release_ev.set()
        eventually(lambda: sum(1 for _, r, _ in sink.mail if r.startswith("noisy-")) == 3,
                   msg="noisy messages did not finish after release")
    finally:
        srv.stop()
        sink.close()
        shutil.rmtree(tmp, ignore_errors=True)


def test_memory_soft_and_hard_pressure():
    tmp = tempfile.mkdtemp(prefix="bm-mem-")
    sink = ControllableSink()
    # First test live Linux RSS reporting with normal headroom.
    srv_rss = LiveServer(tmp + "-rss", free_port(), free_port(), sink.port, """
[memory]
soft_limit = 536870912
hard_limit = 1073741824
use_rss = true
check_interval_ms = 25
""")
    Path(tmp + "-rss").mkdir(parents=True, exist_ok=True)
    try:
        srv_rss.start()
        st, raw = srv_rss.http("GET", "/api/admin/memory/stats", admin=True)
        assert st == 200, (st, raw)
        stats = json.loads(raw)
        assert stats["state"] == "normal", stats
        if Path("/proc/self/status").exists():
            assert stats["rss_bytes"] > 0, stats
        assert stats["tracked_bytes"] >= 0, stats
        st, raw = srv_rss.http("GET", "/v1/health")
        assert st == 200 and json.loads(raw)["memory"]["state"] == "normal", (st, raw)
        st, mraw = srv_rss.http("GET", "/metrics", admin=True)
        assert st == 200 and b"blodmta_memory_rss_bytes" in mraw and b"blodmta_memory_soft_limit_bytes 536870912" in mraw
    finally:
        srv_rss.stop()
        shutil.rmtree(tmp + "-rss", ignore_errors=True)

    # Next test deterministic tracked-buffer Soft -> Hard -> Normal recovery!
    # With soft=180 KiB, hard=360 KiB, low_thresh=150 KiB (use_rss=false):
    # - A single 420 KiB SMTP body exceeds hard_limit at DATA staging -> 452!
    # - Holding two 200 KiB outbound flights at the sink crosses soft then hard -> blocks
    #   new HTTP (503) & SMTP (421) intake while draining recovers back to normal!
    Path(tmp).mkdir(parents=True, exist_ok=True)
    srv = LiveServer(tmp, free_port(), free_port(), sink.port, """
[memory]
soft_limit = 180000
hard_limit = 360000
low_thresh = 150000
use_rss = false
check_interval_ms = 20
soft_ready_cap = 2
""")
    try:
        srv.start()
        st, raw = srv.http("GET", "/api/admin/memory/stats", admin=True)
        assert st == 200
        base = json.loads(raw)
        assert base["state"] == "normal", base

        # 1) A single message whose inbound buffer exceeds hard_limit gets SMTP 452 immediately!
        huge_payload = "From: s@example.org\r\nSubject: huge\r\n\r\n" + ("H" * 420000) + "\r\n"
        try:
            send_smtp(srv.smtp_port, "s@example.org", ["huge@target.test"], huge_payload)
            raise AssertionError("expected SMTP 452 for huge message exceeding hard_limit")
        except smtplib.SMTPDataError as e:
            assert e.smtp_code == 452, e
        # Wait for inbound buffer release to recover back to normal.
        eventually(lambda: json.loads(srv.http("GET", "/api/admin/memory/stats", admin=True)[1])["state"] == "normal",
                   msg="did not recover to normal after 452 rejection")

        # 2) Hold two 200 KiB messages in concurrent outbound flights -> crosses soft then hard!
        sink.hold_rcpt_prefix = "big-"
        sink.release_ev.clear()
        med_payload = "From: s@example.org\r\nSubject: med\r\n\r\n" + ("A" * 200000) + "\r\n"
        send_smtp(srv.smtp_port, "s@example.org", ["big-1@target.test"], med_payload)
        eventually(lambda: sink.in_flight.get("big", 0) == 1, msg="big-1 did not reach sink")
        eventually(lambda: json.loads(srv.http("GET", "/api/admin/memory/stats", admin=True)[1])["state"] == "soft",
                   msg="memory pressure did not reach soft state")

        send_smtp(srv.smtp_port, "s@example.org", ["big-2@target.test"], med_payload)
        eventually(lambda: sink.in_flight.get("big", 0) == 2, msg="big-2 did not reach sink")
        eventually(lambda: json.loads(srv.http("GET", "/api/admin/memory/stats", admin=True)[1])["state"] == "hard",
                   msg="memory pressure did not reach hard state")

        # Under Hard pressure: /v1/health and /api/check-liveness/v1 return 503,
        # HTTP submission returns 503 memory_limit_exceeded, and SMTP MAIL returns 421!
        st, raw = srv.http("GET", "/v1/health")
        assert st == 503 and json.loads(raw)["ready"] is False, (st, raw)
        st, _ = srv.http("GET", "/api/check-liveness/v1", admin=True)
        assert st == 503
        st, raw = srv.http("POST", "/v1/submissions", {
            "envelope_sender": "s@example.org",
            "recipients": [{"email": "blocked@target.test"}],
            "content": {"subject": "blocked", "text": "hi"},
        }, key="mem-blocked-1")
        assert st == 503 and json.loads(raw)["code"] == "memory_limit_exceeded", (st, raw)

        with smtplib.SMTP("127.0.0.1", srv.smtp_port, timeout=5) as c:
            c.ehlo("client.example.org")
            code, _ = c.mail("s@example.org")
            assert code == 421, code

        st, raw = srv.http("GET", "/api/admin/memory/stats", admin=True)
        stats = json.loads(raw)
        assert stats["soft_evictions"] >= 1 and stats["hard_rejections"] >= 2, stats

        # Release the held outbound delivery -> memory drops below low_thresh -> recovers to normal!
        sink.release_ev.set()
        eventually(lambda: any(r == "big-1@target.test" for _, r, _ in sink.mail), msg="big message did not drain")
        eventually(lambda: json.loads(srv.http("GET", "/api/admin/memory/stats", admin=True)[1])["state"] == "normal",
                   msg="memory pressure did not recover to normal after drain")

        # Intake works again!
        st, raw = srv.http("POST", "/v1/submissions", {
            "envelope_sender": "s@example.org",
            "recipients": [{"email": "after@target.test"}],
            "content": {"subject": "ok", "text": "recovered"},
        }, key="mem-recovered-1")
        assert st == 201, (st, raw)
        eventually(lambda: any(r == "after@target.test" for _, r, _ in sink.mail), msg="post-recovery mail not delivered")
    finally:
        srv.stop()
        sink.close()
        shutil.rmtree(tmp, ignore_errors=True)


def test_cancel_by_recipient_and_sigkill_durability():
    tmp = tempfile.mkdtemp(prefix="bm-cancel-")
    sink = ControllableSink()
    srv = LiveServer(tmp, free_port(), free_port(), sink.port, "")
    try:
        srv.start()
        # Hold target.test so messages stay queued while we test cancel-by-recipient!
        st, raw = srv.http("POST", "/api/admin/suspend/v1", {
            "domain": "target.test", "duration": "60s", "reason": "queue hold",
        }, admin=True)
        assert st == 200, (st, raw)
        hold_id = json.loads(raw)["id"]

        # Submit messages to alice, bob, carol under tenant "acme" and alice under tenant "beta".
        st, raw = srv.http("POST", "/v1/submissions", {
            "envelope_sender": "s@example.org",
            "recipients": [
                {"email": "Alice@target.test"},
                {"email": "bob@target.test"},
                {"email": "carol@target.test"},
            ],
            "content": {"subject": "batch1", "text": "hello"},
            "queue_tenant": "acme",
        }, key="cancel-batch-1")
        assert st == 201, (st, raw)
        st, raw = srv.http("POST", "/v1/submissions", {
            "envelope_sender": "s@example.org",
            "recipients": [{"email": "alice@target.test"}],
            "content": {"subject": "batch2", "text": "hello"},
            "queue_tenant": "beta",
        }, key="cancel-batch-2")
        assert st == 201, (st, raw)

        # Cancel alice@target.test ONLY under tenant "acme" via CLI!
        env = dict(os.environ, BLOODMTA_ADMIN_TOKEN=srv.admin_token)
        run = subprocess.run(
            [sys.executable, "-B", str(CLI), "--port", str(srv.api_port),
             "cancel", "alice@target.test", "user unsubscribed", "--tenant", "acme"],
            env=env, capture_output=True, text=True, timeout=10,
        )
        assert run.returncode == 0, (run.returncode, run.stdout, run.stderr)
        cli_out = json.loads(run.stdout)
        assert cli_out["cancelled"] == 1 and len(cli_out["ids"]) == 1 and cli_out["truncated"] is False, cli_out

        # Cancel carol@target.test with suppress_logging = true via HTTP API.
        st, raw = srv.http("POST", "/api/admin/cancel/v1", {
            "recipient": "carol@target.test",
            "reason": "silent cancel",
            "suppress_logging": True,
        }, admin=True)
        assert st == 200 and json.loads(raw)["cancelled"] == 1, (st, raw)

        # Verify events.jsonl logged admin_bounce for Alice (acme) and suppressed Carol.
        eventually(lambda: any(e.get("event") == "admin_bounce" and e.get("to") == "Alice@target.test" for e in srv.events()),
                   msg="missing admin_bounce event for Alice")
        assert not any(e.get("event") == "admin_bounce" and e.get("to") == "carol@target.test" for e in srv.events())

        # Hard crash with SIGKILL and restart!
        srv.stop(signal.SIGKILL)
        srv.start()

        # Release the hold after restart and verify ONLY bob (acme) and alice (beta) deliver!
        st, _ = srv.http("DELETE", "/api/admin/suspend/v1", {"id": hold_id}, admin=True)
        assert st == 200
        eventually(lambda: len(sink.mail) == 2, msg="expected exactly 2 surviving messages after SIGKILL")
        time.sleep(0.3)
        assert len(sink.mail) == 2, [r for _, r, _ in sink.mail]
        rcpts = sorted(r for _, r, _ in sink.mail)
        assert rcpts == ["alice@target.test", "bob@target.test"], rcpts

        # Verify recipient-scoped bounce rule via POST /api/admin/bounce/v1 spares neighbors.
        st, raw = srv.http("POST", "/api/admin/bounce/v1", {
            "recipient": "blocked-live@target.test",
            "reason": "temporary block",
            "duration": "30s",
        }, admin=True)
        assert st == 200, (st, raw)
        rule_id = json.loads(raw)["id"]
        st, lst = srv.http("GET", "/api/admin/bounce/v1", admin=True)
        assert st == 200 and any(r["id"] == rule_id and r.get("recipient") == "blocked-live@target.test" for r in json.loads(lst))

        st, raw = srv.http("POST", "/v1/submissions", {
            "envelope_sender": "s@example.org",
            "recipients": [{"email": "blocked-live@target.test"}, {"email": "allowed-live@target.test"}],
            "content": {"subject": "live", "text": "hi"},
        }, key="live-rcpt-bounce")
        assert st == 201, (st, raw)
        eventually(lambda: any(r == "allowed-live@target.test" for _, r, _ in sink.mail),
                   msg="neighbor recipient was not delivered")
        eventually(lambda: any(r["id"] == rule_id and r["total_bounced"] == 1
                               for r in json.loads(srv.http("GET", "/api/admin/bounce/v1", admin=True)[1])),
                   msg="recipient-scoped bounce rule did not bounce blocked-live")
        assert not any(r == "blocked-live@target.test" for _, r, _ in sink.mail)
    finally:
        srv.stop()
        sink.close()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    test_header_tenants_and_stripping()
    test_per_tenant_budgets_and_noisy_isolation()
    test_memory_soft_and_hard_pressure()
    test_cancel_by_recipient_and_sigkill_durability()
    print("ok: tenant_budgets")
