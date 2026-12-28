#!/usr/bin/env python3
"""Exercise KumoMTA API parity, pool routing rebind, suppress_logging, metrics and live SMTP trace."""
import base64
import hashlib
import http.client
import json
import os
import secrets
import shutil
import signal
import smtplib
import socket
import ssl
import struct
import subprocess
import time

from api import ApiMta, DIGEST, PORT, POST, TOKEN, request
from e2e import BIN, WORK, Receiver, cleanup_servers
from queue_admin import ADMIN, ADMIN_HASH, QUEUE, SELECTOR, admin, eventually, resume, rule, submit


SMTP_USER = "smtp-trace-user"
SMTP_PASS = "bm1_" + secrets.token_hex(32)
SMTP_PASS_HASH = hashlib.sha256(SMTP_PASS.encode()).hexdigest()


def make_tls_cert(directory):
    cert = os.path.join(directory, "cert.pem")
    key = os.path.join(directory, "key.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", key, "-out", cert,
         "-days", "1", "-nodes", "-subj", "/CN=mx.example.org"],
        check=True, capture_output=True,
    )
    return cert, key


class WsClient:
    """Minimal RFC 6455 client over loopback TCP for live trace testing."""

    def __init__(self, port, path, token):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.sock.settimeout(5)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Authorization: Bearer {token}\r\n"
            f"Connection: Upgrade\r\n"
            f"Upgrade: websocket\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode())
        self.buf = b""
        while b"\r\n\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            assert chunk, "closed before WebSocket handshake"
            self.buf += chunk
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        lines = head.decode().split("\r\n")
        self.status = int(lines[0].split(" ")[1])
        headers = {k.lower(): v.strip() for k, _, v in (l.partition(":") for l in lines[1:]) if _}
        if self.status == 101:
            expected = base64.b64encode(
                hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
            ).decode()
            assert headers.get("sec-websocket-accept") == expected, headers

    def send_text(self, text):
        data = text.encode()
        mask = os.urandom(4)
        header = bytearray([0x81])
        if len(data) < 126:
            header.append(0x80 | len(data))
        else:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", len(data)))
        header.extend(mask)
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
        self.sock.sendall(bytes(header) + masked)

    def _read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(4096)
            if not chunk:
                return None
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv_frame(self, timeout=3.0):
        self.sock.settimeout(timeout)
        hdr = self._read_exact(2)
        if hdr is None:
            return None
        b0, b1 = hdr[0], hdr[1]
        opcode = b0 & 0x0F
        plen = b1 & 0x7F
        if plen == 126:
            plen = struct.unpack("!H", self._read_exact(2))[0]
        elif plen == 127:
            plen = struct.unpack("!Q", self._read_exact(8))[0]
        payload = self._read_exact(plen)
        return opcode, payload

    def recv_events(self, until, timeout=5.0):
        events = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            left = max(0.05, deadline - time.monotonic())
            try:
                frame = self.recv_frame(timeout=left)
            except socket.timeout:
                break
            if frame is None:
                break
            opcode, payload = frame
            if opcode == 8:
                break
            if opcode == 1:
                events.append(json.loads(payload.decode()))
                if until(events):
                    break
        return events

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def raw_get(path, token=ADMIN):
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=5)
    try:
        conn.request("GET", path, headers={"Authorization": "Bearer " + token})
        with conn.getresponse() as r:
            return r.status, r.getheader("Content-Type"), r.read().decode()
    finally:
        conn.close()


def exercise():
    tls_dir = os.path.join(WORK, "tls")
    os.makedirs(tls_dir, exist_ok=True)
    cert, key = make_tls_cert(tls_dir)
    extra = f"""
[tls]
cert_file = "{cert}"
key_file = "{key}"

[[auth]]
username = "{SMTP_USER}"
token_sha256 = "{SMTP_PASS_HASH}"
sender_domains = ["example.org"]

[[source]]
name = "s1"
ehlo = "s1.out.example.org"

[[source]]
name = "s2"
ehlo = "s2.out.example.org"

[[pool]]
name = "primary"
sources = {{ s1 = 1 }}

[[pool]]
name = "backup"
sources = {{ s2 = 1 }}
default = false

[api]
port = {PORT}
username = "demo"
token_sha256 = "{DIGEST}"
sender_domains = ["example.org"]
journal_receipts = true
admin_token_sha256 = "{ADMIN_HASH}"
queue_labels = true
expire_campaign = "expire-fast"
"""
    with Receiver(0) as sink:
        m = ApiMta("trace-admin", sink.server_address[1], extra=extra)
        # 1. check-liveness and machine-info compatibility.
        st, ctype, body = raw_get("/api/check-liveness/v1")
        assert st == 200 and body == "OK" and "text/plain" in ctype, (st, ctype, body)
        assert raw_get("/api/check-liveness/v1", token=TOKEN)[0] == 401
        info = admin("/api/machine-info")
        for k in ("version", "hostname", "process_kind", "platform", "os_version",
                  "node_id", "online_since", "num_cores", "total_memory_bytes"):
            assert k in info, (k, info)
        assert info["process_kind"] == "bloodmta"

        # 2. Clear rejection of unsupported fields (never ignored).
        err = admin("rebind", {**SELECTOR, "data": {"campaign": "x"}, "trigger_rebind_event": True, "reason": "r"}, status=400)
        assert err["code"] == "unsupported_field" and err["field"] == "trigger_rebind_event", err
        err2 = admin("rebind", {**SELECTOR, "data": {"egress_pool": "missing"}, "reason": "r"}, status=400)
        assert err2["code"] == "unknown_pool" and err2["field"] == "data.egress_pool", err2
        err3 = admin("inspect-message", id="1", want_body="true", status=400)
        assert err3["code"] == "unsupported_field" and err3["field"] == "want_body", err3
        err4 = admin("trace-smtp-server", status=426)
        assert err4["code"] == "upgrade_required", err4

        # 3. Routing change: move queued mail from primary (s1) to backup (s2) across SIGKILL.
        hold = rule("suspend", "2m", **SELECTOR)
        msg_id = submit("poolmove")
        sched = admin("inspect-sched-q", queue_name=QUEUE)
        assert "last_changed" in sched and "retry_interval" in sched["queue_config"]
        # Rebind to backup pool with suppress_logging = true.
        rebound = admin("rebind", {**SELECTOR, "data": {"egress_pool": "backup"},
                                   "reason": "move to backup pool", "suppress_logging": True})
        assert rebound == {"rebound": 1}
        assert len(m.events("admin_rebind")) == 0
        insp = admin("inspect-message", id=msg_id)
        assert insp["message"]["meta"]["egress_pool"] == "backup"
        # Survive SIGKILL and deliver via s2's EHLO.
        m.stop(signal.SIGKILL)
        m.log.close()
        m.start()
        # Verify outbound live trace captures delivery on backup pool with body hidden by default.
        out_ws = WsClient(PORT, "/api/admin/trace-smtp-client/v1", ADMIN)
        assert out_ws.status == 101
        out_ws.send_text(json.dumps({"egress_pool": "backup", "only_new": True}))
        time.sleep(0.05)
        resume("suspend", hold)
        sink.wait_for(1)
        assert sink.clients[-1][1] == "s2.out.example.org", sink.clients
        out_events = out_ws.recv_events(lambda evs: any(e.get("kind") == "Closed" for e in evs))
        out_ws.close()
        assert any(e.get("kind") == "Connected" and e.get("egress_pool") == "backup" for e in out_events), out_events
        assert any(e.get("kind") == "Write" and "EHLO s2.out.example.org" in e.get("payload", "") for e in out_events), out_events
        msg_data = [e for e in out_events if e.get("kind") == "MessageData"]
        assert msg_data and all(e.get("redacted") is True for e in msg_data), msg_data
        assert all("poolmove" not in e.get("payload", "") for e in msg_data)

        # 4. Suppress logging on bounce across restart + routing_domain selector.
        hold2 = rule("suspend", "2m", **SELECTOR)
        submit("silent1")
        assert admin("rebind", {**SELECTOR, "data": {"routing_domain": "alt.example.org"},
                                "reason": "set rd", "suppress_logging": True}) == {"rebound": 1}
        bounce_id = admin("bounce", {"routing_domain": "alt.example.org", "reason": "quiet bounce",
                                     "duration": "1m 30s", "suppress_logging": True})["id"]
        eventually(lambda: admin("bounce")[0]["total_bounced"] == 1)
        assert len(m.events("admin_bounce")) == 0
        m.stop()
        m.log.close()
        m.start()
        submit("silent2")
        assert admin("rebind", {**SELECTOR, "data": {"routing_domain": "alt.example.org"},
                                "reason": "set rd2", "suppress_logging": True}) == {"rebound": 1}
        eventually(lambda: admin("bounce")[0]["total_bounced"] == 2)
        assert len(m.events("admin_bounce")) == 0
        resume("bounce", bounce_id)
        resume("suspend", hold2)

        # 5. Live inbound SMTP trace: AUTH credentials ALWAYS redacted, body hidden by default,
        #    explicit include_body=true previews body, and concurrent subscriber cap enforced.
        in_hidden = WsClient(PORT, "/api/admin/trace-smtp-server/v1", ADMIN)
        assert in_hidden.status == 101
        in_hidden.send_text(json.dumps({"source_addr": ["127.0.0.1"], "only_new": True}))
        in_body = WsClient(PORT, "/api/admin/trace-smtp-server/v1", ADMIN)
        assert in_body.status == 101
        in_body.send_text(json.dumps({"source_addr": ["127.0.0.0/8"], "include_body": True, "only_new": True}))
        in_nomatch = WsClient(PORT, "/api/admin/trace-smtp-server/v1", ADMIN)
        assert in_nomatch.status == 101
        in_nomatch.send_text(json.dumps({"source_addr": ["192.0.2.0/24"]}))
        in_fourth = WsClient(PORT, "/api/admin/trace-smtp-server/v1", ADMIN)
        assert in_fourth.status == 101
        in_fourth.send_text(json.dumps({}))
        # 5th concurrent tracer hits MAX_TRACERS (4) -> 503.
        fifth = WsClient(PORT, "/api/admin/trace-smtp-server/v1", ADMIN)
        assert fifth.status == 503, fifth.status
        fifth.close()
        time.sleep(0.05)

        secret_body = "TOP_SECRET_BODY_MARKER_9911"
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with smtplib.SMTP("127.0.0.1", m.port, timeout=5) as c:
            c.ehlo("client.example.org")
            c.starttls(context=ctx)
            c.ehlo("client.example.org")
            c.login(SMTP_USER, SMTP_PASS)
            c.sendmail("ann@example.org", ["traced@target.test"],
                       f"From: ann@example.org\r\nTo: traced@target.test\r\nSubject: trace\r\n\r\n{secret_body}\r\n")
        sink.wait_for(2)

        hidden_evs = in_hidden.recv_events(lambda evs: any(e.get("kind") == "Closed" for e in evs))
        body_evs = in_body.recv_events(lambda evs: any(e.get("kind") == "Closed" for e in evs))
        nomatch_evs = in_nomatch.recv_events(lambda evs: len(evs) > 0, timeout=0.3)
        in_hidden.close()
        in_body.close()
        in_nomatch.close()
        in_fourth.close()

        assert not nomatch_evs, nomatch_evs
        assert any(e.get("kind") == "TlsStarted" for e in hidden_evs), hidden_evs
        assert any(e.get("kind") == "Read" and e.get("payload") == "AUTH [redacted]" and e.get("redacted") is True for e in hidden_evs), hidden_evs
        # Neither subscriber may EVER see the SMTP password or base64 credential.
        raw_all = json.dumps(hidden_evs + body_evs)
        assert SMTP_PASS not in raw_all and base64.b64encode(SMTP_PASS.encode()).decode() not in raw_all
        assert ADMIN not in raw_all and TOKEN not in raw_all
        # Default subscriber hides body; include_body=true subscriber sees it.
        assert secret_body not in json.dumps(hidden_evs)
        assert any(e.get("kind") == "MessageData" and e.get("redacted") is True for e in hidden_evs), hidden_evs
        assert any(e.get("kind") == "MessageData" and e.get("redacted") is False and secret_body in e.get("payload", "") for e in body_evs), body_evs

        # 6. Prometheus metrics reflect real traffic (received, delivered, transfail, fail, connections).
        sink.rules["defer@target.test"] = ["451 4.7.0 try again"] * 5
        sink.rules["reject@target.test"] = ["550 5.1.1 no such user"]
        submit("defer")
        submit("reject")
        eventually(lambda: len(m.events("deferred")) >= 1 and len(m.events("bounced")) >= 1)
        prom = admin("/metrics")
        assert 'total_messages_received{service="esmtp_listener"} 1\n' in prom, prom
        assert 'total_messages_received{service="http_listener"} 3\n' in prom or 'total_messages_received{service="http_listener"} 2\n' in prom, prom
        assert 'total_messages_delivered{service="smtp_client"} 1\n' in prom or 'total_messages_delivered{service="smtp_client"} 2\n' in prom, prom
        assert 'total_messages_transfail{service="smtp_client"} ' in prom and 'total_messages_transfail{service="smtp_client"} 0\n' not in prom, prom
        assert 'total_messages_fail{service="smtp_client"} ' in prom and 'total_messages_fail{service="smtp_client"} 0\n' not in prom, prom
        assert 'connection_count{service="esmtp_listener"} ' in prom
        esmtp_conns = [int(line.split()[-1]) for line in prom.splitlines()
                       if line.startswith('total_connection_count{service="esmtp_listener"} ')]
        assert len(esmtp_conns) == 1 and esmtp_conns[0] >= 1, prom
        smtp_out_conns = [int(line.split()[-1]) for line in prom.splitlines()
                          if line.startswith('total_connection_count{service="smtp_client"} ')]
        assert len(smtp_out_conns) == 1 and smtp_out_conns[0] >= 1, prom

        m.stop()
        m.log.close()
    print("KumoMTA parity, pool routing rebind, suppress_logging, Prometheus metrics and live SMTP tracing passed")


if __name__ == "__main__":
    try:
        exercise()
    finally:
        cleanup_servers()
        shutil.rmtree(WORK)
