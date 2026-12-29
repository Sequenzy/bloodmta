#!/usr/bin/env python3
"""Real-socket loopback integration tests for HAProxy PROXY protocol (v1/v2) and SOCKS5 egress."""
import hashlib
import http.client
import json
import os
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time

from e2e import BIN, FakeDns, Receiver, WORK, certificate, cleanup_servers, free_port, message, servers

V2_SIG = b"\x0d\x0a\x0d\x0a\x00\x0d\x0a\x51\x55\x49\x54\x0a"


def make_v2_ipv4(src_ip, dst_ip, src_port, dst_port, tlvs=b""):
    payload = socket.inet_aton(src_ip) + socket.inet_aton(dst_ip) + struct.pack("!HH", src_port, dst_port) + tlvs
    return V2_SIG + bytes([0x21, 0x11]) + struct.pack("!H", len(payload)) + payload


def make_v2_ipv6(src_ip, dst_ip, src_port, dst_port, tlvs=b""):
    payload = (
        socket.inet_pton(socket.AF_INET6, src_ip)
        + socket.inet_pton(socket.AF_INET6, dst_ip)
        + struct.pack("!HH", src_port, dst_port)
        + tlvs
    )
    return V2_SIG + bytes([0x21, 0x21]) + struct.pack("!H", len(payload)) + payload


def make_v2_local(payload=b""):
    return V2_SIG + bytes([0x20, 0x00]) + struct.pack("!H", len(payload)) + payload


def make_tlv(kind, value):
    return bytes([kind]) + struct.pack("!H", len(value)) + value


class LoopbackSocks5Server(socketserver.ThreadingTCPServer):
    """Minimal RFC 1928 / RFC 1929 SOCKS5 proxy for loopback testing."""
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port, *, auth=None, domain_map=None, delay_greeting=0.0):
        self.auth = auth  # None or (username, password)
        self.domain_map = domain_map or {}
        self.delay_greeting = delay_greeting
        self.lock = threading.Lock()
        self.connections = 0
        self.auth_success = 0
        self.auth_failures = 0
        self.targets = []  # list of (atyp, host_str, port)
        super().__init__(("127.0.0.1", port), Socks5Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


class Socks5Handler(socketserver.BaseRequestHandler):
    def handle(self):
        srv = self.server
        conn = self.request
        conn.settimeout(10)
        with srv.lock:
            srv.connections += 1
        head = recv_exact(conn, 2)
        if not head or head[0] != 0x05:
            return
        methods = recv_exact(conn, head[1])
        if methods is None:
            return
        if srv.auth is not None:
            if 0x02 not in methods:
                conn.sendall(b"\x05\xff")
                return
            conn.sendall(b"\x05\x02")
            ah = recv_exact(conn, 2)
            if not ah or ah[0] != 0x01:
                return
            uname = recv_exact(conn, ah[1])
            plen = recv_exact(conn, 1)
            if uname is None or plen is None:
                return
            passwd = recv_exact(conn, plen[0])
            if passwd is None:
                return
            exp_u, exp_p = srv.auth
            if uname.decode("utf-8", "replace") != exp_u or passwd.decode("utf-8", "replace") != exp_p:
                with srv.lock:
                    srv.auth_failures += 1
                conn.sendall(b"\x01\x01")
                return
            with srv.lock:
                srv.auth_success += 1
            conn.sendall(b"\x01\x00")
        else:
            if 0x00 not in methods:
                conn.sendall(b"\x05\xff")
                return
            conn.sendall(b"\x05\x00")

        req = recv_exact(conn, 4)
        if not req or req[0] != 0x05 or req[1] != 0x01 or req[2] != 0x00:
            conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        atyp = req[3]
        if atyp == 0x01:
            raw = recv_exact(conn, 4)
            host = socket.inet_ntoa(raw)
            connect_host = host
        elif atyp == 0x04:
            raw = recv_exact(conn, 16)
            host = socket.inet_ntop(socket.AF_INET6, raw)
            connect_host = host
        elif atyp == 0x03:
            dlen = recv_exact(conn, 1)
            if not dlen:
                return
            host = recv_exact(conn, dlen[0]).decode("ascii")
            connect_host = srv.domain_map.get(host, host)
        else:
            conn.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        port_raw = recv_exact(conn, 2)
        if not port_raw:
            return
        port = struct.unpack("!H", port_raw)[0]
        with srv.lock:
            srv.targets.append((atyp, host, port))
        try:
            upstream = socket.create_connection((connect_host, port), timeout=5)
        except OSError:
            conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        try:
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", port))
            self._relay(conn, upstream)
        finally:
            upstream.close()

    def _relay(self, a, b):
        def copy(src, dst):
            try:
                while True:
                    data = src.recv(16384)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t1 = threading.Thread(target=copy, args=(a, b), daemon=True)
        t2 = threading.Thread(target=copy, args=(b, a), daemon=True)
        t1.start()
        t2.start()
        t1.join(10)
        t2.join(10)


class CustomMta:
    """Starts BloodMTA with an arbitrary config and waits for the log ready line (safe for PROXY listeners!)."""

    def __init__(self, name, toml_text, *, env=None):
        self.dir = os.path.join(WORK, name)
        os.makedirs(self.dir, exist_ok=True)
        self.config = os.path.join(self.dir, "bloodmta.toml")
        with open(self.config, "w") as f:
            f.write(toml_text.replace("__SPOOL__", f"{self.dir}/spool"))
        self.env = {**os.environ, **(env or {})}
        self.log = open(os.path.join(self.dir, "log"), "ab")
        self.process = subprocess.Popen([BIN, "serve", self.config], stdout=self.log, stderr=self.log, env=self.env)
        servers.append(self.process)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            assert self.process.poll() is None, "BloodMTA died:\n" + self.text()
            if "listening on " in self.text():
                return
            time.sleep(0.01)
        raise AssertionError("BloodMTA did not start listening:\n" + self.text())

    def text(self):
        with open(os.path.join(self.dir, "log")) as f:
            return f.read()

    def events(self, kind):
        found = [json.loads(l) for l in self.text().splitlines() if l.startswith("{")]
        return [e for e in found if e["event"] == kind]

    def stop(self):
        self.process.terminate()
        code = self.process.wait(15)
        self.log.close()
        assert code == 0, f"exit code {code}\n{self.text()}"


def smtp_over_proxy(port, proxy_header, sender, rcpt, body, *, byte_by_byte=False, pipeline_ehlo=False, use_starttls=False):
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.settimeout(10)
    try:
        if byte_by_byte:
            for b in proxy_header:
                s.sendall(bytes([b]))
                time.sleep(0.001)
        elif pipeline_ehlo:
            s.sendall(proxy_header + b"EHLO client.example.org\r\n")
        else:
            s.sendall(proxy_header)
        f = s.makefile("rb")
        banner = f.readline()
        assert banner.startswith(b"220 "), banner
        if not pipeline_ehlo:
            s.sendall(b"EHLO client.example.org\r\n")
        while True:
            line = f.readline()
            assert line.startswith(b"250"), line
            if line[3:4] == b" ":
                break
        if use_starttls:
            s.sendall(b"STARTTLS\r\n")
            tls_resp = f.readline()
            assert tls_resp.startswith(b"220 "), tls_resp
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s, server_hostname="mx.bloodmta.test")
            f = s.makefile("rb")
            s.sendall(b"EHLO client.example.org\r\n")
            while True:
                line = f.readline()
                assert line.startswith(b"250"), line
                if line[3:4] == b" ":
                    break
        s.sendall(f"MAIL FROM:<{sender}>\r\n".encode())
        r = f.readline()
        assert r.startswith(b"250 "), r
        s.sendall(f"RCPT TO:<{rcpt}>\r\n".encode())
        rcpt_resp = f.readline()
        if not rcpt_resp.startswith(b"250 "):
            s.sendall(b"QUIT\r\n")
            return rcpt_resp
        s.sendall(b"DATA\r\n")
        d = f.readline()
        assert d.startswith(b"354 "), d
        s.sendall(body.encode() + b"\r\n.\r\n")
        final = f.readline()
        s.sendall(b"QUIT\r\n")
        return final
    finally:
        s.close()


def test_inbound_proxy_v1_v2_starttls_and_fail_closed():
    sink = Receiver(free_port())
    p_trusted = free_port()
    p_untrusted = free_port()
    api_port = free_port()
    cert, key = certificate("mx.bloodmta.test")
    tok = "bm1_" + "a" * 64
    tok_hash = hashlib.sha256(tok.encode()).hexdigest()

    cfg = f'''
hostname = "mx.bloodmta.test"
listen = ["127.0.0.1:{p_trusted}", "127.0.0.1:{p_untrusted}"]
relay_from = ["198.51.100.0/24", "2001:db8::/32", "127.0.0.1"]
spool = "__SPOOL__"
smart_host = "127.0.0.1"
remote_port = {sink.server_address[1]}

[tls]
cert_file = "{cert}"
key_file = "{key}"

[[proxy_protocol]]
listen = "127.0.0.1:{p_trusted}"
trusted_proxies = ["127.0.0.1/32"]
timeout_ms = 200

[[proxy_protocol]]
listen = "127.0.0.1:{p_untrusted}"
trusted_proxies = ["192.0.2.0/24"]
timeout_ms = 500

[api]
port = {api_port}
username = "api"
token_sha256 = "{tok_hash}"
sender_domains = ["example.org"]
max_receipts = 100
'''
    m = CustomMta("proxy-inbound", cfg)
    try:
        # 1. PROXY v1 TCP4 with 1-byte reads: allowed IP relays & shows in Received + JSONL.
        hdr_v1 = b"PROXY TCP4 198.51.100.42 192.0.2.10 54321 25\r\n"
        resp = smtp_over_proxy(p_trusted, hdr_v1, "ann@example.org", "v1@target.test", message("v1-tcp4"), byte_by_byte=True)
        assert resp.startswith(b"250 "), resp

        # 2. PROXY v1 TCP4 with non-relay IP: denied 550 even though proxy socket is 127.0.0.1 (which IS in relay_from!).
        hdr_denied = b"PROXY TCP4 203.0.113.99 192.0.2.10 54322 25\r\n"
        resp = smtp_over_proxy(p_trusted, hdr_denied, "ann@example.org", "deny@target.test", message("denied"))
        assert resp.startswith(b"550 5.7.1 Relaying denied"), resp

        # 3. PROXY v1 TCP6 allowed IPv6 client.
        hdr_v1_6 = b"PROXY TCP6 2001:db8::42 2001:db8::1 40000 25\r\n"
        resp = smtp_over_proxy(p_trusted, hdr_v1_6, "ann@example.org", "v1-v6@target.test", message("v1-tcp6"))
        assert resp.startswith(b"250 "), resp

        # 4. PROXY v1 UNKNOWN keeps transport peer (127.0.0.1, which is in relay_from).
        resp = smtp_over_proxy(p_trusted, b"PROXY UNKNOWN\r\n", "ann@example.org", "v1-unk@target.test", message("v1-unk"))
        assert resp.startswith(b"250 "), resp

        # 5. PROXY v2 IPv4 + TLVs + pipelined EHLO.
        tlvs = make_tlv(0x01, b"smtp") + make_tlv(0x04, b"\x00\x00\x00")
        hdr_v2 = make_v2_ipv4("198.51.100.77", "192.0.2.10", 41111, 25, tlvs)
        resp = smtp_over_proxy(p_trusted, hdr_v2, "ann@example.org", "v2@target.test", message("v2-tlv"), pipeline_ehlo=True)
        assert resp.startswith(b"250 "), resp

        # 6. PROXY v2 IPv6 + STARTTLS over proxied connection!
        hdr_v2_6 = make_v2_ipv6("2001:db8::42", "2001:db8::1", 42222, 587, make_tlv(0x02, b"mx.example.org"))
        resp = smtp_over_proxy(p_trusted, hdr_v2_6, "ann@example.org", "v2-tls@target.test", message("v2-tls"), use_starttls=True)
        assert resp.startswith(b"250 "), resp

        # 7. PROXY v2 LOCAL preserves transport peer IP.
        resp = smtp_over_proxy(p_trusted, make_v2_local(), "ann@example.org", "v2-local@target.test", message("v2-local"))
        assert resp.startswith(b"250 "), resp

        # 8. Untrusted peer on p_untrusted MUST fail closed with zero bytes sent (no 220!).
        s = socket.create_connection(("127.0.0.1", p_untrusted), timeout=5)
        s.settimeout(2)
        try:
            s.sendall(hdr_v1)
            assert s.recv(1024) == b""
        except (ConnectionResetError, BrokenPipeError):
            pass
        s.close()

        # 9. Malformed header (raw SMTP without PROXY) on p_trusted MUST fail closed with zero bytes.
        s = socket.create_connection(("127.0.0.1", p_trusted), timeout=5)
        s.settimeout(2)
        try:
            s.sendall(b"EHLO spoof.example.org\r\n")
            assert s.recv(1024) == b""
        except (ConnectionResetError, BrokenPipeError):
            pass
        s.close()

        # 10. Sub-second timeout (200 ms) awaiting PROXY header MUST fail closed promptly (< 600 ms) with zero bytes!
        t0 = time.monotonic()
        s = socket.create_connection(("127.0.0.1", p_trusted), timeout=5)
        s.settimeout(3)
        try:
            s.sendall(b"PROXY ")
            assert s.recv(1024) == b""
        except (ConnectionResetError, BrokenPipeError):
            pass
        elapsed = time.monotonic() - t0
        s.close()
        assert elapsed < 0.75, f"sub-second PROXY timeout took {elapsed:.3f}s (expected < 0.75s)"

        got = sink.wait_for(6)
        by_rcpt = {rcpt[0]: body for _, rcpt, body in got}
        assert b"([198.51.100.42])" in by_rcpt["v1@target.test"], by_rcpt["v1@target.test"][:300]
        assert b"([IPv6:2001:db8::42])" in by_rcpt["v1-v6@target.test"], by_rcpt["v1-v6@target.test"][:300]
        assert b"([127.0.0.1])" in by_rcpt["v1-unk@target.test"], by_rcpt["v1-unk@target.test"][:300]
        assert b"([198.51.100.77])" in by_rcpt["v2@target.test"], by_rcpt["v2@target.test"][:300]
        assert b"([IPv6:2001:db8::42])" in by_rcpt["v2-tls@target.test"] and b"with ESMTPS" in by_rcpt["v2-tls@target.test"]
        assert b"([127.0.0.1])" in by_rcpt["v2-local@target.test"]

        # Verify Prometheus metrics report all PROXY counters accurately.
        conn = http.client.HTTPConnection("127.0.0.1", api_port, timeout=5)
        conn.request("GET", "/v1/metrics", headers={"Authorization": f"Bearer {tok}"})
        metrics = conn.getresponse().read().decode()
        conn.close()
        assert "blodmta_proxy_protocol_accepted_total 7" in metrics, metrics
        assert "blodmta_proxy_protocol_rejected_untrusted_total 1" in metrics, metrics
        assert "blodmta_proxy_protocol_rejected_invalid_total 1" in metrics, metrics
        assert "blodmta_proxy_protocol_rejected_timeout_total 1" in metrics, metrics

        m.stop()
        acc = m.events("accepted")
        assert any(e.get("client_ip") == "198.51.100.42" and e.get("proxy_ip") == "127.0.0.1" for e in acc), acc
        assert any(e.get("client_ip") == "198.51.100.77" and e.get("proxy_ip") == "127.0.0.1" for e in acc), acc
        print("ok   inbound PROXY v1/v2, TLVs, STARTTLS, untrusted/invalid/timeout fail-closed", flush=True)
    finally:
        sink.shutdown()
        sink.server_close()


def test_inbound_proxy_spf_and_api_proxy():
    sink = Receiver(free_port())
    smtp_port = free_port()
    api_port = free_port()
    tok = "bm1_" + "b" * 64
    tok_hash = hashlib.sha256(tok.encode()).hexdigest()

    dns = FakeDns({
        ("spf.example.org", "TXT"): [b"v=spf1 ip4:198.51.100.0/24 -all"],
        ("_dmarc.spf.example.org", "TXT"): [b"v=DMARC1; p=none"],
        ("target.example.net", "MX"): [(10, "mx.target.example.net")],
        ("mx.target.example.net", "A"): ["127.0.0.1"],
    })
    dns.TYPES = {**FakeDns.TYPES, 16: "TXT"}

    cfg = f'''
hostname = "mx.bloodmta.test"
listen = ["127.0.0.1:{smtp_port}"]
relay_from = ["198.51.100.0/24", "203.0.113.0/24"]
spool = "__SPOOL__"
remote_port = {sink.server_address[1]}

[dns]
servers = ["127.0.0.1:{dns.port}"]
allow_local_delivery = true

[[proxy_protocol]]
listen = "127.0.0.1:{smtp_port}"
trusted_proxies = ["127.0.0.1/32"]

[[inbound_auth]]
listen = "127.0.0.1:{smtp_port}"
mode = "check"

[api]
port = {api_port}
username = "api"
token_sha256 = "{tok_hash}"
sender_domains = ["spf.example.org"]
max_receipts = 100

[api.proxy_protocol]
trusted_proxies = ["127.0.0.1/32"]
'''
    m = CustomMta("proxy-spf-api", cfg)
    try:
        # SPF pass for proxied 198.51.100.55
        resp = smtp_over_proxy(
            smtp_port,
            make_v2_ipv4("198.51.100.55", "192.0.2.10", 50001, 25),
            "ann@spf.example.org",
            "pass@target.example.net",
            "From: ann@spf.example.org\r\nTo: pass@target.example.net\r\nSubject: spf-pass\r\n\r\nHi\r\n",
        )
        assert resp.startswith(b"250 "), resp

        # SPF fail for proxied 203.0.113.88
        resp = smtp_over_proxy(
            smtp_port,
            make_v2_ipv4("203.0.113.88", "192.0.2.10", 50002, 25),
            "ann@spf.example.org",
            "fail@target.example.net",
            "From: ann@spf.example.org\r\nTo: fail@target.example.net\r\nSubject: spf-fail\r\n\r\nHi\r\n",
        )
        assert resp.startswith(b"250 "), resp

        # HTTP API behind PROXY v2 carries resolved client IP into Received header!
        payload = json.dumps({
            "envelope_sender": "ann@spf.example.org",
            "recipients": [{"email": "api@target.example.net"}],
            "content": {"subject": "api-proxy", "text": "hello"},
        }).encode()
        s = socket.create_connection(("127.0.0.1", api_port), timeout=5)
        req = (
            make_v2_ipv4("198.51.100.88", "127.0.0.1", 55555, api_port)
            + f"POST /v1/submissions HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\n"
              f"Authorization: Bearer {tok}\r\nIdempotency-Key: proxy-api-1\r\n"
              f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode()
            + payload
        )
        s.sendall(req)
        resp_http = b""
        while chunk := s.recv(4096):
            resp_http += chunk
        s.close()
        assert b"HTTP/1.1 201 Created" in resp_http, resp_http

        # HTTP API malformed (non-PROXY) connection fails closed with zero bytes!
        s_bad = socket.create_connection(("127.0.0.1", api_port), timeout=5)
        s_bad.settimeout(2)
        try:
            s_bad.sendall(b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            assert s_bad.recv(1024) == b""
        except (ConnectionResetError, BrokenPipeError):
            pass
        s_bad.close()

        got = sink.wait_for(3)
        by_rcpt = {rcpt[0]: body for _, rcpt, body in got}
        assert b"spf=pass" in by_rcpt["pass@target.example.net"], by_rcpt["pass@target.example.net"][:400]
        assert b"spf=fail" in by_rcpt["fail@target.example.net"], by_rcpt["fail@target.example.net"][:400]
        assert b"([198.51.100.88])" in by_rcpt["api@target.example.net"], by_rcpt["api@target.example.net"][:400]

        m.stop()
        auth_ev = m.events("inbound_auth")
        assert any(e["client_ip"] == "198.51.100.55" and e["proxy_ip"] == "127.0.0.1" and e["spf"] == "pass" for e in auth_ev), auth_ev
        assert any(e["client_ip"] == "203.0.113.88" and e["proxy_ip"] == "127.0.0.1" and e["spf"] == "fail" for e in auth_ev), auth_ev
        print("ok   inbound PROXY SPF evaluation and HTTP API PROXY protocol", flush=True)
    finally:
        dns.close()
        sink.shutdown()
        sink.server_close()


def test_outbound_socks5_noauth_auth_domain_tls_and_recovery():
    # Prepare TLS receiver with certificate for mx.example.org.
    cert, key = certificate("mx.example.org")
    tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_ctx.load_cert_chain(cert, key)
    sink = Receiver(free_port(), tls=tls_ctx)
    sink_port = sink.server_address[1]

    # 1. No-auth SOCKS5 + connection pooling (3 messages over 1 tunnel) + verified TLS over SOCKS5!
    socks_noauth_port = free_port()
    socks_noauth = LoopbackSocks5Server(socks_noauth_port)
    smtp_port = free_port()
    api_port = free_port()
    tok = "bm1_" + "c" * 64
    tok_hash = hashlib.sha256(tok.encode()).hexdigest()

    dns = FakeDns({
        ("example.org", "MX"): [(10, "mx.example.org")],
        ("mx.example.org", "A"): ["127.0.0.1"],
        ("_smtp._tls.example.org", "TXT"): [b"v=TLSRPTv1; rua=mailto:tls@example.org"],
    })
    dns.TYPES = {**FakeDns.TYPES, 16: "TXT"}
    cfg_noauth = f'''
hostname = "mx.bloodmta.test"
listen = ["127.0.0.1:{smtp_port}"]
relay_from = ["127.0.0.1/32"]
spool = "__SPOOL__"
remote_port = {sink_port}
outbound_tls = "verified"

[dns]
servers = ["127.0.0.1:{dns.port}"]
allow_local_delivery = true

[[source]]
name = "socks-open"
ehlo = "open.out.example.org"
socks5_proxy_server = "socks5://127.0.0.1:{socks_noauth_port}"
socks5_proxy_source_address = "127.0.0.1"

[[pool]]
name = "primary"
sources = {{ socks-open = 1 }}

[api]
port = {api_port}
username = "api"
token_sha256 = "{tok_hash}"
sender_domains = ["example.org"]
max_receipts = 100
'''
    m = CustomMta("socks5-noauth-tls", cfg_noauth, env={"SSL_CERT_FILE": cert})
    try:
        for i in range(3):
            import smtplib
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                c.sendmail("ann@example.org", [f"u{i}@example.org"], message(f"socks-noauth-{i}"))
        got = sink.wait_for(3)
        assert len(got) == 3
        assert all(bool(s) for s in sink.secured), sink.secured
        assert socks_noauth.connections >= 1 and socks_noauth.connections <= 3
        assert all(atyp == 0x01 and host == "127.0.0.1" and port == sink_port for atyp, host, port in socks_noauth.targets)

        conn = http.client.HTTPConnection("127.0.0.1", api_port, timeout=5)
        conn.request("GET", "/v1/metrics", headers={"Authorization": f"Bearer {tok}"})
        metrics = conn.getresponse().read().decode()
        conn.close()
        assert "blodmta_socks5_connected_total " in metrics and "blodmta_socks5_failed_total 0" in metrics, metrics
        m.stop()
        print("ok   outbound SOCKS5 no-auth + verified STARTTLS + connection reuse", flush=True)
    finally:
        socks_noauth.shutdown()
        socks_noauth.server_close()

    # 2. RFC 1929 auth + socks5h:// (ATYP=0x03 remote domain resolution) + verified TLS + no password leak in logs!
    sink.mail.clear()
    sink.secured.clear()
    socks_auth_port = free_port()
    secret_pw = "super-secret-socks5-pass-98765"
    socks_auth = LoopbackSocks5Server(
        socks_auth_port,
        auth=("mailrelay", secret_pw),
        domain_map={"mx.example.org": "127.0.0.1"},
    )
    smtp_port2 = free_port()
    pw_file = os.path.join(WORK, "socks5.pass")
    with open(pw_file, "w") as pf:
        pf.write(secret_pw + "\n")
    cfg_auth = f'''
hostname = "mx.bloodmta.test"
listen = ["127.0.0.1:{smtp_port2}"]
relay_from = ["127.0.0.1/32"]
spool = "__SPOOL__"
remote_port = {sink_port}
outbound_tls = "verified"

[dns]
servers = ["127.0.0.1:{dns.port}"]
allow_local_delivery = true

[[source]]
name = "socks-auth"
ehlo = "auth.out.example.org"
socks5_proxy_server = "socks5h://127.0.0.1:{socks_auth_port}"
socks5_proxy_username = "mailrelay"
socks5_proxy_password_file = "{pw_file}"

[[pool]]
name = "authpool"
sources = {{ socks-auth = 1 }}
'''
    m2 = CustomMta("socks5-auth-domain", cfg_auth, env={"SSL_CERT_FILE": cert})
    try:
        import smtplib
        with smtplib.SMTP("127.0.0.1", smtp_port2, timeout=10) as c:
            c.sendmail("ann@example.org", ["dom@example.org"], message("socks-auth-domain"))
        got = sink.wait_for(1)
        assert len(got) == 1 and bool(sink.secured[-1])
        assert socks_auth.auth_success == 1 and socks_auth.auth_failures == 0
        assert (0x03, "mx.example.org", sink_port) in socks_auth.targets, socks_auth.targets
        m2.stop()
        assert secret_pw not in m2.text(), "SOCKS5 password leaked to logs!"
        print("ok   outbound SOCKS5 RFC 1929 auth + ATYP=0x03 domain + verified TLS", flush=True)
    finally:
        socks_auth.shutdown()
        socks_auth.server_close()

    # 3. Bad auth -> transient 4xx deferral (never dropped/bounced), password never logged!
    sink.mail.clear()
    socks_bad_port = free_port()
    socks_bad = LoopbackSocks5Server(socks_bad_port, auth=("mailrelay", "expected-pw"))
    smtp_port3 = free_port()
    cfg_bad = f'''
hostname = "mx.bloodmta.test"
listen = ["127.0.0.1:{smtp_port3}"]
relay_from = ["127.0.0.1/32"]
spool = "__SPOOL__"
remote_port = {sink_port}
smart_host = "127.0.0.1"
outbound_tls = "off"

[limits]
backoff_seconds = 1
[retry]
first_seconds = 1
longest_seconds = 2

[[source]]
name = "socks-bad"
socks5_proxy_server = "127.0.0.1:{socks_bad_port}"
socks5_proxy_username = "mailrelay"
socks5_proxy_password_env = "SOCKS5_BAD_PW"

[[pool]]
sources = {{ socks-bad = 1 }}
'''
    m3 = CustomMta("socks5-bad-auth", cfg_bad, env={"SOCKS5_BAD_PW": "wrong-pw-never-log"})
    try:
        import smtplib
        with smtplib.SMTP("127.0.0.1", smtp_port3, timeout=10) as c:
            c.sendmail("ann@example.org", ["defer@example.org"], message("bad-auth"))
        deadline = time.monotonic() + 8
        while not m3.events("deferred"):
            assert time.monotonic() < deadline
            time.sleep(0.02)
        def_ev = m3.events("deferred")[-1]
        assert "SOCKS5 authentication failed" in def_ev["why"], def_ev
        assert not m3.events("bounced")
        assert socks_bad.auth_failures >= 1
        m3.stop()
        assert "wrong-pw-never-log" not in m3.text()
        print("ok   outbound SOCKS5 auth failure defers cleanly without leaking secret", flush=True)
    finally:
        socks_bad.shutdown()
        socks_bad.server_close()

    # 4. Proxy outage deferral + automatic recovery when SOCKS5 proxy starts up!
    sink.mail.clear()
    sink.tls = None
    recover_proxy_port = free_port()
    smtp_port4 = free_port()
    cfg_recover = f'''
hostname = "mx.bloodmta.test"
listen = ["127.0.0.1:{smtp_port4}"]
relay_from = ["127.0.0.1/32"]
spool = "__SPOOL__"
remote_port = {sink_port}
smart_host = "127.0.0.1"
outbound_tls = "off"

[limits]
backoff_seconds = 1
[retry]
first_seconds = 1
longest_seconds = 2

[[source]]
name = "socks-rec"
socks5_proxy_server = "127.0.0.1:{recover_proxy_port}"

[[pool]]
sources = {{ socks-rec = 1 }}
'''
    m4 = CustomMta("socks5-recovery", cfg_recover)
    socks_rec = None
    try:
        import smtplib
        with smtplib.SMTP("127.0.0.1", smtp_port4, timeout=10) as c:
            c.sendmail("ann@example.org", ["rec@example.org"], message("recover-me"))
        deadline = time.monotonic() + 8
        while not m4.events("deferred"):
            assert time.monotonic() < deadline
            time.sleep(0.02)
        assert "SOCKS5" in m4.events("deferred")[-1]["why"], m4.events("deferred")
        assert not m4.events("bounced")

        # Bring SOCKS5 proxy online and confirm queued message delivers automatically!
        socks_rec = LoopbackSocks5Server(recover_proxy_port)
        got = sink.wait_for(1, seconds=10)
        assert len(got) == 1 and got[0][1] == ["rec@example.org"]
        m4.stop()
        print("ok   outbound SOCKS5 outage deferral and automatic recovery", flush=True)

        # 5. socks5h:// with smart_host MUST still send IPv4 ATYP=0x01 (never "smart-host" ATYP=0x03).
        sink.mail.clear()
        socks_rec.targets.clear()
        smtp_port5 = free_port()
        cfg_sh = f'''
hostname = "mx.bloodmta.test"
listen = ["127.0.0.1:{smtp_port5}"]
relay_from = ["127.0.0.1/32"]
spool = "__SPOOL__"
remote_port = {sink_port}
smart_host = "127.0.0.1"
outbound_tls = "off"

[[source]]
name = "socks-sh"
socks5_proxy_server = "socks5h://127.0.0.1:{recover_proxy_port}"

[[pool]]
sources = {{ socks-sh = 1 }}
'''
        m5 = CustomMta("socks5h-smarthost", cfg_sh)
        with smtplib.SMTP("127.0.0.1", smtp_port5, timeout=10) as c:
            c.sendmail("ann@example.org", ["sh@example.org"], message("smarthost-socks5h"))
        got = sink.wait_for(1, seconds=10)
        assert len(got) == 1 and (0x01, "127.0.0.1", sink_port) in socks_rec.targets, socks_rec.targets
        m5.stop()
        print("ok   outbound socks5h:// with smart_host uses IPv4 ATYP=0x01", flush=True)

        # 6. SOCKS5 proxy outage with transport_security (MTA-STS + TLS-RPT) enabled MUST defer cleanly without panic!
        dead_port = free_port()
        smtp_port6 = free_port()
        cfg_ts = f'''
hostname = "mx.bloodmta.test"
listen = ["127.0.0.1:{smtp_port6}"]
relay_from = ["127.0.0.1/32"]
spool = "__SPOOL__"
remote_port = {sink_port}
outbound_tls = "opportunistic"

[dns]
servers = ["127.0.0.1:{dns.port}"]
allow_local_delivery = true

[transport_security]
mta_sts = true
tls_rpt = true

[limits]
backoff_seconds = 1
[retry]
first_seconds = 1
longest_seconds = 2

[[source]]
name = "socks-dead"
socks5_proxy_server = "127.0.0.1:{dead_port}"
socks5_proxy_timeout_ms = 200

[[pool]]
sources = {{ socks-dead = 1 }}
'''
        m6 = CustomMta("socks5-ts-outage", cfg_ts)
        with smtplib.SMTP("127.0.0.1", smtp_port6, timeout=10) as c:
            c.sendmail("ann@example.org", ["ts@example.org"], message("socks-ts-outage"))
        deadline = time.monotonic() + 8
        while not m6.events("deferred"):
            assert time.monotonic() < deadline and m6.process.poll() is None, m6.text()[-1000:]
            time.sleep(0.02)
        def_ev = m6.events("deferred")[-1]
        assert "SOCKS5" in def_ev["why"] and "mx.example.org" in def_ev["why"], def_ev
        assert "MTA-STS:" not in def_ev["why"], def_ev
        m6.stop()
        print("ok   outbound SOCKS5 outage with transport_security defers cleanly without panic", flush=True)
    finally:
        if socks_rec is not None:
            socks_rec.shutdown()
            socks_rec.server_close()
        dns.close()
        sink.shutdown()
        sink.server_close()


def run():
    test_inbound_proxy_v1_v2_starttls_and_fail_closed()
    test_inbound_proxy_spf_and_api_proxy()
    test_outbound_socks5_noauth_auth_domain_tls_and_recovery()


if __name__ == "__main__":
    try:
        run()
    finally:
        cleanup_servers()
        shutil.rmtree(WORK, ignore_errors=True)
