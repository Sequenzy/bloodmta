#!/usr/bin/env python3
"""Loopback integration tests for RFC 8617 ARC, DMARC rua/ruf reporting,
and automated complaint/bounce suppression with SIGKILL persistence.

Usage: tests/arc_complaints.py PATH_TO_BLOODMTA
"""
import base64
from datetime import UTC, datetime
import gzip
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import signal
import smtplib
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else ".blood/bloodmta")
REPO_ROOT = Path(__file__).resolve().parents[1]
WORK = tempfile.mkdtemp(prefix="bloodmta-arc-complaints.", dir=os.path.expanduser("~/.cache"))
servers = []


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def gen_rsa_key(path):
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", path],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    der = subprocess.check_output(
        ["openssl", "pkey", "-in", path, "-pubout", "-outform", "DER"],
        stderr=subprocess.DEVNULL,
    )
    return base64.b64encode(der).decode("ascii")


def gen_ed25519_key(path):
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ED25519", "-out", path],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    der = subprocess.check_output(
        ["openssl", "pkey", "-in", path, "-pubout", "-outform", "DER"],
        stderr=subprocess.DEVNULL,
    )
    # Ed25519 SPKI DER is 12-byte header + 32-byte raw public key.
    assert len(der) == 44, f"unexpected Ed25519 SPKI DER length {len(der)}"
    return base64.b64encode(der[-32:]).decode("ascii")


class Receiver(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port, reject_rcpts=None, defer_rcpts=None):
        self.mail = []
        self.lock = threading.Lock()
        self.reject_rcpts = set(reject_rcpts or [])
        self.defer_rcpts = set(defer_rcpts or [])
        super().__init__(("127.0.0.1", port), ReceiverHandler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def wait_for(self, count, seconds=15):
        end = time.time() + seconds
        while time.time() < end:
            with self.lock:
                if len(self.mail) >= count:
                    return list(self.mail)
            time.sleep(0.02)
        raise AssertionError(f"expected {count} messages, got {len(self.mail)}")


class ReceiverHandler(socketserver.StreamRequestHandler):
    def say(self, line):
        self.wfile.write(line.encode() + b"\r\n")

    def handle(self):
        self.say("220 receiver.example.net")
        sender, rcpt = None, []
        while line := self.rfile.readline():
            text = line[:-2].decode(errors="replace")
            verb = text.split(" ")[0].upper()
            if verb == "EHLO":
                self.wfile.write(b"250-receiver.example.net\r\n250-PIPELINING\r\n250 SIZE 50000000\r\n")
            elif verb == "MAIL":
                sender, rcpt = re.search(r"<(.*?)>", text)[1], []
                self.say("250 ok")
            elif verb == "RCPT":
                addr = re.search(r"<(.*?)>", text)[1]
                with self.server.lock:
                    rej = addr.lower() in self.server.reject_rcpts
                    dfd = addr.lower() in self.server.defer_rcpts
                if rej:
                    self.say("550 5.1.1 User unknown")
                elif dfd:
                    self.say("451 4.3.0 Temporary deferral")
                else:
                    rcpt.append(addr)
                    self.say("250 ok")
            elif verb == "DATA":
                self.say("354 go")
                parts = []
                while (part := self.rfile.readline()) != b".\r\n":
                    parts.append(part[1:] if part.startswith(b".") else part)
                with self.server.lock:
                    self.server.mail.append((sender, list(rcpt), b"".join(parts)))
                self.say("250 2.0.0 kept")
            elif verb == "QUIT":
                self.say("221 bye")
                return
            else:
                self.say("250 ok")


class WebhookSink(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port):
        self.events = []
        self.lock = threading.Lock()
        super().__init__(("127.0.0.1", port), WebhookHandler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def wait_for_event(self, kind, recipient, seconds=10):
        end = time.time() + seconds
        while time.time() < end:
            with self.lock:
                for ev in self.events:
                    if ev.get("type") == kind and ev.get("recipient", "").lower() == recipient.lower():
                        return ev
            time.sleep(0.05)
        raise AssertionError(f"webhook event ({kind}, {recipient}) not seen; got {self.events}")


class WebhookHandler(socketserver.StreamRequestHandler):
    def handle(self):
        req_line = self.rfile.readline()
        if not req_line:
            return
        clen = 0
        while True:
            hdr = self.rfile.readline()
            if hdr in (b"\r\n", b"\n", b""):
                break
            if hdr.lower().startswith(b"content-length:"):
                clen = int(hdr.split(b":", 1)[1].strip())
        body = self.rfile.read(clen)
        try:
            doc = json.loads(body.decode("utf-8"))
            with self.server.lock:
                self.server.events.extend(doc.get("events", []))
        except Exception:
            pass
        self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")


class AuthDns:
    """Loopback UDP+TCP DNS server serving TXT records."""
    TYPES = {1: "A", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA"}

    def __init__(self, zones):
        self.zones = zones
        self.lock = threading.Lock()
        while True:
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.bind(("127.0.0.1", 0))
            self.port = self.udp.getsockname()[1]
            try:
                self.tcp = socket.create_server(("127.0.0.1", self.port), backlog=16)
                break
            except OSError:
                self.udp.close()
        self.stopped = False
        threading.Thread(target=self._serve_udp, daemon=True).start()
        threading.Thread(target=self._serve_tcp, daemon=True).start()

    def close(self):
        self.stopped = True
        self.udp.close()
        self.tcp.close()

    def _serve_udp(self):
        while not self.stopped:
            try:
                data, peer = self.udp.recvfrom(4096)
            except OSError:
                return
            resp = self._handle(data)
            if resp is not None:
                self.udp.sendto(resp, peer)

    def _serve_tcp(self):
        while not self.stopped:
            try:
                conn, _ = self.tcp.accept()
            except OSError:
                return
            threading.Thread(target=self._handle_tcp, args=(conn,), daemon=True).start()

    def _handle_tcp(self, conn):
        with conn:
            hdr = conn.recv(2)
            if len(hdr) < 2:
                return
            n = struct.unpack("!H", hdr)[0]
            buf = b""
            while len(buf) < n:
                chunk = conn.recv(n - len(buf))
                if not chunk:
                    return
                buf += chunk
            resp = self._handle(buf)
            if resp is not None:
                conn.sendall(struct.pack("!H", len(resp)) + resp)

    def _parse_q(self, data):
        txid = data[:2]
        off = 12
        labels = []
        while off < len(data):
            ln = data[off]
            off += 1
            if ln == 0:
                break
            labels.append(data[off:off + ln].decode("ascii", errors="replace"))
            off += ln
        qtype, qclass = struct.unpack("!HH", data[off:off + 4])
        qname = ".".join(labels).lower()
        return txid, qname, qtype, data[12:off + 4]

    def _encode_txt(self, text):
        raw = text.encode("utf-8")
        out = bytearray()
        for i in range(0, len(raw), 255):
            chunk = raw[i:i + 255]
            out.append(len(chunk))
            out.extend(chunk)
        return bytes(out)

    def _handle(self, data):
        if len(data) < 12:
            return None
        txid, qname, qtype, question = self._parse_q(data)
        tname = self.TYPES.get(qtype, str(qtype))
        with self.lock:
            entry = self.zones.get((qname, tname))
        if entry is None:
            return txid + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0) + question
        answers = bytearray()
        for val in entry:
            if tname == "TXT":
                rdata = self._encode_txt(val)
            elif tname == "A":
                rdata = socket.inet_aton(val)
            else:
                continue
            answers.extend(b"\xc0\x0c")
            answers.extend(struct.pack("!HHIH", qtype, 1, 300, len(rdata)))
            answers.extend(rdata)
        return txid + struct.pack("!HHHHH", 0x8180, 1, len(entry), 0, 0) + question + bytes(answers)


class BloodMtaProc:
    def __init__(self, name, config_text):
        self.dir = os.path.join(WORK, name)
        os.makedirs(self.dir, exist_ok=True)
        self.cfg_path = os.path.join(self.dir, "bloodmta.toml")
        with open(self.cfg_path, "w") as f:
            f.write(config_text)
        self.events = []
        self.stderr_lines = []
        self.lock = threading.Lock()
        self.proc = subprocess.Popen(
            [BIN, "serve", self.cfg_path],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
        )
        servers.append(self)
        threading.Thread(target=self._read_out, daemon=True).start()
        threading.Thread(target=self._read_err, daemon=True).start()
        self._wait_ready()

    def _read_out(self):
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            with self.lock:
                self.events.append(line)

    def _read_err(self):
        for line in self.proc.stderr:
            with self.lock:
                self.stderr_lines.append(line.rstrip())

    def _wait_ready(self, timeout=15):
        end = time.time() + timeout
        while time.time() < end:
            if self.proc.poll() is not None:
                with self.lock:
                    err = "\n".join(self.stderr_lines)
                raise RuntimeError(f"bloodmta exited early ({self.proc.returncode}): {err}")
            with self.lock:
                if any("listening on" in l for l in self.stderr_lines):
                    return
            time.sleep(0.05)
        with self.lock:
            err = "\n".join(self.stderr_lines)
        raise RuntimeError(f"bloodmta did not become ready: {err}")

    def parsed_events(self):
        out = []
        with self.lock:
            for line in self.events:
                if line.startswith("{"):
                    try:
                        out.append(json.loads(line))
                    except Exception:
                        pass
        return out

    def wait_event(self, pred, seconds=10):
        end = time.time() + seconds
        while time.time() < end:
            for ev in self.parsed_events():
                if pred(ev):
                    return ev
            time.sleep(0.03)
        raise AssertionError(f"timed out waiting for event; saw: {self.parsed_events()[-10:]}")

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)

    def kill_hard(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGKILL)
            self.proc.wait(timeout=5)


def http_req(port, method, path, token, body=None, extra_headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    hdrs = {"Authorization": f"Bearer {token}"}
    payload = None
    if body is not None:
        payload = json.dumps(body).encode("utf-8") if not isinstance(body, (bytes, str)) else (
            body.encode("utf-8") if isinstance(body, str) else body
        )
        hdrs["Content-Type"] = "application/json"
        hdrs["Content-Length"] = str(len(payload))
    if extra_headers:
        hdrs.update(extra_headers)
    conn.request(method, path, body=payload, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8", errors="replace")
    conn.close()
    return resp.status, raw


def test_arc_two_hop_and_dmarc_override():
    print("1. Testing ARC 2-hop RSA + Ed25519 relay, DKIM preservation, and DMARC override...")
    k_sender = os.path.join(WORK, "sender_rsa.pem")
    k_hop1 = os.path.join(WORK, "hop1_rsa.pem")
    k_hop2 = os.path.join(WORK, "hop2_ed.pem")
    pub_sender = gen_rsa_key(k_sender)
    pub_hop1 = gen_rsa_key(k_hop1)
    pub_hop2 = gen_ed25519_key(k_hop2)

    dns_srv = AuthDns({
        ("s1._domainkey.sender.example.org", "TXT"): [f"v=DKIM1; k=rsa; p={pub_sender}"],
        ("a1._domainkey.hop1.example.org", "TXT"): [f"v=DKIM1; k=rsa; p={pub_hop1}"],
        ("a2._domainkey.hop2.example.org", "TXT"): [f"v=DKIM1; k=ed25519; p={pub_hop2}"],
        ("sender.example.org", "TXT"): ["v=spf1 ip4:127.0.0.1 -all"],
        ("_dmarc.sender.example.org", "TXT"): ["v=DMARC1; p=reject;"],
        ("fwd.example.org", "TXT"): ["v=spf1 ip4:127.0.0.1 -all"],
        ("_dmarc.fwd.example.org", "TXT"): ["v=DMARC1; p=reject;"],
        ("strict.example.org", "TXT"): ["v=spf1 -all"],
        ("_dmarc.strict.example.org", "TXT"): ["v=DMARC1; p=reject;"],
    })

    rx_port = free_port()
    rx = Receiver(rx_port)
    hop2_port = free_port()
    hop1_port = free_port()

    hop2 = BloodMtaProc("hop2", f"""
hostname = "mx2.hop2.example.org"
listen = ["127.0.0.1:{hop2_port}"]
relay_from = ["127.0.0.1"]
spool = "{WORK}/hop2-spool"
smart_host = "127.0.0.1"
remote_port = {rx_port}
outbound_tls = "off"

[dns]
servers = ["127.0.0.1:{dns_srv.port}"]

[[inbound_auth]]
listen = "127.0.0.1:{hop2_port}"
mode = "reject"
arc_trusted_sealers = ["hop1.example.org"]

[[arc]]
listen = "127.0.0.1:{hop2_port}"
domain = "hop2.example.org"
selector = "a2"
key_file = "{k_hop2}"
""")

    hop1 = BloodMtaProc("hop1", f"""
hostname = "mx1.hop1.example.org"
listen = ["127.0.0.1:{hop1_port}"]
relay_from = ["127.0.0.1"]
spool = "{WORK}/hop1-spool"
smart_host = "127.0.0.1"
remote_port = {hop2_port}
outbound_tls = "off"

[dns]
servers = ["127.0.0.1:{dns_srv.port}"]

[[dkim]]
domain = "sender.example.org"
selector = "s1"
key_file = "{k_sender}"

[[inbound_auth]]
listen = "127.0.0.1:{hop1_port}"
mode = "check"

[[arc]]
listen = "127.0.0.1:{hop1_port}"
domain = "hop1.example.org"
selector = "a1"
key_file = "{k_hop1}"
""")

    # 1a) Clean DKIM-signed message flows Hop 1 (RSA ARC i=1) -> Hop 2 (Ed25519 ARC i=2) -> Receiver.
    msg1 = (
        "From: alice@sender.example.org\r\n"
        "To: bob@dest.example.net\r\n"
        "Subject: Two-hop ARC test\r\n"
        "Date: Tue, 29 Dec 2026 00:00:00 +0000\r\n"
        "Message-ID: <arc1@sender.example.org>\r\n\r\n"
        "Hello through two ARC relays!\r\n"
    )
    with smtplib.SMTP("127.0.0.1", hop1_port, timeout=10) as c:
        c.sendmail("alice@sender.example.org", ["bob@dest.example.net"], msg1)

    delivered = rx.wait_for(1)
    wire1 = delivered[0][2].decode("utf-8", errors="replace")
    assert "ARC-Seal: i=1;" in wire1 and "cv=none" in wire1 and "a=rsa-sha256" in wire1, wire1
    assert "ARC-Seal: i=2;" in wire1 and "cv=pass" in wire1 and "a=ed25519-sha256" in wire1, wire1
    assert "ARC-Message-Signature: i=1;" in wire1 and "ARC-Message-Signature: i=2;" in wire1, wire1
    assert "ARC-Authentication-Results: i=1;" in wire1 and "ARC-Authentication-Results: i=2;" in wire1, wire1
    assert "DKIM-Signature:" in wire1, wire1
    ev_h2 = hop2.wait_event(lambda e: e.get("event") == "inbound_auth" and e.get("dmarc_from") == "sender.example.org")
    assert ev_h2["arc"] == "pass" and ev_h2["arc_instance"] == 1, ev_h2
    assert ev_h2["dkim"] == "pass" and ev_h2["dmarc"] == "pass", ev_h2

    # 1b) DMARC fail (strict.example.org p=reject, SPF -all, no DKIM):
    #     Direct to Hop 2 WITHOUT ARC -> 550 rejected by DMARC policy!
    strict_msg = (
        "From: carol@strict.example.org\r\n"
        "To: bob@dest.example.net\r\n"
        "Subject: Strict DMARC\r\n"
        "Date: Tue, 29 Dec 2026 00:00:00 +0000\r\n"
        "Message-ID: <strict-direct@strict.example.org>\r\n\r\n"
        "Direct spoof\r\n"
    )
    with smtplib.SMTP("127.0.0.1", hop2_port, timeout=10) as c:
        try:
            c.sendmail("carol@strict.example.org", ["bob@dest.example.net"], strict_msg)
            raise AssertionError("expected 550 DMARC rejection on direct send")
        except smtplib.SMTPDataError as err:
            assert err.smtp_code == 550 and b"DMARC" in err.smtp_error, err

    #     Even through trusted sealer Hop 1, because Hop 1 recorded `dmarc=fail` in its AAR,
    #     Hop 2 MUST STILL reject (RFC 8617 section 7 / 8.2 — no trivial p=reject bypass)!
    strict_msg2 = strict_msg.replace("strict-direct", "strict-arc-fail")
    with smtplib.SMTP("127.0.0.1", hop1_port, timeout=10) as c:
        c.sendmail("carol@strict.example.org", ["bob@dest.example.net"], strict_msg2)
    ev_rej = hop2.wait_event(lambda e: e.get("event") == "inbound_auth" and e.get("dmarc_from") == "strict.example.org" and e.get("arc") == "pass")
    assert ev_rej["action"] == "reject" and "dmarc_override" not in ev_rej, ev_rej

    #     Positive RFC 8617 override: message from fwd.example.org (p=reject) PASSES DMARC at Hop 1
    #     (recording `dmarc=pass ... header.from=fwd.example.org` in AAR i=1), then arrives at Hop 2
    #     with an unaligned forwarded MAIL FROM (breaking SPF/DMARC at Hop 2) -> Hop 2 honors
    #     trusted sealer Hop 1's AAR `dmarc=pass`, overrides p=reject with `local_policy=arc`, and delivers!
    capture_port = free_port()
    cap_rx = Receiver(capture_port)
    hop1_cap_port = free_port()
    hop1_cap = BloodMtaProc("hop1-cap", f"""
hostname = "mx1.hop1.example.org"
listen = ["127.0.0.1:{hop1_cap_port}"]
relay_from = ["127.0.0.1"]
spool = "{WORK}/hop1-cap-spool"
smart_host = "127.0.0.1"
remote_port = {capture_port}
outbound_tls = "off"

[dns]
servers = ["127.0.0.1:{dns_srv.port}"]

[[inbound_auth]]
listen = "127.0.0.1:{hop1_cap_port}"
mode = "check"

[[arc]]
listen = "127.0.0.1:{hop1_cap_port}"
domain = "hop1.example.org"
selector = "a1"
key_file = "{k_hop1}"
""")
    fwd_msg = (
        "From: carol@fwd.example.org\r\n"
        "To: bob@dest.example.net\r\n"
        "Subject: Forwarded with valid ARC\r\n"
        "Date: Tue, 29 Dec 2026 00:00:00 +0000\r\n"
        "Message-ID: <fwd-arc@fwd.example.org>\r\n\r\n"
        "Legitimate forwarded mail\r\n"
    )
    with smtplib.SMTP("127.0.0.1", hop1_cap_port, timeout=10) as c:
        c.sendmail("carol@fwd.example.org", ["bob@dest.example.net"], fwd_msg)
    sealed_fwd = cap_rx.wait_for(1)[0][2]
    hop1_cap.stop()
    cap_rx.shutdown()
    assert b"ARC-Authentication-Results: i=1;" in sealed_fwd and b"dmarc=pass" in sealed_fwd, sealed_fwd

    # Relay the ARC-sealed message to Hop 2 with an unaligned MAIL FROM so direct DMARC fails at Hop 2.
    with smtplib.SMTP("127.0.0.1", hop2_port, timeout=10) as c:
        c.sendmail("bounce@forwarder.example.net", ["bob@dest.example.net"], sealed_fwd)

    # Note: rx also receives the bounce DSN generated by hop1 for the rejected strict-arc-fail message.
    end = time.time() + 15
    wire2 = ""
    while time.time() < end:
        with rx.lock:
            for _, _, body in rx.mail:
                if b"Legitimate forwarded mail" in body:
                    wire2 = body.decode("utf-8", errors="replace")
                    break
        if wire2:
            break
        time.sleep(0.02)
    assert wire2, f"forwarded ARC-override message not delivered; rx got {len(rx.mail)} msgs"
    assert "local_policy=arc" in wire2, wire2
    ev_ovr = hop2.wait_event(lambda e: e.get("event") == "inbound_auth" and e.get("dmarc_override") == "arc")
    assert ev_ovr["arc"] == "pass" and ev_ovr["action"] == "accept" and ev_ovr["dmarc_from"] == "fwd.example.org", ev_ovr

    # 1c) Tampered ARC-Seal -> arc=fail on Hop 2.
    bad_arc_msg = (
        "ARC-Seal: i=1; a=rsa-sha256; cv=none; d=hop1.example.org; s=a1; b=AAAA\r\n"
        "ARC-Message-Signature: i=1; a=rsa-sha256; d=hop1.example.org; s=a1; h=from; bh=AAAA; b=AAAA\r\n"
        "ARC-Authentication-Results: i=1; mx1.hop1.example.org; none\r\n"
        "From: bob@no-dmarc.example.net\r\n"
        "To: bob@dest.example.net\r\n"
        "Subject: Bad ARC\r\n"
        "Date: Tue, 29 Dec 2026 00:00:00 +0000\r\n"
        "Message-ID: <bad-arc@no-dmarc.example.net>\r\n\r\n"
        "Broken seal\r\n"
    )
    with smtplib.SMTP("127.0.0.1", hop2_port, timeout=10) as c:
        c.sendmail("bob@no-dmarc.example.net", ["bob@dest.example.net"], bad_arc_msg)
    ev_bad = hop2.wait_event(lambda e: e.get("event") == "inbound_auth" and e.get("dmarc_from") == "no-dmarc.example.net")
    assert ev_bad["arc"] == "fail", ev_bad

    hop1.stop()
    hop2.stop()
    rx.shutdown()
    dns_srv.close()
    print("   PASS: ARC 2-hop RSA+Ed25519, DKIM intact, trusted ARC override, tampered arc=fail")


def test_dmarc_rua_and_ruf_reports():
    print("2. Testing DMARC rua aggregate XML, tools/dmarc_rpt.py, and ruf redacted AFRF...")
    dns_srv = AuthDns({
        ("rpt.example.org", "TXT"): ["v=spf1 -all"],
        ("_dmarc.rpt.example.org", "TXT"): [
            "v=DMARC1; p=reject; fo=1; "
            "rua=mailto:dmarc@rpt.example.org,mailto:ext@authorized.example.net,mailto:evil@unauth.example.net; "
            "ruf=mailto:ruf@rpt.example.org,mailto:evil@unauth.example.net"
        ],
        ("rpt.example.org._report._dmarc.authorized.example.net", "TXT"): ["v=DMARC1;"],
    })
    rx_port = free_port()
    rx = Receiver(rx_port)
    smtp_port = free_port()
    api_port = free_port()
    admin_tok = "bm1_" + "a1" * 32
    submit_tok = "bm1_" + "b2" * 32
    admin_sha = hashlib.sha256(admin_tok.encode()).hexdigest()
    submit_sha = hashlib.sha256(submit_tok.encode()).hexdigest()
    spool = f"{WORK}/dmarc-spool"

    srv = BloodMtaProc("dmarc-rpt", f"""
hostname = "mx.receiver.example.net"
listen = ["127.0.0.1:{smtp_port}"]
relay_from = ["127.0.0.1"]
spool = "{spool}"
smart_host = "127.0.0.1"
remote_port = {rx_port}
outbound_tls = "off"

[dns]
servers = ["127.0.0.1:{dns_srv.port}"]

[[inbound_auth]]
listen = "127.0.0.1:{smtp_port}"
mode = "check"

[dmarc_reporting]
enabled = true
org_name = "Example Receiver"
email = "dmarc@receiver.example.net"
window_seconds = 3600
max_aggregates = 1000
ruf_enabled = true
ruf_rate_limit = "2/h"
ruf_redact_headers = true

[api]
port = {api_port}
username = "submitter"
token_sha256 = "{submit_sha}"
sender_domains = ["receiver.example.net"]
admin_token_sha256 = "{admin_sha}"
""")

    for idx in range(3):
        msg = (
            f"From: user@rpt.example.org\r\n"
            f"To: victim{idx}@receiver.example.net\r\n"
            f"Subject: Secret Reset Token 987654-{idx}\r\n"
            f"X-Secret-Header: top-secret-val\r\n"
            f"Date: Tue, 29 Dec 2026 00:00:00 +0000\r\n"
            f"Message-ID: <rpt-{idx}@rpt.example.org>\r\n\r\n"
            f"SENSITIVE-BODY-TEXT-{idx}\r\n"
        )
        with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
            c.sendmail("user@rpt.example.org", [f"victim{idx}@receiver.example.net"], msg)

    rx.wait_for(3)
    # Wait for 3 dmarc_aggregate_record events.
    end = time.time() + 10
    while time.time() < end:
        agg_evs = [e for e in srv.parsed_events() if e.get("event") == "dmarc_aggregate_record"]
        if len(agg_evs) >= 3:
            break
        time.sleep(0.05)
    assert len(agg_evs) == 3, agg_evs
    for ev in agg_evs:
        assert sorted(ev["authorized_rua"]) == ["dmarc@rpt.example.org", "ext@authorized.example.net"], ev
        assert "evil@unauth.example.net" not in ev["authorized_rua"], ev

    # Verify status & rate limiting (2/h => 2 forensic generated, 1 rate-limited).
    st, raw = http_req(api_port, "GET", "/api/admin/dmarc-reports/v1", admin_tok)
    assert st == 200, (st, raw)
    status_doc = json.loads(raw)
    assert status_doc["enabled"] is True
    assert status_doc["pending_buckets"] >= 1
    assert status_doc["forensic_generated"] == 2, status_doc
    assert status_doc["forensic_rate_limited"] == 1, status_doc

    # Verify forensic AFRF files are redacted and never amplify to unauthorized external domains.
    ruf_dir = Path(spool) / "dmarc-reports" / "forensic"
    ruf_files = sorted(ruf_dir.glob("*.eml"))
    assert len(ruf_files) == 2, ruf_files
    for rf in ruf_files:
        text = rf.read_text("utf-8", errors="replace")
        assert text.startswith("Date: "), text
        assert "Feedback-Type: auth-failure" in text, text
        assert "To: ruf@rpt.example.org" in text, text
        assert "From: user@rpt.example.org" in text, text
        assert "Secret Reset Token" not in text, text
        assert "top-secret-val" not in text, text
        assert "SENSITIVE-BODY-TEXT" not in text, text
        assert "evil@unauth.example.net" not in text, text

    # Flush aggregate XML via admin API and validate RFC 7489 XML.
    st, raw = http_req(api_port, "POST", "/api/admin/dmarc-reports/flush/v1", admin_tok, body={})
    assert st == 200, (st, raw)
    flushed = json.loads(raw)
    assert flushed["flushed"] == 1, flushed
    xml_path = Path(spool) / "dmarc-reports" / "aggregate" / flushed["files"][0]
    root = ET.fromstring(xml_path.read_text("utf-8"))
    assert root.tag == "feedback"
    assert root.findtext("policy_published/domain") == "rpt.example.org"
    assert root.findtext("record/row/count") == "3"

    # Also test offline `tools/dmarc_rpt.py` on BloodMTA's JSONL stdout -> gzipped XML!
    gz_dir = Path(WORK) / "dmarc-gz-out"
    today = datetime.now(UTC).date().isoformat()
    with srv.lock:
        jsonl_in = "\n".join(srv.events) + "\n"
    proc = subprocess.run(
        [
            sys.executable, str(REPO_ROOT / "tools" / "dmarc_rpt.py"),
            "--date", today,
            "--organization", "Example Receiver",
            "--contact", "dmarc@receiver.example.net",
            "--output-dir", str(gz_dir),
            "--dns-server", f"127.0.0.1:{dns_srv.port}",
        ],
        input=jsonl_in, text=True, capture_output=True, check=True,
    )
    out_lines = [json.loads(l) for l in proc.stdout.strip().splitlines() if l.strip()]
    assert len(out_lines) == 1, out_lines
    assert sorted(out_lines[0]["rua"]) == ["dmarc@rpt.example.org", "ext@authorized.example.net"]
    gz_xml = gzip.decompress(Path(out_lines[0]["path"]).read_bytes()).decode("utf-8")
    gz_root = ET.fromstring(gz_xml)
    assert gz_root.findtext("record/row/count") == "3"

    srv.stop()
    rx.shutdown()
    dns_srv.close()
    print("   PASS: DMARC rua aggregate XML, tools/dmarc_rpt.py gzipped XML, ruf redacted AFRF & rate limit")


def test_automated_suppression_and_sigkill():
    print("3. Testing automated FBL/hard-bounce suppression, Admin API, SIGKILL persistence, delivery & drop modes...")
    rx_port = free_port()
    rx = Receiver(rx_port, reject_rcpts={"baduser@dest.example.net"}, defer_rcpts={"queued-victim@dest.example.net"})
    wh_port = free_port()
    wh = WebhookSink(wh_port)
    smtp_port = free_port()
    api_port = free_port()
    admin_tok = "bm1_" + "c3" * 32
    submit_tok = "bm1_" + "d4" * 32
    admin_sha = hashlib.sha256(admin_tok.encode()).hexdigest()
    submit_sha = hashlib.sha256(submit_tok.encode()).hexdigest()
    wh_secret_path = os.path.join(WORK, "wh.secret")
    track_secret_path = os.path.join(WORK, "track.secret")
    with open(wh_secret_path, "w") as f:
        f.write("webhook-secret-0123456789abcdef0123456789abcdef")
    with open(track_secret_path, "w") as f:
        f.write("tracking-secret-0123456789abcdef0123456789abcdef")
    spool = f"{WORK}/supp-spool"

    cfg_text = f"""
hostname = "mx.example.org"
listen = ["127.0.0.1:{smtp_port}"]
relay_from = ["127.0.0.1"]
spool = "{spool}"
smart_host = "127.0.0.1"
remote_port = {rx_port}
outbound_tls = "off"

[retry]
first_seconds = 1
longest_seconds = 2
give_up_seconds = 60

[bounce_classifier]
enabled = true
builtin_iana = true

[tracking_header]
enabled = true
header_name = "X-BloodMTA-Track"
secret_file = "{track_secret_path}"

[[report_receiver]]
addresses = ["fbl@reports.example.org"]
types = ["arf", "dsn"]

[suppression]
enabled = true
action = "reject"
default_ttl_seconds = 86400
max_entries = 1000
auto_suppress_complaints = true
complaint_feedback_types = ["abuse", "opt-out"]
require_verified_complaint = true
auto_suppress_bounces = true
bounce_categories = ["InvalidRecipient", "BadDomain"]
check_on_delivery = true

[api]
port = {api_port}
username = "submitter"
token_sha256 = "{submit_sha}"
sender_domains = ["example.org"]
admin_token_sha256 = "{admin_sha}"

[[webhook]]
name = "supp-hook"
url = "http://127.0.0.1:{wh_port}/events"
secret_file = "{wh_secret_path}"
events = ["suppressed", "bounced", "delivered"]
batch_timeout_ms = 50
"""
    srv = BloodMtaProc("supp-1", cfg_text)

    # 3a) Unverified forged ARF complaint must NOT suppress when require_verified_complaint = true!
    forged_arf = (
        "From: spoof@evil.example.net\r\n"
        "To: fbl@reports.example.org\r\n"
        "Subject: Fake FBL\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/report; report-type=feedback-report; boundary=b1\r\n\r\n"
        "--b1\r\nContent-Type: text/plain\r\n\r\nspam\r\n"
        "--b1\r\nContent-Type: message/feedback-report\r\n\r\n"
        "Feedback-Type: abuse\r\nUser-Agent: Evil/1.0\r\nVersion: 1\r\n"
        "Original-Rcpt-To: innocent@dest.example.net\r\n\r\n"
        "--b1\r\nContent-Type: text/rfc822-headers\r\n\r\n"
        "From: news@example.org\r\nTo: innocent@dest.example.net\r\n\r\n--b1--\r\n"
    )
    with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
        c.sendmail("spoof@evil.example.net", ["fbl@reports.example.org"], forged_arf)
    srv.wait_event(lambda e: e.get("event") == "feedback")
    st, raw = http_req(api_port, "GET", "/api/admin/suppression/v1?recipient=innocent@dest.example.net", admin_tok)
    assert st == 200 and json.loads(raw)["suppressed"] is False, (st, raw)

    # 3b) Real outbound mail -> capture verified AEAD tracking header -> send verified ARF abuse complaint!
    out_msg = (
        "From: news@example.org\r\nTo: complainer@dest.example.net\r\n"
        "Subject: Newsletter\r\nDate: Tue, 29 Dec 2026 00:00:00 +0000\r\n"
        "Message-ID: <news1@example.org>\r\n\r\nHello subscriber\r\n"
    )
    with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
        c.sendmail("news@example.org", ["complainer@dest.example.net"], out_msg)
    delivered = rx.wait_for(1)
    wire = delivered[0][2].decode("utf-8", errors="replace")
    m = re.search(r"X-BloodMTA-Track:\s*(\S+)", wire)
    assert m, wire
    track_val = m.group(1)

    # Adversarial test: reusing `complainer`'s valid AEAD tracking header in a forged ARF naming
    # an unrelated `victim2@dest.example.net` MUST suppress ONLY `complainer@dest.example.net`!
    verified_arf = (
        "From: fbl@isp.example.net\r\n"
        "To: fbl@reports.example.org\r\n"
        "Subject: FBL Complaint\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/report; report-type=feedback-report; boundary=b2\r\n\r\n"
        "--b2\r\nContent-Type: text/plain\r\n\r\ncomplaint\r\n"
        "--b2\r\nContent-Type: message/feedback-report\r\n\r\n"
        "Feedback-Type: abuse\r\nUser-Agent: ISP-FBL/1.0\r\nVersion: 1\r\n"
        "Original-Rcpt-To: victim2@dest.example.net\r\n\r\n"
        "--b2\r\nContent-Type: text/rfc822-headers\r\n\r\n"
        f"From: news@example.org\r\nTo: victim2@dest.example.net\r\nX-BloodMTA-Track: {track_val}\r\n\r\n--b2--\r\n"
    )
    with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
        c.sendmail("fbl@isp.example.net", ["fbl@reports.example.org"], verified_arf)
    srv.wait_event(lambda e: e.get("event") == "suppression_added" and e.get("recipient") == "complainer@dest.example.net")
    st, raw = http_req(api_port, "GET", "/api/admin/suppression/v1?recipient=victim2@dest.example.net", admin_tok)
    assert st == 200 and json.loads(raw)["suppressed"] is False, (st, raw)

    # 3c) Hard-bounce 550 5.1.1 InvalidRecipient auto-suppresses baduser@dest.example.net!
    bounce_msg = (
        "From: news@example.org\r\nTo: baduser@dest.example.net\r\n"
        "Subject: Hi\r\nDate: Tue, 29 Dec 2026 00:00:00 +0000\r\n"
        "Message-ID: <b1@example.org>\r\n\r\nTest bounce\r\n"
    )
    with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
        c.sendmail("news@example.org", ["baduser@dest.example.net"], bounce_msg)
    srv.wait_event(lambda e: e.get("event") == "suppression_added" and e.get("recipient") == "baduser@dest.example.net")

    # 3d) SMTP RCPT TO rejects complainer@dest.example.net with 550 5.7.1 + emits suppressed JSONL & webhook!
    with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
        c.ehlo("test.example.org")
        code, resp = c.docmd("MAIL FROM:<news@example.org>")
        assert code == 250, (code, resp)
        code, resp = c.docmd("RCPT TO:<complainer@dest.example.net>")
        assert code == 550 and b"suppressed" in resp.lower(), (code, resp)
    srv.wait_event(lambda e: e.get("event") == "suppressed" and e.get("stage") == "smtp_intake" and e.get("to") == "complainer@dest.example.net")
    wh.wait_for_event("suppressed", "complainer@dest.example.net")

    # 3e) HTTP /v1/submissions rejects baduser@dest.example.net with 403 recipient_suppressed!
    st, raw = http_req(
        api_port, "POST", "/v1/submissions", submit_tok,
        body={
            "envelope_sender": "news@example.org",
            "recipients": [{"email": "baduser@dest.example.net"}],
            "content": {"subject": "Test", "text": "Hello"},
        },
        extra_headers={"Idempotency-Key": "supp-http-1"},
    )
    assert st == 403 and "recipient_suppressed" in raw, (st, raw)
    srv.wait_event(lambda e: e.get("event") == "suppressed" and e.get("stage") == "http_intake" and e.get("to") == "baduser@dest.example.net")

    # 3f) Admin API POST add, GET check & list, Prometheus counters.
    st, raw = http_req(
        api_port, "POST", "/api/admin/suppression/v1", admin_tok,
        body={"recipient": "manual@dest.example.net", "reason": "manual opt-out", "ttl_seconds": 3600},
    )
    assert st == 200 and json.loads(raw)["suppressed"] is True, (st, raw)

    st, raw = http_req(api_port, "GET", "/api/admin/suppression/v1", admin_tok)
    assert st == 200
    listed = json.loads(raw)
    assert listed["enabled"] is True and listed["count"] == 3, listed

    st, metrics_raw = http_req(api_port, "GET", "/metrics", admin_tok)
    assert st == 200
    assert "blodmta_suppression_entries 3" in metrics_raw, metrics_raw
    assert 'blodmta_suppressed_total{stage="smtp_intake"} 1' in metrics_raw, metrics_raw
    assert 'blodmta_suppressed_total{stage="http_intake"} 1' in metrics_raw, metrics_raw

    # 3g) Delivery-stage suppression: enqueue while deferred, suppress via admin API, lift defer -> suppressed on delivery!
    q_msg = (
        "From: news@example.org\r\nTo: queued-victim@dest.example.net\r\n"
        "Subject: Queued\r\nDate: Tue, 29 Dec 2026 00:00:00 +0000\r\n"
        "Message-ID: <q1@example.org>\r\n\r\nShould be suppressed on retry\r\n"
    )
    with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
        c.sendmail("news@example.org", ["queued-victim@dest.example.net"], q_msg)
    srv.wait_event(lambda e: e.get("event") == "deferred" and e.get("to") == "queued-victim@dest.example.net")
    st, raw = http_req(
        api_port, "POST", "/api/admin/suppression/v1", admin_tok,
        body={"recipient": "queued-victim@dest.example.net", "reason": "late complaint"},
    )
    assert st == 200, (st, raw)
    with rx.lock:
        rx.defer_rcpts.clear()
    srv.wait_event(lambda e: e.get("event") == "suppressed" and e.get("to") == "queued-victim@dest.example.net")
    wh.wait_for_event("suppressed", "queued-victim@dest.example.net")
    with rx.lock:
        assert not any("queued-victim@dest.example.net" in r for _, r, _ in rx.mail), rx.mail

    # 3h) SIGKILL crash & restart persistence!
    srv.kill_hard()
    srv2 = BloodMtaProc("supp-2", cfg_text)
    st, raw = http_req(api_port, "GET", "/api/admin/suppression/v1", admin_tok)
    assert st == 200 and json.loads(raw)["count"] == 4, (st, raw)
    with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
        c.ehlo("test.example.org")
        c.docmd("MAIL FROM:<news@example.org>")
        code, _ = c.docmd("RCPT TO:<manual@dest.example.net>")
        assert code == 550

    # Strict query parameter validation on Admin API.
    st, _ = http_req(api_port, "GET", "/api/admin/suppression/v1?recipient=manual@dest.example.net&limit=5", admin_tok)
    assert st == 400, st
    st, _ = http_req(api_port, "DELETE", "/api/admin/suppression/v1?limit=5", admin_tok)
    assert st == 400, st
    st, _ = http_req(api_port, "DELETE", "/api/admin/suppression/v1?recipient=manual@dest.example.net", admin_tok, body={})
    assert st == 400, st

    # DELETE removes entry -> SMTP immediately accepts again!
    st, raw = http_req(api_port, "DELETE", "/api/admin/suppression/v1?recipient=manual@dest.example.net", admin_tok)
    assert st == 200 and json.loads(raw)["removed"] is True, (st, raw)
    with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
        c.sendmail("news@example.org", ["manual@dest.example.net"], out_msg.replace("complainer", "manual"))
    rx.wait_for(2)
    srv2.stop()

    # 3i) `action = "drop"` mode: accepts with 250/200, emits explicit `suppressed` JSONL, never delivers,
    #     and preserves HTTP idempotency across retries without double-emitting `suppressed` events!
    drop_port = free_port()
    drop_api = free_port()
    drop_spool = f"{WORK}/supp-drop-spool"
    drop_srv = BloodMtaProc("supp-drop", f"""
hostname = "mx.example.org"
listen = ["127.0.0.1:{drop_port}"]
relay_from = ["127.0.0.1"]
spool = "{drop_spool}"
smart_host = "127.0.0.1"
remote_port = {rx_port}
outbound_tls = "off"

[suppression]
enabled = true
action = "drop"

[api]
port = {drop_api}
username = "submitter"
token_sha256 = "{submit_sha}"
sender_domains = ["example.org"]
admin_token_sha256 = "{admin_sha}"
""")
    st, raw = http_req(drop_api, "POST", "/api/admin/suppression/v1", admin_tok, body={"recipient": "dropped@dest.example.net", "reason": "opt-out"})
    assert st == 200
    before_count = len(rx.mail)
    with smtplib.SMTP("127.0.0.1", drop_port, timeout=10) as c:
        c.sendmail("news@example.org", ["dropped@dest.example.net"], out_msg.replace("complainer", "dropped"))
    drop_srv.wait_event(lambda e: e.get("event") == "suppressed" and e.get("action") == "drop" and e.get("to") == "dropped@dest.example.net")
    # HTTP all-suppressed idempotent retry: returns 200 suppressed twice with ONLY ONE suppressed event!
    http_drop_body = {
        "envelope_sender": "news@example.org",
        "recipients": [{"email": "dropped@dest.example.net"}],
        "content": {"subject": "Drop Test", "text": "Hello"},
    }
    st1, raw1 = http_req(drop_api, "POST", "/v1/submissions", submit_tok, body=http_drop_body, extra_headers={"Idempotency-Key": "drop-idem-1"})
    assert st1 == 200 and json.loads(raw1)["state"] == "suppressed", (st1, raw1)
    st2, raw2 = http_req(drop_api, "POST", "/v1/submissions", submit_tok, body=http_drop_body, extra_headers={"Idempotency-Key": "drop-idem-1"})
    assert st2 == 200 and raw2 == raw1, (st2, raw2)
    st_get, raw_get = http_req(drop_api, "GET", "/v1/submissions/drop-idem-1", submit_tok)
    assert st_get == 200 and raw_get == raw1, (st_get, raw_get)
    # Different body with same idempotency key -> 409 conflict!
    st_conf, _ = http_req(drop_api, "POST", "/v1/submissions", submit_tok, body={**http_drop_body, "content": {"subject": "Other", "text": "Diff"}}, extra_headers={"Idempotency-Key": "drop-idem-1"})
    assert st_conf == 409, st_conf
    time.sleep(0.3)
    http_drop_evs = [e for e in drop_srv.parsed_events() if e.get("event") == "suppressed" and e.get("stage") == "http_intake"]
    assert len(http_drop_evs) == 1, http_drop_evs
    assert len(rx.mail) == before_count, "dropped recipient must never be delivered"
    drop_srv.stop()

    rx.shutdown()
    wh.shutdown()
    print("   PASS: FBL/bounce auto-suppression, Admin API, webhooks, SIGKILL persistence, delivery & drop modes")


def main():
    try:
        test_arc_two_hop_and_dmarc_override()
        test_dmarc_rua_and_ruf_reports()
        test_automated_suppression_and_sigkill()
        print("ALL ARC, DMARC REPORTING, AND SUPPRESSION TESTS PASSED")
    finally:
        for s in servers:
            try:
                s.stop()
            except Exception:
                pass
        shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    main()
