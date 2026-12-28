#!/usr/bin/env python3
"""Loopback integration and crash tests for bounce classification, VERP, tracking headers,
RFC 3464 DSN out-of-band bounce processing, and RFC 5965 ARF feedback processing.

Usage: tests/bounces_feedback.py PATH_TO_BLOODMTA
"""
import base64
import hashlib
import json
import os
import re
import shutil
import signal
import smtplib
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else ".blood/bloodmta")
WORK = tempfile.mkdtemp(prefix="bloodmta-bounces.", dir=os.path.expanduser("~/.cache"))
servers = []


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ScriptedReceiver(socketserver.ThreadingTCPServer):
    """Loopback SMTP receiver that answers per-recipient verdicts and captures delivered mail."""
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port, verdicts=None):
        self.verdicts = verdicts or {}
        self.mail, self.lock = [], threading.Lock()
        super().__init__(("127.0.0.1", port), ScriptedHandler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def wait_for(self, count, seconds=15):
        end = time.time() + seconds
        while time.time() < end:
            with self.lock:
                if len(self.mail) >= count:
                    return list(self.mail)
            time.sleep(0.02)
        raise AssertionError(f"expected {count} delivered messages, got {len(self.mail)}")


class ScriptedHandler(socketserver.StreamRequestHandler):
    def say(self, line):
        self.wfile.write(line.encode() + b"\r\n")

    def handle(self):
        self.say("220 receiver.example")
        sender, rcpt = None, []
        while line := self.rfile.readline():
            text = line[:-2].decode(errors="replace")
            verb = text.split(" ")[0].upper()
            if verb == "EHLO":
                self.wfile.write(b"250-receiver.example\r\n250-PIPELINING\r\n250 SIZE 50000000\r\n")
            elif verb == "MAIL":
                sender, rcpt = re.search(r"<(.*?)>", text)[1], []
                self.say("250 ok")
            elif verb == "RCPT":
                addr = re.search(r"<(.*?)>", text)[1]
                verdict = self.server.verdicts.get(addr)
                if verdict and verdict[0] == "rcpt":
                    self.say(verdict[1])
                else:
                    rcpt.append(addr)
                    self.say("250 ok")
            elif verb == "DATA":
                self.say("354 go")
                parts = []
                while (part := self.rfile.readline()) != b".\r\n":
                    parts.append(part[1:] if part.startswith(b".") else part)
                verdict = self.server.verdicts.get(rcpt[0]) if rcpt else None
                if verdict and verdict[0] == "data":
                    self.say(verdict[1])
                else:
                    with self.server.lock:
                        self.server.mail.append((sender, rcpt, b"".join(parts)))
                    self.say("250 2.0.0 accepted")
            elif verb == "QUIT":
                self.say("221 bye")
                return
            else:
                self.say("250 ok")


class MiniDns:
    """Loopback UDP DNS server for inbound SPF/DKIM/DMARC verification on reports."""
    TYPES = {1: "A", 15: "MX", 16: "TXT"}

    def __init__(self, zones):
        self.zones = zones
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.port = self.udp.getsockname()[1]
        threading.Thread(target=self.serve_udp, daemon=True).start()

    @staticmethod
    def encode_txt(text):
        raw = text.encode()
        out = b""
        for i in range(0, len(raw), 255):
            chunk = raw[i:i + 255]
            out += bytes([len(chunk)]) + chunk
        return out

    def answer(self, query):
        at, labels = 12, []
        while query[at]:
            labels.append(query[at + 1:at + 1 + query[at]].decode())
            at += 1 + query[at]
        name = ".".join(labels).lower()
        qtype = int.from_bytes(query[at + 1:at + 3], "big")
        kind = self.TYPES.get(qtype, str(qtype))
        question = query[12:at + 5]
        has_any = any(n == name for n, _ in self.zones)
        found = self.zones.get((name, kind), [] if has_any else 3)
        code, records = (found, []) if isinstance(found, int) else (0, found)
        out = b""
        for r in records:
            if kind == "TXT":
                data = self.encode_txt(r)
            elif kind == "A":
                data = socket.inet_aton(r)
            else:
                continue
            out += b"\xc0\x0c" + question[-4:] + (60).to_bytes(4, "big") + len(data).to_bytes(2, "big") + data
        return (
            query[:2] + bytes([0x81, 0x80 | code]) + b"\0\1"
            + len(records).to_bytes(2, "big") + b"\0\0\0\0" + question + out
        )

    def serve_udp(self):
        while True:
            try:
                query, peer = self.udp.recvfrom(4096)
            except OSError:
                return
            self.udp.sendto(self.answer(query), peer)


def gen_rsa_key(name):
    priv = os.path.join(WORK, f"{name}.pem")
    pub = os.path.join(WORK, f"{name}.pub.pem")
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", priv],
        check=True, capture_output=True,
    )
    subprocess.run(["openssl", "pkey", "-in", priv, "-pubout", "-out", pub], check=True, capture_output=True)
    der = subprocess.run(["openssl", "pkey", "-in", priv, "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout
    return priv, pub, base64.b64encode(der).decode()


def verify_dkim_rsa_signature(raw_msg, pub_pem_path):
    """Verifies relaxed/relaxed RSA-SHA256 DKIM-Signature using OpenSSL and returns signed header list."""
    head, _, body = raw_msg.partition(b"\r\n\r\n")
    fields = re.split(rb"\r\n(?![ \t])", head)
    dkim_idx = None
    for i, f in enumerate(fields):
        if f.lower().startswith(b"dkim-signature:"):
            dkim_idx = i
            break
    assert dkim_idx is not None, f"missing DKIM-Signature in:\n{head.decode(errors='replace')}"
    sig_field = fields[dkim_idx]
    val = re.sub(rb"\r\n[ \t]+", b" ", sig_field.split(b":", 1)[1]).decode()
    tags = {k.strip(): v.strip() for k, v in (p.split("=", 1) for p in val.split(";") if "=" in p)}
    h_list = [h.strip().lower() for h in tags["h"].split(":")]
    # Relaxed body canonicalization
    lines = [re.sub(rb"[ \t]+", b" ", l).rstrip(b" \t") for l in body.split(b"\r\n")]
    while lines and not lines[-1]:
        lines.pop()
    c_body = b"".join(l + b"\r\n" for l in lines)
    bh_calc = base64.b64encode(hashlib.sha256(c_body).digest()).decode()
    assert bh_calc == re.sub(r"\s+", "", tags["bh"]), "DKIM bh mismatch"

    def canon_h(f):
        n, v = f.split(b":", 1)
        return n.strip().lower() + b":" + re.sub(rb"[ \t]+", b" ", v.replace(b"\r\n", b"")).strip(b" \t")

    used = {dkim_idx}
    data = b""
    for target in h_list:
        for idx in range(len(fields) - 1, -1, -1):
            if idx in used:
                continue
            if fields[idx].split(b":", 1)[0].strip().lower() == target.encode():
                used.add(idx)
                data += canon_h(fields[idx]) + b"\r\n"
                break
    # Strip b= value from DKIM-Signature field
    sig_no_b = re.sub(rb"(b=)[^;]*", rb"\1", sig_field)
    data += canon_h(sig_no_b)
    sig_bytes = base64.b64decode(re.sub(r"\s+", "", tags["b"]))
    sig_path = os.path.join(WORK, "check.sig")
    with open(sig_path, "wb") as f:
        f.write(sig_bytes)
    res = subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify", pub_pem_path, "-signature", sig_path],
        input=data, capture_output=True,
    )
    assert res.returncode == 0, f"OpenSSL DKIM verification failed: {res.stderr.decode()}"
    return h_list


def send_smtp(port, helo, mail_from, rcpt_to, raw_msg):
    with smtplib.SMTP("127.0.0.1", port, local_hostname=helo, timeout=10) as c:
        c.ehlo(helo)
        code, resp = c.docmd("MAIL", f"FROM:<{mail_from}>")
        assert code == 250, (code, resp)
        rcpts = rcpt_to if isinstance(rcpt_to, list) else [rcpt_to]
        for r in rcpts:
            code, resp = c.docmd("RCPT", f"TO:<{r}>")
            if code != 250:
                return code, resp.decode(errors="replace")
        code, resp = c.data(raw_msg)
        return code, resp.decode(errors="replace")


class MtaRunner:
    def __init__(self, name, config_text):
        self.dir = os.path.join(WORK, name)
        os.makedirs(self.dir, exist_ok=True)
        self.spool = os.path.join(self.dir, "spool")
        self.config = os.path.join(self.dir, "bloodmta.toml")
        self.log_path = os.path.join(self.dir, "log")
        with open(self.config, "w") as f:
            f.write(config_text.replace("SPOOL_DIR", self.spool))
        self.process = None
        self.log = None

    def start(self, ports):
        self.log = open(self.log_path, "ab")
        self.process = subprocess.Popen([BIN, "serve", self.config], stdout=self.log, stderr=self.log)
        servers.append(self.process)
        for p in ports:
            for _ in range(500):
                assert self.process.poll() is None, "BloodMTA died:\n" + self.text()
                try:
                    socket.create_connection(("127.0.0.1", p), 1).close()
                    break
                except OSError:
                    time.sleep(0.01)

    def text(self):
        with open(self.log_path) as f:
            return f.read()

    def events(self, kind=None):
        out = []
        for line in self.text().splitlines():
            if line.startswith("{"):
                ev = json.loads(line)
                if kind is None or ev.get("event") == kind:
                    out.append(ev)
        return out

    def wait_event(self, predicate, seconds=10):
        end = time.time() + seconds
        while time.time() < end:
            for ev in self.events():
                if predicate(ev):
                    return ev
            time.sleep(0.02)
        raise AssertionError("timed out waiting for event:\n" + self.text())

    def stop(self):
        self.process.send_signal(signal.SIGTERM)
        code = self.process.wait(15)
        self.log.close()
        assert code == 0, f"exit code {code}\n{self.text()}"

    def kill(self):
        self.process.send_signal(signal.SIGKILL)
        self.process.wait(15)
        self.log.close()


def main():
    dkim_priv, dkim_pub, _ = gen_rsa_key("outbound-dkim")
    verp_key = os.path.join(WORK, "verp.key")
    track_key = os.path.join(WORK, "track.key")
    custom_rules = os.path.join(WORK, "custom-rules.toml")
    with open(verp_key, "w") as f:
        f.write("a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90\n")
    with open(track_key, "w") as f:
        f.write("908f7e6d5c4b3a291807f6e5d4c3b2a1908f7e6d5c4b3a291807f6e5d4c3b2a1\n")
    with open(custom_rules, "w") as f:
        f.write('[rules]\nCustomPolicyBlock = ["^550.*custom-block-token"]\n')

    # Verify the shipped rules/iana-bounces.toml passes `bloodmta check` standalone.
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    shipped_iana = os.path.join(repo_root, "rules", "iana-bounces.toml")
    check_cfg = os.path.join(WORK, "check-iana.toml")
    with open(check_cfg, "w") as f:
        f.write(
            f'hostname = "mx.example.org"\nlisten = ["127.0.0.1:2525"]\n'
            f'spool = "{WORK}/check-spool"\n'
            f'[bounce_classifier]\nenabled = true\nbuiltin_iana = false\nfiles = ["{shipped_iana}"]\n'
        )
    chk = subprocess.run([BIN, "check", check_cfg], capture_output=True, text=True)
    assert chk.returncode == 0, f"shipped iana-bounces.toml failed check: {chk.stderr}"

    # Loopback DNS serving SPF and DMARC for our synthetic report senders.
    dns = MiniDns({
        ("mx.provider.example", "TXT"): ["v=spf1 ip4:127.0.0.1 -all"],
        ("provider.example", "TXT"): ["v=spf1 ip4:127.0.0.1 -all"],
        ("_dmarc.provider.example", "TXT"): ["v=DMARC1; p=none"],
        ("spoof.example", "TXT"): ["v=spf1 ip4:192.0.2.1 -all"],
        ("_dmarc.spoof.example", "TXT"): ["v=DMARC1; p=reject"],
    })

    rx_port = free_port()
    rx = ScriptedReceiver(rx_port, verdicts={
        "unknown@dest.example": ("rcpt", "550 5.1.1 User unknown"),
        "quota@dest.example": ("rcpt", "452 4.2.2 Mailbox full"),
        "custom@dest.example": ("data", "550 5.7.1 Rejected due to custom-block-token"),
    })

    port_relay = free_port()       # trusted relay listener
    port_reports = free_port()     # unauthenticated external report listener with inbound_auth check
    port_reject_unp = free_port()  # report listener with on_unparseable = "reject"

    config_text = f'''
hostname = "mx.example.org"
listen = ["127.0.0.1:{port_relay}", "127.0.0.1:{port_reports}", "127.0.0.1:{port_reject_unp}"]
relay_from = ["127.0.0.1"]
spool = "SPOOL_DIR"
smart_host = "127.0.0.1"
remote_port = {rx_port}
max_inbound_bytes = 131072

[dns]
servers = ["127.0.0.1:{dns.port}"]
allow_local_delivery = true

[retry]
first_seconds = 60
longest_seconds = 120
give_up_seconds = 600

[[dkim]]
domain = "example.org"
selector = "s1"
key_file = "{dkim_priv}"

[[inbound_auth]]
listen = "127.0.0.1:{port_reports}"
mode = "check"
timeout_ms = 1200

[bounce_classifier]
enabled = true
files = ["{custom_rules}"]
builtin_iana = true

[verp]
enabled = true
domain = "bounce.example.org"
prefix = "bounces"
separator = "+"
secret_file = "{verp_key}"
rewrite = true
preserve_client_verp = true

[tracking_header]
enabled = true
header_name = "X-BloodMTA-Ref"
secret_file = "{track_key}"
include_recipient = true
include_tenant = true
include_campaign = true
dkim_sign = true

[[report_receiver]]
listen = "127.0.0.1:{port_reports}"
domains = ["bounce.example.org"]
addresses = ["fbl@example.org"]
types = ["dsn", "arf"]
on_unparseable = "quarantine"

[[report_receiver]]
listen = "127.0.0.1:{port_reports}"
domains = ["dsn-only.example.org"]
types = ["dsn"]
on_unparseable = "reject"

[[report_receiver]]
listen = "127.0.0.1:{port_reject_unp}"
domains = ["strict-reports.example.org"]
types = ["dsn", "arf"]
on_unparseable = "reject"
'''
    mta = MtaRunner("main", config_text)
    mta.start([port_relay, port_reports, port_reject_unp])

    # 1) Outbound mail gets VERP envelope sender + tracking header BEFORE DKIM signing (and forged tracking stripped).
    msg = (
        b"From: news@example.org\r\n"
        b"To: alice@dest.example\r\n"
        b"X-BloodMTA-Ref: v1.forged-by-sender\r\n"
        b"Subject: Welcome\r\n\r\n"
        b"Hello Alice!\r\n"
    )
    code, _ = send_smtp(port_relay, "client.example", "news@example.org", "alice@dest.example", msg)
    assert code == 250
    delivered = rx.wait_for(1)
    wire_sender, wire_rcpts, wire_body = delivered[0]
    assert wire_sender.startswith("bounces+bm1.") and wire_sender.endswith("@bounce.example.org"), wire_sender
    assert wire_rcpts == ["alice@dest.example"]
    assert b"v1.forged-by-sender" not in wire_body
    # Verify real OpenSSL DKIM signature covers X-BloodMTA-Ref (added BEFORE DKIM signing)!
    signed_headers = verify_dkim_rsa_signature(wire_body, dkim_pub)
    assert "x-bloodmta-ref" in signed_headers, signed_headers
    m_track = re.search(rb"X-BloodMTA-Ref:\s*(v1\.[A-Za-z0-9_-]+)\r\n", wire_body)
    assert m_track is not None, "missing X-BloodMTA-Ref header on outbound message"
    real_tracking_token = m_track.group(1).decode()
    m_mid = re.search(rb"Message-ID:\s*(<[^>]+>)\r\n", wire_body, re.I)
    assert m_mid is not None
    orig_mid = m_mid.group(1).decode()

    # 2) Client-chosen VERP envelope sender is preserved on the wire!
    client_verp = "bounces+client-order-42@bounce.example.org"
    code, _ = send_smtp(
        port_relay, "client.example", client_verp, "bob@dest.example",
        b"From: news@example.org\r\nTo: bob@dest.example\r\nSubject: Order\r\n\r\nOrder 42\r\n",
    )
    assert code == 250
    delivered2 = rx.wait_for(2)
    assert delivered2[1][0] == client_verp

    # 3) Outbound bounce classification on 5xx, 4xx, and custom operator rules.
    for rcpt in ("unknown@dest.example", "quota@dest.example", "custom@dest.example"):
        code, _ = send_smtp(
            port_relay, "client.example", "news@example.org", rcpt,
            f"From: news@example.org\r\nTo: {rcpt}\r\nSubject: Test\r\n\r\nTest\r\n".encode(),
        )
        assert code == 250
    ev_b1 = mta.wait_event(lambda e: e.get("event") == "bounced" and e.get("to") == "unknown@dest.example")
    assert ev_b1["bounce_classification"] == "InvalidRecipient", ev_b1
    ev_d1 = mta.wait_event(lambda e: e.get("event") == "deferred" and e.get("to") == "quota@dest.example")
    assert ev_d1["bounce_classification"] == "QuotaIssues", ev_d1
    ev_b2 = mta.wait_event(lambda e: e.get("event") == "bounced" and e.get("to") == "custom@dest.example")
    assert ev_b2["bounce_classification"] == "CustomPolicyBlock", ev_b2

    # 4) Inbound OOB DSN (RFC 3464) on the verified BloodMTA VERP address with returned tracking header & PR #2 auth!
    dsn_msg = (
        f"From: Mail Delivery System <mailer-daemon@provider.example>\r\n"
        f"To: {wire_sender}\r\n"
        f"Subject: Undelivered Mail Returned to Sender\r\n"
        f"MIME-Version: 1.0\r\n"
        f"Content-Type: multipart/report; report-type=delivery-status; boundary=dsn1\r\n\r\n"
        f"--dsn1\r\nContent-Type: text/plain\r\n\r\nDelayed hard bounce.\r\n"
        f"--dsn1\r\nContent-Type: message/delivery-status\r\n\r\n"
        f"Reporting-MTA: dns; mx.provider.example\r\n"
        f"Arrival-Date: Mon, 28 Dec 2026 12:00:00 +0000\r\n\r\n"
        f"Final-Recipient: rfc822; alice@dest.example\r\n"
        f"Action: failed\r\n"
        f"Status: 5.1.1\r\n"
        f"Diagnostic-Code: smtp; 550 5.1.1 Mailbox does not exist\r\n"
        f"--dsn1\r\nContent-Type: text/rfc822-headers\r\n\r\n"
        f"From: news@example.org\r\n"
        f"To: alice@dest.example\r\n"
        f"Message-ID: {orig_mid}\r\n"
        f"X-BloodMTA-Ref: {real_tracking_token}\r\n"
        f"--dsn1--\r\n"
    ).encode()
    code, resp = send_smtp(port_reports, "mx.provider.example", "", wire_sender, dsn_msg)
    assert code == 250, (code, resp)
    ev_oob = mta.wait_event(lambda e: e.get("event") == "oob_bounce" and e.get("to") == wire_sender)
    assert ev_oob["trusted"] is False
    assert ev_oob["verp_status"] == "verified" and ev_oob["verp_verified"] is True
    assert ev_oob["original_id"] == "1"
    assert ev_oob["recipient"] == "alice@dest.example"
    assert ev_oob["status"] == "5.1.1"
    assert ev_oob["bounce_classification"] == "InvalidRecipient"
    assert ev_oob["original_message_id"] == orig_mid
    assert ev_oob["tracking_status"] == "verified" and ev_oob["tracking_verified"] is True
    assert ev_oob["tracking"]["recipient"] == "alice@dest.example"
    assert ev_oob["tracking"]["sender"] == "news@example.org"
    assert ev_oob["auth"]["spf"] == "pass" and ev_oob["auth"]["dmarc"] == "pass"

    # 5) Tampered BloodMTA VERP token is marked invalid and NEVER produces original_id; client VERP marked client!
    tampered_verp = wire_sender[:16] + ("a" if wire_sender[16] != "a" else "b") + wire_sender[17:]
    code, _ = send_smtp(port_reports, "mx.provider.example", "", tampered_verp, dsn_msg)
    assert code == 250
    ev_forged = mta.wait_event(lambda e: e.get("event") == "oob_bounce" and e.get("to") == tampered_verp)
    assert ev_forged["verp_status"] == "invalid" and ev_forged["verp_verified"] is False
    assert "original_id" not in ev_forged

    code, _ = send_smtp(port_reports, "mx.provider.example", "", client_verp, dsn_msg)
    assert code == 250
    ev_client = mta.wait_event(lambda e: e.get("event") == "oob_bounce" and e.get("to") == client_verp)
    assert ev_client["verp_status"] == "client" and ev_client["verp_verified"] is False
    assert ev_client["verp_id"] == "client-order-42" and "original_id" not in ev_client

    # 6) Inbound ARF complaint (RFC 5965) on exact address `fbl@example.org` decodes tracking header & records auth!
    arf_msg = (
        f"From: fbl@provider.example\r\n"
        f"To: fbl@example.org\r\n"
        f"Subject: Complaint\r\n"
        f"MIME-Version: 1.0\r\n"
        f"Content-Type: multipart/report; report-type=feedback-report; boundary=arf1\r\n\r\n"
        f"--arf1\r\nContent-Type: text/plain\r\n\r\nUser marked message as spam.\r\n"
        f"--arf1\r\nContent-Type: message/feedback-report\r\n\r\n"
        f"Feedback-Type: abuse\r\n"
        f"User-Agent: ProviderFBL/2.0\r\n"
        f"Version: 1\r\n"
        f"Original-Mail-From: <news@example.org>\r\n"
        f"Original-Rcpt-To: <alice@dest.example>\r\n"
        f"Source-IP: 192.0.2.10\r\n"
        f"Reported-Domain: example.org\r\n"
        f"--arf1\r\nContent-Type: message/rfc822\r\n\r\n"
        f"From: news@example.org\r\n"
        f"To: alice@dest.example\r\n"
        f"Message-ID: {orig_mid}\r\n"
        f"X-BloodMTA-Ref: {real_tracking_token}\r\n"
        f"Subject: Welcome\r\n\r\nHello Alice!\r\n"
        f"--arf1--\r\n"
    ).encode()
    code, resp = send_smtp(port_reports, "mx.provider.example", "fbl@provider.example", "fbl@example.org", arf_msg)
    assert code == 250, (code, resp)
    ev_fbl = mta.wait_event(lambda e: e.get("event") == "feedback" and e.get("to") == "fbl@example.org")
    assert ev_fbl["trusted"] is False
    assert ev_fbl["feedback_type"] == "abuse"
    assert ev_fbl["user_agent"] == "ProviderFBL/2.0"
    assert ev_fbl["incidents"] == 1
    assert ev_fbl["original_rcpt_to"] == ["alice@dest.example"]
    assert ev_fbl["original_message_id"] == orig_mid
    assert ev_fbl["tracking_status"] == "verified" and ev_fbl["tracking_verified"] is True
    assert ev_fbl["tracking"]["recipient"] == "alice@dest.example"
    assert ev_fbl["auth"]["spf"] == "pass" and ev_fbl["auth"]["dmarc"] == "pass"

    # Spoofed ARF failing DMARC on check listener still logs with dmarc=fail (never trusted, never auto-acted on).
    spoof_arf = arf_msg.replace(b"fbl@provider.example", b"fbl@spoof.example").replace(
        real_tracking_token.encode(), b"v1.tampered_token_aaaa"
    )
    code, _ = send_smtp(port_reports, "spoof.example", "fbl@spoof.example", "fbl@example.org", spoof_arf)
    assert code == 250
    ev_spoof = mta.wait_event(lambda e: e.get("event") == "feedback" and e.get("from") == "fbl@spoof.example")
    assert ev_spoof["auth"]["dmarc"] == "fail"
    assert ev_spoof["tracking_status"] == "invalid" and ev_spoof["tracking_verified"] is False
    assert "tracking" not in ev_spoof

    # 7) Unparseable mail: quarantine mode saves raw file + logs durably, reject mode returns 550 5.6.0.
    unp_msg = b"From: ooo@provider.example\r\nSubject: Out of office\r\n\r\nI am away.\r\n"
    code, _ = send_smtp(port_reports, "mx.provider.example", "", client_verp, unp_msg)
    assert code == 250
    ev_unp = mta.wait_event(lambda e: e.get("event") == "report_unparseable" and e.get("action") == "quarantine")
    assert ev_unp["reason"] == "not_multipart_report"
    assert ev_unp["verp_id"] == "client-order-42"
    q_path = os.path.join(mta.spool, "reports", "quarantine", ev_unp["quarantine_file"])
    assert os.path.isfile(q_path)
    with open(q_path, "rb") as f:
        assert f.read() == unp_msg

    code, resp = send_smtp(port_reject_unp, "mx.provider.example", "", "b@strict-reports.example.org", unp_msg)
    assert code == 550 and "5.6.0" in resp, (code, resp)

    # Mixing report recipient and relay recipient in one transaction is refused cleanly.
    code, resp = send_smtp(port_reports, "mx.provider.example", "a@example.org", ["fbl@example.org", "alice@dest.example"], arf_msg)
    assert code == 451 and "4.5.3" in resp, (code, resp)

    # M1: Mixing recipients from two different [[report_receiver]] entries on the same listener is refused cleanly.
    code, resp = send_smtp(port_reports, "mx.provider.example", "fbl@provider.example", ["fbl@example.org", "u@dsn-only.example.org"], arf_msg)
    assert code == 451 and "4.5.3" in resp, (code, resp)

    # H3: Exceeding the 16-recipient report cap in one SMTP transaction is refused with 452 4.5.3.
    too_many_rcpts = [f"r{i}@bounce.example.org" for i in range(17)]
    code, resp = send_smtp(port_reports, "mx.provider.example", "", too_many_rcpts, arf_msg)
    assert code == 452 and "4.5.3" in resp, (code, resp)

    # H1: Stripping forged tracking headers repeatedly under a tight 128 KiB inbound budget
    # must never leak `inbound_bytes` (each connection reads into a 64 KiB buffer).
    with rx.lock:
        before_leak_check = len(rx.mail)
    for k in range(12):
        fmsg = (
            f"From: news@example.org\r\nTo: alice@dest.example\r\n"
            f"X-BloodMTA-Ref: v1.forged-{k}\r\nSubject: LeakCheck {k}\r\n\r\nBody {k}\r\n"
        ).encode()
        code, resp = send_smtp(port_relay, "client.example", "news@example.org", "alice@dest.example", fmsg)
        assert code == 250, (k, code, resp)
    rx.wait_for(before_leak_check + 12)

    # Verify processed reports were NEVER relayed to the outbound smart host!
    time.sleep(0.3)
    with rx.lock:
        # Only the 2 normal outbound messages + local bounces for the 2 permanent refusals (unknown + custom) were sent;
        # zero reports (fbl@example.org / bounce.example.org / unparseable) were relayed.
        for s, rcpts, body in rx.mail:
            assert "fbl@example.org" not in rcpts
            assert not any(r.endswith("@bounce.example.org") for r in rcpts)
            assert b"Out of office" not in body

    # 8) Real-disk SIGKILL crash test + torn-tail recovery on durable report store!
    mta.kill()
    events_log = os.path.join(mta.spool, "reports", "events.log")
    assert os.path.isfile(events_log)
    with open(events_log, "rb") as f:
        durable_lines = [json.loads(l) for l in f.read().splitlines() if l.strip()]
    kinds = [e["event"] for e in durable_lines]
    assert kinds.count("oob_bounce") == 3, kinds
    assert kinds.count("feedback") == 2, kinds
    assert any(e["event"] == "report_unparseable" and e["action"] == "quarantine" for e in durable_lines)

    # Append a simulated torn partial record as if SIGKILL hit mid-write before 250 OK, then restart.
    with open(events_log, "ab") as f:
        f.write(b'{"ms":999999,"event":"oob_bounce","torn')
    mta.start([port_relay, port_reports, port_reject_unp])
    # Send one more report after restart and verify clean recovery and durability!
    code, _ = send_smtp(port_reports, "mx.provider.example", "fbl@provider.example", "fbl@example.org", arf_msg)
    assert code == 250
    mta.stop()
    with open(events_log, "rb") as f:
        after_lines = [json.loads(l) for l in f.read().splitlines() if l.strip()]
    assert len(after_lines) == len(durable_lines) + 1
    assert after_lines[-1]["event"] == "feedback"
    print(f"ok: bounces_feedback ({len(after_lines)} durable report events verified across SIGKILL)")


if __name__ == "__main__":
    try:
        main()
    finally:
        for p in servers:
            if p.poll() is None:
                p.kill()
                p.wait()
        shutil.rmtree(WORK, ignore_errors=True)
