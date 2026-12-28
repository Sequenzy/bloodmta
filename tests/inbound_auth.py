#!/usr/bin/env python3
"""Loopback integration tests for per-listener inbound SPF, DKIM and DMARC checks.

Usage: tests/inbound_auth.py PATH_TO_BLOODMTA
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
WORK = tempfile.mkdtemp(prefix="bloodmta-inbound-auth.", dir=os.path.expanduser("~/.cache"))
servers = []


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Receiver(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port):
        self.mail, self.lock = [], threading.Lock()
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
        self.say("220 receiver.test")
        sender, rcpt = None, []
        while line := self.rfile.readline():
            text = line[:-2].decode(errors="replace")
            verb = text.split(" ")[0].upper()
            if verb == "EHLO":
                self.wfile.write(b"250-receiver.test\r\n250-PIPELINING\r\n250 SIZE 50000000\r\n")
            elif verb == "MAIL":
                sender, rcpt = re.search(r"<(.*?)>", text)[1], []
                self.say("250 ok")
            elif verb == "RCPT":
                rcpt.append(re.search(r"<(.*?)>", text)[1])
                self.say("250 ok")
            elif verb == "DATA":
                self.say("354 go")
                parts = []
                while (part := self.rfile.readline()) != b".\r\n":
                    parts.append(part[1:] if part.startswith(b".") else part)
                with self.server.lock:
                    self.server.mail.append((sender, rcpt, b"".join(parts)))
                self.say("250 2.0.0 kept")
            elif verb == "QUIT":
                self.say("221 bye")
                return
            else:
                self.say("250 ok")


class AuthDns:
    """Loopback UDP+TCP DNS server serving A, AAAA, MX, PTR, TXT, SERVFAIL, NXDOMAIN, or drop."""
    TYPES = {1: "A", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA"}

    def __init__(self, zones):
        self.zones = zones
        self.log = []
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
        threading.Thread(target=self.serve_udp, daemon=True).start()
        threading.Thread(target=self.serve_tcp, daemon=True).start()

    @staticmethod
    def encode_name(n):
        return b"".join(bytes([len(l)]) + l.encode() for l in n.split(".") if l) + b"\0"

    @staticmethod
    def encode_txt(text):
        raw = text.encode() if isinstance(text, str) else text
        out = b""
        if not raw:
            return b"\0"
        for i in range(0, len(raw), 255):
            chunk = raw[i:i + 255]
            out += bytes([len(chunk)]) + chunk
        return out

    def answer(self, query, tcp):
        at, labels = 12, []
        while query[at]:
            labels.append(query[at + 1:at + 1 + query[at]].decode())
            at += 1 + query[at]
        name = ".".join(labels).lower()
        qtype = int.from_bytes(query[at + 1:at + 3], "big")
        kind = self.TYPES.get(qtype, str(qtype))
        question = query[12:at + 5]
        with self.lock:
            self.log.append((name, kind, tcp))
            has_any = any(n == name for n, _ in self.zones)
            found = self.zones.get((name, kind), [] if has_any else 3)
        if found == "drop":
            return None
        code, records = (found, []) if isinstance(found, int) else (0, found)
        out = b""
        for r in records:
            if kind == "A":
                data = socket.inet_aton(r)
            elif kind == "AAAA":
                data = socket.inet_pton(socket.AF_INET6, r)
            elif kind == "MX":
                data = r[0].to_bytes(2, "big") + self.encode_name(r[1])
            elif kind == "PTR":
                data = self.encode_name(r)
            elif kind == "TXT":
                data = self.encode_txt(r)
            else:
                continue
            out += b"\xc0\x0c" + question[-4:] + (60).to_bytes(4, "big") + len(data).to_bytes(2, "big") + data
        return (
            query[:2]
            + bytes([0x81, 0x80 | code])
            + b"\0\1"
            + len(records).to_bytes(2, "big")
            + b"\0\0\0\0"
            + question
            + out
        )

    def serve_udp(self):
        while True:
            try:
                query, peer = self.udp.recvfrom(4096)
            except OSError:
                return
            reply = self.answer(query, False)
            if reply is not None:
                self.udp.sendto(reply, peer)

    def serve_tcp(self):
        while True:
            try:
                c, _ = self.tcp.accept()
            except OSError:
                return
            try:
                size = int.from_bytes(c.recv(2, socket.MSG_WAITALL), "big")
                reply = self.answer(c.recv(size, socket.MSG_WAITALL), True)
                if reply is not None:
                    c.sendall(len(reply).to_bytes(2, "big") + reply)
            finally:
                c.close()


def gen_rsa_key(name, bits):
    priv = os.path.join(WORK, f"{name}.pem")
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{bits}", "-out", priv],
        check=True, capture_output=True,
    )
    der = subprocess.run(["openssl", "pkey", "-in", priv, "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout
    return priv, base64.b64encode(der).decode()


def gen_ed25519_key(name):
    priv = os.path.join(WORK, f"{name}.pem")
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", priv], check=True, capture_output=True)
    der = subprocess.run(["openssl", "pkey", "-in", priv, "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout
    # X.509 SPKI for Ed25519 is 12-byte prefix + 32-byte raw public key.
    assert len(der) == 44
    return priv, base64.b64encode(der[12:]).decode()


def canon_body_relaxed(body):
    lines = [re.sub(rb"[ \t]+", b" ", l).rstrip(b" \t") for l in body.split(b"\r\n")]
    while lines and not lines[-1]:
        lines.pop()
    return b"".join(l + b"\r\n" for l in lines)


def canon_body_simple(body):
    lines = body.split(b"\r\n")
    while lines and not lines[-1]:
        lines.pop()
    return b"".join(l + b"\r\n" for l in lines) if lines else b"\r\n"


def canon_header(field, form):
    if form == "simple":
        return field
    name, val = field.split(b":", 1)
    unfolded = re.sub(rb"[ \t]+", b" ", val.replace(b"\r\n", b"")).strip(b" \t")
    return name.strip(b" \t").lower() + b":" + unfolded


def sign_dkim(msg_bytes, priv_key, algorithm, domain, selector, canon="relaxed/relaxed", extra_tags="", body_limit=None):
    head, _, body = msg_bytes.partition(b"\r\n\r\n")
    h_form, b_form = canon.split("/")
    c_body = canon_body_relaxed(body) if b_form == "relaxed" else canon_body_simple(body)
    if body_limit is not None:
        c_body = c_body[:body_limit]
    bh = base64.b64encode(hashlib.sha256(c_body).digest()).decode()
    fields = re.split(rb"\r\n(?![ \t])", head)
    signed_names = []
    signed_input = b""
    for target in (b"from", b"subject"):
        for f in reversed(fields):
            if f.split(b":", 1)[0].strip().lower() == target:
                signed_names.append(target.decode())
                signed_input += canon_header(f, h_form) + b"\r\n"
                break
    l_part = f" l={body_limit};" if body_limit is not None else ""
    extra = f" {extra_tags};" if extra_tags else ""
    sig_prefix = (
        f"DKIM-Signature: v=1; a={algorithm}; c={canon}; d={domain}; s={selector};"
        f"{l_part}{extra} h={':'.join(signed_names)}; bh={bh}; b="
    ).encode()
    signed_input += canon_header(sig_prefix, h_form)
    digest = hashlib.sha256(signed_input).digest()
    if algorithm == "rsa-sha256":
        sig = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", priv_key],
            input=signed_input, check=True, capture_output=True,
        ).stdout
    else:
        with tempfile.NamedTemporaryFile(dir=WORK, delete=False) as tf:
            tf.write(digest)
            dpath = tf.name
        try:
            sig = subprocess.run(
                ["openssl", "pkeyutl", "-sign", "-inkey", priv_key, "-rawin", "-in", dpath],
                check=True, capture_output=True,
            ).stdout
        finally:
            os.unlink(dpath)
    b64_sig = base64.b64encode(sig).decode()
    return sig_prefix + b64_sig.encode() + b"\r\n" + msg_bytes


class AuthMta:
    def __init__(self, remote_port, dns_port, psl_path):
        self.port_off = free_port()
        self.port_check = free_port()
        self.port_reject = free_port()
        self.dir = os.path.join(WORK, "mta")
        os.makedirs(self.dir, exist_ok=True)
        self.config = os.path.join(self.dir, "bloodmta.toml")
        with open(self.config, "w") as f:
            f.write(
                f'hostname = "mx.receiver.test"\n'
                f'listen = ["127.0.0.1:{self.port_off}", "127.0.0.1:{self.port_check}", "127.0.0.1:{self.port_reject}"]\n'
                f'relay_from = ["127.0.0.1"]\n'
                f'spool = "{self.dir}/spool"\n'
                f'smart_host = "127.0.0.1"\n'
                f'remote_port = {remote_port}\n'
                f'[dns]\nservers = ["127.0.0.1:{dns_port}"]\nallow_local_delivery = true\n'
                f'[[inbound_auth]]\n'
                f'listen = "127.0.0.1:{self.port_check}"\n'
                f'mode = "check"\n'
                f'public_suffix_list = "{psl_path}"\n'
                f'timeout_ms = 1200\n'
                f'[[inbound_auth]]\n'
                f'listen = "127.0.0.1:{self.port_reject}"\n'
                f'mode = "reject"\n'
                f'public_suffix_list = "{psl_path}"\n'
                f'timeout_ms = 1200\n'
            )
        self.log = open(os.path.join(self.dir, "log"), "ab")
        self.process = subprocess.Popen([BIN, "serve", self.config], stdout=self.log, stderr=self.log)
        servers.append(self.process)
        for p in (self.port_off, self.port_check, self.port_reject):
            for _ in range(500):
                assert self.process.poll() is None, "BloodMTA died:\n" + self.text()
                try:
                    socket.create_connection(("127.0.0.1", p), 1).close()
                    break
                except OSError:
                    time.sleep(0.01)

    def text(self):
        with open(os.path.join(self.dir, "log")) as f:
            return f.read()

    def auth_events(self):
        return [json.loads(l) for l in self.text().splitlines() if l.startswith("{") and '"inbound_auth"' in l]

    def stop(self):
        self.process.send_signal(signal.SIGTERM)
        code = self.process.wait(15)
        assert code == 0, f"exit code {code}\n{self.text()}"


def send_raw(port, helo, mail_from, rcpt_to, raw_msg):
    with smtplib.SMTP("127.0.0.1", port, local_hostname=helo, timeout=10) as c:
        c.ehlo(helo)
        code, resp = c.docmd("MAIL", f"FROM:<{mail_from}>")
        assert code == 250, (code, resp)
        code, resp = c.docmd("RCPT", f"TO:<{rcpt_to}>")
        assert code == 250, (code, resp)
        code, resp = c.data(raw_msg)
        return code, resp.decode(errors="replace")


def main():
    rsa2048_key, rsa2048_pub = gen_rsa_key("rsa2048", 2048)
    rsa512_key, rsa512_pub = gen_rsa_key("rsa512", 512)
    ed_key, ed_pub = gen_ed25519_key("ed25519")

    psl_path = os.path.join(WORK, "psl.dat")
    with open(psl_path, "w") as f:
        f.write("// test PSL\norg\ntest\nuk\nco.uk\n")

    zones = {
        # SPF records
        ("pass.example.org", "TXT"): ["v=spf1 ip4:127.0.0.1 -all"],
        ("fail.example.org", "TXT"): ["v=spf1 ip4:192.0.2.1 -all"],
        ("soft.example.org", "TXT"): ["v=spf1 ~all"],
        ("helo.example.org", "TXT"): ["v=spf1 ip4:127.0.0.1 -all"],
        ("macro.example.org", "TXT"): ["v=spf1 exists:%{ir}.%{v}.ok.example.org -all"],
        ("1.0.0.127.in-addr.ok.example.org", "A"): ["127.0.0.2"],
        # DKIM keys
        ("r1._domainkey.dkim.example.org", "TXT"): [f"v=DKIM1; k=rsa; p={rsa2048_pub}"],
        ("e1._domainkey.dkim.example.org", "TXT"): [f"v=DKIM1; k=ed25519; p={ed_pub}"],
        ("weak._domainkey.dkim.example.org", "TXT"): [f"v=DKIM1; k=rsa; p={rsa512_pub}"],
        ("rev._domainkey.dkim.example.org", "TXT"): ["v=DKIM1; k=rsa; p="],
        # DMARC records
        ("_dmarc.pass.example.org", "TXT"): ["v=DMARC1; p=reject"],
        ("_dmarc.fail.example.org", "TXT"): ["v=DMARC1; p=reject"],
        ("_dmarc.dkim.example.org", "TXT"): ["v=DMARC1; p=reject; adkim=s"],
        ("_dmarc.quar.example.org", "TXT"): ["v=DMARC1; p=quarantine"],
        ("_dmarc.example.co.uk", "TXT"): ["v=DMARC1; p=none; sp=reject"],
        ("_dmarc.temp.example.org", "TXT"): 2,  # SERVFAIL
        ("_dmarc.pnone-temp.example.org", "TXT"): ["v=DMARC1; p=none"],
        ("pnone-temp.example.org", "TXT"): 2,  # SERVFAIL on aligned SPF, but DMARC p=none
        ("_dmarc.slow.example.org", "TXT"): "drop",
        ("slow.example.org", "TXT"): "drop",
    }

    dns = AuthDns(zones)
    rx = Receiver(free_port())
    mta = AuthMta(rx.server_address[1], dns.port, psl_path)

    # 1) Listener 0 (off): spoofed mail accepted without Authentication-Results or auth event.
    spoof = b"Authentication-Results: mx.receiver.test; dmarc=pass\r\nFrom: a@fail.example.org\r\nSubject: off\r\n\r\nHi\r\n"
    code, _ = send_raw(mta.port_off, "helo.example.org", "a@fail.example.org", "bob@dest.test", spoof)
    assert code == 250
    got = rx.wait_for(1)
    assert b"Authentication-Results: mx.receiver.test; dmarc=pass\r\n" in got[-1][2]
    assert len(mta.auth_events()) == 0

    # 2) Listener 1 (check): accepts DMARC p=reject failure, strips forged header, keeps third-party header, stamps our own.
    forged = (
        b"Authentication-Results: MX.RECEIVER.TEST; spf=pass; dmarc=pass\r\n"
        b"Authentication-Results: other.mx.example; dkim=pass\r\n"
        b"From: a@fail.example.org\r\nSubject: check-fail\r\n\r\nBody\r\n"
    )
    code, _ = send_raw(mta.port_check, "helo.example.org", "a@fail.example.org", "bob@dest.test", forged)
    assert code == 250
    body = rx.wait_for(2)[-1][2]
    assert b"MX.RECEIVER.TEST" not in body
    assert b"Authentication-Results: other.mx.example; dkim=pass\r\n" in body
    assert b"Authentication-Results: mx.receiver.test;" in body
    assert b"spf=fail" in body and b"dkim=none" in body and b"dmarc=fail (p=reject dis=reject)" in body

    # 3) Listener 2 (reject): rejects DMARC p=reject failure with 550 5.7.1.
    code, resp = send_raw(
        mta.port_reject, "helo.example.org", "a@fail.example.org", "bob@dest.test",
        b"From: a@fail.example.org\r\nSubject: reject-me\r\n\r\nSpoof\r\n",
    )
    assert code == 550 and "5.7.1" in resp, (code, resp)

    # 4) Listener 2 (reject): subdomain policy sp=reject via custom PSL (`sub.example.co.uk` -> `_dmarc.example.co.uk`).
    code, resp = send_raw(
        mta.port_reject, "helo.example.org", "a@other.test", "bob@dest.test",
        b"From: a@sub.example.co.uk\r\nSubject: sub-reject\r\n\r\nSpoof\r\n",
    )
    assert code == 550 and "5.7.1" in resp, (code, resp)
    # Root `example.co.uk` has p=none, so it is accepted!
    code, _ = send_raw(
        mta.port_reject, "helo.example.org", "a@other.test", "bob@dest.test",
        b"From: a@example.co.uk\r\nSubject: root-none\r\n\r\nAllowed\r\n",
    )
    assert code == 250
    rx.wait_for(3)

    # 5) No DMARC record published -> dmarc=none (NOT an error, accepted on reject listener).
    code, _ = send_raw(
        mta.port_reject, "helo.example.org", "a@macro.example.org", "bob@dest.test",
        b"From: a@nodmarc.example.org\r\nSubject: nodmarc\r\n\r\nHi\r\n",
    )
    assert code == 250
    body = rx.wait_for(4)[-1][2]
    assert b"spf=pass" in body and b"dmarc=none header.from=nodmarc.example.org" in body

    # 6) Quarantine policy accepted and tagged dis=quarantine.
    code, _ = send_raw(
        mta.port_reject, "helo.example.org", "a@soft.example.org", "bob@dest.test",
        b"From: a@quar.example.org\r\nSubject: quar\r\n\r\nHi\r\n",
    )
    assert code == 250
    body = rx.wait_for(5)[-1][2]
    assert b"spf=softfail" in body and b"dmarc=fail (p=quarantine dis=quarantine)" in body

    # 7) Temporary DNS failure (SERVFAIL) NEVER causes permanent 5xx rejection -> 451 4.7.1.
    code, resp = send_raw(
        mta.port_reject, "helo.example.org", "a@fail.example.org", "bob@dest.test",
        b"From: a@temp.example.org\r\nSubject: temperr\r\n\r\nHi\r\n",
    )
    assert code == 451 and "4.7.1" in resp, (code, resp)

    # 8) Real OpenSSL RSA-2048 + Ed25519 DKIM signatures passing strict DMARC p=reject (even when SPF fails!).
    base = b"From: ann@dkim.example.org\r\nSubject: rsa-and-ed\r\n\r\nHello world!\r\n"
    signed_both = sign_dkim(base, rsa2048_key, "rsa-sha256", "dkim.example.org", "r1", canon="simple/simple")
    signed_both = sign_dkim(signed_both, ed_key, "ed25519-sha256", "dkim.example.org", "e1", canon="relaxed/relaxed")
    code, resp = send_raw(mta.port_reject, "helo.example.org", "a@fail.example.org", "bob@dest.test", signed_both)
    assert code == 250, (code, resp)
    body = rx.wait_for(6)[-1][2]
    assert b"dkim=pass header.d=dkim.example.org header.s=e1 header.a=ed25519-sha256" in body
    assert b"dkim=pass header.d=dkim.example.org header.s=r1 header.a=rsa-sha256" in body
    assert b"dmarc=pass (p=reject dis=none) header.from=dkim.example.org" in body

    # 9) Body length limit `l=5` passes with appended text, while expired signature (`x=100`) fails DMARC reject.
    signed_l5 = sign_dkim(base, ed_key, "ed25519-sha256", "dkim.example.org", "e1", canon="simple/simple", body_limit=5)
    signed_l5_appended = signed_l5.replace(b"Hello world!", b"Hello world! appended footer")
    code, resp = send_raw(mta.port_reject, "helo.example.org", "a@fail.example.org", "bob@dest.test", signed_l5_appended)
    assert code == 250, (code, resp)
    rx.wait_for(7)

    expired = sign_dkim(base, ed_key, "ed25519-sha256", "dkim.example.org", "e1", extra_tags="t=10; x=100")
    code, resp = send_raw(mta.port_reject, "helo.example.org", "a@fail.example.org", "bob@dest.test", expired)
    assert code == 550, (code, resp)

    # 10) Weak 512-bit RSA key & revoked key are rejected (never pass DMARC p=reject!).
    weak_signed = sign_dkim(base, rsa512_key, "rsa-sha256", "dkim.example.org", "weak")
    code, resp = send_raw(mta.port_reject, "helo.example.org", "a@fail.example.org", "bob@dest.test", weak_signed)
    assert code == 550, (code, resp)
    rev_signed = sign_dkim(base, rsa2048_key, "rsa-sha256", "dkim.example.org", "rev")
    code, resp = send_raw(mta.port_reject, "helo.example.org", "a@fail.example.org", "bob@dest.test", rev_signed)
    assert code == 550, (code, resp)

    # 11) Empty MAIL FROM (`<>`) checks HELO SPF identity.
    code, resp = send_raw(
        mta.port_reject, "helo.example.org", "", "bob@dest.test",
        b"From: postmaster@pass.example.org\r\nSubject: bounce\r\n\r\nDSN\r\n",
    )
    assert code == 250, (code, resp)
    body = rx.wait_for(8)[-1][2]
    assert b"spf=pass smtp.helo=helo.example.org" in body

    # 12) Stalled DNS on one connection must NOT stall other connections!
    slow_result = []
    def send_slow():
        slow_result.append(send_raw(
            mta.port_reject, "helo.example.org", "a@slow.example.org", "bob@dest.test",
            b"From: a@slow.example.org\r\nSubject: slow\r\n\r\nWait\r\n",
        ))
    t = threading.Thread(target=send_slow)
    t.start()
    time.sleep(0.05)
    t0 = time.monotonic()
    for _ in range(5):
        code, _ = send_raw(
            mta.port_reject, "helo.example.org", "a@pass.example.org", "bob@dest.test",
            b"From: a@pass.example.org\r\nSubject: fast\r\n\r\nFast\r\n",
        )
        assert code == 250
    elapsed = time.monotonic() - t0
    assert elapsed < 0.8, f"fast connections were stalled by slow DNS: {elapsed:.2f}s"
    t.join(timeout=10)
    assert slow_result and slow_result[0][0] == 451, slow_result
    rx.wait_for(13)

    # 13) Malformed headers, >1000 headers, and hostile From tricks cannot bypass reject or forged-header stripping!
    bad_hdr = (
        b"Authentication-Results: mx . (c) receiver . test; spf=pass; dmarc=pass\r\n"
        b"From: a@fail.example.org\r\nSubject: bad\r\nX-Break-Parser\r\n\r\nBody\r\n"
    )
    # On check listener: forged header with CFWS around dots is STILL stripped even with X-Break-Parser!
    code, _ = send_raw(mta.port_check, "helo.example.org", "a@fail.example.org", "bob@dest.test", bad_hdr)
    assert code == 250
    body = rx.wait_for(14)[-1][2]
    assert b"mx . (c) receiver . test" not in body
    assert b"Authentication-Results: mx.receiver.test;" in body
    # On reject listener: rejected with 550 5.6.0 (never bypasses DMARC reject!).
    code, resp = send_raw(mta.port_reject, "helo.example.org", "a@fail.example.org", "bob@dest.test", bad_hdr)
    assert code == 550 and "5.6.0" in resp, (code, resp)

    # >1000 headers + forged header + DMARC p=reject victim domain -> rejected 550 5.6.0!
    many_hdrs = (
        b"Authentication-Results: mx.receiver.test; dmarc=pass\r\n"
        b"From: a@fail.example.org\r\n"
        + b"X-Pad: 1\r\n" * 1005
        + b"\r\nBody\r\n"
    )
    code, resp = send_raw(mta.port_reject, "helo.example.org", "a@fail.example.org", "bob@dest.test", many_hdrs)
    assert code == 550 and "5.6.0" in resp, (code, resp)

    # Hostile From group/trailing-token spoofing attempts -> rejected 550 5.6.0!
    for evil_from in (
        b"From: <a@fail.example.org> : <b@pass.example.org>;\r\nSubject: x\r\n\r\nHi\r\n",
        b"From: <b@pass.example.org> a@fail.example.org\r\nSubject: x\r\n\r\nHi\r\n",
        b"From: a@fail.example.org <b@pass.example.org>\r\nSubject: x\r\n\r\nHi\r\n",
    ):
        code, resp = send_raw(mta.port_reject, "helo.example.org", "b@pass.example.org", "bob@dest.test", evil_from)
        assert code == 550 and "5.6.0" in resp, (evil_from, code, resp)

    # 14) p=none domain with aligned SPF SERVFAIL is accepted (NOT deferred 451!).
    code, resp = send_raw(
        mta.port_reject, "helo.example.org", "a@pnone-temp.example.org", "bob@dest.test",
        b"From: a@pnone-temp.example.org\r\nSubject: pnone-temp\r\n\r\nHi\r\n",
    )
    assert code == 250, (code, resp)
    rx.wait_for(15)

    # 15) PIPELINING + RSET + BDAT (CHUNKING) + multiple messages on one connection (including 550 reject followed by 250 accept).
    with socket.create_connection(("127.0.0.1", mta.port_reject), timeout=10) as s:
        f = s.makefile("rwb", buffering=0)
        assert f.readline().startswith(b"220 ")
        f.write(b"EHLO helo.example.org\r\n")
        while True:
            line = f.readline()
            if line[3:4] == b" ":
                break
        # Pipeline RSET + rejected BDAT + accepted BDAT + QUIT in one write.
        msg_rej = b"From: a@fail.example.org\r\nSubject: pipe-rej\r\n\r\nNo\r\n"
        msg_ok = b"From: a@pass.example.org\r\nSubject: pipe-ok\r\n\r\nYes\r\n"
        pipe = (
            b"RSET\r\n"
            b"MAIL FROM:<a@fail.example.org>\r\nRCPT TO:<bob@dest.test>\r\n"
            + f"BDAT {len(msg_rej)} LAST\r\n".encode() + msg_rej
            + b"MAIL FROM:<a@pass.example.org>\r\nRCPT TO:<bob@dest.test>\r\n"
            + f"BDAT {len(msg_ok)} LAST\r\n".encode() + msg_ok
            + b"QUIT\r\n"
        )
        f.write(pipe)
        replies = []
        while len(replies) < 8:
            line = f.readline().decode(errors="replace").strip()
            if not line:
                break
            replies.append(line)
        assert any(r.startswith("550 5.7.1") for r in replies), replies
        assert any(r.startswith("250 2.0.0") for r in replies), replies
        assert any(r.startswith("221 ") for r in replies), replies
    rx.wait_for(16)

    # 16) Client disconnecting while auth is in flight leaves server healthy.
    with socket.create_connection(("127.0.0.1", mta.port_reject), timeout=10) as s:
        f = s.makefile("rwb", buffering=0)
        assert f.readline().startswith(b"220 ")
        f.write(b"EHLO helo.example.org\r\nMAIL FROM:<a@slow.example.org>\r\nRCPT TO:<bob@dest.test>\r\nDATA\r\nFrom: a@slow.example.org\r\n\r\nDrop me\r\n.\r\n")
        time.sleep(0.05)
    # Immediately send a fast message after the dropped connection.
    code, resp = send_raw(
        mta.port_reject, "helo.example.org", "a@pass.example.org", "bob@dest.test",
        b"From: a@pass.example.org\r\nSubject: after-drop\r\n\r\nStill alive\r\n",
    )
    assert code == 250, (code, resp)
    rx.wait_for(17)

    # 17) Verify structured event log contains inbound_auth records with actions accept, reject, defer.
    mta.stop()
    events = mta.auth_events()
    actions = {e["action"] for e in events}
    assert actions == {"accept", "reject", "defer"}, actions
    assert any(e["dmarc"] == "none" and "dmarc_policy" not in e for e in events)
    assert any(e["dkim"] == "pass" and "dkim.example.org" in e["dkim_domains"] for e in events)
    print(f"ok: inbound_auth ({len(events)} auth events verified)")


if __name__ == "__main__":
    try:
        main()
    finally:
        for p in servers:
            if p.poll() is None:
                p.kill()
                p.wait()
        shutil.rmtree(WORK, ignore_errors=True)
