#!/usr/bin/env python3
"""Exercise real policy discovery and STARTTLS against synthetic loopback peers."""
import hashlib
import http.server
from pathlib import Path
import shutil
import ssl
import subprocess
import threading
import time

from e2e import FakeDns, Mta, Receiver, WORK, certificate, cleanup_servers, message


class Resolver(FakeDns):
    TYPES = {**FakeDns.TYPES, 16: "TXT", 52: "TLSA"}
    authenticated = True

    def answer(self, query, tcp):
        response = bytearray(super().answer(query, tcp))
        if self.authenticated and query[3] & 32:
            response[3] |= 32
        return bytes(response)


class Policy(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        assert self.path == "/.well-known/mta-sts.txt"
        assert self.headers["Host"] == "mta-sts.example.org"
        self.server.requests += 1
        self.send_response(self.server.code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(self.server.policy)))
        self.end_headers()
        self.wfile.write(self.server.policy)


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


def context(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    return ctx


def run():
    root, root_key = certificate("ca.example.org")
    https, https_key = certificate("mta-sts.example.org")
    wrong, wrong_key = certificate("other.example.org")
    ca = Path(WORK, "trust.pem")
    ca.write_bytes(b"".join(Path(p).read_bytes() for p in (root, https, wrong)))
    leaf, key = str(Path(WORK, "leaf.pem")), str(Path(WORK, "leaf.key"))
    ext = Path(WORK, "extensions")
    ext.write_text("subjectAltName=DNS:mx.example.org\nbasicConstraints=CA:FALSE\n")
    csr = openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                  "-nodes", "-keyout", key, "-subj", "/CN=mx.example.org")
    openssl("x509", "-req", "-CA", root, "-CAkey", root_key, "-set_serial", "2",
            "-days", "1", "-out", leaf, "-extfile", str(ext), data=csr)
    with open(leaf, "ab") as stream:
        stream.write(Path(root).read_bytes())
    valid = context(leaf, key)
    invalid = context(wrong, wrong_key)
    web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Policy)
    web.socket = context(https, https_key).wrap_socket(web.socket, server_side=True)
    web.requests = 0
    threading.Thread(target=web.serve_forever, daemon=True).start()
    dns = Resolver({
        ("example.org", "MX"): [(10, "mx.example.org")],
        ("mx.example.org", "A"): ["127.0.0.1"],
        ("mta-sts.example.org", "A"): ["127.0.0.1"],
        ("_smtp._tls.mx.example.org", "TXT"): [b"v=TLSRPTv1; rua=mailto:tls@example.org"],
        ("_smtp._tls.example.org", "TXT"): [b"v=TLSRPTv1; rua=mailto:tls@example.org"],
    })
    sink = Receiver(0)
    sts = ("_mta-sts.example.org", "TXT")
    tlsa = ("_25._tcp.mx.example.org", "TLSA")

    def trial(name, result, deliver, *, tls=valid, mode="enforce", mx="*.example.org", age=86400,
              dane="off", records=(), code=200, ident="v1", spool=None, loopback=True):
        sink.tls = tls
        sink.mail.clear()
        sink.secured.clear()
        web.code = code
        web.policy = f"version: STSv1\nmode: {mode}\nmx: {mx}\nmax_age: {age}\n".encode()
        dns.zones[sts] = [f"v=STSv1; id={ident}".encode()] if ident else []
        dns.zones[tlsa] = records
        extra = f'[transport_security]\nmta_sts = true\ntls_rpt = true\ndane = "{dane}"\n'
        if loopback:
            extra += f'loopback_https_port = {web.server_port}\n'
        m = Mta(spool or name, sink.server_address[1], dns=dns.port, extra=extra,
                env={"SSL_CERT_FILE": str(ca)})
        try:
            event = "delivered" if deliver else "deferred"
            before = len(m.events(event))
            previous = len(m.events("tls-rpt"))
            assert not m.send("", ["u@example.org"], message(name))
            deadline = time.monotonic() + 8
            while len(m.events(event)) == before:
                assert time.monotonic() < deadline and m.process.poll() is None, m.text()[-1500:]
                time.sleep(.015)
            m.stop()
            assert bool(sink.mail) == deliver, (name, m.text()[-1500:])
            if deliver:
                assert bool(sink.secured[-1]) == bool(tls)
            if result:
                reports = m.events("tls-rpt")[previous:]
                assert any(r["result"] == result and r["rua"] == "mailto:tls@example.org" for r in reports), reports
                if name == "redirect-preserves-cache":
                    assert reports[-1]["result"] == "starttls-not-supported", reports
            if not deliver:
                assert any(x in m.events(event)[-1]["why"] for x in ("MTA-STS", "DANE", "DNSSEC")), m.text()
            print("ok  ", name, flush=True)
        finally:
            cleanup_servers()
            m.log.close()

    try:
        trial("verified", "success", True, spool="cache")
        count = web.requests
        trial("cache-hit", "success", True, spool="cache")
        trial("txt-removed", "success", True, spool="cache", ident="")
        assert web.requests == count
        trial("id-changed", "success", True, spool="cache", ident="v2")
        assert web.requests == count + 1
        trial("redirect-preserves-cache", "sts-policy-fetch-error", False,
              spool="cache", ident="v3", code=302, tls=None)
        trial("zero-age", "success", True, age=0, spool="expires")
        trial("expired-cache", "starttls-not-supported", True, tls=None, ident="", spool="expires")
        trial("mismatch", "certificate-host-mismatch", False, tls=invalid)
        trial("downgrade", "starttls-not-supported", False, tls=None)
        trial("mx-mismatch", "validation-failure", False, mx="other.example.org")
        trial("testing", "certificate-host-mismatch", True, mode="testing", tls=invalid)
        trial("none", "starttls-not-supported", True, mode="none", tls=None)
        trial("invalid-policy", "sts-policy-invalid", True, mode="bad")
        count = web.requests
        trial("blocked-loopback", "sts-policy-fetch-error", True, loopback=False)
        assert count == web.requests
        for usage, path in [(3, leaf), (2, root)]:
            der = openssl("x509", "-in", path, "-outform", "DER")
            pub = openssl("x509", "-in", path, "-pubkey", "-noout")
            spki = openssl("pkey", "-pubin", "-outform", "DER", data=pub)
            for selector, data in enumerate([der, spki]):
                for matching, value in enumerate([data, hashlib.sha256(data).digest(), hashlib.sha512(data).digest()]):
                    record = bytes([usage, selector, matching]) + value
                    trial(f"dane-{usage}-{selector}-{matching}", "success", True, dane="strict",
                          records=[record], mx="other.example.org")
        assert count == web.requests
        root_digest = hashlib.sha256(openssl("x509", "-in", root, "-outform", "DER")).digest()
        wrong_der = openssl("x509", "-in", wrong, "-outform", "DER")
        trial("dane-ee-no-name-check", "success", True, dane="strict", tls=invalid,
              records=[b"\x03\x00\x01" + hashlib.sha256(wrong_der).digest()])
        ext.write_text("subjectAltName=DNS:example.org\nbasicConstraints=CA:FALSE\n")
        alternate = str(Path(WORK, "alternate.pem"))
        openssl("x509", "-req", "-CA", root, "-CAkey", root_key, "-set_serial", "3",
                "-days", "1", "-out", alternate, "-extfile", str(ext), data=csr)
        with open(alternate, "ab") as stream:
            stream.write(Path(root).read_bytes())
        trial("dane-ta-recipient", "success", True, dane="strict", tls=context(alternate, key),
              records=[b"\x02\x00\x01" + root_digest])
        trial("dane-downgrade", "starttls-not-supported", False, dane="strict", tls=None,
              records=[b"\x03\x01\x01" + bytes(32)])
        trial("mixed-records", "success", True, dane="strict",
              records=[b"\x03\x01\x01", b"\x02\x00\x01" + root_digest])
        trial("dane-mismatch", "tlsa-invalid", False, dane="validating",
              records=[b"\x03\x01\x01" + bytes(32)])
        trial("dane-unusable", "tlsa-invalid", False, dane="strict", records=[b"\x03\x01\x01bad"],
              mode="none", tls=None)
        malformed = [b"\x03\x00\x00bad", b"\x02\x01\x00bad"]
        trial("invalid-der-encrypted", "tlsa-invalid", True, dane="strict", records=malformed, mode="none")
        trial("invalid-der-sts", "validation-failure", False, dane="strict", records=malformed, mx="other.example.org")
        trial("invalid-der-downgrade", "tlsa-invalid", False, dane="strict", records=malformed, mode="none", tls=None)
        trial("dnssec-bogus", "dnssec-invalid", False, dane="validating", records=2)
        dns.zones["example.org", "MX"] = 2
        trial("mx-dnssec-bogus", "dnssec-invalid", False, dane="validating")
        dns.zones["example.org", "MX"] = [(10, "mx.example.org")]
        dns.authenticated = False
        trial("strict-unsigned", "dnssec-invalid", False, dane="strict")
        trial("unsigned-fallback", "success", True, dane="validating", records=2)
    finally:
        dns.close()
        web.shutdown()
        web.server_close()
        sink.shutdown()
        sink.server_close()


if __name__ == "__main__":
    try:
        run()
    finally:
        cleanup_servers()
        shutil.rmtree(WORK)
