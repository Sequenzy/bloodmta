#!/usr/bin/env python3
"""Exercise the actual TLS listener and check its configuration. Usage: tests/auth.py BINARY"""
import base64
import hashlib
from pathlib import Path
import secrets
import shutil
import smtplib
import ssl
import subprocess

import e2e as e


def token_pair():
    token = "bm1_" + secrets.token_hex(32)
    return token, hashlib.sha256(token.encode()).hexdigest()


def account(name, digest, domain):
    return f'[[auth]]\nusername = "{name}"\ntoken_sha256 = "{digest}"\nsender_domains = ["{domain}"]\n'


def config(tls, accounts, digest, token):
    path = Path(e.WORK) / "check.toml"
    base = f'hostname = "mx.bloodmta.test"\nlisten = ["127.0.0.1:2525"]\nspool = "{e.WORK}/spool"\n'
    for i, body in enumerate([
        tls + accounts, accounts, tls + accounts + account("bob", digest, "example.net"),
        tls + accounts + account("alice", token_pair()[1], "example.net"),
        tls + accounts.replace("alice", "bad name"), tls + accounts.replace(digest, token),
        tls + accounts.replace(digest, "z" * 64), tls + accounts.replace(digest, digest[:-1]),
        tls + accounts + f'password = "{token}"\n', tls + accounts.replace('["Example.ORG"]', '[]'),
        tls + accounts.replace('Example.ORG', '*.example.org'), tls + accounts.replace('sender_domains = ["Example.ORG"]', ''),
    ]):
        path.write_text(base + body)
        check = subprocess.run([e.BIN, "check", path], capture_output=True, timeout=10)
        assert check.returncode == (0 if i == 0 else 1), f"unexpected config result for case {i}"
        assert token.encode() not in check.stdout + check.stderr and digest.encode() not in check.stdout + check.stderr


def start_tls(c, trust):
    assert c.ehlo()[0] == 250 and c.has_extn("starttls") and not c.has_extn("auth")
    # Connect to the loopback socket but use the real certificate name for SNI and verification.
    c._host = "mx.bloodmta.test"
    assert c.starttls(context=trust)[0] == 220
    assert c.ehlo()[0] == 250 and not c.has_extn("starttls")
    assert c.esmtp_features.get("auth", "").split() == ["PLAIN", "LOGIN"]


def denied(c):
    assert c.mail("ann@example.org", options=["AUTH=alice"])[0] == 250
    assert c.rcpt("you@one.test")[0] == 550
    assert c.rset()[0] == 250


def plain(name, token):
    return base64.b64encode(f"\0{name}\0{token}".encode()).decode()


def submission():
    cert, key = e.certificate("mx.bloodmta.test")
    tls = f'[tls]\ncert_file = "{cert}"\nkey_file = "{key}"\n'
    trust = ssl.create_default_context(cafile=cert)
    token, digest = token_pair()
    other, other_digest = token_pair()
    accounts = account("alice", digest, "Example.ORG") + account("dev+api", other_digest, "example.net")
    config(tls, accounts, digest, token)

    r = e.Receiver(e.free_port())
    m = e.Mta("submit", r.server_address[1], relay="[]", extra=tls + accounts)
    with smtplib.SMTP("127.0.0.1", m.port, timeout=10) as c:
        assert c.ehlo()[0] == 250 and not c.has_extn("auth")
        assert c.docmd("AUTH", "PLAIN")[0] == 538
        denied(c)
        start_tls(c, trust)
        denied(c)
        for name, secret in [("Alice", token), ("alice", other)]:
            assert c.docmd("AUTH", "PLAIN " + plain(name, secret))[0] == 535
            denied(c)
        assert c.login("alice", token)[0] == 235
        for address in ("", "ann@sub.example.org", "ann@example.net", '"user@example.org"@other.test'):
            assert c.mail(address)[0] == 553
            assert c.rcpt("you@one.test")[0] == 503
        assert c.rset()[0] == 250 and c.ehlo()[0] == 250 and not c.has_extn("auth")
        assert c.docmd("AUTH", "LOGIN")[0] == 503
        assert c.sendmail("ann@EXAMPLE.ORG", ["you@one.test"], e.message("PLAIN")) == {}

    # A new connection has no rights. Three failed attempts close just this connection.
    c = smtplib.SMTP("127.0.0.1", m.port, timeout=10)
    try:
        start_tls(c, trust)
        denied(c)
        for secret in (digest, token[4:], "bm1_" + digest):
            assert c.docmd("AUTH", "PLAIN " + plain("alice", secret))[0] == 535
        assert c.getreply()[0] == 421
        assert c.file.read(1) == b""
    finally:
        c.close()

    with smtplib.SMTP("127.0.0.1", m.port, timeout=10) as c:
        start_tls(c, trust)
        c.user, c.password = "dev+api", other
        assert c.auth("LOGIN", c.auth_login, initial_response_ok=False)[0] == 235
        assert c.mail("ann@example.org")[0] == 553
        assert c.sendmail("dev@example.net", ["you@one.test"], e.message("LOGIN")) == {}
    delivered = r.wait_for(2)
    assert sorted(e.without_trace(msg) for _, _, msg in delivered) == sorted(e.message(method).encode() for method in ["PLAIN", "LOGIN"])
    for _, _, msg in delivered:
        assert b" with ESMTPSA id " in msg and b"alice" not in msg and b"dev+api" not in msg
    m.stop()
    spool = b"".join(p.read_bytes() for p in (Path(m.dir) / "spool").rglob("*") if p.is_file())
    assert b"alice" in spool and b"dev+api" in spool
    for secret in (token, digest, other, other_digest, plain("alice", token), base64.b64encode(other.encode()).decode()):
        assert secret not in m.text() and secret.encode() not in spool

    # A trusted network continues to relay. Choosing to authenticate narrows its sender rights.
    local = e.Mta("trusted", r.server_address[1], extra=tls + accounts)
    assert local.send("news@elsewhere.test", ["you@one.test"], e.message("trusted")) == {}
    with smtplib.SMTP("127.0.0.1", local.port, timeout=10) as c:
        start_tls(c, trust)
        assert c.login("alice", token)[0] == 235
        assert c.mail("news@elsewhere.test")[0] == 553
    assert len(r.wait_for(3)) == 3
    local.stop()
    r.shutdown()
    r.server_close()


if __name__ == "__main__":
    try:
        submission()
        print("PASS SMTP submission, relay rules and token configuration")
    finally:
        e.cleanup_servers()
        shutil.rmtree(e.WORK)
