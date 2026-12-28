#!/usr/bin/env python3
"""Check account quotas over loopback SMTP and HTTP. Usage: tests/quota.py BINARY"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import http.client
import json
from pathlib import Path
import shutil
import smtplib
import ssl
import subprocess

from api import ApiMta
from auth import account, start_tls, token_pair
import e2e as e


SENDER = "user@example.org"
POST = "/v1/submissions"


def check_config(tls, smtp_login, api_login):
    path = Path(e.WORK) / "quota.toml"
    base = f'hostname = "mx.bloodmta.test"\nlisten = ["127.0.0.1:2525"]\nspool = "{e.WORK}/spool"\n'
    for login in (tls + smtp_login, api_login):
        for value in ('"100/min"', '"1/day"', '"1000000000/s"', '"0/h"', '"1/week"', '"1000000001/s"', '1'):
            path.write_text(base + login + f"message_rate = {value}\n")
            result = subprocess.run([e.BIN, "check", path], capture_output=True, timeout=10)
            valid = value in ('"100/min"', '"1/day"', '"1000000000/s"')
            assert result.returncode == (0 if valid else 1), value


@contextmanager
def logged_in(m, trust, name, token):
    with smtplib.SMTP("127.0.0.1", m.port, timeout=10) as client:
        start_tls(client, trust)
        assert client.login(name, token)[0] == 235
        yield client


def submit_smtp(client, prefix, count, *, bdat=False):
    assert client.mail(SENDER)[0] == 250
    for i in range(count):
        assert client.rcpt(f"{prefix}{i}@one.test")[0] == 250
    data = e.message(prefix).encode()
    if bdat:
        client.send(b"BDAT %d LAST\r\n" % len(data) + data)
        return client.getreply()
    return client.data(data)


def submit_api(port, token, path, key=None, prefix=None, count=1):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    if key is not None:
        headers["Idempotency-Key"] = key
    body = None if prefix is None else json.dumps({
        "envelope_sender": SENDER,
        "recipients": [{"email": f"{prefix}{i}@one.test"} for i in range(count)],
        "content": {"subject": prefix, "text": "test\n"},
    }).encode()
    try:
        conn.request("GET" if body is None else "POST", path, body=body, headers=headers)
        with conn.getresponse() as response:
            result = json.loads(response.read())
            if response.status == 429:
                assert response.reason == "Too Many Requests"
                assert result == {"code": "rate_limited", "field": "recipients", "retryable": True}
                assert 1 <= int(response.getheader("Retry-After")) <= 86_400
            else:
                assert response.getheader("Retry-After") is None
            return response.status, result
    finally:
        conn.close()


def main():
    cert, key = e.certificate("mx.bloodmta.test")
    trust = ssl.create_default_context(cafile=cert)
    tls = f'[tls]\ncert_file = "{cert}"\nkey_file = "{key}"\n'
    alice, digest = token_pair()
    bob, other_digest = token_pair()
    api, api_digest = token_pair()
    port = e.free_port()
    first = account("alice", digest, "example.org")
    second = account("bob", other_digest, "example.org")
    service = f'[api]\nport = {port}\nusername = "api"\ntoken_sha256 = "{api_digest}"\nsender_domains = ["example.org"]\n'
    check_config(tls, first, service)
    # Long windows keep this test independent of scheduler speed and wall-clock second boundaries.
    rate = 'message_rate = "3/day"\n'
    config = tls + first + rate + second + 'message_rate = "1/day"\n' + service + rate
    with e.Receiver(e.free_port()) as sink:
        m = ApiMta("quota", sink.server_address[1], extra=config)
        with logged_in(m, trust, "alice", alice) as c:
            status, reply = submit_smtp(c, "oversize", 4)
            assert status == 452 and reply.startswith(b"4.5.3") and b"at most 3" in reply
            assert submit_smtp(c, "smtp", 2)[0] == 250
            status, reply = submit_smtp(c, "reject", 2, bdat=True)
            assert status == 452 and reply.startswith(b"4.7.0") and b"retry after" in reply
            assert c.rset()[0] == 250
            # Rejection left one unit. A second connection can use it exactly once.
            with logged_in(m, trust, "alice", alice) as other:
                assert submit_smtp(other, "last", 1, bdat=True)[0] == 250
            assert submit_smtp(c, "empty", 1)[0] == 452
        with logged_in(m, trust, "bob", bob) as c:
            assert submit_smtp(c, "bob", 1)[0] == 250
            assert submit_smtp(c, "bobagain", 1)[0] == 452
        assert m.send(SENDER, ["trusted@one.test"], e.message("trusted")) == {}

        def request(*args):
            return submit_api(port, api, *args)

        assert request("/v1/validate", None, "dry", 3)[0] == 200
        assert request("/v1/capabilities")[1]["max_recipients"] == 3
        assert request("/v1/validate", None, "oversize", 4)[0] == 422
        assert request(POST, "oversize", "too_many", 4) == (
            422, {"code": "recipient_batch_too_large", "field": "recipients", "retryable": False})
        status, receipt = request(POST, "first", "api", 2)
        assert status == 201 and len(receipt["message_ids"]) == 2
        assert request(POST, "first", "api", 2) == (200, receipt)
        assert request(POST, "first", "changed", 2)[0] == 409
        assert request(POST, "later", "later", 2)[0] == 429
        assert request(POST + "/later")[0] == 404
        with ThreadPoolExecutor(4) as pool:
            outcomes = list(pool.map(lambda i: request(POST, f"race{i}", "winner")[0], range(4)))
        assert sorted(outcomes) == [201, 429, 429, 429]
        assert request(POST, "first", "api", 2) == (200, receipt)
        assert request(POST + "/first") == (200, receipt)
        assert request("/v1/validate", None, "dry", 3)[0] == 200
        sink.wait_for(8)
        m.stop()
        m.log.close()
        accepted = {event["to"] for event in m.events("accepted")}
        assert accepted == {name + "@one.test" for name in (
            "smtp0", "smtp1", "last0", "bob0", "trusted", "api0", "api1", "winner0")}, accepted
        assert len(m.events("accepted")) == 8
        # The limiter resets on restart. A receipt survives it, and replay stays free.
        m.start()
        assert request(POST, "first", "api", 2) == (200, receipt)
        assert request(POST, "later", "later", 2)[0] == 201
        assert request(POST, "final", "final")[0] == 201
        assert request(POST, "full", "full")[0] == 429
        m.stop()
        m.log.close()
        assert len(m.events("accepted")) == 11


if __name__ == "__main__":
    try:
        main()
        print("PASS per-login SMTP and API quotas, whole recipient batches and free replay")
    finally:
        e.cleanup_servers()
        shutil.rmtree(e.WORK)
