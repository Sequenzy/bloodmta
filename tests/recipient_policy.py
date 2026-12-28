#!/usr/bin/env python3
"""Exercise SMTP and API recipient suppression with disposable spools and a loopback sink."""
from contextlib import ExitStack, closing
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import smtplib
import ssl

from api import ApiMta, BASE, DIGEST, PORT, POST, TOKEN, request
from auth import account, start_tls, token_pair
from e2e import Mta, Receiver, WORK, certificate, cleanup_servers, message, without_trace
from queue_admin import eventually

SUPPRESSED = (403, {"code": "recipient_suppressed", "field": "recipients", "retryable": False})
MISSING = (404, {"code": "not_found", "field": "idempotency_key", "retryable": False})


def payload(*addresses):
    return json.dumps(dict(BASE, recipients=[{"email": addr} for addr in addresses])).encode()


def burst(mta, submissions):
    """Make both allowed keys and the refused batch readable together before polling."""
    with ExitStack() as stack:
        clients = []
        mta.process.send_signal(signal.SIGSTOP)
        try:
            assert os.WIFSTOPPED(os.waitpid(mta.process.pid, os.WUNTRACED)[1])
            for key, body in submissions:
                conn = stack.enter_context(closing(http.client.HTTPConnection("127.0.0.1", PORT, timeout=7)))
                conn.request("POST", POST, body, {"Authorization": "Bearer " + TOKEN,
                                                 "Content-Type": "application/json", "Idempotency-Key": key})
                clients.append(conn)
        finally:
            mta.process.send_signal(signal.SIGCONT)
        replies = []
        for conn in clients:
            with conn.getresponse() as response:
                raw = response.read()
                wire = response.headers.as_bytes() + raw
                assert TOKEN.encode() not in wire and b"@" not in wire
                replies.append((response.status, json.loads(raw)))
        return replies


def exercise(name, options):
    config = f'''[api]
port = {PORT}
username = "demo"
token_sha256 = "{DIGEST}"
sender_domains = ["example.org"]
suppressed_recipients = ["Bob@example.test"]
{options}
'''
    with Receiver(0) as sink:
        mta = ApiMta(name, sink.server_address[1], relay="[]", extra=config)
        for address in ("Bob@example.test", "bOB@EXAMPLE.TEST", '"Bob"@example.test', r'"B\ob"@example.test'):
            mixed = payload("first@example.test", address)
            assert request("/v1/validate", mixed) == SUPPRESSED
            assert request(POST, mixed, "blocked") == SUPPRESSED
            assert request(POST + "/blocked") == MISSING
        assert b"blodmta_receipts 0\n" in request("/v1/metrics")[1]

        # A different domain and a tagged local part are separate mailboxes.
        allowed = ["Bob@other.test", "bob+tag@example.test"]
        first, second = map(payload, allowed)
        assert request("/v1/validate", payload(*allowed)) == (200, {"state": "valid", "recipient_count": 2})
        blocked_first = payload("bob@example.test", "last@example.test")
        old, refused, other = burst(mta, [("old", first), ("blocked", blocked_first), ("control", second)])
        assert refused == SUPPRESSED and request(POST + "/blocked") == MISSING
        for (status, receipt), body in ((old, first), (other, second)):
            assert status == 201 and len(receipt["message_ids"]) == 1
            assert receipt["request_sha256"] == hashlib.sha256(body).hexdigest()
        sink.wait_for(2)
        eventually(lambda: b"blodmta_queued_messages 0\n" in request("/v1/metrics")[1])
        mta.stop()
        mta.log.close()

        path = Path(mta.config)
        path.write_text(path.read_text().replace('["Bob@example.test"]', '["Bob@example.test", "bob@other.test"]'))
        mta.start()
        # The new policy applies to fresh keys. The old receipt still owns its exact bytes.
        assert request("/v1/validate", first) == SUPPRESSED
        assert request(POST, first, "fresh") == SUPPRESSED
        assert request(POST + "/fresh") == request(POST + "/blocked") == MISSING
        assert request(POST, first, "old") == request(POST + "/old") == (200, old[1])
        assert request(POST, first + b" ", "old") == (
            409, {"code": "idempotency_conflict", "field": "idempotency_key", "retryable": False})
        assert b"blodmta_receipts 2\n" in request("/v1/metrics")[1]
        mta.stop()
        mta.log.close()
        sink.shutdown()
        assert sorted(rcpts for _, rcpts, _ in sink.mail) == sorted([addr] for addr in allowed)
        assert sorted(event["to"] for event in mta.events("accepted")) == sorted(allowed)
    print(f"ok   {name} recipient suppression, whole batches, restart and exact replay")


def smtp_policy(workers):
    """Only accepted RCPTs may proceed to DATA or BDAT, including pipelined input."""
    config = (f'workers = {workers}\n'
              'smtp_suppressed_recipients = ["Bob@example.test", "nobody@bücher.test", "雪@example.test"]\n')
    blocked = b"550 5.7.1 Recipient suppressed\r\n"
    expected = {}
    with Receiver(0) as sink:
        mta = Mta(f"smtp-{workers}", sink.server_address[1], top=config)
        for i in range(2 * workers):
            sock, replies = mta.talk()
            with sock, replies:
                # All recipients refused. Even a pipelined BDAT consumes its bytes and recovers.
                sock.sendall(b'MAIL FROM:<ann@example.org> SMTPUTF8\r\n'
                             b'RCPT TO:<@relay.test:"B\\ob"@EXAMPLE.TEST>\r\n'
                             + "RCPT TO:<nobody@bücher.test>\r\nRCPT TO:<雪@example.test>\r\n".encode()
                             + b"DATA\r\nBDAT 3 LAST\r\nx\r\nRSET\r\n")
                assert replies.readline().startswith(b"250 ")
                assert [replies.readline() for _ in range(3)] == [blocked] * 3
                assert all(replies.readline().startswith(b"554 ") for _ in range(2))
                assert replies.readline().startswith(b"250 ")
                to = f"bob+{i}@example.test"
                body = message(f"allowed {i}").encode()
                expected[to] = body
                sock.sendall(b"MAIL FROM:<ann@example.org>\r\nRCPT TO:<BOB@example.test>\r\n"
                             + f"RCPT TO:<{to}>\r\n".encode() + b"RCPT TO:<nobody@xn--bcher-kva.test>\r\n")
                if i % 2:
                    sock.sendall(b"BDAT %d LAST\r\n" % len(body) + body)
                else:
                    sock.sendall(b"DATA\r\n")
                for code in (250, 550, 250, 550):
                    line = replies.readline()
                    if code == 250:
                        assert line.startswith(b"250 "), line
                    else:
                        assert line == blocked, line
                if not i % 2:
                    assert replies.readline().startswith(b"354 ")
                    sock.sendall(body + b".\r\n")
                assert replies.readline().startswith(b"250 ")
        sink.wait_for(len(expected))
        mta.stop()
        mta.log.close()
        sink.shutdown()
        assert sorted((rcpts, without_trace(raw)) for _, rcpts, raw in sink.mail) == sorted(
            ([to], raw) for to, raw in expected.items())
        assert sorted(row["to"] for row in mta.events("accepted")) == sorted(expected)
    print(f"ok   {workers} worker(s), SMTP suppression, mixed and refused envelopes, DATA and BDAT")


def independent_policies():
    cert, key = certificate("mx.bloodmta.test")
    token, digest = token_pair()
    extra = (f'[tls]\ncert_file = "{cert}"\nkey_file = "{key}"\n'
             + account("smtp", digest, "example.org") + 'message_rate = "1/day"\n'
             + f'[api]\nport = {PORT}\nusername = "http"\ntoken_sha256 = "{DIGEST}"\n'
             + 'sender_domains = ["example.org"]\nsuppressed_recipients = ["api@example.test"]\n')
    with Receiver(0) as sink:
        mta = ApiMta("independent", sink.server_address[1], relay="[]", extra=extra,
                     top='smtp_suppressed_recipients = ["smtp@example.test"]\n')
        with smtplib.SMTP("127.0.0.1", mta.port, timeout=10) as client:
            start_tls(client, ssl.create_default_context(cafile=cert))
            assert client.mail("ann@example.org")[0] == 250
            for to in ("smtp@example.test", "api@example.test"):
                assert client.rcpt(to) == (550, b"5.7.1 Relaying denied")
            assert client.rset()[0] == 250
            assert client.login("smtp", token)[0] == 235
            rejected = client.sendmail("ann@example.org", ["smtp@example.test", "api@example.test"], message("mixed"))
            assert rejected == {"smtp@example.test": (550, b"5.7.1 Recipient suppressed")}
            # Only the allowed recipient consumed the one remaining quota unit.
            assert client.mail("ann@example.org")[0] == 250
            assert client.rcpt("other@example.test")[0] == 250
            assert client.data(message("over quota"))[0] == 452
        assert request(POST, payload("api@example.test"), "api-only") == SUPPRESSED
        assert request(POST, payload("smtp@example.test"), "smtp-only")[0] == 201
        sink.wait_for(2)
        mta.stop()
        mta.log.close()
        sink.shutdown()
        expected = ["api@example.test", "smtp@example.test"]
        assert sorted(rcpts for _, rcpts, _ in sink.mail) == [[addr] for addr in expected]
        assert sorted(row["to"] for row in mta.events("accepted")) == expected
    print("ok   independent HTTP and SMTP policies, relay permission, STARTTLS, AUTH and quota")


if __name__ == "__main__":
    try:
        if not __debug__:
            raise RuntimeError("run without -O to enable verification")
        exercise("journal", "journal_receipts = true")
        exercise("file", 'message_rate = "2/day"')
        exercise("group", "group_receipts = true")
        smtp_policy(1)
        smtp_policy(2)
        independent_policies()
    finally:
        cleanup_servers()
        shutil.rmtree(WORK)
