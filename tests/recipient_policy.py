#!/usr/bin/env python3
"""Exercise API recipient suppression with disposable spools and a loopback SMTP sink."""
from contextlib import ExitStack, closing
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import signal

from api import ApiMta, BASE, DIGEST, PORT, POST, TOKEN, request
from e2e import Receiver, WORK, cleanup_servers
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


if __name__ == "__main__":
    try:
        if not __debug__:
            raise RuntimeError("run without -O to enable verification")
        exercise("journal", "journal_receipts = true")
        exercise("file", 'message_rate = "2/day"')
        exercise("group", "group_receipts = true")
    finally:
        cleanup_servers()
        shutil.rmtree(WORK)
