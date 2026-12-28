#!/usr/bin/env python3
"""Exercise static injection with a local BloodMTA binary and an isolated SMTP receiver."""
from contextlib import closing
import hashlib
import http.client
import json
from pathlib import Path
import secrets
import shutil
import sys

if not __debug__:
    sys.exit("run without -O to enable the SMTP and signature checks")

import api
from test_kumo_static import JOB, adapter, serve


def run():
    config = (f'[api]\nport = {api.PORT}\nusername = "demo"\ntoken_sha256 = "{api.DIGEST}"\n'
              'sender_domains = ["example.org"]\nmax_receipts = 3\n'
              'suppressed_recipients = ["excluded@example.test"]\n')
    extra, _, verify = api.delivery_policy(config)
    token = "bm1_" + secrets.token_hex(32)
    with api.Receiver(0) as sink, serve(adapter.Server(0, api.PORT, token, api.TOKEN)) as port:
        mta = api.ApiMta("static", sink.server_address[1], relay="[]", extra=extra)

        def post(body, key, expected=200):
            headers = {"Authorization": "Bearer " + token, "Idempotency-Key": key, "Content-Type": "application/json"}
            with closing(http.client.HTTPConnection(adapter.HOST, port, timeout=10)) as client:
                client.request("POST", adapter.INJECT, body, headers)
                with client.getresponse() as reply:
                    assert reply.status == expected, reply.status
                    return json.loads(reply.read())

        mixed = JOB["recipients"] + [{"email": "Excluded@Example.test"}]
        excluded = adapter.encode(dict(JOB, recipients=mixed, deferred_generation=True))
        assert post(excluded, "blocked", 403) == {"error": "recipient_suppressed"}
        assert api.request(api.POST + "/blocked")[0] == 404
        ids = set()
        for i, recipient in enumerate(JOB["recipients"]):
            key = f"static-{i}"
            body = adapter.encode(dict(JOB, recipients=[recipient], deferred_generation=bool(i), deferred_spool=False))
            response = post(body, key)
            assert response == dict(success_count=1-i, fail_count=0, failed_recipients=[], errors=[])
            status, receipt = api.request(api.POST + "/" + key)
            assert status == 200 and receipt["state"] == "queued" and len(receipt["message_ids"]) == 1
            assert receipt["request_sha256"] == hashlib.sha256(adapter.translate(body)[0]).hexdigest()
            ids.update(receipt["message_ids"])
            assert post(body, key) == response
            assert post(body.replace(b"Notice", b"Changed"), key, 409) == {"error": "idempotency_conflict"}
            assert api.request(api.POST + "/" + key) == (200, receipt)
        assert len(ids) == 2
        sink.wait_for(2)
        mta.stop()
        mta.log.close()
        assert len(sink.mail) == 2
        assert sorted(rcpt for _, rcpt, _ in sink.mail) == [[row["email"]] for row in JOB["recipients"]]
        for sender, _, message in sink.mail:
            assert sender == JOB["envelope_sender"] and message.endswith("Héllo {{ literal }}\r\n".encode())
            verify(message)
    print("ok   suppressed mixed batch, two receipts, two replays, two conflicts, two SMTP deliveries, four valid signatures")


if __name__ == "__main__":
    try:
        run()
    finally:
        api.cleanup_servers()
        shutil.rmtree(api.WORK)
