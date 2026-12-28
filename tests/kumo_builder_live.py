#!/usr/bin/env python3
"""Verify structured Static injection through BloodMTA and a loopback SMTP sink."""
import base64
from contextlib import closing
from email import policy
from email.parser import BytesParser
import hashlib
import http.client
import json
import secrets
import shutil
import sys

if not __debug__:
    sys.exit("run without -O to enable the SMTP and signature checks")

import api
from test_kumo_static import adapter, serve
from kumo_builder import build


TO = {"email": "maya@example.test", "name": "Maya, Zoë"}
BINARY = bytes(range(256)) * 4
FILE = {"file_name": "дані.bin", "content_type": "application/octet-stream", "base64": True,
        "data": base64.b64encode(BINARY).decode()}
INLINE = {"content_id": "details", "content_type": "text/plain", "data": "9–5"}
CONTENT = {
    "from": {"email": "news@example.org", "name": "Café news"},
    "reply_to": {"email": "help@example.org", "name": "Service"},
    "subject": "Opening hours ☕",
    "text_body": "Hello {{ name }}\n.\nWe open at 9.\n",
    "html_body": '<p>Hello {{ name }} <a href="cid:details">Hours</a></p>',
    "headers": {"X-Campaign": "hours"},
    "attachments": [FILE, INLINE],
}
JOB = dict(template_dialect="Static", envelope_sender="bounce@example.org", recipients=[TO], content=CONTENT)


def check_message(raw):
    msg = BytesParser(policy=policy.strict).parsebytes(raw)
    assert msg["Subject"] == CONTENT["subject"] and msg["X-Campaign"] == "hours"
    assert msg["Date"] and msg["Message-ID"] and "Bcc" not in msg and "Cc" not in msg
    for field, row in (("From", CONTENT["from"]), ("To", TO), ("Reply-To", CONTENT["reply_to"])):
        header, = msg.get_all(field)
        address, = header.addresses
        assert (address.addr_spec, address.display_name) == (row["email"], row["name"])
    assert [part.get_content_type() for part in msg.walk()] == [
        "multipart/mixed", "multipart/related", "multipart/alternative",
        "text/plain", "text/html", "text/plain", "application/octet-stream"]
    related, file = msg.iter_parts()
    alternative, inline = related.iter_parts()
    plain, html = alternative.iter_parts()
    assert plain.get_content() == CONTENT["text_body"].replace("\n", "\r\n")
    assert html.get_content() == CONTENT["html_body"]
    assert inline.get_content_disposition() == "inline" and inline["Content-ID"] == "<details>"
    assert inline.get_content() == INLINE["data"]
    assert file.get_content_disposition() == "attachment" and file.get_filename() == FILE["file_name"]
    assert file.get_payload(decode=True) == BINARY


def run():
    config = (f'[api]\nport = {api.PORT}\nusername = "demo"\ntoken_sha256 = "{api.DIGEST}"\n'
              'sender_domains = ["example.org"]\nmax_receipts = 3\n'
              'suppressed_recipients = ["excluded@example.test"]\n')
    extra, _, verify = api.delivery_policy(config)
    token = "bm1_" + secrets.token_hex(32)
    with api.Receiver(0) as sink, serve(adapter.Server(0, api.PORT, token, api.TOKEN)) as port:
        mta = api.ApiMta("builder", sink.server_address[1], relay="[]", extra=extra)

        def post(job, key="builder", expected=200):
            headers = {"Authorization": "Bearer " + token, "Idempotency-Key": key, "Content-Type": "application/json"}
            with closing(http.client.HTTPConnection(adapter.HOST, port, timeout=10)) as client:
                client.request("POST", adapter.INJECT, json.dumps(job).encode(), headers)
                with client.getresponse() as reply:
                    assert reply.status == expected, reply.status
                    return json.loads(reply.read())

        blocked = dict(JOB, recipients=[dict(TO, email="Excluded@Example.test")])
        assert post(blocked, "blocked", 403) == {"error": "recipient_suppressed"}
        assert api.request(api.POST + "/blocked")[0] == 404
        for invalid in [dict(JOB, recipients=[TO, {"email": "other@example.test"}]),
                        dict(JOB, content=dict(CONTENT, headers={"Bcc": "other@example.test"})),
                        dict(JOB, content=dict(CONTENT, attachments=[dict(FILE, data="!")]))]:
            assert post(invalid, "malformed", 422) == {"error": "unsupported_request"}
            assert api.request(api.POST + "/malformed")[0] == 404
        assert not mta.events("accepted") and not sink.mail

        # Independently construct the expected native bytes, excluding the recipient display name.
        mime = build(CONTENT, TO)
        native = dict(envelope_sender=JOB["envelope_sender"], recipients=[{"email": TO["email"]}], content=mime)
        wire = json.dumps(native, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        response = dict(success_count=1, fail_count=0, failed_recipients=[], errors=[])
        assert post(JOB) == response
        status, receipt = api.request(api.POST + "/builder")
        assert status == 200 and receipt["state"] == "queued" and len(receipt["message_ids"]) == 1
        assert receipt["request_sha256"] == hashlib.sha256(wire).hexdigest()
        sink.wait_for(1)
        assert post(JOB) == response
        assert post(dict(JOB, deferred_generation=True)) == dict(response, success_count=0)
        edited = dict(FILE, data=base64.b64encode(BINARY[:-1] + b"\x00").decode())
        changed = dict(JOB, content=dict(CONTENT, attachments=[edited, INLINE]))
        assert post(changed, expected=409) == {"error": "idempotency_conflict"}
        assert api.request(api.POST + "/builder") == (200, receipt)
        mta.stop()
        mta.log.close()
        sink.shutdown()
        for event in ("accepted", "delivered"):
            assert [row["id"] for row in mta.events(event)] == receipt["message_ids"]
        (sender, recipients, raw), = sink.mail
        assert sender == JOB["envelope_sender"] and recipients == [TO["email"]]
        assert raw.endswith(mime.encode("ascii"))
        check_message(raw)
        verify(raw)
    print("ok   builder rejection, suppression, receipt, replays, binary conflict, one MIME delivery, two valid signatures")


if __name__ == "__main__":
    try:
        run()
    finally:
        api.cleanup_servers()
        shutil.rmtree(api.WORK)
