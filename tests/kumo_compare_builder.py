#!/usr/bin/env python3
"""Compare structured injection from KumoMTA and the BloodMTA Python adapter on loopback."""
import base64
from contextlib import nullcontext
from email import policy
from email.parser import BytesParser
import json
import secrets

import kumo_compare as compare
from test_kumo_static import adapter, serve


NAME = "Zoë"
FROM = {"email": "news@example.org", "name": "Café news"}
REPLY = {"email": "help@example.org", "name": "Support"}
FILE = b"\x00\xff\x01Builder\r\n"
SHOP = """Books & <Tea> "O'Neil" / 臺北"""
ESCAPED = "Books &amp; &lt;Tea&gt; &quot;O&#x27;Neil&quot; &#x2f; 臺北"


def fixtures():
    for dialect in ("Static", "Jinja"):
        row = dict(email=f"{dialect.lower()}@recipient.test", name=NAME)
        content = {"from": FROM, "reply_to": REPLY, "subject": "Привіт {{ name }}",
                   "text_body": "Hello {{ name }}\n☕", "html_body": "<p>Hello {{ name }} ☕</p>"}
        job = dict(template_dialect=dialect, envelope_sender=compare.SENDER, recipients=[row], content=content)
        if dialect == "Static":
            content["attachments"] = [dict(content_type="application/octet-stream", file_name="test.bin",
                                           base64=True, data=base64.b64encode(FILE).decode())]
        else:
            job["substitutions"] = {"shop": SHOP, "day": "Monday"}
            row["substitutions"] = {"day": "Tuesday"}
            content.update(subject="Привіт {{ name }} {{shop}}",
                           text_body="Hello {{name}}\n{{shop}} — {{day}}\n",
                           html_body="<p>Hello {{ name }} <b>{{shop}}</b> — {{day}}</p>\n")
        yield row["email"], json.dumps(job, ensure_ascii=False).encode()


def inject(port, cases, token):
    client = "bm1_" + secrets.token_hex(32)
    service = (serve(adapter.Server(0, port, client, token, simple_substitutions=True))
               if token else nullcontext(port))
    ids = set()
    with service as endpoint:
        for address, body in cases.items():
            key = "builder-" + address.split("@")[0]
            headers = {"Content-Type": "application/json"}
            if token:
                headers.update({"Authorization": "Bearer " + client, "Idempotency-Key": key})
            result = compare.request(endpoint, adapter.INJECT, headers, body)
            assert type(result["success_count"]) is int and type(result["fail_count"]) is int, result
            assert result == dict(success_count=1, fail_count=0, failed_recipients=[], errors=[]), result
            if token:
                auth = {"Authorization": "Bearer " + token}
                receipt = compare.request(port, adapter.SUBMIT + "/" + key, auth)
                wire, _, _ = adapter.translate(body, simple_substitutions=True)
                compare.check_receipt(receipt, wire, 1, ids)
    return cases


def inspect(mail, cases):
    remaining = cases.copy()
    details = {}
    for sender, recipients, raw in mail:
        assert sender == compare.SENDER and len(recipients) == 1, (sender, recipients)
        address, = recipients
        assert address in remaining, f"unexpected or duplicate delivery to {address}"
        job = json.loads(remaining.pop(address))
        dialect = job["template_dialect"]
        msg = BytesParser(policy=policy.strict).parsebytes(raw)
        assert msg.get_all("MIME-Version") == ["1.0"] and "Cc" not in msg and "Bcc" not in msg
        for field, row in (("From", FROM), ("To", job["recipients"][0]), ("Reply-To", REPLY)):
            header, = msg.get_all(field)
            mailbox, = header.addresses
            assert (mailbox.addr_spec, mailbox.display_name) == (row["email"], row["name"]), (dialect, field)

        # Compare each delivery to an expectation independent of the adapter renderer.
        if dialect == "Static":
            body, file = msg.iter_parts()
            assert msg.get_content_type() == "multipart/mixed"
            assert file.get_content_type() == "application/octet-stream"
            assert file.get_content_disposition() == "attachment" and file.get_filename() == "test.bin"
            assert file.get_payload(decode=True) == FILE
            subject, text, html = (job["content"][key] for key in ("subject", "text_body", "html_body"))
        else:
            body = msg
            subject = f"Привіт {NAME} {SHOP}"
            text = f"Hello {NAME}\n{SHOP} — Tuesday"
            html = f"<p>Hello {NAME} <b>{ESCAPED}</b> — Tuesday</p>"
        assert msg.get_all("Subject") == [subject], (dialect, msg.get_all("Subject"))
        assert body.get_content_type() == "multipart/alternative"
        plain, rich = body.iter_parts()
        for part, kind, expected in ((plain, "text/plain", text), (rich, "text/html", html)):
            assert part.get_content_type() == kind and part.get_content_disposition() in (None, "inline")
            assert part.get_content_charset() == "utf-8"
            decoded = part.get_payload(decode=True).decode("utf-8")
            assert decoded.replace("\r\n", "\n") == expected, (dialect, kind, decoded)
        assert all(not part.defects for part in msg.walk()), dialect
        line = "CRLF" if "\r\n" in plain.get_content() else "LF"
        encoding = "/".join(part.get("Content-Transfer-Encoding", "7bit") for part in (plain, rich))
        message_id = "present" if "Message-ID" in msg else "absent"
        details[address] = f"{dialect}  text/HTML {encoding}, text {line}, Message-ID {message_id}"
    assert not remaining, f"missing deliveries to {list(remaining)}"
    return [details[address] for address in cases]


if __name__ == "__main__":
    compare.compare_servers(__doc__, dict(fixtures()), inject, inspect)
