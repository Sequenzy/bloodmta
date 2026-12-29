#!/usr/bin/env python3
"""Exercise email templates, per-recipient substitutions, and deferred generation live."""
import base64
from email import policy
from email.parser import BytesParser
import hashlib
import json
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import time

if not __debug__:
    sys.exit("run without -O to enable the HTTP, SMTP and signature checks")

import api

INJECT = "/api/inject/v1"
TRACK_KEY = "0123456789abcdef" * 4
CONFIG = (
    f'[api]\nport = {api.PORT}\nusername = "demo"\ntoken_sha256 = "{api.DIGEST}"\n'
    'sender_domains = ["example.org"]\nsuppressed_recipients = ["blocked@example.test"]\n'
)


def encode(obj):
    return json.dumps(obj, ensure_ascii=False).encode()


def parse_mail(raw):
    return BytesParser(policy=policy.default).parsebytes(raw)


def feature_gate():
    with api.Receiver(0) as sink:
        m = api.ApiMta("tpl-gate", sink.server_address[1], relay="[]",
                       extra=CONFIG + "journal_receipts = true\nkumo_static = true\n")
        caps = api.request("/v1/capabilities")[1]
        assert "templates" not in caps and caps["kumo_static"] is True
        native_tpl = {
            "envelope_sender": "news@example.org",
            "global_substitutions": {"brand": "Acme"},
            "recipients": [{"email": "a@example.test"}],
            "content": {"subject": "Hi {{ brand }}", "text": "Hello"},
        }
        assert api.request(api.POST, encode(native_tpl), "gated-1")[0] == 422
        kumo_jinja = {
            "template_dialect": "Jinja",
            "envelope_sender": "news@example.org",
            "recipients": [{"email": "a@example.test"}],
            "content": "From: news@example.org\r\nSubject: Hi\r\n\r\nHello\r\n",
        }
        assert api.request(INJECT, encode(kumo_jinja), "gated-2")[0] == 422
        m.stop()
        m.log.close()
        cfg = Path(m.config)
        bad = cfg.read_text().replace("kumo_static = true", 'templates = "yes"')
        cfg.write_text(bad)
        res = subprocess.run([api.BIN, "check", cfg], capture_output=True, timeout=5)
        assert res.returncode != 0 and b"templates" in res.stderr, res.stderr


def native_multi_recipient_templates():
    extra, _, verify = api.delivery_policy(CONFIG + "templates = true\n")
    extra = extra.replace("sign_on_delivery = true\n", "sign_on_delivery = false\n")
    track_secret = Path(api.WORK) / "track.key"
    track_secret.write_text(TRACK_KEY + "\n")
    track_secret.chmod(0o600)
    extra += (
        '\n[tracking_header]\nheader_name = "X-Blood-Track"\n'
        f'secret_file = "{track_secret}"\ndkim_sign = true\n'
    )
    job = {
        "envelope_sender": "news@example.org",
        "global_substitutions": {
            "brand": "Acme & Co",
            "items": ["alpha", "beta"],
            "tier_label": {"gold": "Gold VIP"},
        },
        "recipients": [
            {
                "email": "alice@example.test",
                "name": "Alice",
                "substitutions": {"code": "<A&1>", "vip": True, "tier": "gold"},
            },
            {
                "email": "bob@example.test",
                "substitutions": {"code": "B/2", "vip": False},
            },
            {
                "email": "carol@example.test",
                "name": "Carol",
                "substitutions": {"code": "C'3", "vip": True, "tier": "silver"},
            },
        ],
        "content": {
            "from": {"email": "news@example.org", "name": "{{ brand }}"},
            "reply_to": {"email": "help@example.org", "name": "Support"},
            "subject": "Welcome {{ name | default('Friend') }} to {{ brand }}",
            "text_body": (
                "Hi {{ name | default('Friend') }}!\n"
                "{% if vip %}VIP ({{ tier_label[tier] | default(tier | upper) }}){% else %}Standard{% endif %}\n"
                "Code: {{ code }}\n"
                "Items: {% for x in items %}{{ loop.index }}.{{ x }}{% if not loop.last %}, {% endif %}{% endfor %}\n"
            ),
            "html_body": (
                "<p>Hi <b>{{ name | default('Friend') }}</b> from {{ brand }}!</p>"
                "<p>Code: {{ code }}</p>"
            ),
            "headers": {
                "X-Tag": "{{ code }}",
                "List-Unsubscribe": "<https://example.org/unsub?u={{ email | urlencode }}>",
            },
            "attachments": [
                {
                    "content_type": "text/plain",
                    "file_name": "welcome.txt",
                    "data": base64.b64encode(b"Welcome aboard!\n").decode("ascii"),
                    "base64": True,
                }
            ],
        },
    }
    raw_job = {
        "envelope_sender": "news@example.org",
        "recipients": [{"email": "raw@example.test"}],
        "content": "From: News <news@example.org>\r\nSubject: Raw fast path\r\n\r\nLiteral {{ raw }}\r\n",
    }
    body = encode(job)
    with api.Receiver(0) as sink:
        m = api.ApiMta("tpl-native", sink.server_address[1], relay="[]", extra=extra)
        caps = api.request("/v1/capabilities")[1]
        assert caps["templates"] is True
        assert api.cli("capabilities")["templates"] is True

        # Validate checks rendering and DKIM without enqueueing.
        assert api.request("/v1/validate", body)[0:2] == (200, {"state": "valid", "recipient_count": 3})
        assert not m.events("accepted")

        # Submit multi-recipient templated batch + raw fast-path message.
        status, rec = api.request(api.POST, body, "batch-1")
        assert status == 201 and rec["state"] == "queued" and len(rec["message_ids"]) == 3
        assert rec["request_sha256"] == hashlib.sha256(body).hexdigest()
        # Exact replay returns 200 with identical receipt.
        assert api.request(api.POST, body, "batch-1") == (200, rec)
        # Conflict on changed body returns 409.
        assert api.request(api.POST, body + b" ", "batch-1")[0] == 409

        # Raw fast path continues to work on the exact same listener.
        rstatus, rrec = api.request(api.POST, encode(raw_job), "raw-1")
        assert rstatus == 201 and len(rrec["message_ids"]) == 1

        sink.wait_for(4)
        m.stop()
        m.log.close()

        by_rcpt = {}
        for sender, rcpts, msg_bytes in sink.mail:
            assert sender == "news@example.org" and len(rcpts) == 1
            verify(msg_bytes)
            by_rcpt[rcpts[0]] = msg_bytes

        assert set(by_rcpt) == {"alice@example.test", "bob@example.test", "carol@example.test", "raw@example.test"}

        # Check Alice's personalized message: HTML escaping, VIP branch, loop, attachment, tracking, DKIM.
        alice = parse_mail(by_rcpt["alice@example.test"])
        assert alice["Subject"] == "Welcome Alice to Acme & Co"
        assert alice["X-Tag"] == "<A&1>"
        assert alice["List-Unsubscribe"] == "<https://example.org/unsub?u=alice%40example.test>"
        assert alice["X-Blood-Track"] is not None
        alice_txt = alice.get_body(preferencelist=("plain",)).get_content()
        alice_html = alice.get_body(preferencelist=("html",)).get_content()
        assert "Hi Alice!" in alice_txt and "VIP (Gold VIP)" in alice_txt and "Code: <A&1>" in alice_txt
        assert "1.alpha, 2.beta" in alice_txt
        assert "<b>Alice</b> from Acme &amp; Co" in alice_html and "&lt;A&amp;1&gt;" in alice_html
        atts = list(alice.iter_attachments())
        assert len(atts) == 1 and atts[0].get_filename() == "welcome.txt"
        assert atts[0].get_payload(decode=True) == b"Welcome aboard!\n"

        # Check Bob (default name fallback, non-VIP branch, / escaped in HTML).
        bob = parse_mail(by_rcpt["bob@example.test"])
        assert bob["Subject"] == "Welcome Friend to Acme & Co"
        bob_txt = bob.get_body(preferencelist=("plain",)).get_content()
        bob_html = bob.get_body(preferencelist=("html",)).get_content()
        assert "Standard" in bob_txt and "Code: B/2" in bob_txt
        assert "B&#x2f;2" in bob_html

        # Check Carol (silver fallback -> SILVER, ' escaped in HTML).
        carol = parse_mail(by_rcpt["carol@example.test"])
        assert carol["Subject"] == "Welcome Carol to Acme & Co"
        assert "VIP (SILVER)" in carol.get_body(preferencelist=("plain",)).get_content()
        assert "C&#x27;3" in carol.get_body(preferencelist=("html",)).get_content()

        # Check raw fast path stayed literal.
        assert b"Literal {{ raw }}" in by_rcpt["raw@example.test"]


def kumo_inject_and_security_limits():
    extra, _, verify = api.delivery_policy(CONFIG + "templates = true\n")
    extra = extra.replace("sign_on_delivery = true\n", "sign_on_delivery = false\n")
    with api.Receiver(0) as sink:
        m = api.ApiMta("tpl-kumo", sink.server_address[1], relay="[]", extra=extra)

        # Header injection attempts in subject, custom headers, from name, and raw MIME headers.
        injections = [
            {
                "template_dialect": "Jinja",
                "envelope_sender": "news@example.org",
                "recipients": [{"email": "a@example.test", "substitutions": {"s": "ok\r\nBcc: spy@example.test"}}],
                "content": {"from": {"email": "news@example.org"}, "subject": "Hi {{ s }}", "text_body": "body"},
            },
            {
                "template_dialect": "Jinja",
                "envelope_sender": "news@example.org",
                "recipients": [{"email": "a@example.test", "substitutions": {"h": "v\nX-Evil: 1"}}],
                "content": {"from": {"email": "news@example.org"}, "subject": "Hi", "text_body": "body",
                            "headers": {"X-Tag": "{{ h }}"}},
            },
            {
                "template_dialect": "Jinja",
                "envelope_sender": "news@example.org",
                "recipients": [{"email": "a@example.test", "substitutions": {"x": "Hi\r\nBcc: spy@example.test"}}],
                "content": "From: news@example.org\r\nSubject: {{ x }}\r\n\r\nBody\r\n",
            },
            {
                "template_dialect": "Jinja",
                "deferred_generation": True,
                "envelope_sender": "news@example.org",
                "recipients": [{"email": "a@example.test", "substitutions": {"s": "ok\r\nBcc: spy@example.test"}}],
                "content": {"from": {"email": "news@example.org"}, "subject": "Hi {{ s }}", "text_body": "body"},
            },
        ]
        for idx, evil in enumerate(injections):
            st, data = api.request(INJECT, encode(evil), f"evil-{idx}")
            assert st == 422 and data["code"] == "header_injection", (idx, st, data)

        # Hostile templates: depth limit, step/loop limit, syntax error, dunder attribute.
        deep = "{% if true %}" * 24 + "x" + "{% endif %}" * 24
        st, data = api.request(INJECT, encode({
            "template_dialect": "Jinja",
            "envelope_sender": "news@example.org",
            "recipients": [{"email": "a@example.test"}],
            "content": {"from": {"email": "news@example.org"}, "subject": "Deep", "text_body": deep},
        }), "deep")
        assert st == 422 and data["code"] == "template_limit", (st, data)

        quad = "{% for a in xs %}{% for b in xs %}x{% endfor %}{% endfor %}"
        st, data = api.request(INJECT, encode({
            "template_dialect": "Jinja",
            "envelope_sender": "news@example.org",
            "substitutions": {"xs": list(range(60))},
            "recipients": [{"email": "a@example.test"}],
            "content": {"from": {"email": "news@example.org"}, "subject": "Loop", "text_body": quad},
        }), "loop")
        assert st == 422 and data["code"] == "template_limit", (st, data)

        for bad_tpl in ("{{ unclosed", "{{ user.__class__ }}", "{{ a | bogus_filter }}"):
            st, data = api.request(INJECT, encode({
                "template_dialect": "Jinja",
                "envelope_sender": "news@example.org",
                "recipients": [{"email": "a@example.test"}],
                "content": {"from": {"email": "news@example.org"}, "subject": "Bad", "text_body": bad_tpl},
            }), "bad-" + str(abs(hash(bad_tpl)) % 10000))
            assert st == 422 and data["code"] == "template_error", (bad_tpl, st, data)

        # Suppressed recipient rejects the whole batch (no partial send).
        st, data = api.request(INJECT, encode({
            "template_dialect": "Jinja",
            "envelope_sender": "news@example.org",
            "recipients": [{"email": "ok@example.test"}, {"email": "Blocked@Example.test"}],
            "content": {"from": {"email": "news@example.org"}, "subject": "Sup", "text_body": "hi"},
        }), "supp")
        assert st == 403 and data["code"] == "recipient_suppressed"
        assert not m.events("accepted")

        # Valid Kumo /api/inject/v1 Jinja batch (2 recipients) delivers with DKIM.
        kumo_ok = {
            "template_dialect": "Jinja",
            "envelope_sender": "news@example.org",
            "substitutions": {"org": "ExampleOrg"},
            "recipients": [
                {"email": "k1@example.test", "name": "K1", "substitutions": {"n": 1}, "metadata": {"role": "primary"}},
                {"email": "k2@example.test", "name": "K2", "substitutions": {"n": 2}},
            ],
            "content": "From: news@example.org\r\nTo: {{ to_header }}\r\nSubject: Note #{{ n }} from {{ org }}\r\n\r\nHello {{ name }} (#{{ n }})\r\n",
        }
        kbody = encode(kumo_ok)
        st, data = api.request(INJECT, kbody, "kumo-ok")
        assert (st, data) == (200, {"success_count": 2, "fail_count": 0, "failed_recipients": [], "errors": []})
        assert api.request(INJECT, kbody, "kumo-ok") == (200, data)

        sink.wait_for(2)
        m.stop()
        m.log.close()
        got = {rcpts[0]: msg for _, rcpts, msg in sink.mail}
        assert set(got) == {"k1@example.test", "k2@example.test"}
        for addr, raw_msg in got.items():
            verify(raw_msg)
        assert b"Subject: Note #1 from ExampleOrg\r\n" in got["k1@example.test"]
        assert b"Hello K1 (#1)" in got["k1@example.test"]
        assert b"Subject: Note #2 from ExampleOrg\r\n" in got["k2@example.test"]
        assert b"Hello K2 (#2)" in got["k2@example.test"]


def deferred_generation_crash_durability_and_dkim():
    extra, _, verify = api.delivery_policy(CONFIG + "templates = true\nmax_receipts = 10\n")
    # Shared payload > 16 KiB exercises spool shared-suffix deduplication across all recipients.
    shared_section = "<p>" + ("newsletter-block-" * 1200) + "</p>"
    kumo_def = {
        "template_dialect": "Jinja",
        "deferred_generation": True,
        "deferred_spool": False,
        "envelope_sender": "news@example.org",
        "substitutions": {"edition": "Issue 42"},
        "recipients": [
            {"email": f"def{i}@example.test", "name": f"User {i}", "substitutions": {"token": f"T<{i}>"}}
            for i in range(4)
        ],
        "content": {
            "from": {"email": "news@example.org", "name": "Example Dispatch"},
            "subject": "{{ edition }} for {{ name }}",
            "text_body": "Hi {{ name }}, token={{ token }} ({{ edition }})",
            "html_body": "<h1>{{ edition }}</h1><p>Hi {{ name }}: {{ token }}</p>" + shared_section,
        },
    }
    native_def = {
        "envelope_sender": "news@example.org",
        "deferred_generation": True,
        "global_substitutions": {"site": "Example"},
        "recipients": [
            {"email": "nd1@example.test", "name": "ND1", "substitutions": {"k": "alpha"}},
            {"email": "nd2@example.test", "name": "ND2", "substitutions": {"k": "beta"}},
        ],
        "content": {
            "subject": "Native deferred {{ name }}",
            "text": "Hello {{ name }} from {{ site }}: {{ k }}",
        },
    }
    kbody = encode(kumo_def)
    nbody = encode(native_def)

    # Withhold SMTP greeting so deferred records remain queued before SIGKILL.
    with socket.create_server(("127.0.0.1", 0)) as blocked:
        blocked_port = blocked.getsockname()[1]
        m = api.ApiMta("tpl-deferred", blocked_port, relay="[]", extra=extra)
        assert api.request(INJECT, kbody, "def-kumo") == (
            200, {"success_count": 0, "fail_count": 0, "failed_recipients": [], "errors": []})
        st_k, rec_k = api.request(api.POST + "/def-kumo")
        assert st_k == 200 and rec_k["state"] == "queued" and len(rec_k["message_ids"]) == 4
        assert rec_k["request_sha256"] == hashlib.sha256(kbody).hexdigest()

        st_n, rec_n = api.request(api.POST, nbody, "def-native")
        assert st_n == 201 and rec_n["state"] == "queued" and len(rec_n["message_ids"]) == 2
        assert rec_n["request_sha256"] == hashlib.sha256(nbody).hexdigest()

        # Abrupt crash immediately after durable HTTP acknowledgements.
        m.stop(signal.SIGKILL)
        assert m.process.returncode == -signal.SIGKILL
        m.log.close()

    with api.Receiver(0) as sink:
        cfg = Path(m.config)
        cfg.write_text(cfg.read_text().replace(f"remote_port = {blocked_port}\n",
                                               f"remote_port = {sink.server_address[1]}\n"))
        m.start()
        # Replays after SIGKILL recovery preserve exact receipts & counters without duplicating mail.
        assert api.request(INJECT, kbody, "def-kumo") == (
            200, {"success_count": 0, "fail_count": 0, "failed_recipients": [], "errors": []})
        assert api.request(api.POST, nbody, "def-native") == (200, rec_n)
        assert api.request(api.POST + "/def-kumo") == (200, rec_k)

        sink.wait_for(6)
        deadline = time.monotonic() + 5
        while b"blodmta_queued_messages 0\n" not in api.request("/v1/metrics")[1]:
            assert time.monotonic() < deadline, "deferred messages did not drain"
            time.sleep(0.02)
        m.stop()
        m.log.close()

        by_rcpt = {}
        for sender, rcpts, msg_bytes in sink.mail:
            assert sender == "news@example.org" and len(rcpts) == 1
            verify(msg_bytes)
            by_rcpt[rcpts[0]] = msg_bytes

        expected = {f"def{i}@example.test" for i in range(4)} | {"nd1@example.test", "nd2@example.test"}
        assert set(by_rcpt) == expected
        for i in range(4):
            parsed = parse_mail(by_rcpt[f"def{i}@example.test"])
            assert parsed["Subject"] == f"Issue 42 for User {i}"
            assert f"Hi User {i}, token=T<{i}> (Issue 42)" in parsed.get_body(preferencelist=("plain",)).get_content()
            html = parsed.get_body(preferencelist=("html",)).get_content()
            assert f"Hi User {i}: T&lt;{i}&gt;" in html and "newsletter-block-" in html
        nd1 = parse_mail(by_rcpt["nd1@example.test"])
        nd2 = parse_mail(by_rcpt["nd2@example.test"])
        assert nd1["Subject"] == "Native deferred ND1" and "Hello ND1 from Example: alpha" in nd1.get_content()
        assert nd2["Subject"] == "Native deferred ND2" and "Hello ND2 from Example: beta" in nd2.get_content()


if __name__ == "__main__":
    try:
        feature_gate()
        native_multi_recipient_templates()
        kumo_inject_and_security_limits()
        deferred_generation_crash_durability_and_dkim()
        print("ok   templates, per-recipient substitutions, HTML/header escaping, DKIM, and crash-safe deferred generation")
    finally:
        api.cleanup_servers()
        shutil.rmtree(api.WORK, ignore_errors=True)
