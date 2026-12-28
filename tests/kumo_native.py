#!/usr/bin/env python3
"""Exercise native Static injection against BloodMTA and a loopback SMTP sink."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import http.client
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
CONFIG = (f'[api]\nport = {api.PORT}\nusername = "demo"\ntoken_sha256 = "{api.DIGEST}"\n'
          'sender_domains = ["example.org"]\nsuppressed_recipients = ["blocked@example.test"]\n')
JOB = dict(envelope_sender="ann@example.org", template_dialect="Static",
           recipients=[{"email": "one@example.test"}, {"email": "two@example.test"}],
           content="From: Ann <ann@example.org>\r\nSubject: Notice\r\n\r\nHéllo {{ literal }}\r\n.\r\n..dots\r\n")


def encode(job):
    # Keep both the UTF-8 bytes and insignificant whitespace in the receipt digest.
    return json.dumps(job, ensure_ascii=False, indent=1).encode()


def counters(reply, count):
    assert reply == (200, dict(success_count=count, fail_count=0, failed_recipients=[], errors=[])), reply
    assert type(reply[1]["success_count"]) is int and type(reply[1]["fail_count"]) is int


def receipt(reply, body):
    status, data = reply
    assert status == 200 and data["state"] == "queued", reply
    assert data["request_sha256"] == hashlib.sha256(body).hexdigest()
    ids = data["message_ids"]
    assert isinstance(ids, list) and len(set(ids)) == len(ids) == len(json.loads(body)["recipients"])
    assert all(isinstance(i, str) and i == str(int(i)) and 0 < int(i) < 2**64 for i in ids)
    return data


def feature_gate():
    with api.Receiver(0) as sink:
        m = api.ApiMta("disabled", sink.server_address[1], relay="[]", extra=CONFIG + "journal_receipts = true\n")
        assert "kumo_static" not in api.request("/v1/capabilities")[1]
        assert api.request(INJECT, encode(JOB), "disabled")[0] == 404
        assert api.request(api.POST + "/disabled")[0] == 404
        m.stop()
        m.log.close()
        assert not sink.mail and not m.events("accepted")
        cfg = Path(m.config)
        original = cfg.read_text()
        for invalid in ("kumo_static = true", 'journal_receipts = true\nkumo_static = "true"'):
            cfg.write_text(original.replace("journal_receipts = true", invalid))
            result = subprocess.run([api.BIN, "check", cfg], capture_output=True, timeout=5)
            assert result.returncode != 0 and b"kumo_static" in result.stderr, result.stderr


def admission():
    # One more credit than the hard batch limit, shared with /v1/submissions.
    extra = CONFIG + 'journal_receipts = true\nkumo_static = true\nmessage_rate = "101/day"\n'
    with api.Receiver(0) as sink:
        m = api.ApiMta("admission", sink.server_address[1], relay="[]", extra=extra)
        assert api.request("/v1/capabilities")[1]["kumo_static"] is True
        assert api.cli("capabilities")["kumo_static"] is True
        body = encode(JOB)
        for token in (None, "bm1_" + "0" * 64):
            assert api.request(INJECT, body, "invalid", token=token)[0] == 401
        for key in (None, "invalid.key"):
            assert api.request(INJECT, body, key)[0] == 400
        assert api.request(INJECT, body.replace(b"Notice", b"\xff"), "invalid")[0] == 400
        assert api.request(INJECT + "?extra", body, "invalid")[0] == 404
        rows = [{"email": f"bulk{i}@example.test"} for i in range(101)]
        native = {k: v for k, v in JOB.items() if k != "template_dialect"}
        invalid = [
            native, dict(JOB, template_dialect="Jinja"), dict(JOB, deferred_generation=1),
            dict(JOB, deferred_spool=True), dict(JOB, deferred_spool=0), dict(JOB, substitutions={"x": "y"}),
            dict(JOB, trace_headers={"received_header": True, "supplemental_header": False}),
            dict(JOB, content={"subject": "builder", "text": "unsupported"}),
            dict(JOB, recipients=[]), dict(JOB, recipients=rows),
            dict(JOB, recipients=[{"email": "one@example.test", "name": "One"}]),
        ]
        for header in ("Bad header", "From: again@example.org", "bCc: secret@example.test",
                       "Resent-Bcc: secret@example.test", " Bcc: secret@example.test"):
            invalid.append(dict(JOB, content="From: ann@example.org\nSubject: test\n" + header + "\n\nbody"))
        for job in invalid:
            response = api.request(INJECT, encode(job), "invalid")
            assert response[0] == 422, (job, response)
        for field, value in [
            ("request", []), ("template_dialect", None), ("deferred_generation", 1), ("deferred_spool", 0),
            ("substitutions", []), ("trace_headers", None), ("trace_headers", {"received_header": 0}),
            ("trace_headers", {"header_name": {}}), ("trace_headers", {"include_meta_names": "none"}),
            ("recipients", {}), ("recipients", [1]), ("recipients", [{"email": "one@example.test", "name": "One"}]),
            ("recipients", [{"email": "one@example.test", "metadata": None}]),
        ]:
            data = encode(value if field == "request" else JOB | {field: value})
            assert api.request(INJECT, data, "invalid") == (
                422, {"code": "invalid_schema", "field": field, "retryable": False}), field
        assert api.request(INJECT, body[:-1], "invalid") == (
            422, {"code": "invalid_json", "field": "request", "retryable": False})
        assert api.request(INJECT, b'{"template_dialect":"Static",' + body[1:], "invalid")[0] == 422
        for alias in ("one@EXAMPLE.TEST", '"one"@example.test', '"o\\ne"@EXAMPLE.TEST'):
            duplicate = dict(JOB, recipients=JOB["recipients"] + [{"email": alias}])
            assert api.request(INJECT, encode(duplicate), "invalid") == (
                422, {"code": "duplicate_recipient", "field": "recipients", "retryable": False})
        assert api.request(INJECT, encode(dict(JOB, envelope_sender="ann@other.test")), "invalid")[0] == 403
        mixed = dict(JOB, recipients=JOB["recipients"] + [{"email": "Blocked@Example.test"}], deferred_generation=True)
        assert api.request(INJECT, encode(mixed), "invalid") == (
            403, {"code": "recipient_suppressed", "field": "recipients", "retryable": False})
        assert api.request(api.POST + "/invalid")[0] == 404
        assert api.request(api.POST, body, "native")[0] == 422
        assert not sink.mail and not m.events("accepted")

        batch = encode(dict(JOB, recipients=rows[:100], deferred_generation=False, deferred_spool=False))
        counters(api.request(INJECT, batch, "batch"), 100)
        saved = receipt(api.request(api.POST + "/batch"), batch)
        counters(api.request(INJECT, batch, "batch"), 100)
        assert api.request(INJECT, body, "overflow")[0] == 429
        last = encode(dict(native, recipients=rows[100:]))
        status, control = api.request(api.POST, last, "native")
        assert status == 201
        over = encode(dict(JOB, recipients=rows[:1], deferred_generation=True))
        assert api.request(INJECT, over, "overflow") == (
            429, {"code": "rate_limited", "field": "recipients", "retryable": True})
        assert api.request(api.POST + "/overflow")[0] == 404
        assert api.request(api.POST + "/batch") == (200, saved)
        sink.wait_for(101)
        m.stop()
        m.log.close()
        assert sorted(rcpts for _, rcpts, _ in sink.mail) == sorted([row["email"]] for row in rows)
        ids = saved["message_ids"] + control["message_ids"]
        assert sorted((e["id"], e["to"]) for e in m.events("accepted")) == sorted(
            (i, row["email"]) for i, row in zip(ids, rows, strict=True))


def concurrent_replays():
    # Eager signing allows native HTTP workers alongside synchronous Static
    # requests. Each key gets two exact replays and one changed body.
    extra, _, verify = api.delivery_policy(CONFIG + "kumo_static = true\n")
    extra = extra.replace("sign_on_delivery = true\n", "sign_on_delivery = false\n")
    jobs = []
    expected = {}
    for i in range(16):
        address = f"reader-{i}@target.test"
        job = dict(JOB, recipients=[{"email": address}], content=JOB["content"].replace("Notice", f"Notice-{i}"))
        if i % 2 == 0:
            del job["template_dialect"]
        jobs.append((INJECT if i % 2 else api.POST, encode(job), f"mixed_{i}"))
        expected[address] = job["content"].encode()
    with api.Receiver(0) as sink:
        m = api.ApiMta("concurrent", sink.server_address[1], relay="[]", extra=extra)
        burst = [job for pair in zip(jobs[::2], jobs[1::2]) for job in pair * 3]
        with ThreadPoolExecutor(max_workers=8) as clients:
            answers = list(clients.map(lambda args: api.request(*args), burst))
            conflicts = list(clients.map(lambda args: api.request(args[0], args[1] + b" ", args[2]), jobs))
        accepted = {}
        for path, body, key in jobs:
            saved = receipt(api.request(api.POST + "/" + key), body)
            message_id, = saved["message_ids"]
            accepted[message_id] = json.loads(body)["recipients"][0]["email"]
            results = [answer for request, answer in zip(burst, answers, strict=True) if request[2] == key]
            assert len(results) == 3
            if path == INJECT:
                for response in results:
                    counters(response, 1)
            else:
                assert sorted(status for status, _ in results) == [200, 200, 201]
                assert all(data == saved for _, data in results)
        assert len(accepted) == len(jobs)
        assert all(status == 409 and data["code"] == "idempotency_conflict" for status, data in conflicts)
        sink.wait_for(len(jobs))
        m.stop()
        m.log.close()
        sink.shutdown()
        assert sorted((event["id"], event["to"]) for event in m.events("accepted")) == sorted(accepted.items())
        assert len(sink.mail) == len(jobs)
        for sender, recipients, message in sink.mail:
            address, = recipients
            assert sender == JOB["envelope_sender"] and message.endswith(expected.pop(address))
            verify(message)
        assert not expected


def exchange(client, path, body=None, key=None, *, prefer=False, token=api.TOKEN):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if key:
        headers["Idempotency-Key"] = key
    if prefer:
        headers["Prefer"] = "respond-async"
    client.request("GET" if body is None else "POST", path, body, headers)
    with client.getresponse() as r:
        raw = r.read()
        assert r.will_close == (r.status >= 400)
        assert int(r.getheader("Content-Length")) == len(raw) and api.TOKEN.encode() not in raw
        assert r.getheader("Preference-Applied") == ("respond-async" if r.status == 202 else None)
        return r.status, raw if path == "/v1/metrics" else json.loads(raw)


def durable_delivery():
    extra, _, verify = api.delivery_policy(CONFIG + "kumo_static = true\nkeep_alive = true\n"
                                          "async_submissions = true\nasync_delay_ms = 10\nmax_receipts = 3\n")
    deferred = dict(JOB, recipients=[{"email": "three@example.test"}], deferred_generation=True,
                    deferred_spool=False, content=JOB["content"].replace("Notice", "Deferred"))
    native = dict(envelope_sender=JOB["envelope_sender"], recipients=[{"email": "control@example.test"}],
                  content=JOB["content"].replace("Notice", "Control"))
    jobs = {"normal": JOB, "deferred": deferred, "native": native}
    bodies = {key: encode(job) for key, job in jobs.items()}
    # Withhold the SMTP greeting so a crash cannot lose a downstream verdict.
    with socket.create_server(("127.0.0.1", 0)) as blocked:
        port = blocked.getsockname()[1]
        m = api.ApiMta("signed", port, relay="[]", extra=extra)
        with closing(http.client.HTTPConnection("127.0.0.1", api.PORT, timeout=10)) as client:
            counters(exchange(client, INJECT, bodies["normal"], "normal"), 2)
            sock = client.sock
            saved = {"normal": receipt(exchange(client, api.POST + "/normal"), bodies["normal"])}
            # Prove this socket can get a provisional reply for a native single recipient.
            assert exchange(client, api.POST, bodies["native"], "native", prefer=True)[0] == 202
            counters(exchange(client, INJECT, bodies["deferred"], "deferred", prefer=True), 0)
            # No status request, event wait or other flush barrier before the kill.
            m.stop(signal.SIGKILL)
            assert m.process.returncode == -signal.SIGKILL and sock and client.sock is sock
            m.log.close()

    with api.Receiver(0) as sink:
        cfg = Path(m.config)
        old = f"remote_port = {port}\n"
        assert cfg.read_text().count(old) == 1
        cfg.write_text(cfg.read_text().replace(old, f"remote_port = {sink.server_address[1]}\n"))
        # Replay both after crash recovery and after all SMTP results are durable.
        for _ in range(2):
            m.start()
            with closing(http.client.HTTPConnection("127.0.0.1", api.PORT, timeout=10)) as client:
                for key, body in bodies.items():
                    found = receipt(exchange(client, api.POST + "/" + key), body)
                    assert saved.setdefault(key, found) == found
                assert len({i for r in saved.values() for i in r["message_ids"]}) == 4
                sock = client.sock
                counters(exchange(client, INJECT, bodies["normal"], "normal", prefer=True), 2)
                counters(exchange(client, INJECT, bodies["deferred"], "deferred"), 0)
                assert sock and client.sock is sock
                assert exchange(client, INJECT, bodies["normal"], "normal", token=None)[0] == 401
                conflict = (409, {"code": "idempotency_conflict", "field": "idempotency_key", "retryable": False})
                assert exchange(client, INJECT, bodies["normal"] + b" ", "normal") == conflict
                changed = encode(dict(deferred, deferred_generation=False))
                assert exchange(client, INJECT, changed, "deferred") == conflict
                assert exchange(client, api.POST, bodies["native"], "normal") == conflict
                # The key namespace is shared. A native-only body is still
                # outside the Static schema after it has a confirmed receipt.
                assert exchange(client, INJECT, bodies["native"], "native") == (
                    422, {"code": "invalid_schema", "field": "template_dialect", "retryable": False})
                assert exchange(client, api.POST, bodies["normal"], "normal") == (200, saved["normal"])
                assert exchange(client, api.POST + "/native") == (200, saved["native"])
                assert exchange(client, INJECT, bodies["normal"], "overflow") == (
                    503, {"code": "receipt_limit", "field": "idempotency_key", "retryable": False})
                assert exchange(client, api.POST + "/overflow")[0] == 404
                assert api.lookup(client, list(saved)) == list(saved.values())
                sink.wait_for(4)
                deadline = time.monotonic() + 5
                while b"blodmta_queued_messages 0\n" not in exchange(client, "/v1/metrics")[1]:
                    assert time.monotonic() < deadline, "SMTP outcomes did not drain"
                    time.sleep(.02)
            m.stop()
            m.log.close()
        sink.shutdown()
        expected = {row["email"]: job["content"].encode() for job in jobs.values() for row in job["recipients"]}
        assert len(sink.mail) == len(expected)
        for sender, recipients, message in sink.mail:
            recipient, = recipients
            assert sender == JOB["envelope_sender"] and message.endswith(expected.pop(recipient))
            verify(message)
        assert not expected


if __name__ == "__main__":
    try:
        feature_gate()
        admission()
        concurrent_replays()
        durable_delivery()
        print("ok   native Static injection, admission limits, durable replay, SIGKILL and exact signed delivery")
    finally:
        api.cleanup_servers()
        shutil.rmtree(api.WORK)
