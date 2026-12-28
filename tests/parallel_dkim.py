#!/usr/bin/env python3
"""Exercise two-key delivery, fallback and restart. Run tests/parallel_dkim.py PATH_TO_BLOODMTA."""
from concurrent.futures import ThreadPoolExecutor
import email
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
from threading import Barrier

if not __debug__:
    raise RuntimeError("assertions required")
import api
from queue_admin import eventually


SETTINGS = f"""[api]
port = {api.PORT}
username = "demo"
token_sha256 = "{api.DIGEST}"
sender_domains = ["example.org"]
parallel_dkim = true
"""


def check_settings(mta):
    config = Path(mta.config)
    original = config.read_text()
    assert original.count("parallel_dkim = true") == original.count("sign_on_delivery = true") == 1
    for invalid in (original.replace("parallel_dkim = true", 'parallel_dkim = "true"'),
                    original.replace("parallel_dkim = true", "parallel_dkim = 1"),
                    original.replace("sign_on_delivery = true", "sign_on_delivery = false"),
                    original.replace("sign_on_delivery = true", "")):
        config.write_text(invalid)
        check = subprocess.run([api.BIN, "check", config], env=mta.env, capture_output=True, timeout=5)
        assert check.returncode == 1 and b"parallel_dkim" in check.stderr, check.stderr
    config.write_text(original.replace("parallel_dkim = true", "parallel_dkim = false"))
    subprocess.run([api.BIN, "check", config], env=mta.env, capture_output=True, timeout=5, check=True)
    return original


def submission(key):
    to = f"{key}@{key}.test"
    wire = api.message(key, f"body {key}\r\n.\r\n..{key}\r\n")
    body = json.dumps(dict(api.BASE, recipients=[{"email": to}], content=wire)).encode()
    return to, wire.encode(), body


def submit(key, gate=None):
    _, _, body = submission(key)
    if gate:
        gate.wait(timeout=5)
    status, receipt = api.request(api.POST, body, key)
    assert status == 201 and receipt["state"] == "queued", (key, status, receipt)
    assert receipt["request_sha256"] == hashlib.sha256(body).hexdigest()
    ident, = receipt["message_ids"]
    assert ident.isdecimal() and int(ident) > 0
    return receipt


def drain(sink, count):
    sink.wait_for(count)
    eventually(lambda: b"blodmta_queued_messages 0\n" in api.request("/v1/metrics")[1])


def deferred():
    status, state = api.request(api.POST + "/held/queue")
    assert status == 200
    row, = state["messages"]
    return row["state"] == "queued" and row["attempts"] >= 1


def exercise(sink, extra, width):
    mta = api.ApiMta("parallel", sink.server_address[1], relay="[]", extra=extra,
                     env={"BLOOD_THREADS": str(width)})
    receipts = {}
    # Repeated lone sends allow the crew to become idle again after busy periods.
    with ThreadPoolExecutor(max_workers=6) as pool:
        for wave in range(3):
            for i in range(12):
                key = f"lone-{wave}-{i}"
                receipts[key] = submit(key)
                drain(sink, len(receipts))
            gate = Barrier(6)
            keys = [f"burst-{wave}-{i}" for i in range(6)]
            jobs = {key: pool.submit(submit, key, gate) for key in keys}
            receipts.update({key: job.result() for key, job in jobs.items()})
            drain(sink, len(receipts))

    status, metrics = api.request("/v1/metrics")
    assert status == 200
    pairs, = [int(line.split()[1]) for line in metrics.splitlines() if line.startswith(b"blodmta_parallel_dkim_pairs ")]
    backoffs, = [int(line.split()[1]) for line in metrics.splitlines() if line.startswith(b"blodmta_parallel_dkim_backoffs ")]
    assert 0 <= backoffs <= pairs <= len(receipts)
    if width >= 3:
        assert pairs > 0, "no parallel signing observed"
    else:
        assert pairs == 0

    # Hold a real retry across the configuration change. The same receipt,
    # unsigned queue entry and key policy must survive disabling the option.
    to, _, body = submission("held")
    with sink.lock:
        sink.rules[to] = ["451 4.2.0 retry later"] * 100
    receipts["held"] = submit("held")
    eventually(deferred)
    mta.stop()
    mta.log.close()
    assert len(sink.mail) == len(receipts) - 1
    original = check_settings(mta)
    with sink.lock:
        sink.rules.clear()
    mta.start()
    status, metrics = api.request("/v1/metrics")
    assert status == 200 and b"blodmta_parallel_dkim_" not in metrics
    assert api.request(api.POST, body, "held") == (200, receipts["held"])
    drain(sink, len(receipts))
    mta.stop()
    mta.log.close()

    if width >= 3:
        # Keep the option enabled with room for just the loop and one signer.
        Path(mta.config).write_text(original)
        mta.env["BLOOD_THREADS"] = "2"
        mta.start()
        receipts["fallback"] = submit("fallback")
        drain(sink, len(receipts))
        assert b"blodmta_parallel_dkim_pairs 0\n" in api.request("/v1/metrics")[1]
        mta.stop()
        mta.log.close()
    expected = {r["message_ids"][0]: submission(key)[0] for key, r in receipts.items()}
    for kind in ("accepted", "delivered"):
        events = mta.events(kind)
        assert len(events) == len(receipts) and {e["id"]: e["to"] for e in events} == expected, kind
    return receipts


def check_mail(mail, receipts, verify):
    assert len({r["message_ids"][0] for r in receipts.values()}) == len(receipts) == len(mail)
    expected = {to: wire for to, wire, _ in map(submission, receipts)}
    for sender, (to,), raw in mail:
        assert sender == api.BASE["envelope_sender"] and raw.endswith(expected.pop(to)), to
        headers = email.message_from_bytes(raw).get_all("DKIM-Signature", [])
        tags = [dict(t.strip().split("=", 1) for t in h.split(";") if t.strip()) for h in headers]
        assert [(t["d"], t["s"], t["a"]) for t in tags] == [
            ("example.org", "s0", "rsa-sha256"), ("example.org", "s1", "rsa-sha256")]
        verify(raw)
    assert not expected


if __name__ == "__main__":
    try:
        os.umask(0o077)
        available = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count() or 1
        width = max(1, min(available, 3, int(os.environ.get("BLOOD_THREADS", "3"))))
        extra, _, verify = api.delivery_policy(SETTINGS)
        with api.Receiver(0) as sink:
            try:
                receipts = exercise(sink, extra, width)
            finally:
                sink.shutdown()
            check_mail(sink.mail, receipts, verify)
        print(f"ok   parallel_dkim, {width} threads, {len(receipts)} deliveries, two signatures each and queued restart")
    finally:
        api.cleanup_servers()
        shutil.rmtree(api.WORK)
