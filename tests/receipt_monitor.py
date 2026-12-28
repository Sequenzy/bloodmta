#!/usr/bin/env python3
"""Check the real receipt-capacity CLI against disposable loopback relays."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from api import ApiMta, BASE, BODY, DIGEST, PORT, POST, TOKEN, delivery_policy, request
from e2e import Receiver, WORK, cleanup_servers
from queue_admin import eventually as wait_for
from log_failure import relay

TOOL = Path(__file__).resolve().parents[1] / "tools/receipt_capacity.py"
SECOND = json.dumps(dict(BASE, recipients=[{"email": "three@recipient.test"}],
                         content={"subject": "second", "text": "unique second\n"})).encode()


def monitor(*args, status=0):
    proc = subprocess.run([sys.executable, "-B", TOOL, "--port", str(PORT), *args],
                          env={"BLOODMTA_TOKEN": TOKEN}, capture_output=True, timeout=9)
    assert TOKEN.encode() not in proc.stdout + proc.stderr
    assert not proc.stderr and proc.returncode == status, (proc.returncode, proc.stdout, proc.stderr)
    return json.loads(proc.stdout)


def capacity(used, budget=0, limit=2, *, expirable=False):
    enough = limit - used >= budget + 1
    args = ["--budget", str(budget)] if budget else []
    report = monitor(*args, status=0 if enough else 1)
    oldest = report.pop("oldest_receipt_seconds")
    if expirable and used > 0:
        assert oldest > 0, oldest
    else:
        assert oldest == 0, oldest
    assert report == dict(code="capacity_ok" if enough else "insufficient_capacity",
                          budget=budget, reserve=1, required=budget + 1, limit=limit,
                          used=used, remaining=limit - used, expired=0,
                          retention_seconds=604800 if expirable else 0,
                          rate_per_hour=None,
                          seconds_to_exhaustion=None if limit > used else 0), report


def submit(key, body, count):
    status, receipt = request(POST, body, key)
    assert status == 201 and len(receipt["message_ids"]) == count
    assert receipt["request_sha256"] == hashlib.sha256(body).hexdigest()
    return receipt


def replay(key, body, receipt):
    assert request(POST + "/" + key) == request(POST, body, key) == (200, receipt)
    status, error = request(POST, body + b" ", key)
    assert status == 409 and error["code"] == "idempotency_conflict"


def exercise(name, options="", *, reserved=None):
    config = f'''[api]
port = {PORT}
username = "demo"
token_sha256 = "{DIGEST}"
sender_domains = ["example.org"]
max_receipts = 2
{options}'''
    verify = None
    if reserved is not None:
        config, _, verify = delivery_policy(config, reserved)
    expirable = reserved is not None
    with Receiver(0) as sink:
        mta = ApiMta(name, sink.server_address[1], relay="[]", extra=config)
        capacity(0, budget=1, expirable=expirable)
        first = submit("first", BODY, 2)
        replay("first", BODY, first)
        # Two recipients charge one key. One free slot satisfies the default
        # reserve, but planning another key against that reserve must fail.
        capacity(1, expirable=expirable)
        capacity(1, budget=1, expirable=expirable)
        assert request("/v1/health") == (200, {"live": True, "ready": True})
        second = submit("second", SECOND, 1)
        ids = first["message_ids"] + second["message_ids"]
        assert len(set(ids)) == 3
        sink.wait_for(3)
        wait_for(lambda: b"blodmta_queued_messages 0\n" in request("/v1/metrics")[1])
        for restart in (False, True):
            if restart:
                mta.start()
            capacity(2, expirable=expirable)
            assert request("/v1/health") == (503, {"live": True, "ready": False})
            status, error = request(POST, SECOND, "overflow")
            assert status == 503 and error["code"] == "receipt_limit" and error["retryable"] == expirable
            assert request(POST + "/overflow")[0] == 404
            replay("first", BODY, first)
            replay("second", SECOND, second)
            capacity(2, expirable=expirable)
            mta.stop()
            mta.log.close()
        sink.shutdown()
        expected = {"one@recipient.test": b"a\r\n.\r\n..z\r\n", "two@recipient.test": b"a\r\n.\r\n..z\r\n",
                    "three@recipient.test": b"unique second\r\n"}
        for sender, addresses, raw in sink.mail:
            recipient, = addresses
            assert sender == BASE["envelope_sender"] and raw.endswith(expected.pop(recipient))
            if verify:
                verify(raw)
        assert not expected
        for kind in ("accepted", "delivered"):
            assert sorted(event["id"] for event in mta.events(kind)) == sorted(ids)
    print(f"ok   {name}, two keys, three deliveries, reserve warning, restart full, replay and conflict")


def log_failure():
    root = Path(WORK, "broken-output")
    root.mkdir()
    read, write = os.pipe()
    os.close(read)
    with os.fdopen(write, "wb") as broken, Receiver(0) as sink, relay(root, sink.server_address[1], broken):
        capacity(0, limit=100_000, expirable=True)
        receipt = submit("accepted", SECOND, 1)
        wait_for(lambda: b"event log write failed" in (root / "stderr").read_bytes())
        assert monitor(status=1) == {"code": "event_log_failed"}
        replay("accepted", SECOND, receipt)
        status, error = request(POST, BODY, "fresh")
        assert status == 503 and error["code"] == "event_log_unavailable"
        assert request(POST + "/fresh")[0] == 404
        assert sink.wait_for(1)[0][1] == ["three@recipient.test"]
        wait_for(lambda: b"blodmta_queued_messages 0\n" in request("/v1/metrics")[1])
        sink.shutdown()
        assert len(sink.mail) == 1
    print("ok   default 100000 slots, broken pipe stops monitor and new keys, accepted mail drains")


if __name__ == "__main__":
    try:
        if not __debug__:
            raise RuntimeError("run without -O to enable verification")
        os.umask(0o077)
        exercise("file")
        exercise("group", "group_receipts = true\n")
        exercise("journal", reserved=False)
        exercise("reserved-journal", reserved=True)
        log_failure()
    finally:
        cleanup_servers()
        shutil.rmtree(WORK)
