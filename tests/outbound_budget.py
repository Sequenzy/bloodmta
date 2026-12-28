#!/usr/bin/env python3
"""Exercise aggregate outbound limits on loopback. Usage: tests/outbound_budget.py BINARY"""
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import time

from api import ApiMta, BASE, DIGEST, PORT, POST, delivery_policy, request
from e2e import BIN, FakeDns, Receiver, WORK, cleanup_servers

MAX_MESSAGE = 131_072
SLOT = 2 * (MAX_MESSAGE + 131_072)
OUTBOUND = 'blodmta_smtp_connections{direction="out"}'
RESERVED = "blodmta_outbound_reserved_bytes"
CONFIG = f"""
[api]
port = {PORT}
username = "demo"
token_sha256 = "{DIGEST}"
sender_domains = ["example.org"]
max_receipts = 20
delivery_cpus = []
"""


def read_metrics(limit, budget):
    status, raw = request("/v1/metrics")
    assert status == 200
    fields = {k: int(v) for line in raw.decode().splitlines() if not line.startswith("#")
              for k, v in [line.split()]}
    assert fields["blodmta_outbound_connection_limit"] == limit
    assert fields["blodmta_outbound_buffer_limit_bytes"] == budget
    assert fields["blodmta_receipt_limit"] == 20
    assert 0 <= fields[OUTBOUND] <= limit and 0 <= fields[RESERVED] <= budget, fields
    return fields


def check_held(mta, listener, limit, budget, state):
    # First hold every connection at the greeting, then let each acquire
    # a real signed message and stop before sending an envelope verdict.
    listener.settimeout(8)
    deadline = time.monotonic() + 5
    expected = min(limit, budget // SLOT)
    while True:
        initial = read_metrics(limit, budget)
        if initial[OUTBOUND] == expected:
            break
        assert time.monotonic() < deadline, initial
        time.sleep(.01)
    assert initial[RESERVED] == expected * SLOT
    for _ in range(2):
        peer = state.enter_context(listener.accept()[0])
        peer.settimeout(5)
        stream = state.enter_context(peer.makefile("rb"))
        peer.sendall(b"220 loopback\r\n")
        assert stream.readline().startswith(b"EHLO ")
        peer.sendall(b"250 loopback\r\n")
        assert stream.readline().startswith(b"MAIL FROM:<ann@example.org>")
    # The second flight leaves too little room for a third reservation,
    # even with the connection limit raised. No DATA has been accepted.
    for _ in range(10):
        fields = read_metrics(limit, budget)
        assert fields[OUTBOUND] == 2 and 160_000 < fields[RESERVED] < 180_000, fields
        assert fields["blodmta_receipts"] == fields["blodmta_queued_messages"] == 8
        time.sleep(.01)
    # Full budgets leave ready sites queued. They must not cause a
    # zero-timeout poll loop while the two peers withhold their replies.
    before = mta.cpu() if Path("/proc/self/stat").is_file() else None
    listener.settimeout(.5)
    try:
        extra, _ = listener.accept()
    except TimeoutError:
        if before is not None:
            elapsed = mta.cpu() - before
            assert elapsed < .1, f"outbound loop busy for {elapsed:.2f}s of 0.5s"
        return
    extra.close()
    raise AssertionError("excess outbound connection")


def exercise(limit, budget, dns=None):
    extra, _, verify = delivery_policy(CONFIG)
    top = f"max_message = {MAX_MESSAGE}\nmax_outbound = {limit}\nmax_outbound_bytes = {budget}\n"
    receipts, expected = {}, {}
    with socket.create_server(("127.0.0.1", 0)) as blocked, ExitStack() as state:
        port = blocked.getsockname()[1]
        m = ApiMta(f"budget-{limit}", port, relay="[]", extra=extra, top=top, dns=dns, env={"BLOOD_THREADS": "3"})
        for i in range(8):
            key = f"held-{i}"
            to = f"{key}@domain-{i}.test"
            # Physical packed bytes fit in the reduced max_stored on the
            # first restart. The restored message would exceed that limit.
            wire = (f"From: ann@example.org\r\nSubject: {key}\r\nContent-Transfer-Encoding: base64\r\n\r\n"
                    + (("QUJD"*18 + f"QUJ{i}") + "\r\n") * 1030)
            payload = json.dumps(dict(BASE, recipients=[{"email": to}], content=wire)).encode()
            status, receipt = request(POST, payload, key)
            assert status == 201 and receipt["request_sha256"] == sha256(payload).hexdigest()
            assert receipt["state"] == "queued" and len(receipt["message_ids"]) == 1
            receipts[key] = (payload, receipt)
            expected[to] = wire.encode()
        check_held(m, blocked, limit, budget, state)
        m.stop(signal.SIGKILL)
        assert m.process.returncode == -signal.SIGKILL
        m.log.close()
    cfg = Path(m.config)
    original = cfg.read_text()
    cfg.write_text(original.replace(f"max_message = {MAX_MESSAGE}", "max_message = 1024"))
    failed = subprocess.run([BIN, "serve", cfg], capture_output=True, timeout=5)
    assert failed.returncode == 1 and b"BadOption" in failed.stderr, failed
    with Receiver(0) as sink:
        cfg.write_text(original.replace(f"remote_port = {port}\n", f"remote_port = {sink.server_address[1]}\n"))
        m.start()
        for key, (payload, receipt) in receipts.items():
            assert request(POST, payload, key) == (200, receipt)
        sink.wait_for(8)
        deadline = time.monotonic() + 5
        while True:
            fields = read_metrics(limit, budget)
            # A direct MX session can close before the delivery records
            # reach the end of their journal group commit window.
            if fields[OUTBOUND] == fields["blodmta_queued_messages"] == 0:
                break
            assert time.monotonic() < deadline, fields
            time.sleep(.01)
        assert fields[RESERVED] == 0, fields
        assert fields["blodmta_receipts"] == 8
        m.stop()
        m.log.close()
        sink.shutdown()
        assert sink.peak <= limit and len(sink.mail) == 8
        for sender, addresses, raw in sink.mail:
            to, = addresses
            assert sender == BASE["envelope_sender"] and raw.endswith(expected.pop(to))
            verify(raw)
        assert not expected
        ids = {receipt["message_ids"][0]: key + "@domain-" + key.split("-")[1] + ".test"
               for key, (_, receipt) in receipts.items()}
        events = m.events("delivered")
        assert len(ids) == len(events) == 8 and {r["id"]: r["to"] for r in events} == ids
        if dns is not None:
            assert len({r["site"] for r in events}) == 8


if __name__ == "__main__":
    try:
        if not __debug__:
            raise RuntimeError("run without -O to enable verification")
        os.umask(0o077)
        # All eight independent MX sites resolve to our one local sink.
        zones = {}
        for i in range(8):
            zones[f"domain-{i}.test", "MX"] = [(10, f"mx-{i}.test")]
            zones[f"mx-{i}.test", "A"] = ["127.0.0.1"]
        exercise(2, 8 * SLOT, FakeDns(zones).port)
        exercise(6, SLOT + 100_000)
        print("ok   outbound connection and flight limits, two restarts, 16 receipt replays and double-signed deliveries")
    finally:
        cleanup_servers()
        shutil.rmtree(WORK)
