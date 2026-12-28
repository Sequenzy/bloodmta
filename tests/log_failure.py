#!/usr/bin/env python3
"""Exercise a failed stdout write and durable replay on loopback."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import smtplib
import socket
import subprocess
import time

from api import BASE, DIGEST, PORT, POST, request
from e2e import BIN, WORK, Receiver, free_port
from queue_admin import eventually as wait_for

MIME = "From: Sender <sender@example.org>\r\nTo: x@recipient.test\r\nSubject: Hello\r\n\r\nBody\r\n"
CONFIG = f"""
[api]
port = {PORT}
username = "demo"
token_sha256 = "{DIGEST}"
sender_domains = ["example.org"]
journal_receipts = true
"""


@contextmanager
def relay(root, smtp, output, *, ingress=None):
    config = root / "relay.toml"
    config.write_text(f'''hostname = "mx.relay.test"
listen = ["127.0.0.1:{ingress or free_port()}"]
relay_from = { '["127.0.0.1"]' if ingress else '[]' }
spool = "{root}/spool"
smart_host = "127.0.0.1"
remote_port = {smtp}
{CONFIG}''')
    with (root / "stderr").open("ab") as errors:
        proc = subprocess.Popen([BIN, "serve", config], stdout=output, stderr=errors)
        try:
            deadline = time.monotonic() + 8
            while True:
                assert proc.poll() is None and time.monotonic() < deadline, "relay failed to start"
                try:
                    health(False)
                    break
                except ConnectionRefusedError:
                    time.sleep(.01)
            yield proc
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(5)


def health(failed):
    assert request("/v1/health") == (503 if failed else 200, {"live": True, "ready": not failed})
    status, metrics = request("/v1/metrics")
    matches = [line for line in metrics.splitlines() if line.startswith(b"blodmta_event_log_failed ")]
    assert status == 200 and matches == [f"blodmta_event_log_failed {int(failed)}".encode()]


def smtp_failure():
    root = Path(WORK, "smtp")
    root.mkdir()
    ingress = free_port()
    with socket.create_server(("127.0.0.1", 0)) as blocked, open("/dev/full", "wb") as log, \
            relay(root, blocked.getsockname()[1], log, ingress=ingress), \
            smtplib.SMTP("127.0.0.1", ingress, timeout=5) as first, \
            smtplib.SMTP("127.0.0.1", ingress, timeout=5) as pending:
        # A session already inside its transaction must also be refused.
        pending.ehlo()
        assert pending.mail("second@example.org")[0] == 250
        assert pending.rcpt("other@recipient.test")[0] == 250
        assert not first.sendmail("sender@example.org", ["x@recipient.test"], MIME)
        wait_for(lambda: b"event log write failed" in (root / "stderr").read_bytes())
        health(True)
        assert pending.data(MIME)[0] == 451
        assert first.mail("new@example.org")[0] == 250
        assert first.rcpt("new@recipient.test")[0] == 250
        assert first.data(MIME)[0] == 451
        health(True)
    print("ok   SMTP 451 on existing and new transactions after log failure")


def exercise(name, failed_log):
    root = Path(WORK, name)
    root.mkdir()
    first = dict(BASE, recipients=[{"email": "x@recipient.test"}], content=MIME)
    fresh = dict(first, content=MIME.replace("Hello", "Second"))
    native = json.dumps(first).encode()
    # Withhold the SMTP greeting until after the first process has died.
    with socket.create_server(("127.0.0.1", 0)) as blocked, relay(root, blocked.getsockname()[1], failed_log) as proc:
        status, receipt = request(POST, native, "first")
        assert status == 201 and len(receipt["message_ids"]) == 1
        assert receipt["request_sha256"] == hashlib.sha256(native).hexdigest()
        wait_for(lambda: b"event log write failed" in (root / "stderr").read_bytes())
        health(True)
        for prefer in (None, "respond-async"):
            code, problem = request(POST, json.dumps(fresh), "second", prefer=prefer)
            assert code == 503 and problem["code"] == "event_log_unavailable" and problem["retryable"] is True
        assert request(POST, native + b" ", "first")[0] == 409
        assert request(POST + "/second")[0] == 404
        assert request(POST, native, "first") == (200, receipt)
        health(True)
        proc.kill()
        assert proc.wait(5) == -signal.SIGKILL

    # Restart must not invent a missing stdout event from a saved receipt.
    events = root / "events.jsonl"
    with Receiver(0) as sink, events.open("ab") as log, relay(root, sink.server_address[1], log) as proc:
        assert request(POST + "/first") == request(POST, native, "first") == (200, receipt)
        status, other = request(POST, json.dumps(fresh), "second")
        assert status == 201 and other["message_ids"] != receipt["message_ids"]
        sink.wait_for(2)
        wait_for(lambda: events.read_bytes().count(b'"event":"delivered"') == 2)
        health(False)
        proc.terminate()
        assert proc.wait(12) == 0
        sink.shutdown()
        assert len(sink.mail) == 2
        for item in (first, fresh):
            assert sum(sender == item["envelope_sender"] and recipients == ["x@recipient.test"]
                       and raw.endswith(item["content"].encode()) for sender, recipients, raw in sink.mail) == 1
    rows = [json.loads(line) for line in events.read_bytes().splitlines()]
    assert [row["id"] for row in rows if row["event"] == "accepted"] == other["message_ids"]
    assert {row["id"] for row in rows if row["event"] == "delivered"} == set(other["message_ids"] + receipt["message_ids"])
    print(f"ok   {name}, health 503, fresh keys refused, stable 201, SIGKILL replay and exact delivery")


if __name__ == "__main__":
    try:
        if not __debug__:
            raise RuntimeError("run without -O to enable verification")
        os.umask(0o077)
        read, write = os.pipe()
        os.close(read)
        with os.fdopen(write, "wb") as pipe:
            exercise("broken-pipe", pipe)
        if Path("/dev/full").is_char_device():
            with open("/dev/full", "wb") as full:
                exercise("device-full", full)
            smtp_failure()
    finally:
        shutil.rmtree(WORK)
