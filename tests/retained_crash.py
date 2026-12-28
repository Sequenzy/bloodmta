#!/usr/bin/env python3
"""Crash a retained-event relay, replay durable HTTP receipts and audit SMTP outcomes on loopback."""
from collections import Counter
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import threading
import time

from api import BASE, DIGEST, PORT, POST, delivery_policy, request
from e2e import BIN, WORK, Handler, Receiver, free_port
from event_export import export
from queue_admin import eventually

HOST = "127.0.0.1"
CASES = ("direct", "later", "gone")
TEMPORARY = "451 4.2.0 retry later"
PERMANENT = "550 5.1.1 no such user"


def address(key):
    return key + "@recipient.test"


class LoseReply(Handler):
    def say(self, line):
        # Handler records DATA in mail before saying 250. Only arm this
        # after all the normal transactions have durably left the queue.
        if line == "250 2.0.0 kept" and self.server.lose.is_set():
            self.server.lose.clear()
            self.connection.shutdown(socket.SHUT_RDWR)
            return
        super().say(line)


class Peer(Receiver):
    def __init__(self, port):
        self.release = threading.Event()
        self.lose = threading.Event()
        super().__init__(port)

    def finish_request(self, connection, client):
        if self.release.wait(15):
            LoseReply(connection, client, self)


def configure(root, port, reserved):
    extra, _, verify = delivery_policy(f'''[api]
port = {PORT}
username = "demo"
token_sha256 = "{DIGEST}"
sender_domains = ["example.org"]
event_journal_bytes = 33554432
''', reserved)
    config = root / "relay.toml"
    config.write_text(f'''hostname = "mx.relay.test"
listen = ["127.0.0.1:{free_port()}"]
relay_from = []
spool = "{root}/spool"
smart_host = "127.0.0.1"
remote_port = {port}
max_outbound = 1
[limits]
backoff_seconds = 1
[retry]
first_seconds = 1
longest_seconds = 2
{extra}''')
    return config, verify


@contextmanager
def serve(config):
    errors = config.with_suffix(".stderr")
    with errors.open("ab") as log:
        proc = subprocess.Popen([BIN, "serve", config], stdout=subprocess.DEVNULL, stderr=log)
        try:
            deadline = time.monotonic() + 10
            while True:
                assert proc.poll() is None and time.monotonic() < deadline, errors.read_text()[-500:]
                try:
                    assert request("/v1/health") == (200, {"live": True, "ready": True})
                    break
                except ConnectionRefusedError:
                    time.sleep(.01)
            yield proc
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(5)


def submit(key):
    text = (f"From: Ann <ann@example.org>\r\nTo: {address(key)}\r\nSubject: {key}\r\n"
            f"Message-ID: <{key}@example.org>\r\n\r\n.\r\n..{key}\r\n")
    body = json.dumps(dict(BASE, recipients=[{"email": address(key)}], content=text)).encode()
    status, receipt = request(POST, body, key, prefer="respond-async")
    assert status == 201 and receipt["state"] == "queued" and len(receipt["message_ids"]) == 1
    assert receipt["request_sha256"] == hashlib.sha256(body).hexdigest()
    return body, receipt


def replay(receipts, queued):
    for key, (body, receipt) in receipts.items():
        path = POST + "/" + key
        assert request(path) == request(POST, body, key) == (200, receipt)
        assert request(POST, body + b" ", key)[0] == 409
        code, result = request(path + "/queue")
        assert code == 200 and result["request_sha256"] == receipt["request_sha256"]
        row, = result["messages"]
        assert row["message_id"] == receipt["message_ids"][0]
        assert row["state"] == ("queued" if queued else "no_longer_queued_or_unknown")
        if queued:
            assert row["attempts"] == 0


def drained():
    status, metrics = request("/v1/metrics")
    return status == 200 and b"blodmta_queued_messages 0" in metrics.splitlines()


def history(config, receipts, final=False):
    data = export(config)
    assert data.endswith(b"\n") and export(config) == data
    rows = [json.loads(line) for line in data.splitlines()]
    owners = {receipt["message_ids"][0]: key for key, (_, receipt) in receipts.items()}
    assert len(owners) == len(receipts) and set(owners) == {row["id"] for row in rows}
    for ident, key in owners.items():
        records = [row for row in rows if row["id"] == ident]
        expected = ["accepted"]
        if final:
            if key in ("later", "uncertain"):
                expected.append("deferred")
            expected.append("bounced" if key == "gone" else "delivered")
        assert [row["event"] for row in records] == expected, records
        assert all(row["to"] == address(key) and row["ms"] > 0 for row in records)
        assert records[0]["from"] == BASE["envelope_sender"]
        if not final:
            continue
        if key == "gone":
            assert PERMANENT in records[-1]["why"], records
        else:
            assert records[-1]["reply"] == "250 2.0.0 kept", records
        if len(records) == 3:
            retry = records[1]
            assert retry["attempts"] == 1 and retry["until"] > retry["ms"] // 1000
            assert retry["why"] and (key != "later" or TEMPORARY in retry["why"]), retry
    return data


def exercise(reserved):
    layout = "v9" if reserved else "v8"
    root = Path(WORK, layout)
    root.mkdir()
    with socket.create_server((HOST, 0)) as blocked:
        port = blocked.getsockname()[1]
        config, verify = configure(root, port, reserved)
        with serve(config) as proc:
            assert (root / "spool" / "LOCK" / layout).is_file()
            # Prove a connection is blocked without greeting the relay.
            receipts = {"direct": submit("direct")}
            blocked.settimeout(8)
            peer, _ = blocked.accept()
            with peer:
                for key in CASES[1:]:
                    receipts[key] = submit(key)
                proc.kill()
                assert proc.wait(5) == -signal.SIGKILL
    prefix = history(config, receipts)
    with Peer(port) as sink:
        try:
            sink.rules = {address("later"): [TEMPORARY], address("gone"): [PERMANENT]}
            with serve(config) as proc:
                replay(receipts, queued=True)
                assert not sink.mail
                sink.release.set()
                sink.wait_for(2)
                eventually(drained)
                assert len(sink.mail) == 2 and not any(sink.rules.values())
                sink.lose.set()
                receipts["uncertain"] = submit("uncertain")
                sink.wait_for(4)
                eventually(drained)
                assert not sink.lose.is_set()
                proc.kill()
                assert proc.wait(5) == -signal.SIGKILL
            final = history(config, receipts, final=True)
            assert final.startswith(prefix)
            with serve(config) as proc:
                assert drained()
                replay(receipts, queued=False)
                assert drained()
                proc.terminate()
                assert proc.wait(15) == 0
            assert export(config) == final
        finally:
            sink.release.set()
            sink.shutdown()
        seen = Counter()
        for sender, recipients, raw in sink.mail:
            recipient, = recipients
            key = recipient.split("@")[0]
            assert sender == BASE["envelope_sender"] and recipient == address(key)
            assert raw.endswith(json.loads(receipts[key][0])["content"].encode())
            verify(raw)
            seen[key] += 1
        assert seen == {"direct": 1, "later": 1, "uncertain": 2}, seen
    print(f"ok   {layout} two SIGKILLs, 4 durable receipts, 10 retained events, 451 retry, 550 without DSN, "
          "lost SMTP reply caused two copies, all 8 DKIM signatures verified")


if __name__ == "__main__":
    try:
        if not __debug__:
            raise RuntimeError("Run without -O to enable verification")
        os.umask(0o077)
        exercise(False)
        exercise(True)
    finally:
        shutil.rmtree(WORK)
