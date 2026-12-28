#!/usr/bin/env python3
"""Verify process-wide SMTP admission on a failed worker log. Run with the BloodMTA path."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import select
import shutil
import smtplib
import subprocess
import threading
import time

from e2e import BIN, WORK, Receiver, free_port, message


WORKERS = 4
SENDER = "sender@example.test"


class HeldRelay(Receiver):
    """Keep deliveries from racing the deliberate failure of an acceptance record."""

    def __init__(self):
        self.allow_greeting = threading.Event()
        super().__init__(0)

    def process_request_thread(self, request, client_address):
        self.allow_greeting.wait()
        super().process_request_thread(request, client_address)


def wait_for(predicate, process, errors):
    end = time.monotonic() + 10
    while not predicate():
        assert process.poll() is None and time.monotonic() < end, errors.read_text()[-1200:]
        time.sleep(.01)


def verify_workers(pipe, expected):
    pending = b""
    accepted = {}
    while len(accepted) < WORKERS:
        assert select.select([pipe], [], [], 5)[0]
        data = os.read(pipe.fileno(), 65536)
        assert data
        *lines, pending = (pending + data).split(b"\n")
        for line in lines:
            row = json.loads(line)
            assert row["event"] == "accepted" and row["worker"] not in accepted
            accepted[row["worker"]] = row["to"]
    assert set(accepted) == set(range(WORKERS)) and set(accepted.values()) == expected.keys()


def envelope(client, to):
    assert client.mail(SENDER)[0] == 250
    assert client.rcpt(to)[0] == 250


def refused(client, use_chunk):
    raw = message("must not be staged").encode()
    if use_chunk:
        client.send(b"BDAT %d LAST\r\n" % len(raw) + raw)
        reply = client.getreply()
    else:
        reply = client.data(raw)
    assert reply[0] == 451 and reply[1].startswith(b"4.3.0"), reply


def exercise(broken_pipe):
    kind = "broken-pipe" if broken_pipe else "device-full"
    root = Path(WORK, kind)
    root.mkdir()
    errors = root / "stderr"
    with ExitStack() as stack:
        sink = stack.enter_context(HeldRelay())
        stack.callback(sink.shutdown)
        stack.callback(sink.allow_greeting.set)
        port = free_port()
        cfg = root / "config.toml"
        cfg.write_text(f'''hostname = "mx.example.test"
workers = {WORKERS}
listen = ["127.0.0.1:{port}"]
relay_from = ["127.0.0.1"]
spool = "{root}/spool"
smart_host = "127.0.0.1"
remote_port = {sink.server_address[1]}
[limits]
connections = {WORKERS}
''')
        output = subprocess.PIPE if broken_pipe else stack.enter_context(open("/dev/full", "wb"))
        proc = subprocess.Popen([BIN, "serve", cfg], stdout=output, stderr=stack.enter_context(errors.open("wb")),
                                env={**os.environ, "BLOOD_THREADS": "8"})
        stack.callback(proc.wait, 10)
        stack.callback(proc.kill)
        if broken_pipe:
            stack.callback(proc.stdout.close)
        wait_for(lambda: "listening on" in errors.read_text(), proc, errors)
        expected = {}

        def connect():
            client = smtplib.SMTP("127.0.0.1", port, timeout=5)
            stack.callback(client.close)
            assert client.ehlo()[0] == 250
            return client

        clients = [connect() for _ in range(WORKERS)]
        if broken_pipe:
            for i, client in enumerate(clients):
                to = f"confirmed-{i}@receiver.test"
                expected[to] = message(f"before-{i}").encode()
                assert not client.sendmail(SENDER, [to], expected[to])
            verify_workers(proc.stdout, expected)
            proc.stdout.close()

        # All sibling sessions are already between RCPT and DATA when the
        # triggering transaction is synced and stdout reports the first gap.
        for i, client in enumerate(clients[1:]):
            envelope(client, f"open-{i}@receiver.test")
        to = "trigger@receiver.test"
        expected[to] = message("trigger").encode()
        assert not clients[0].sendmail(SENDER, [to], expected[to])
        wait_for(lambda: "event log write failed" in errors.read_text(), proc, errors)
        for i, client in enumerate(clients[1:]):
            refused(client, i % 2 == 0)
        for i in range(WORKERS):
            client = connect()
            envelope(client, f"fresh-{i}@receiver.test")
            refused(client, i % 2 != 0)

        # Close only intake. Already accepted messages must still drain.
        sink.allow_greeting.set()
        sink.wait_for(len(expected))
        wait_for(lambda: sink.open == 0, proc, errors)
        proc.terminate()
        assert proc.wait(12) == 0, errors.read_text()[-1200:]
        assert errors.read_text().count("stopped with 0 messages in the spool") == WORKERS
        count = len(expected)
        for sender, addresses, body in sink.mail:
            assert sender == SENDER and len(addresses) == 1
            assert body.endswith(expected.pop(addresses[0]))
        assert not expected
        print(f"ok   {kind}, {WORKERS} workers, 3 open and 4 fresh SMTP transactions refused, {count} queued delivered")


if __name__ == "__main__":
    try:
        if not __debug__:
            raise RuntimeError("run without -O so SMTP assertions are active")
        exercise(True)
        if Path("/dev/full").exists():
            exercise(False)
    finally:
        shutil.rmtree(WORK)
