#!/usr/bin/env python3
"""Crash four local queues with a shared receiver offline. Run tests/group_crash.py BINARY on Python 3.11+."""
import base64
import json
import os
from pathlib import Path
import random
import shutil
import signal
import socket
import subprocess
import sys
import tomllib

from bulk import content, envelope
from e2e import BIN, WORK, Mta, Receiver, cleanup_servers, free_port
from live_crash import SENDER, check_mail


TOOL = Path(__file__).resolve().parents[1] / "tools" / "local_group.py"
LOOPBACK = "127.0.0.1"


class RecoveryReceiver(Receiver):
    # Four queues can reconnect at the same retry deadline. The default
    # socketserver backlog of five can drop handshakes for most of the
    # 48 copies, leaving TCP retransmissions outside our 15-second check.
    request_queue_size = 64


class Queue(Mta):
    """Use the generated spool and limits with ephemeral ports and an observable EHLO name."""

    def __init__(self, instance, sink_port):
        self.config = Path(instance["argv"][2])
        self.dir = self.config.with_suffix(".logs")
        self.dir.mkdir()
        self.env = os.environ.copy()
        self.env.pop("BLOODMTA_TOKEN", None)
        self.env.pop("BLODMTA_TOKEN", None)
        self.owner = self.config.stem + ".test"
        self.port = free_port()
        self.expected = {}
        text = self.config.read_text(encoding="utf-8")
        text = text.replace('hostname = "local.test"', f'hostname = "{self.owner}"', 1)
        text = text.replace(f'listen = ["{instance["endpoint"]}"]', f'listen = ["{LOOPBACK}:{self.port}"]', 1)
        text = text.replace("remote_port = 2626", f"remote_port = {sink_port}", 1)
        text += "\nbackoff_seconds = 1\n[retry]\nfirst_seconds = 1\nlongest_seconds = 2\n"
        settings = tomllib.loads(text)
        assert settings["listen"] == [f"{LOOPBACK}:{self.port}"] and settings["hostname"] == self.owner
        assert settings["smart_host"] == LOOPBACK and settings["remote_port"] == sink_port
        assert settings["spool"] == instance["spool"] and settings["relay_from"] == [LOOPBACK]
        self.config.write_text(text, encoding="utf-8")
        self.start()

    def stop(self, sig=signal.SIGTERM):
        try:
            super().stop(sig)
        finally:
            self.log.close()


def preload(queues):
    # Two equal attachments in each queue, a near match, then independent bytes.
    # Each transaction has three copies with a sender-supplied Message-ID.
    for n in range(4):
        for i, queue in enumerate(queues):
            if n == 3:
                attachment = base64.encodebytes(random.Random(800 + i).randbytes(37500)).replace(b"\n", b"\r\n")
            else:
                attachment = content(i if n < 2 else 49999 - i)
            recipients, _, raw = envelope(f"q{i}-{n}", attachment)
            # smtplib returns after the final 250. Record the originals independently of the spool.
            refused = queue.send(SENDER, recipients, raw)
            assert not refused, refused
            for to in recipients:
                assert to not in queue.expected
                queue.expected[to] = raw


def drain(queues, sink):
    total = sum(len(queue.expected) for queue in queues)
    for first in (True, False):
        offsets = {q: len(q.text()) for q in queues}
        # Reopen in reverse order. SMTP EHLO identifies the process owning each delivery.
        for queue in reversed(queues):
            queue.start()
        if first:
            sink.wait_for(total)
        for queue in queues:
            queue.stop()
            log = queue.text()[offsets[queue]:]
            recovered = len(queue.expected) if first else 0
            assert f", {recovered} messages in the spool" in log, log[-1000:]
            assert "stopped, 0 messages stay in the spool" in log, log[-1000:]
    assert len(sink.mail) == len(sink.clients) == total, (len(sink.mail), total)
    for queue in queues:
        own = [mail for mail, client in zip(sink.mail, sink.clients) if client == (LOOPBACK, queue.owner)]
        check_mail(own, queue.expected, queue.expected.keys())
    return total


def test_group_crash():
    run = subprocess.run([sys.executable, TOOL, "create", Path(WORK) / "queues", "--binary", BIN, "--instances", "4"],
                         check=True, capture_output=True, timeout=60)
    instances = json.loads(run.stdout)["instances"]
    assert len(instances) == len({row["spool"] for row in instances}) == 4
    # A bound socket without listen() reserves the shared port and refuses all delivery.
    with socket.socket() as offline:
        offline.bind((LOOPBACK, 0))
        port = offline.getsockname()[1]
        queues = [Queue(row, port) for row in instances]
        assert len({q.port for q in queues}) == 4
        preload(queues)
        for queue in queues:
            queue.stop(signal.SIGKILL)
            assert queue.process.returncode == -signal.SIGKILL, queue.text()[-500:]
    with RecoveryReceiver(port) as sink:
        try:
            total = drain(queues, sink)
        finally:
            sink.shutdown()
    print(f"ok   four queues survived SIGKILL ({total} exact copies, each from its own queue)")


if __name__ == "__main__":
    try:
        if not __debug__:
            raise RuntimeError("run without -O so SMTP assertions are active")
        test_group_crash()
    finally:
        cleanup_servers()
        shutil.rmtree(WORK)
