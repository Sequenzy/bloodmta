#!/usr/bin/env python3
"""Crash a real server holding similar 50 KB messages, then verify each copy. Usage: tests/bulk.py BINARY"""
import base64
from contextlib import ExitStack
import random
import shutil
import signal
import socket

from e2e import Mta, Receiver, WORK, cleanup_servers
from live_crash import SENDER, check_mail


ATTACHMENT = base64.b64encode(random.Random(7349).randbytes(37500))
# Exercise both sides of line wrapping and block boundaries as well as both ends.
CHANGES = (None, None, 0, 75, 76, 4095, 4096, 16384, 32767, 49999, None, None)
CLIENTS = 20


def content(change):
    data = bytearray(ATTACHMENT)
    if change is not None:
        data[change] = ord("A") if data[change] != ord("A") else ord("B")
    return b"\r\n".join(data[i:i + 76] for i in range(0, len(data), 76)) + b"\r\n"


def envelope(number, attachment):
    recipients = [f"u{number}-{i}@d{i % 2}.test" for i in range(3)]
    mail = f"MAIL FROM:<{SENDER}>\r\n" + "".join(f"RCPT TO:<{to}>\r\n" for to in recipients)
    headers = (f"From: {SENDER}\r\nTo: {', '.join(recipients)}\r\nSubject: bulk {number}\r\n"
               f"Message-ID: <bulk-{number}@example.org>\r\nMIME-Version: 1.0\r\n"
               "Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n"
               "Content-Disposition: attachment; filename=sample.bin\r\n\r\n")
    return recipients, mail.encode(), headers.encode() + attachment


def expect(stream, code):
    line = stream.readline()
    assert line.startswith(code + b" ") and line.endswith(b"\r\n"), line


def preload(m):
    """Submit on all sockets together, alternating DATA and BDAT."""
    accepted, deferred = {}, set()
    original = content(None)
    with ExitStack() as stack:
        clients = []
        for _ in range(CLIENTS):
            sock, stream = m.talk()
            clients.append((stack.enter_context(sock), stack.enter_context(stream)))
        for n, change in enumerate(CHANGES):
            variant = content(change)
            batch = []
            for i, (sock, stream) in enumerate(clients):
                recipients, mail, raw = envelope(n * CLIENTS + i, original if i % 2 else variant)
                # Repeated bodies with different headers and almost-identical
                # bodies enter the same burst, through both framing paths.
                data = (n + i // 2) % 2 == 0
                framing = b"DATA\r\n" if data else b"BDAT %d LAST\r\n" % len(raw)
                sock.sendall(mail + framing)
                batch.append((sock, stream, recipients, raw, data))
                if i == 0:
                    deferred.add(recipients[-1])
            for sock, stream, recipients, raw, data in batch:
                for _ in range(1 + len(recipients)):
                    expect(stream, b"250")
                if data:
                    expect(stream, b"354")
                # No base64 line starts with a dot.
                sock.sendall(raw + b".\r\n" if data else raw)
            for _, stream, recipients, raw, _ in batch:
                expect(stream, b"250")
                for to in recipients:
                    assert to not in accepted
                    accepted[to] = raw

        # A partial final chunk must never turn into another copy of a known
        # body. Every connection has an open transaction when the process dies.
        for i, (sock, stream) in enumerate(clients):
            recipients, mail, raw = envelope(len(CHANGES) * CLIENTS + i, original)
            sock.sendall(mail + b"BDAT %d LAST\r\n" % len(raw) + raw[:-1])
            for _ in range(1 + len(recipients)):
                expect(stream, b"250")
        m.stop(signal.SIGKILL)
        assert m.process.returncode == -signal.SIGKILL
        m.log.close()
    return accepted, deferred


def test_bulk():
    with socket.socket() as offline:
        offline.bind(("127.0.0.1", 0))
        port = offline.getsockname()[1]
        m = Mta("bulk", port, limits="connections = 12\n")
        accepted, deferred = preload(m)
    with Receiver(port) as sink:
        try:
            # Release the other copies first. The remaining recipient of each
            # selected transaction must retain the exact content across restart.
            sink.rules = {to: ["451 4.2.0 retry later"] * 100 for to in deferred}
            first = {to: body for to, body in accepted.items() if to not in deferred}
            m.start()
            sink.wait_for(len(first))
            m.stop()
            m.log.close()
            check_mail(sink.mail, first, first.keys())
            with sink.lock:
                sink.rules.clear()
            m.start()
            sink.wait_for(len(accepted))
            m.stop()
            m.log.close()
            offset = len(m.text())
            m.start()
            m.stop()
            m.log.close()
            assert ", 0 messages in the spool" in m.text()[offset:]
        finally:
            sink.shutdown()
    check_mail(sink.mail, accepted, accepted.keys())
    print(f"ok   50 KB bulk crash ({CLIENTS} clients, {len(accepted)} exact copies, {len(deferred)} held for restart)")


if __name__ == "__main__":
    try:
        if not __debug__:
            raise RuntimeError("run without -O so SMTP assertions are active")
        test_bulk()
    finally:
        cleanup_servers()
        shutil.rmtree(WORK)
