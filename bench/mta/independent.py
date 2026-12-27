#!/usr/bin/env python3
"""Run the diagnose.py phases with independently paced SMTP connections.

Use the same flags as diagnose.py. Each connection waits for its own final 250
before sending the next envelope. Message indices, recipients and bodies stay
assigned to the same connections as in load.py. These are diagnostic results.
"""
import contextlib
from pathlib import Path
import select
import socket
import sys
import time

import compare
import diagnose
import load


ENVELOPES = tuple(b"MAIL FROM:<a@example.org>\r\nRCPT TO:<u@d%d.test>\r\nDATA\r\n" % domain
                  for domain in range(load.DOMAINS))
CODES = (b"250", b"250", b"354", b"250")


class Client:
    __slots__ = ("sock", "index", "pending", "partial", "stage")

    def __init__(self, sock, index):
        self.sock, self.index = sock, index
        self.pending = None
        self.partial = b""
        self.stage = 0

    def send(self, poll, data):
        try:
            n = self.sock.send(data)
            if n == 0:
                raise RuntimeError("SMTP socket closed during write")
        except BlockingIOError:
            n = 0
        if n < len(data):
            if self.pending is None:
                poll.modify(self.sock, select.POLLIN | select.POLLOUT)
            self.pending = memoryview(data)[n:]
        elif self.pending is not None:
            poll.modify(self.sock, select.POLLIN)
            self.pending = None

    def replies(self, chunk):
        """Match load.expect, retaining only an unfinished line between reads."""
        if not chunk:
            raise RuntimeError(f"SMTP socket closed waiting for {CODES[self.stage]!r}")
        data = self.partial + chunk
        start = 0
        while True:
            end = data.find(b"\n", start)
            if end < 0:
                self.partial = data[start:]
                if len(self.partial) >= 4096:
                    raise RuntimeError("SMTP reply exceeds 4096 bytes")
                return False
            line = data[start:end + 1]
            code = CODES[self.stage]
            if (len(line) > 4096 or line[:3] != code or not line.endswith(b"\r\n")
                    or (len(line) > 5 and line[3:4] not in (b" ", b"-"))):
                raise RuntimeError(f"expected SMTP {code!r}, received {line[:200]!r}")
            start = end + 1
            if line[3:4] == b"-":
                continue
            self.stage += 1
            if self.stage >= 3:  # 354 permits the body, final 250 permits the next envelope.
                if start != len(data) or self.pending is not None:
                    raise RuntimeError("premature SMTP reply")
                self.partial = b""
                return True


def independent_load(args, bodies=None):
    port, count, connections, size, seed = args
    body = load.message(size, seed) if bodies is None else None
    with contextlib.ExitStack() as stack:
        poll = select.poll()
        active = {}
        # Keep load.py's serial greetings and the initial start barrier.
        for i in range(connections):
            sock = stack.enter_context(socket.create_connection(("127.0.0.1", port)))
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with sock.makefile("rb") as reader:
                load.expect(reader, b"220")
                sock.sendall(b"EHLO load\r\n")
                load.expect(reader, b"250")
                sock.setblocking(False)
                if reader.peek(1):
                    raise RuntimeError("premature SMTP reply after EHLO")
            if i < count:
                poll.register(sock, select.POLLIN)
                active[sock.fileno()] = Client(sock, i)
        for client in active.values():
            client.send(poll, ENVELOPES[client.index % load.DOMAINS])
        while active:
            for fd, events in poll.poll():
                client = active[fd]
                if events & ~select.POLLOUT:  # Drain data on an EOF or error event too.
                    try:
                        chunk = client.sock.recv(4096)
                    except BlockingIOError:
                        if events & (select.POLLERR | select.POLLHUP | select.POLLNVAL):
                            raise
                        continue
                    if not client.replies(chunk):
                        continue
                    if client.stage == 3:
                        client.send(poll, body if bodies is None else bodies[client.index])
                    else:
                        client.index += connections
                        if client.index < count:
                            client.stage = 0
                            client.send(poll, ENVELOPES[client.index % load.DOMAINS])
                        else:
                            poll.unregister(fd)
                            del active[fd]
                else:
                    client.send(poll, client.pending)
        return time.monotonic()


def main():
    # Both load.workers paths resolve load.load in the forked pool. Install the
    # alternate driver only for this invocation, including the direct sink trial.
    original, snapshot, description = load.load, diagnose.snapshot, diagnose.__doc__

    def annotated(o):
        meta = snapshot(o)
        meta["pacing"] = "independent"
        meta["files"]["independent.py"] = compare.fingerprint(Path(__file__))
        return meta

    try:
        load.load = independent_load
        diagnose.snapshot = annotated
        diagnose.__doc__ = __doc__
        return diagnose.main()
    finally:
        load.load, diagnose.snapshot, diagnose.__doc__ = original, snapshot, description


if __name__ == "__main__":
    sys.exit(main())
