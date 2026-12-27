#!/usr/bin/env python3
"""Kill a busy server before its next hop is up. Run tests/live_crash.py BINARY."""
from contextlib import ExitStack
import re
import shutil
import signal
import socket

from e2e import Mta, Receiver, WORK, cleanup_servers, message, without_trace


SENDER = "ann@example.org"


def submit_and_kill(m):
    """Use the clients' final replies as the record of acceptance, independent of server logs."""
    attempted, acknowledged = {}, set()

    def replies(stream, recipients, killed=False):
        for to in recipients:
            for command in ("MAIL", "RCPT", "BDAT LAST"):
                try:
                    line = stream.readline()
                except ConnectionResetError:
                    if killed:
                        return
                    raise
                if killed and not line.endswith(b"\r\n"):
                    return  # the kill cut off this transaction
                assert line.startswith(b"250 ") and line.endswith(b"\r\n"), (to, command, line)
            acknowledged.add(to)

    with ExitStack() as stack:
        clients = []
        for i in range(8):
            sock, stream = m.talk()
            stack.enter_context(sock)
            stack.enter_context(stream)
            batch, recipients = bytearray(), []
            for n in range(32):
                to = f"u{i}-{n}@one.test"
                text = message(to, f".\r\n..{to}\r\n" + ("x" * 900 + "\r\n") * (1 + n % 8)).encode()
                attempted[to] = text
                recipients.append(to)
                batch.extend(f"MAIL FROM:<{SENDER}>\r\nRCPT TO:<{to}>\r\nBDAT {len(text)} LAST\r\n".encode())
                batch.extend(text)
            clients.append((sock, stream, batch, recipients))

        # Pipeline on all sockets before reading any. Kill on progress, not a timer.
        for sock, _, batch, _ in clients:
            sock.sendall(batch)
        for _, stream, _, recipients in clients:
            replies(stream, recipients[:5])
        m.stop(signal.SIGKILL)
        assert m.process.returncode == -signal.SIGKILL, m.text()[-500:]
        # A final 250 may already be buffered even though the server is gone.
        for _, stream, _, recipients in clients:
            replies(stream, recipients[5:], killed=True)

    return attempted, acknowledged


def check_mail(mail, attempted, acknowledged):
    delivered = set()
    for sender, recipients, body in mail:
        assert sender == SENDER and len(recipients) == 1, (sender, recipients)
        to = recipients[0]
        assert to in attempted, f"unattempted recipient {to}"
        assert to not in delivered, f"duplicate delivery to {to}"
        assert without_trace(body) == attempted[to], f"wrong content for {to}"
        delivered.add(to)
    assert acknowledged <= delivered, f"missing acknowledged mail for {sorted(acknowledged - delivered)}"


def test_live_crash():
    # Keep the port reserved but refuse every delivery until the server has died.
    with socket.socket() as offline:
        offline.bind(("127.0.0.1", 0))
        port = offline.getsockname()[1]
        m = Mta("live-crash", port, limits="connections = 2\n")
        attempted, acknowledged = submit_and_kill(m)
        m.log.close()

    with Receiver(port) as receiver:
        try:
            offset = len(m.text())
            m.start()
            receiver.wait_for(len(acknowledged))
            # Also drain commits interrupted between the sync and the client's final reply.
            recovered = int(re.search(r"(\d+) messages in the spool", m.text()[offset:])[1])
            assert len(acknowledged) <= recovered <= len(attempted), (len(acknowledged), recovered)
            receiver.wait_for(recovered)
            m.stop()
            m.log.close()
            assert "stopped, 0 messages stay in the spool" in m.text()[offset:]
            # Reopen the drained spool so a lost completion record cannot hide a duplicate.
            offset = len(m.text())
            m.start()
            m.stop()
            m.log.close()
            assert ", 0 messages in the spool" in m.text()[offset:]
        finally:
            receiver.shutdown()
    check_mail(receiver.mail, attempted, acknowledged)
    assert len(receiver.mail) == recovered, (len(receiver.mail), recovered)
    print(f"ok   live crash ({len(attempted)} attempted, {len(acknowledged)} acknowledged, {recovered} recovered)")


if __name__ == "__main__":
    try:
        if not __debug__:
            raise RuntimeError("run without -O so SMTP assertions are active")
        test_live_crash()
    finally:
        cleanup_servers()
        shutil.rmtree(WORK)
