#!/usr/bin/env python3
"""Exercise the outbound socket against an independent peer. Run with the BloodMTA path."""
import contextlib
import re
import select
import shutil
import socket
import time

from e2e import Mta, WORK, cleanup_servers, message, server_context, without_trace


@contextlib.contextmanager
def transaction(name, text, *, chunking=True, tls=False, small_window=False):
    with socket.create_server(("127.0.0.1", 0)) as listener, contextlib.ExitStack() as stack:
        if small_window:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
        listener.settimeout(10)
        m = Mta(name, listener.getsockname()[1], top='outbound_tls = "required"\n' if tls else "")
        stack.callback(m.stop)
        client, f = m.talk()
        with client, f:
            client.sendall(b"MAIL FROM:<>\r\nRCPT TO:<u@one.test>\r\nBDAT %d LAST\r\n" % len(text) + text)
            for _ in range(3):
                assert f.readline().startswith(b"250")
        peer = stack.enter_context(listener.accept()[0])
        peer.settimeout(10)
        peer.sendall(b"220 receiver.test\r\n")
        if tls:
            with peer.makefile("rb") as stream:
                assert stream.readline().startswith(b"EHLO ")
                # Reverse the offer so relying on pre-TLS extensions fails both ways.
                offer = b"" if chunking else b"250-CHUNKING\r\n"
                peer.sendall(b"250-test\r\n" + offer + b"250 STARTTLS\r\n")
                assert stream.readline() == b"STARTTLS\r\n"
            peer.sendall(b"220 go\r\n")
            peer = stack.enter_context(server_context(name + ".test").wrap_socket(peer, server_side=True))
        stream = stack.enter_context(peer.makefile("rb"))
        assert stream.readline().startswith(b"EHLO ")
        offer = b"250-CHUNKING\r\n" if chunking else b""
        peer.sendall(b"250-test\r\n" + offer + b"250-PIPELINING\r\n250-8BITMIME\r\n250 SIZE 50000000\r\n")
        sender = stream.readline()
        assert sender.startswith(b"MAIL FROM:<> "), sender
        size = int(re.search(rb" SIZE=(\d+)", sender)[1])
        assert stream.readline() == b"RCPT TO:<u@one.test>\r\n"
        yield m, peer, stream, size


def begin_content(peer, stream, size, chunking):
    peer.sendall(b"250 sender\r\n250 recipient\r\n")
    if chunking:
        assert stream.readline() == b"BDAT %d LAST\r\n" % size
    else:
        assert stream.readline() == b"DATA\r\n"
        peer.sendall(b"354 go\r\n")


def test_framing():
    text = message("large", ".\r\n..commands\r\nMAIL FROM:<>\r\nQUIT\r\né\r\n" + ("." * 98 + "\r\n") * 60_000).encode()
    for chunking, tls in [(True, False), (True, True), (False, True), (False, False)]:
        name = f"transfer-{int(chunking)}-{int(tls)}"
        with transaction(name, text, chunking=chunking, tls=tls) as (m, peer, stream, size):
            begin_content(peer, stream, size, chunking)
            time.sleep(0.08)  # let writes block, then resume
            if chunking:
                body = stream.read(size)
            else:
                parts = []
                while (line := stream.readline()) != b".\r\n":
                    assert line.endswith(b"\r\n")
                    parts.append(line[1:] if line.startswith(b".") else line)
                body = b"".join(parts)
            assert len(body) == size and without_trace(body) == text
            peer.sendall(b"250 taken\r\n")
            assert stream.readline() == b"QUIT\r\n"
            if tls:
                # Require close_notify, not an abrupt EOF after the 221.
                peer.suppress_ragged_eofs = False
            peer.sendall(b"221 bye\r\n")
            assert stream.read(1) == b""
        assert len(m.events("delivered")) == 1


def test_plain_writes():
    # One 52 KiB message, then many fragments without dots to stuff. The latter
    # outgrows the socket buffers before this receiver begins reading.
    for lines in (52, 6200):
        text = message("plain", ("x" * 998 + "\r\n") * lines).encode()
        for chunking in (True, False):
            with transaction(f"plain-{lines}-{chunking}", text, chunking=chunking) as (m, peer, stream, size):
                begin_content(peer, stream, size, chunking)
                if lines > 52:
                    time.sleep(0.08)
                assert without_trace(stream.read(size)) == text
                if not chunking:
                    assert stream.readline() == b".\r\n"
                peer.sendall(b"250 taken\r\n")
                assert stream.readline() == b"QUIT\r\n"
                peer.sendall(b"221 bye\r\n")
            assert len(m.events("delivered")) == 1


def test_reused_connection():
    # Hold the greeting until messages of several sizes are queued. Include a
    # refused envelope so both successful reuse and reset get exercised.
    for chunking in (True, False):
        with socket.create_server(("127.0.0.1", 0)) as listener, contextlib.ExitStack() as stack:
            listener.settimeout(10)
            m = Mta(f"reuse-{chunking}", listener.getsockname()[1], limits="connections = 1\n")
            stack.callback(m.stop)
            texts = [message(f"body-{i}", (c * 998 + "\r\n") * n)
                     for i, (c, n) in enumerate(zip("abcde", (52, 1, 4, 97, 2)))]
            for i, text in enumerate(texts):
                m.send("", [f"u{i}@one.test"], text)
            peer = stack.enter_context(listener.accept()[0])
            peer.settimeout(10)
            stream = stack.enter_context(peer.makefile("rb"))
            peer.sendall(b"220 receiver.test\r\n")
            assert stream.readline().startswith(b"EHLO ")
            offer = b"250-CHUNKING\r\n" if chunking else b""
            peer.sendall(b"250-test\r\n250-PIPELINING\r\n" + offer + b"250 SIZE 50000000\r\n")
            for i, text in enumerate(texts):
                sender = stream.readline()
                assert sender.startswith(b"MAIL FROM:<> "), sender
                size = int(re.search(rb" SIZE=(\d+)", sender)[1])
                assert stream.readline() == b"RCPT TO:<u%d@one.test>\r\n" % i
                if i == 2:
                    peer.sendall(b"250 sender\r\n550 refused\r\n")
                    if not chunking:
                        assert stream.readline() == b"DATA\r\n"
                        peer.sendall(b"503 no recipients\r\n")
                    assert stream.readline() == b"RSET\r\n"
                    peer.sendall(b"250 reset\r\n")
                    continue
                begin_content(peer, stream, size, chunking)
                assert without_trace(stream.read(size)) == text.encode()
                if not chunking:
                    assert stream.readline() == b".\r\n"
                peer.sendall(b"250 taken\r\n")
            assert stream.readline() == b"QUIT\r\n"
            peer.sendall(b"221 bye\r\n")
        assert len(m.events("delivered")) == 4 and len(m.events("dropped")) == 1
        assert not m.events("deferred")


def test_refusals():
    for stage in ("rcpt", "bdat"):
        with transaction("refuse-" + stage, message(stage).encode()) as (m, peer, stream, size):
            if stage == "rcpt":
                peer.sendall(b"250 sender\r\n550 no such user\r\n")
            else:
                begin_content(peer, stream, size, True)
                assert len(stream.read(size)) == size
                peer.sendall(b"550 no\r\n")
            assert stream.readline() == b"RSET\r\n"
            peer.sendall(b"250 reset\r\n")
            assert stream.readline() == b"QUIT\r\n"
        assert len(m.events("dropped")) == 1 and not m.events("delivered")


def test_premature_success():
    # Larger than the sender's TCP window. Never drain it, even after the premature reply.
    text = message("early", ("x" * 998 + "\r\n") * 12_000).encode()
    for chunking in (True, False):
        with transaction(f"early-{chunking}", text, chunking=chunking, small_window=True) as (m, peer, stream, size):
            begin_content(peer, stream, size, chunking)
            assert stream.read(1) == b"R"
            peer.sendall(b"250 taken\r\n")
            deadline = time.monotonic() + 5
            while not m.events("deferred") and time.monotonic() < deadline:
                time.sleep(0.01)
            assert not m.events("delivered") and m.events("deferred"), m.text()
            assert "before the message was sent" in m.events("deferred")[0]["why"]


def test_quit_holds_connection_slot():
    """A slot is occupied through QUIT, but an unresponsive peer cannot keep it forever."""
    with socket.create_server(("127.0.0.1", 0)) as listener, contextlib.ExitStack() as stack:
        listener.settimeout(4)
        m = Mta("quit", listener.getsockname()[1], limits="connections = 1\nmessages_per_connection = 1\n")
        stack.callback(m.stop)
        m.send("", [f"u{i}@one.test" for i in range(3)], message("quit"))
        for i in range(3):
            peer = stack.enter_context(listener.accept()[0])
            peer.settimeout(5)
            stream = stack.enter_context(peer.makefile("rb"))
            peer.sendall(b"220 receiver.test\r\n")
            assert stream.readline().startswith(b"EHLO ")
            peer.sendall(b"250-test\r\n250-PIPELINING\r\n250 CHUNKING\r\n")
            assert stream.readline().startswith(b"MAIL FROM:<>")
            assert stream.readline().startswith(b"RCPT TO:")
            peer.sendall(b"250 sender\r\n250 recipient\r\n")
            size = int(re.fullmatch(rb"BDAT (\d+) LAST\r\n", stream.readline())[1])
            assert len(stream.read(size)) == size
            peer.sendall(b"250 taken\r\n")
            assert stream.readline() == b"QUIT\r\n"
            if i == 0:
                # Even a partial reply must not free a slot.
                peer.sendall(b"221-please wait\r\n")
                assert not select.select([listener, peer], [], [], 0.15)[0], "connection closed or replaced before 221"
                peer.sendall(b"221 bye\r\n")
                assert stream.read(1) == b""
            if i == 1:
                # No reply at all. The server must time out, then open the third connection.
                assert not select.select([listener, peer], [], [], 0.15)[0]
                assert stream.read(1) == b""
            # The last peer closes without 221 on leaving the stack.
    assert len(m.events("delivered")) == 3 and not m.events("deferred")


if __name__ == "__main__":
    try:
        for test in (test_framing, test_plain_writes, test_reused_connection, test_refusals,
                     test_premature_success, test_quit_holds_connection_slot):
            test()
            print("ok  ", test.__name__, flush=True)
    finally:
        cleanup_servers()
        shutil.rmtree(WORK)
