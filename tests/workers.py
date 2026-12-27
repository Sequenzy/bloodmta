#!/usr/bin/env python3
"""Crash four SMTP workers in one process, then verify every copy. Usage: tests/workers.py BINARY"""
import base64
from contextlib import ExitStack, suppress
import fcntl
import hashlib
import json
from pathlib import Path
import random
import resource
import shutil
import signal
import smtplib
import socket
import ssl
import subprocess
import sys
import time

import auth
import quota
import signing
from bulk import envelope, expect
from e2e import BIN, WORK, Mta, Receiver, certificate, cleanup_servers, message, server_context, without_trace
from live_crash import SENDER, check_mail


WORKERS = range(4)
CLIENTS = 16
LOOPBACK = "127.0.0.1"


class Workers(Mta):
    def stop(self, sig=signal.SIGTERM):
        try:
            super().stop(sig)
        finally:
            self.log.close()

    def start_drain(self):
        self.process.terminate()
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            try:
                socket.create_connection((LOOPBACK, self.port), 1).close()
            except ConnectionRefusedError:
                break
            time.sleep(0.01)
        else:
            raise AssertionError("listener still open while draining")

    def check_owner(self):
        root = Path(self.dir, "spool").resolve()
        queues = {root / f"worker-{i}" for i in WORKERS}
        assert set(root.iterdir()) == queues | {root / "LOCK"}
        assert (root / "LOCK/workers-4").is_file()
        if sys.platform.startswith("linux"):
            # The listener PID itself must hold every queue lock.
            proc = Path(f"/proc/{self.process.pid}")
            held = set()
            for fd in (proc / "fd").iterdir():
                with suppress(FileNotFoundError):  # sockets can close mid-scan
                    held.add(fd.readlink())
            required = {root} | {q / "LOCK/v4" for q in queues}
            assert required <= held, required - held
            for children in (proc / "task").glob("*/children"):
                with suppress(FileNotFoundError):
                    assert not children.read_text().strip(), children

    def wait_events(self, kind, count):
        end = time.monotonic() + 10
        while time.monotonic() < end:
            assert self.process.poll() is None, self.text()[-1000:]
            # Read only complete lines while workers are appending batches.
            rows = [json.loads(line) for line in self.text().split("\n")[:-1] if line.startswith("{")]
            if sum(row["event"] == kind for row in rows) >= count:
                return
            time.sleep(0.02)
        raise AssertionError(f"expected {count} {kind} events\n{self.text()[-1000:]}")


def attachment(i, noncanonical):
    # Distinct 50 KB bodies, including all three canonical padding lengths.
    size = 37498 if noncanonical else 37500 - i % 3
    data = random.Random(4900 + i + CLIENTS * noncanonical).randbytes(size)
    wire = base64.encodebytes(data).replace(b"\n", b"\r\n")
    if not noncanonical:
        return wire
    variant = i // len(WORKERS)
    if variant == 0:
        return wire[:78 * 50] + b"." + wire[78 * 50 + 1:]
    if variant == 1:
        return wire[:4095] + b" " + wire[4096:]
    if variant == 2:
        # Same decoded bytes, but a nonzero unused bit before '=='.
        alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        return wire[:-5] + bytes([alphabet[alphabet.index(wire[-5]) + 1]]) + wire[-4:]
    return wire[:72] + b"\r\n" + wire[72:76] + wire[78:]


def submit_and_kill(m):
    expected = {}
    with ExitStack() as stack:
        clients = []
        for _ in range(CLIENTS):
            sock, stream = m.talk()
            clients.append((stack.enter_context(sock), stack.enter_context(stream)))
        m.check_owner()
        for variant in (0, 1):
            batch = []
            for i, (sock, stream) in enumerate(clients):
                recipients, mail, raw = envelope(CLIENTS * variant + i, attachment(i, variant))
                data = (i // len(WORKERS) + variant) % 2 == 0
                sock.sendall(mail + (b"DATA\r\n" if data else b"BDAT %d LAST\r\n" % len(raw)))
                batch.append((sock, stream, recipients, raw, data))
            for sock, stream, recipients, raw, data in batch:
                for _ in range(1 + len(recipients)):
                    expect(stream, b"250")
                if data:
                    expect(stream, b"354")
                    raw = raw.replace(b"\r\n.", b"\r\n..") + b".\r\n"
                sock.sendall(raw)
            for _, stream, recipients, raw, _ in batch:
                expect(stream, b"250")
                for to in recipients:
                    assert to not in expected
                    expected[to] = raw
        m.wait_events("accepted", len(expected))
        # Leave a partial LAST chunk on every connection across the crash.
        for i, (sock, stream) in enumerate(clients):
            recipients, mail, raw = envelope(f"cut-{i}", attachment(i, False))
            sock.sendall(mail + b"BDAT %d LAST\r\n" % len(raw) + raw[:-1])
            for _ in range(1 + len(recipients)):
                expect(stream, b"250")
        m.stop(signal.SIGKILL)
        assert m.process.returncode == -signal.SIGKILL
    return expected


def index(events, expected):
    # Different workers may assign the same local ID to different mail.
    result = {}
    for event in events:
        worker, local = event["worker"], event["id"]
        assert type(worker) is int and worker in WORKERS, event
        assert isinstance(local, str) and local.isdecimal() and int(local) > 0, event
        assert (worker, local) not in result, event
        if event["event"] == "accepted":
            assert event["from"] == SENDER, event
        result[worker, local] = event["to"]
    assert {worker for worker, _ in result} == set(WORKERS)
    assert len(result) == len(expected) and set(result.values()) == expected.keys()
    return result


def refuse_other_layouts(m):
    root = Path(m.dir, "spool")

    def snapshot():
        return {p: hashlib.sha256(p.read_bytes()).digest() if p.is_file() else None for p in root.rglob("*")}

    original = snapshot()
    legacy = Path(m.config).read_text().replace("workers = 4\n", "")
    config = Path(m.dir, "incompatible.toml")
    for text in (legacy, "workers = 2\n" + legacy, "workers = 5\n" + legacy,
                 legacy.replace(f'"{root}"', f'"{root}/worker-0"')):
        config.write_text(text)
        run = subprocess.run([BIN, "serve", config], env=m.env, capture_output=True, timeout=5)
        assert run.returncode > 0 and (b"spool" in run.stderr or b"cannot start:" in run.stderr), run
        assert snapshot() == original, text


def failed_start(m):
    """A single unavailable queue must prevent every worker from starting delivery."""
    def reject(reason):
        run = subprocess.run([BIN, "serve", m.config], env=m.env, capture_output=True, timeout=10)
        assert run.returncode == 1 and reason in run.stderr, run
        assert b"listening on" not in run.stderr and not run.stdout, run

    with Path(m.dir, "spool/worker-2/LOCK/v4").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        reject(b"cannot start worker 2:")
    # A bind failure after successful recovery must unblock and join all workers.
    with socket.create_server((LOOPBACK, m.port)):
        reject(b"cannot listen on")


def descriptor_pressure(m):
    """Drive accept() into EMFILE, then check it resumes without restarting."""
    if not hasattr(resource, "prlimit"):
        return
    pid = m.process.pid
    old = resource.prlimit(pid, resource.RLIMIT_NOFILE)
    if old[0] < 64:
        return
    with ExitStack() as stack:
        resource.prlimit(pid, resource.RLIMIT_NOFILE, (64, old[1]))
        try:
            for _ in range(72):
                stack.enter_context(socket.create_connection((LOOPBACK, m.port), 5))
            deadline = time.monotonic() + 5
            while "accept failed:" not in m.text():
                assert m.process.poll() is None and time.monotonic() < deadline, m.text()[-1000:]
                time.sleep(0.01)
        finally:
            if m.process.poll() is None:
                resource.prlimit(pid, resource.RLIMIT_NOFILE, old)


def test_mixed_lifetimes():
    """Releasing one session must free a slot even if the next worker is full."""
    with socket.socket() as offline, ExitStack() as stack:
        offline.bind((LOOPBACK, 0))
        m = Workers("mixed", offline.getsockname()[1], top="workers = 4\nmax_inbound = 8\n",
                    env={"BLOOD_THREADS": "8"})

        def connect(reply=b"220"):
            sock = stack.enter_context(socket.create_connection((LOOPBACK, m.port), 5))
            stream = stack.enter_context(sock.makefile("rb"))
            expect(stream, reply)
            return sock, stream

        def round_trip():
            # Every worker retains a live client. Wait for a turn on each
            # instead of racing another accept against the preceding close.
            for sock, _ in clients:
                sock.sendall(b"NOOP\r\n")
            for _, stream in clients:
                expect(stream, b"250")

        clients = [connect() for _ in WORKERS]
        round_trip()
        clients.extend(connect() for _ in WORKERS)
        connect(b"421")
        for at in (7, 7, 7, 3, 5, 6):
            sock, stream = clients.pop(at)
            sock.sendall(b"QUIT\r\n")
            expect(stream, b"221")
            assert stream.readline() == b""
            round_trip()
            clients.insert(at, connect())
        connect(b"421")
        m.stop()
        for _, stream in clients:
            expect(stream, b"421")
    print("ok   mixed client lifetimes use all worker slots and respect max_inbound")


def test_shutdown():
    # A silent next hop keeps the process alive while the listener closes.
    with socket.create_server((LOOPBACK, 0)) as remote, ExitStack() as stack:
        remote.settimeout(10)
        m = Workers("shutdown", remote.getsockname()[1], limits="connections = 12\n",
                    env={"BLOOD_THREADS": "8"}, top='workers = 4\ndefault_providers = false\n')
        descriptor_pressure(m)
        assert not m.send(SENDER, ["held@example.test"], message("held"))
        with remote.accept()[0]:
            clients = [stack.enter_context(socket.create_connection((LOOPBACK, m.port), 5)) for _ in range(64)]
            m.start_drain()
            for client in clients:
                with suppress(ConnectionResetError):
                    while client.recv(4096):
                        pass
            assert m.process.poll() is None, m.text()[-1000:]
        # Releasing the pending delivery should let the graceful stop finish.
        assert m.process.wait(10) == 0, m.text()[-1000:]
        m.log.close()
        assert len(m.events("accepted")) == 1 and not m.events("delivered")
        assert m.text().count("stopped with 1 messages in the spool") == 1, m.text()[-1000:]
    print("ok   worker shutdown closes the listener and pending clients before draining")


def test_first_attempt():
    """The one-recipient path may deliver from memory before any disk read."""
    with Receiver(0) as sink, ExitStack() as stack:
        stack.callback(sink.shutdown)
        m = Workers("first-attempt", sink.server_address[1], limits="connections = 8\n",
                    env={"BLOOD_THREADS": "4"}, top="workers = 4\n")
        clients = []
        for _ in range(CLIENTS):
            sock, stream = m.talk()
            clients.append((stack.enter_context(sock), stack.enter_context(stream)))
        expected = {}
        for variant in (0, 1):
            for i, (sock, _) in enumerate(clients):
                recipients, _, raw = envelope(i + variant * CLIENTS, attachment(i, variant))
                to = recipients[0]
                expected[to] = raw
                sock.sendall(f"MAIL FROM:<{SENDER}>\r\nRCPT TO:<{to}>\r\nBDAT {len(raw)} LAST\r\n".encode() + raw)
            for _, stream in clients:
                for _ in range(3):
                    expect(stream, b"250")
        sink.wait_for(len(expected))
        m.wait_events("delivered", len(expected))
        m.stop()
        check_mail(sink.mail, expected, expected.keys())
        assert index(m.events("accepted"), expected) == index(m.events("delivered"), expected)
        print(f"ok   {len(expected)} single-recipient messages delivered intact on first attempt")


def test_old_retry():
    """Keep the first packed message live while older spool pages leave the hot tail."""
    with Receiver(0) as sink, ExitStack() as stack:
        stack.callback(sink.shutdown)
        m = Workers("old-retry", sink.server_address[1], limits="connections = 8\n",
                    env={"BLOOD_THREADS": "8"}, top="workers = 4\ndefault_providers = false\n")
        expected = {}
        # One client keeps all writes in the same segment. Drain each group
        # to keep the live set small enough for file cache advice.
        sock, stream = m.talk()
        with sock, stream:
            for i in range(25):
                size = 37_500 if i == 0 else 750_000
                data = random.Random(4900 + i).randbytes(size)
                recipients, _, raw = envelope(i, base64.encodebytes(data).replace(b"\n", b"\r\n"))
                to = recipients[0]
                expected[to] = raw
                if i == 0:
                    with sink.lock:
                        sink.rules[to] = ["451 try later"] * 100
                sock.sendall(f"MAIL FROM:<{SENDER}>\r\nRCPT TO:<{to}>\r\nBDAT {len(raw)} LAST\r\n".encode() + raw)
                for _ in range(3):
                    expect(stream, b"250")
                if i == 0:
                    m.wait_events("deferred", 1)
                elif i % 4 == 0:
                    sink.wait_for(i)
        sink.wait_for(len(expected) - 1)
        m.wait_events("delivered", len(expected) - 1)
        segments = list(Path(m.dir, "spool").glob("worker-*/seg-*.log"))
        assert max(p.stat().st_size for p in segments) >= 16 * 1024 * 1024
        with sink.lock:
            sink.rules.clear()
        sink.wait_for(len(expected))
        m.wait_events("delivered", len(expected))
        m.stop()
        check_mail(sink.mail, expected, expected.keys())
        assert sink.mail[-1][1] == [next(iter(expected))]
    print("ok   deferred first message delivered intact after crossing 16 MiB on one worker")


def test_pipeline():
    """Both envelopes go out on one connection. Only one body can be in flight."""
    for outcome in ("refused", "421", "lost", "drain"):
        with socket.create_server((LOOPBACK, 0)) as remote, ExitStack() as stack:
            remote.settimeout(8)
            m = Workers(f"pipeline-{outcome}", remote.getsockname()[1], limits="connections = 4\n",
                        env={"BLOOD_THREADS": "8"}, top="workers = 4\n")
            raw = [message(f"relay-{i}", chr(65 + i) * 950 + "\r\n" + "more\r\n" * 8000).encode()
                   for i in range(2)]
            # Keep both messages on the same worker. Delay the smart host
            # greeting so that both are scheduled before the first DATA.
            sock, stream = m.talk()
            with sock, stream:
                for i, body in enumerate(raw):
                    sock.sendall(f"MAIL FROM:<>\r\nRCPT TO:<u{i}@one.test>\r\nBDAT {len(body)} LAST\r\n".encode() + body)
                    for _ in range(3):
                        expect(stream, b"250")

            def connect():
                peer = stack.enter_context(remote.accept()[0])
                peer.settimeout(5)
                lines = stack.enter_context(peer.makefile("rb"))
                peer.sendall(b"220 receiver.test\r\n")
                assert lines.readline().startswith(b"EHLO ")
                peer.sendall(b"250-mx\r\n250-CHUNKING\r\n250 PIPELINING\r\n")
                return peer, lines

            def commands(i):
                assert lines.readline() == b"MAIL FROM:<>\r\n"
                assert lines.readline() == f"RCPT TO:<u{i}@one.test>\r\n".encode()
                assert lines.readline() == b"DATA\r\n"

            def content(i):
                result = []
                while (line := lines.readline()) != b".\r\n":
                    assert line.endswith(b"\r\n"), line
                    result.append(line)
                assert without_trace(b"".join(result)) == raw[i]

            peer, lines = connect()
            commands(0)
            peer.sendall(b"250 mail\r\n250 to\r\n354 send\r\n")
            content(0)
            commands(1)  # Deliberately withhold the first verdict until now.
            if outcome in ("421", "lost"):
                if outcome == "421":
                    peer.sendall(b"250 first\r\n421 closing\r\n")
                # A lost first verdict must defer only the first recipient.
                # Neither case has sent any of the second message's bytes.
                lines.close()
                peer.close()
                peer, lines = connect()
                commands(1)
                peer.sendall(b"250 mail\r\n250 to\r\n354 send\r\n")
                content(1)
                peer.sendall(b"250 second\r\n")
            elif outcome == "drain":
                # Both envelopes are outstanding when the listener closes.
                m.start_drain()
                peer.sendall(b"250 first\r\n250 mail\r\n250 to\r\n354 send\r\n")
                content(1)
                peer.sendall(b"250 second\r\n")
            else:
                peer.sendall(b"250 first\r\n250 mail\r\n550 refused\r\n554 no recipient\r\n")
                assert lines.readline() == b"RSET\r\n"
                peer.sendall(b"250 reset\r\n")
            assert lines.readline() == b"QUIT\r\n"
            peer.sendall(b"221 bye\r\n")
            delivered = ["u0@one.test", "u1@one.test"]
            if outcome == "refused":
                delivered.pop()
            if outcome == "lost":
                delivered.pop(0)
            if outcome == "drain":
                assert m.process.wait(10) == 0, m.text()[-1000:]
                m.log.close()
                assert m.text().count("stopped with 0 messages in the spool") == 4, m.text()
            else:
                m.wait_events("delivered", len(delivered))
                m.stop()
            assert [e["to"] for e in m.events("delivered")] == delivered, m.text()
            assert [e["to"] for e in m.events("deferred")] == (["u0@one.test"] if outcome == "lost" else []), m.text()
            assert [e["to"] for e in m.events("dropped")] == (["u1@one.test"] if outcome == "refused" else []), m.text()
    print("ok   worker DATA pipeline handles refusal, 421, lost verdict and graceful shutdown")


def test_listeners():
    """All listener sockets share one dispatch rotation, client cap and login budget."""
    cert, key = certificate("mx.bloodmta.test")
    trust = ssl.create_default_context(cafile=cert)
    token, digest = auth.token_pair()
    tls = f'[tls]\ncert_file = "{cert}"\nkey_file = "{key}"\n'
    account = auth.account("limited", digest, "example.org") + 'message_rate = "2/day"\n'
    with Receiver(0) as sink, ExitStack() as stack:
        stack.callback(sink.shutdown)
        m = Workers("listeners", sink.server_address[1], top="workers = 4\nmax_inbound = 4\n",
                    extra=tls + account, relay="[]", env={"BLOOD_THREADS": "8"})

        def must_fail(port):
            run = subprocess.run([BIN, "serve", m.config], env=m.env, capture_output=True, timeout=10)
            assert run.returncode == 1 and f"cannot listen on {LOOPBACK}:{port}".encode() in run.stderr, run
            assert b"listening on" not in run.stderr and not run.stdout, run

        with socket.create_server((LOOPBACK, 0)) as blocked:
            other = blocked.getsockname()[1]
            m.stop()
            config = Path(m.config)
            first = f'"{LOOPBACK}:{m.port}"'
            config.write_text(config.read_text().replace(first, f'{first}, "{LOOPBACK}:{other}"'))
            must_fail(other)
        with socket.create_server((LOOPBACK, m.port)):
            must_fail(m.port)

        m.start()
        m.check_owner()
        ports = (m.port, other)
        clients = []
        for port in ports * 2:
            client = smtplib.SMTP(LOOPBACK, port, timeout=10)
            stack.callback(client.close)
            auth.start_tls(client, trust)
            assert client.login("limited", token)[0] == 235
            clients.append(client)
        for port in ports:
            with socket.create_connection((LOOPBACK, port), 5) as sock, sock.makefile("rb") as stream:
                expect(stream, b"421")
        for i, client in enumerate(clients):
            code, reply = quota.submit_smtp(client, f"port-{i}-", 1, bdat=bool(i % 2))
            assert code == (250 if i < 2 else 452), reply
        sink.wait_for(2)
        m.wait_events("delivered", 2)
        m.stop()
        for client in clients:
            assert client.getreply()[0] == 421
        for port in ports:
            stack.enter_context(socket.create_server((LOOPBACK, port)))
        accepted = m.events("accepted")
        assert len(accepted) == 2 and len({e["worker"] for e in accepted}) == 2, accepted
        assert sorted(recipients for _, recipients, _ in sink.mail) == [["port-0-0@one.test"], ["port-1-0@one.test"]]
    print("ok   two worker listeners bind together, share client and login limits and close together")


def test_shared_quota():
    """A login has one allowance, even across competing DATA and BDAT sessions."""
    from concurrent.futures import ThreadPoolExecutor
    cert, key = certificate("mx.bloodmta.test")
    trust = ssl.create_default_context(cafile=cert)
    token, digest = auth.token_pair()
    tls = f'[tls]\ncert_file = "{cert}"\nkey_file = "{key}"\n'
    account = auth.account("limited", digest, "example.org") + 'message_rate = "3/day"\n'
    with socket.socket() as offline, ExitStack() as stack:
        offline.bind((LOOPBACK, 0))
        m = Workers("shared-quota", offline.getsockname()[1], top="workers = 4\n", relay="[]",
                    extra=tls + account, env={"BLOOD_THREADS": "8"})
        clients = [stack.enter_context(quota.logged_in(m, trust, "limited", token)) for _ in WORKERS]
        assert quota.submit_smtp(clients[0], "oversize", 4)[0] == 452

        def send(i):
            return quota.submit_smtp(clients[i], f"try-{i}-", 2, bdat=bool(i % 2))[0]

        with ThreadPoolExecutor(4) as pool:
            outcomes = list(pool.map(send, WORKERS))
        assert sorted(outcomes) == [250, 452, 452, 452], outcomes
        other = (outcomes.index(250) + 1) % len(clients)
        assert quota.submit_smtp(clients[other], "last", 1)[0] == 250
        for client in clients:
            assert quota.submit_smtp(client, "full", 1)[0] == 452
        stack.close()
        m.stop()
        accepted = m.events("accepted")
        assert len(accepted) == 3 and len({e["worker"] for e in accepted}) == 2, accepted
        m.start()
        with quota.logged_in(m, trust, "limited", token) as client:
            assert quota.submit_smtp(client, "fresh", 3)[0] == 250
        m.stop()
        assert len(m.events("accepted")) == 6
    print("ok   worker login quotas cover all SMTP loops and reset on process restart")


def test_submission():
    """Exercise inline and asynchronous signing through authenticated TLS sessions."""
    cert, key = certificate("mx.bloodmta.test")
    trust = ssl.create_default_context(cafile=cert)
    keys, signing_config = signing.test_keys()
    extra = f'[tls]\ncert_file = "{cert}"\nkey_file = "{key}"\n' + signing_config
    accounts = []
    for i, domain in enumerate(signing.DOMAINS):
        token, digest = auth.token_pair()
        name = f"tenant-{i}"
        accounts.append((name, token, digest))
        extra += auth.account(name, digest, domain)
    with socket.socket() as offline, ExitStack() as stack:
        offline.bind((LOOPBACK, 0))
        port = offline.getsockname()[1]
        # Two signer slots among four loops also exercise the inline fallback.
        m = Workers("submission", port, relay="[]", extra=extra, limits="connections = 8\n",
                    env={"BLOOD_THREADS": "2"},
                    top='workers = 4\ndefault_providers = false\noutbound_tls = "required"\n')
        clients, expected = [], []
        for i, domain in enumerate(signing.DOMAINS):
            name, token, _ = accounts[i]
            for worker in WORKERS:
                c = smtplib.SMTP(LOOPBACK, m.port, timeout=10)
                stack.callback(c.close)
                auth.start_tls(c, trust)
                auth.denied(c)
                assert c.docmd("AUTH", "PLAIN " + auth.plain(name, accounts[1-i][1]))[0] == 535
                assert c.login(name, token)[0] == 235
                assert c.mail("sender@" + signing.DOMAINS[1-i])[0] == 553
                assert c.rset()[0] == 250
                clients.append(c)
                sender, recipient, raw = signing.message(f"submission-{i}-{worker}", domain, 640 if i else 1)
                if i == 0:
                    header, text = raw.split(b"\r\n\r\n", 1)
                    raw = (header + b'\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="items"\r\n\r\n'
                           b"preamble\r\n--items\r\nContent-Type: text/plain\r\n\r\n" + text
                           + b"--items\r\nContent-Transfer-Encoding: base64\r\n\r\n" + attachment(worker, False)
                           + b"\r\n--items\r\nContent-Transfer-Encoding: base64\r\n\r\n" + attachment(worker+4, False)
                           + b"--items--\r\nepilogue\r\n")
                expected.append((sender, recipient, raw))
        m.check_owner()
        for c, job in zip(clients, expected):
            bad = signing.bdat(job[0], "invalid@recipient.test", b"Subject: missing From\r\n\r\nrejected\r\n")
            c.send(bad + signing.bdat(*job))
        for c in clients:
            replies = [c.getreply() for _ in range(6)]
            assert [code for code, _ in replies] == [250, 250, 550, 250, 250, 250], replies
            assert b"Queued" in replies[-1][1]
        m.wait_events("accepted", len(expected))
        m.stop(signal.SIGKILL)
        assert not m.events("delivered")
        # A raw fallback would pass the signature checks too. Check the
        # on-disk representation before recovery can change the files.
        stored = b"".join(p.read_bytes() for p in Path(m.dir, "spool").rglob("seg-*.log"))
        for part in range(8):
            wire = attachment(part, False)
            assert base64.b64decode(wire) in stored and wire not in stored
    with Receiver(port, server_context("smart-host")) as sink, ExitStack() as stack:
        stack.callback(sink.shutdown)
        m.start()
        sink.wait_for(len(expected))
        m.wait_events("delivered", len(expected))
        m.stop()
        signing.verify(m, sink, expected, keys)
        owners = {e["to"]: e["worker"] for e in m.events("accepted")}
        assert owners == {e["to"]: e["worker"] for e in m.events("delivered")}
        assert all(sink.secured) and len(sink.secured) == len(expected)
        for domain in signing.DOMAINS:
            assert {owners[to] for sender, to, _ in expected if sender.endswith("@" + domain)} == set(WORKERS)
        for _, (to,), raw in sink.mail:
            assert b" with ESMTPSA id " in raw
            assert f".{owners[to] + 1}@mx.bloodmta.test>".encode() in raw
    spool = b"".join(p.read_bytes() for p in Path(m.dir, "spool").rglob("*") if p.is_file())
    for name, token, digest in accounts:
        for secret in (token, digest, auth.plain(name, token)):
            assert secret not in m.text() and secret.encode() not in spool
    # Failing to load a worker's TLS identity must prevent all four loops from serving.
    Path(cert).write_text("invalid certificate")
    run = subprocess.run([BIN, "serve", m.config], env=m.env, capture_output=True, timeout=10)
    assert run.returncode == 1 and b"cannot start worker" in run.stderr and b"TLS:" in run.stderr, run
    assert b"listening on" not in run.stderr and not run.stdout, run
    print("ok   worker STARTTLS, AUTH isolation and signed delivery after SIGKILL")


def test_workers():
    with socket.socket() as offline:
        offline.bind((LOOPBACK, 0))  # reserve the port without accepting deliveries
        port = offline.getsockname()[1]
        m = Workers("workers", port, limits="connections = 12\n", env={"BLOOD_THREADS": "8"},
                    top='workers = 4\ndefault_providers = false\noutbound_tls = "required"\n')
        expected = submit_and_kill(m)
        accepted = index(m.events("accepted"), expected)
        assert not m.events("delivered")
        refuse_other_layouts(m)
        failed_start(m)

    with Receiver(port, server_context("smart-host")) as sink:
        try:
            # Reopen once more after draining to catch lost completion records.
            for first in (True, False):
                offset = len(m.text())
                m.start()
                sock, stream = m.talk()
                with sock, stream:
                    sock.sendall(b"QUIT\r\n")
                    expect(stream, b"221")
                m.check_owner()
                if first:
                    sink.wait_for(len(expected), seconds=30)
                    m.wait_events("delivered", len(expected))
                m.stop()
                log = m.text()[offset:]
                for worker in WORKERS:
                    assert f"worker {worker} stopped with 0 messages in the spool" in log, log[-1000:]
        finally:
            sink.shutdown()
    check_mail(sink.mail, expected, expected.keys())
    assert len(sink.secured) == len(expected) and all(sink.secured)
    assert index(m.events("accepted"), expected) == index(m.events("delivered"), expected) == accepted
    print(f"ok   one process, four workers, {len(expected)} exact copies after SIGKILL")


if __name__ == "__main__":
    try:
        if not __debug__:
            raise RuntimeError("run without -O so SMTP assertions are active")
        test_workers()
        test_listeners()
        test_submission()
        test_shared_quota()
        test_first_attempt()
        test_old_retry()
        test_pipeline()
        test_mixed_lifetimes()
        test_shutdown()
    finally:
        cleanup_servers()
        shutil.rmtree(WORK)
