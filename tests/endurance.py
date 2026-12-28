#!/usr/bin/env python3
"""Exercise a single v9 relay and verify every synthetic loopback delivery."""
import argparse
from array import array
from collections import deque
from contextlib import closing
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
from threading import Timer
import time

import e2e
from api import ApiMta, BASE, DIGEST, PORT, POST, TOKEN, delivery_policy, lookup

AUTH = {"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"}
MAX_RECEIPTS = 10_000_000
WINDOW = 256


def key(i):
    return f"soak-{i}"


def address(i):
    return key(i) + "@recipient.test"


def index(to, count):
    i = int(to.split("@")[0].removeprefix("soak-"))
    assert 0 <= i < count and to == address(i), to
    return i


def message(i):
    return (f"From: Ann <ann@example.org>\r\nTo: {address(i)}\r\nSubject: {key(i)}\r\n"
            f"Message-ID: <{key(i)}@example.org>\r\nDate: Tue, 02 Jan 2024 00:00:00 +0000\r\n"
            f"\r\nUnique message {i}\r\n.\r\n..{key(i)}\r\n")


def payload(i):
    return json.dumps(dict(BASE, recipients=[{"email": address(i)}], content=message(i))).encode()


def verifier(keys, fallback):
    """Use dkimpy when available to avoid two openssl launches per message."""
    try:
        import dkim
    except ModuleNotFoundError:
        return "openssl", fallback
    records = {}
    for i, pem in enumerate(keys):
        encoded = b"".join(pem.with_suffix(".pub").read_bytes().splitlines()[1:-1])
        records[f"s{i}._domainkey.example.org.".encode()] = b"v=DKIM1; k=rsa; p=" + encoded

    def verify(raw):
        seen = set()

        def local_key(name, timeout=0):
            seen.add(name)
            return records[name]

        parsed = dkim.DKIM(raw)
        for i in range(len(records)):
            assert parsed.verify(idx=i, dnsfunc=local_key), i
        assert seen == set(records)

    return "dkimpy", verify


class Sink(e2e.Receiver):
    """The existing SMTP handler calls append under the receiver lock before its 250."""

    daemon_threads = False

    def __init__(self, count, verify):
        self.seen = bytearray(count)
        self.count = 0
        self.error = None
        self.verify = verify
        super().__init__(0)
        self.mail = self
        self.clients = self.secured = deque(maxlen=0)

    def get_request(self):
        # The handler writes one reply per pipelined SMTP command.
        peer, address = super().get_request()
        peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return peer, address

    def append(self, delivery):
        sender, (to,), raw = delivery
        i = index(to, len(self.seen))
        assert not self.seen[i] and sender == BASE["envelope_sender"], (sender, to)
        original = message(i).encode()
        assert raw.endswith(original), to
        prefix = raw[:-len(original)]
        assert prefix.endswith(b"\r\n"), to
        fields = re.split(rb"\r\n(?![ \t])", prefix[:-2])
        assert [f.partition(b":")[0] for f in fields] == [b"Received", b"DKIM-Signature", b"DKIM-Signature"], to
        self.verify(raw)
        self.seen[i] = 1
        self.count += 1

    def handle_error(self, request, client_address):
        # A handler runs in another thread. Fail the main run on its first error.
        self.error = self.error or sys.exc_info()[1]

    def check(self):
        if self.error is not None:
            raise RuntimeError(f"SMTP verification failed after {self.count} deliveries") from self.error


class Relay(ApiMta):
    def text(self):
        # Bound diagnostics too, especially on an unsuccessful long run.
        with open(Path(self.dir, "log"), "rb") as log:
            log.seek(max(0, os.fstat(log.fileno()).st_size - 4096))
            return log.read().decode(errors="replace")


def read_response(client, status):
    with client.getresponse() as reply:
        raw = reply.read(65537)
        assert len(raw) <= 65536 and int(reply.getheader("Content-Length")) == len(raw)
        assert reply.status == status and not reply.will_close, (reply.status, raw[:200])
        assert reply.getheader("Preference-Applied") is None
        return raw


def receipt(i, body, result):
    ident, = result["message_ids"]
    assert isinstance(ident, str) and 0 < int(ident) < 2 ** 64 and str(int(ident)) == ident, (i, ident)
    assert result == dict(state="queued", request_sha256=hashlib.sha256(body).hexdigest(),
                          message_ids=[ident]), i
    return int(ident)


def post(client, i, status):
    body = payload(i)
    client.request("POST", POST, body, {**AUTH, "Idempotency-Key": key(i)})
    return receipt(i, body, json.loads(read_response(client, status)))


def metrics(client, submitted):
    client.request("GET", "/v1/metrics", headers=AUTH)
    lines = read_response(client, 200).decode().splitlines()
    gauges = dict(line.split() for line in lines if line.startswith("blodmta_"))
    assert int(gauges["blodmta_receipts"]) == submitted
    assert gauges["blodmta_event_log_failed"] == gauges["blodmta_event_journal_full"] == "0"
    return int(gauges["blodmta_queued_messages"]), int(gauges["blodmta_event_journal_charged_bytes"])


def report(**values):
    print(json.dumps(values, sort_keys=True), flush=True)


def client_peak_mib():
    with open("/proc/self/status") as status:
        return next(int(line.split()[1]) / 1024 for line in status if line.startswith("VmHWM:"))


def exercise(args, relay, sink, ids):
    start = time.monotonic()
    delayed = 0.0
    replays = 0
    with closing(http.client.HTTPConnection("127.0.0.1", PORT, timeout=15)) as client:
        client.connect()
        sock = client.sock

        def sample(phase, submitted):
            queued, charged = metrics(client, submitted)
            report(phase=phase, elapsed_seconds=round(time.monotonic() - start, 3),
                   submitted=submitted, replays=replays, verified_smtp=sink.count,
                   queued=queued, journal_bytes=charged, throttle_seconds=round(delayed, 3),
                   mta_cpu_seconds=relay.cpu(), mta_rss_mib=relay.memory_mb(),
                   mta_fds=len(os.listdir(f"/proc/{relay.process.pid}/fd")),
                   client_peak_rss_mib=client_peak_mib())

        sample("start", 0)
        for i in range(args.messages):
            sink.check()
            # Bound outstanding SMTP work even when signature verification
            # is slower than the writer. HTTP never has concurrent requests.
            if i - sink.count >= WINDOW:
                pause = time.monotonic()
                while i - sink.count >= WINDOW:
                    sink.check()
                    assert time.monotonic() - pause < 8, ("stalled SMTP", i, sink.count)
                    time.sleep(.005)
                delayed += time.monotonic() - pause
            ident = post(client, i, 201)
            assert i == 0 or ident > ids[i - 1], (i, ident)
            ids[i] = ident
            n = i + 1
            if n % args.replay_every == 0 or n == args.messages:
                earlier = i // 2
                assert post(client, earlier, 200) == ids[earlier], earlier
                replays += 1
            if n % args.sample_every == 0 or n == args.messages:
                sample("submitting", n)

        # Verify the original 201 responses against every persisted key.
        for first in range(0, args.messages, 128):
            batch = range(first, min(first + 128, args.messages))
            results = lookup(client, [key(i) for i in batch])
            for i, result in zip(batch, results):
                assert receipt(i, payload(i), result) == ids[i], i

        deadline = time.monotonic() + 60
        while metrics(client, args.messages)[0] or sink.count != args.messages:
            sink.check()
            assert time.monotonic() < deadline, ("drain timeout", sink.count)
            time.sleep(.05)
        sample("drained", args.messages)
        assert client.sock is sock, "lost persistent HTTP connection"


def history(config, ids):
    """Stream offline JSONL without retaining the export or assuming delivery order."""
    states = bytearray(len(ids))
    with subprocess.Popen([e2e.BIN, "export-events", config], stdout=subprocess.PIPE) as proc:
        # Recovery checks the complete journal before producing its first line.
        timeout = max(60, len(ids) // 500)
        timer = Timer(timeout, proc.kill)
        timer.start()
        try:
            while line := proc.stdout.readline(65537):
                assert len(line) <= 65536 and line.endswith(b"\n")
                row = json.loads(line)
                i = index(row["to"], len(ids))
                assert row["id"] == str(ids[i]) and row["ms"] > 0, row
                if states[i] == 0:
                    assert row["event"] == "accepted" and row["from"] == BASE["envelope_sender"], row
                else:
                    assert states[i] == 1 and row["event"] == "delivered" and row["reply"] == "250 2.0.0 kept", row
                states[i] += 1
            status = proc.wait()
            assert status == 0, f"export failed with status {status} (timeout {timeout}s)"
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.kill()
    assert states.count(2) == len(ids), "incomplete event pairs"


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--messages", type=int, default=64)
    parser.add_argument("--sample-every", type=int, default=10_000, metavar="MESSAGES")
    parser.add_argument("--replay-every", type=int, default=1_000, metavar="MESSAGES")
    args = parser.parse_args()
    if not 1 <= args.messages <= MAX_RECEIPTS or min(args.sample_every, args.replay_every) < 1:
        parser.error("use 1 to 10000000 messages and positive sample and replay intervals")
    e2e.BIN = str(args.binary.resolve())
    extra, keys, fallback = delivery_policy(f'''[api]
port = {PORT}
username = "demo"
token_sha256 = "{DIGEST}"
sender_domains = ["example.org"]
keep_alive = true
max_receipts = {MAX_RECEIPTS}
event_journal_bytes = 17179869184
''', reserved=True)
    backend, verify = verifier(keys, fallback)
    ids = array("Q", [0]) * args.messages
    report(phase="setup", messages=args.messages, dkim=backend, smtp_window=WINDOW)
    with Sink(args.messages, verify) as sink:
        try:
            relay = Relay("endurance", sink.server_address[1], relay="[]", extra=extra, top="max_outbound = 1\n")
            try:
                assert Path(relay.dir, "spool/LOCK/v16").is_file()
                exercise(args, relay, sink, ids)
                relay.stop()
            finally:
                relay.log.close()
        finally:
            e2e.cleanup_servers()
            sink.shutdown()
    sink.check()
    assert sink.count == args.messages and all(sink.seen)
    history(relay.config, ids)
    report(phase="verified", receipts=len(ids), smtp_messages=sink.count,
           dkim_signatures=2 * sink.count, retained_events=2 * len(ids))


if __name__ == "__main__":
    try:
        if not __debug__:
            raise RuntimeError("run without -O to enable verification")
        os.umask(0o077)
        run()
    finally:
        e2e.cleanup_servers()
        shutil.rmtree(e2e.WORK)
