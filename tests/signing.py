#!/usr/bin/env python3
"""Check asynchronous DKIM signing and shutdown against a loopback sink. Usage: tests/signing.py BINARY"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import email
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import smtplib
import socket
import subprocess
import threading

import e2e as e


DOMAINS = ("news.example.test", "orders.example.test")


def test_keys():
    """Distinct keys make accidental reuse of the previous sender's setup observable."""
    keys, config = {}, ""
    for i, domain in enumerate(DOMAINS):
        private = Path(e.WORK, f"{i}.pem")
        public = Path(e.WORK, f"{i}.pub")
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                        "-out", private], check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", private, "-pubout", "-out", public], check=True, capture_output=True)
        selector = f"sender{i}"
        keys[domain] = selector, public
        config += f'[[dkim]]\ndomain = "{domain}"\nselector = "{selector}"\nkey_file = "{private}"\n'
    return keys, config


def message(tag, domain, rows=1):
    sender = f"sender-{tag}@{domain}"
    recipient = f"{tag}@recipient.test"
    payload = (f"From: Sender <{sender}>\r\nTo: {recipient}\r\nSubject: job {tag}\r\n\r\n"
               f".leading dot {tag}\r\n.\r\n" + (f"{tag} " + "x" * 75 + "\r\n") * rows)
    return sender, recipient, payload.encode()


def verify(m, receiver, expected, keys):
    """Match by envelope recipient, never by arrival order."""
    wanted = {recipient: (sender, payload) for sender, recipient, payload in expected}
    assert len(wanted) == len(expected) == len(receiver.mail)
    accepted = {event["to"]: event for event in m.events("accepted")}
    delivered = {event["to"]: event for event in m.events("delivered")}
    assert len(m.events("accepted")) == len(m.events("delivered")) == len(expected)
    assert accepted.keys() == delivered.keys() == wanted.keys()
    ids = set()
    for sender, recipients, raw in receiver.mail:
        assert len(recipients) == 1
        to = recipients[0]
        address, payload = wanted.pop(to)
        assert address == sender == accepted[to]["from"] and raw.endswith(payload), to
        assert accepted[to]["id"] == delivered[to]["id"], to
        msg = email.message_from_bytes(raw)
        assert len(msg.get_all("Message-ID", [])) == 1 and msg["Message-ID"] not in ids, to
        ids.add(msg["Message-ID"])
        domain = sender.split("@")[1]
        selector, public = keys[domain]
        signatures = msg.get_all("DKIM-Signature", [])
        assert len(signatures) == 1, to
        tags = dict(part.strip().split("=", 1) for part in signatures[0].split(";") if part.strip())
        assert (tags["d"], tags["s"], tags["a"]) == (domain, selector, "rsa-sha256"), to
        assert e.dkim_is_valid(raw, public), to
    assert not wanted


def envelope(sender, recipient):
    return f"MAIL FROM:<{sender}>\r\nRCPT TO:<{recipient}>\r\n".encode()


def bdat(sender, recipient, body):
    return envelope(sender, recipient) + f"BDAT {len(body)} LAST\r\n".encode() + body


def pipeline(m, i, start):
    first = message(f"data-{i}", DOMAINS[i % 2], 640 if i % 3 == 0 else 1)
    last = message(f"bdat-{i}", DOMAINS[1 - i % 2], 1 + i)
    bad = [b"Subject: missing From", b"From: x@y\r\nFROM: y@x", b"From without a colon"][i % 3]
    bad += b"\r\n\r\nmust never reach the spool\r\n"
    with smtplib.SMTP("127.0.0.1", m.port, timeout=15) as c:
        assert c.ehlo()[0] == 250 and c.has_extn("pipelining") and c.has_extn("chunking")
        c.send(envelope(*first[:2]) + b"DATA\r\n")
        assert [c.getreply()[0] for _ in range(3)] == [250, 250, 354]
        start.wait(timeout=10)
        # One write straddles three signing jobs. A failed job must not poison
        # the next job, consume its acknowledgement, or change its signing key.
        c.send(first[2].replace(b"\r\n.", b"\r\n..") + b".\r\n" +
               bdat(first[0], f"invalid-{i}@recipient.test", bad) + bdat(*last) + b"NOOP\r\n")
        replies = [c.getreply() for _ in range(8)]
        assert [code for code, _ in replies] == [250, 250, 250, 550, 250, 250, 250, 250], replies
        assert all(b"Queued" in replies[n][1] for n in (0, 6)) and replies[3][1].startswith(b"5.6.0")
    return first, last


def api_request(port, token, body, submit=False):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"Content-Type": "application/json", "Authorization": "Bearer " + token}
    if submit:
        headers["Idempotency-Key"] = "signed-api-test"
    try:
        conn.request("POST", "/v1/submissions" if submit else "/v1/validate", body=json.dumps(body), headers=headers)
        with conn.getresponse() as r:
            assert r.status == (201 if submit else 200), r.status
            return json.loads(r.read())
    finally:
        conn.close()


def concurrent(keys, config):
    token = "bm1_" + secrets.token_hex(32)
    digest = hashlib.sha256(token.encode()).hexdigest()
    port = e.free_port()
    sender, recipient = "api@" + DOMAINS[0], "api@recipient.test"
    data = {"envelope_sender": sender, "recipients": [{"email": recipient}],
            "content": {"subject": "signed api", "text": "first\n.\nlast\n"}}
    config += f'[api]\nport = {port}\nusername = "api"\ntoken_sha256 = "{digest}"\nsender_domains = ["{DOMAINS[0]}"]\n'
    with e.Receiver(e.free_port()) as receiver:
        m = e.Mta("concurrent", receiver.server_address[1], extra=config, env={"BLOOD_THREADS": "3"})
        assert api_request(port, token, data) == {"state": "valid", "recipient_count": 1}
        assert not receiver.mail and not m.events("accepted")
        count = 12
        start = threading.Barrier(count + 1)
        with ThreadPoolExecutor(count) as pool:
            jobs = [pool.submit(pipeline, m, i, start) for i in range(count)]
            start.wait(timeout=10)
            receipt = api_request(port, token, data, submit=True)
            expected = [entry for job in jobs for entry in job.result()]
        expected.append((sender, recipient, b"\r\n\r\nfirst\r\n.\r\nlast\r\n"))
        receiver.wait_for(len(expected))
        m.stop()
        m.log.close()
        verify(m, receiver, expected, keys)
        assert receipt["message_ids"] == [x["id"] for x in m.events("accepted") if x["to"] == recipient]
        raw = next(raw for _, to, raw in receiver.mail if to == [recipient])
        assert b" with HTTP id " in raw and b"\r\nSubject: signed api\r\n" in raw
        assert not e.dkim_is_valid(raw, keys[DOMAINS[1]][1])
        assert not e.dkim_is_valid(raw.replace(b"first\r\n", b"altered\r\n"), keys[DOMAINS[0]][1])
        receiver.shutdown()


def shutdown(keys, config, workers=1):
    # Hold the smart host port without listening. Every acknowledged message
    # must still be in the spool at shutdown, and be recoverable on restart.
    with socket.socket() as blocked, ExitStack() as stack:
        blocked.bind(("127.0.0.1", 0))
        port = blocked.getsockname()[1]
        m = e.Mta(f"shutdown-{workers}", port, extra=config, top=f"workers = {workers}\n",
                  env={"BLOOD_THREADS": "2"})
        expected = [message(f"stop-{i}", DOMAINS[i % 2], 3) for i in range(24)]
        clients = []
        for sender, recipient, body in expected:
            sock, reader = m.talk()
            stack.enter_context(sock)
            stack.enter_context(reader)
            sock.sendall(envelope(sender, recipient))
            assert all(reader.readline().startswith(b"250 ") for _ in range(2))
            clients.append((sock, reader, body))
        # Make all jobs readable together, without racing a sleep against the
        # workers. NOOP gives a progress marker before each final BDAT reply.
        m.process.send_signal(signal.SIGSTOP)
        try:
            assert os.WIFSTOPPED(os.waitpid(m.process.pid, os.WUNTRACED)[1])
            for sock, _, body in clients:
                sock.sendall(f"NOOP\r\nBDAT {len(body)} LAST\r\n".encode() + body)
        finally:
            m.process.send_signal(signal.SIGCONT)
        for _, reader, _ in clients:
            assert reader.readline().startswith(b"250 2.0.0 OK")
        m.stop()
        m.log.close()
        for _, reader, _ in clients:
            assert reader.readline().startswith(b"250 2.0.0 Queued")
            assert reader.readline().startswith(b"421 ") and reader.read() == b""
        assert len(m.events("accepted")) == len(expected) and not m.events("delivered")
        if workers == 1:
            assert '"event":"accepted"' in m.text().partition("BloodMTA: stopping\n")[2], "no signing work survived until SIGTERM"
            assert f"stopped, {len(expected)} messages stay in the spool" in m.text()
        else:
            assert {event["worker"] for event in m.events("accepted")} == set(range(workers))
            for worker in range(workers):
                count = sum(event["worker"] == worker for event in m.events("accepted"))
                assert f"worker {worker} stopped with {count} messages in the spool" in m.text()
    with e.Receiver(port) as receiver:
        m.start()
        receiver.wait_for(len(expected))
        m.stop()
        m.log.close()
        verify(m, receiver, expected, keys)
        receiver.shutdown()


if __name__ == "__main__":
    try:
        keys, config = test_keys()
        concurrent(keys, config)
        print("PASS signed SMTP pipelines, error isolation, concurrent HTTP submission and DKIM verification", flush=True)
        shutdown(keys, config)
        shutdown(keys, config, workers=4)
        print("PASS signing during SIGTERM and delivery after restart")
    finally:
        e.cleanup_servers()
        shutil.rmtree(e.WORK)
