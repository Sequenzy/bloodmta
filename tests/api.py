#!/usr/bin/env python3
"""Exercise the actual HTTP listener, locked spool, SMTP delivery and command line client."""
from email import policy
from email.parser import BytesParser
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from e2e import BIN, Mta, Receiver, WORK, cleanup_servers, dkim_is_valid, free_port, message

TOKEN = "bm1_" + secrets.token_hex(32)
DIGEST = hashlib.sha256(TOKEN.encode()).hexdigest()
POST = "/v1/submissions"
LOOKUP = "/v1/receipts/lookup"
PORT = free_port()
BASE = {"envelope_sender": "ann@example.org", "recipients": [{"email": "one@recipient.test"}, {"email": "two@recipient.test"}],
        "content": {"subject": "hello", "text": "a\n.\n..z\n"}}
BODY = json.dumps(BASE).encode()


class ApiMta(Mta):
    def start(self):
        super().start()
        # TCP can connect to SMTP before receipt recovery and the HTTP bind.
        # A greeting requires the server to have entered its event loop.
        with socket.create_connection(("127.0.0.1", self.port), 5) as peer, peer.makefile("rb") as stream:
            assert stream.readline().startswith(b"220 "), self.text()[-500:]


def request(path, data=None, key=None, token=TOKEN, *, prefer=None):
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=7)
    try:
        headers = {"Content-Type": "application/json"}
        if key is not None:
            headers["Idempotency-Key"] = key
        if token:
            headers["Authorization"] = "Bearer " + token
        if prefer is not None:
            headers["Prefer"] = prefer
        conn.request("GET" if data is None else "POST", path, body=data, headers=headers)
        with conn.getresponse() as r:
            body = r.read()
            assert r.getheader("Connection") == "close" and int(r.getheader("Content-Length")) == len(body)
            assert r.getheader("Preference-Applied") is None
            assert TOKEN.encode() not in body
            if r.status == 401:
                assert r.getheader("WWW-Authenticate") == "Bearer"
            if r.status == 200 and path == "/v1/metrics":
                return r.status, body
            return r.status, json.loads(body)
    finally:
        conn.close()


def lookup(conn, keys, status=200, *, token=TOKEN, key=None):
    """Reuse the caller's connection but authenticate each observation."""
    data = json.dumps(keys).encode() if not isinstance(keys, bytes) else keys
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if key is not None:
        headers["Idempotency-Key"] = key
    conn.request("POST", LOOKUP, data, headers)
    with conn.getresponse() as r:
        raw = r.read()
        assert r.status == status and r.will_close == (status >= 400)
        assert int(r.getheader("Content-Length")) == len(raw) and TOKEN.encode() not in raw
        assert r.getheader("Preference-Applied") is None
        result = json.loads(raw)
    if status != 200:
        return result["code"]
    assert set(result) == {"receipts"}
    rows = result["receipts"]
    assert [row["key"] for row in rows] == keys
    assert all(set(row) == {"key", "receipt"} for row in rows)
    return [row["receipt"] for row in rows]


def raw(data, fragment=0):
    with socket.create_connection(("127.0.0.1", PORT), 7) as sock:
        for i in range(0, len(data), fragment or len(data)):
            sock.sendall(data[i:i + (fragment or len(data))])
        r = http.client.HTTPResponse(sock)
        r.begin()
        return r.status, json.loads(r.read())


def cli(*args, data=BODY, expected_exit=0):
    proc = subprocess.run([sys.executable, str(Path(__file__).resolve().parents[1] / "tools/submit.py"),
                           "--port", str(PORT), *args], env=dict(os.environ, BLOODMTA_TOKEN=TOKEN), input=data,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=12)
    assert proc.returncode == expected_exit, (proc.returncode, proc.stdout, proc.stderr)
    return json.loads(proc.stdout)


def queue_lifecycle(config):
    """Keep one recipient deferred and let the other leave the spool."""
    # Keep one shared suffix in the log after the original recipient finishes.
    payload = "123456789" * 8 + "\n"
    body = json.dumps({**BASE, "content": {"subject": "shared", "text": payload * 400}}).encode()
    key = "queue-job"
    route = f"{POST}/{key}/queue"
    gone = "no_longer_queued_or_unknown"
    with Receiver(0) as sink:
        sink.rules["two@recipient.test"] = ["451 4.2.0 retry later"] * 100
        m = ApiMta("queue-lookup", sink.server_address[1], extra=config)
        assert request(route, token=None)[0] == 401
        assert request(route)[0] == 404
        assert request(POST + "//queue")[0] == 400
        assert request(POST + "/../queue")[0] == 400
        assert request(POST + "/a/b/queue")[0] == 400
        status, receipt = request(POST, body, key)
        assert status == 201
        assert sink.wait_for(1)[0][1] == ["one@recipient.test"]
        ids = receipt["message_ids"]
        digest = receipt["request_sha256"]

        def verify(rows):
            assert set(rows) == {"request_sha256", "lookup_limited", "messages"}
            assert rows["request_sha256"] == digest and rows["lookup_limited"] is False
            first, second = rows["messages"]
            assert first == {"recipient_index": 0, "message_id": ids[0], "state": gone,
                             "attempts": None, "due_unix": None}
            assert set(first) == set(second) and second["recipient_index"] == 1
            assert second["message_id"] == ids[1] and second["state"] == "queued"
            assert second["attempts"] >= 1 and second["due_unix"] > 0

        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            status, snapshot = request(route)
            assert status == 200
            a, b = snapshot["messages"]
            if a["state"] == gone and b["attempts"]:
                break
            time.sleep(0.01)
        verify(snapshot)
        verify(cli("queue", "--key", key))
        assert request(POST + "/" + key) == (200, receipt)
        m.stop()
        m.log.close()

        def receipt_path(account):
            return Path(m.dir, "spool", "receipts", hashlib.sha256(f"{account}\n{key}".encode()).hexdigest())

        def write(path, version, values):
            data = f"{version}\n{digest}\n{values}"
            checksum = hashlib.sha256(f"{path.name}\n{data}".encode()).hexdigest()
            path.write_text(f"{data}\n{checksum}\n")

        # A reordered spool can invalidate all hints. v1 receipts have none.
        original = receipt_path("demo")
        assert original.read_text().startswith("v2\n")
        for version, values in (("v2", f"{ids[0]}:4294967294,{ids[1]}:4294967293"), ("v1", ",".join(ids))):
            write(original, version, values)
            m.start()
            verify(request(route)[1])
            assert request(POST, body, key) == (200, receipt)
            m.stop()
            m.log.close()

        # A renamed account cannot see the previous receipt. Even an unrelated
        # checksummed receipt in this account cannot expose another tenant's IDs.
        cfg = Path(m.config)
        old = cfg.read_text()
        cfg.write_text(old.replace('username = "demo"', 'username = "other"'))
        m.start()
        assert request(route)[0] == 404
        m.stop()
        m.log.close()
        write(receipt_path("other"), "v1", ",".join(ids))
        m.start()
        assert request(route) == (409, {"code": "queue_state_unknown", "field": "queue", "retryable": False})
        m.stop()
        m.log.close()
        cfg.write_text(old)
        with sink.lock:
            sink.rules.clear()
        m.start()
        sink.wait_for(2)
        m.stop()
        m.log.close()
        m.start()
        assert all(r["state"] == gone for r in request(route)[1]["messages"])
        m.stop()
        m.log.close()
        sink.shutdown()
        assert len(sink.mail) == 2
    print("ok   queue lookup, partial retry, stale hints, old receipts, tenant isolation and drain")


def attachment_lifecycle(config):
    """Build a reproducible request, check replay, and parse each actual delivery."""
    tool = Path(__file__).resolve().parents[1] / "tools/attach.py"
    source = Path(WORK) / "дані.bin"
    content = {"subject": "Звіт за місяць", "text": "Рядок\n.\n..z\n"}
    recipients = [{"email": "one@recipient.test"}, {"email": "two@bücher.test"}]
    draft = json.dumps(dict(BASE, content=content, recipients=recipients)).encode()
    original = bytes(range(256)) * 150
    source.write_bytes(original)

    def build():
        return subprocess.run([sys.executable, tool, "--attach", source], input=draft,
                              check=True, capture_output=True, timeout=10).stdout

    with Receiver(free_port()) as sink:
        m = ApiMta("attachment", sink.server_address[1], extra=config)
        payload = build()
        assert cli(data=payload) == {"state": "valid", "recipient_count": 2}
        assert not m.events("accepted")
        receipt = cli("submit", "--key", "attachment-1", data=payload)
        assert receipt["request_sha256"] == hashlib.sha256(payload).hexdigest()
        assert receipt == cli("submit", "--key", "attachment-1", data=build())
        source.write_bytes(b"X" + original[1:])
        changed = build()
        status, problem = request(POST, changed, "attachment-1")
        assert status == 409 and problem["code"] == "idempotency_conflict"
        assert cli("submit", "--key", "attachment-1", data=changed, expected_exit=1)["code"] == problem["code"]
        assert cli("status", "--key", "attachment-1") == receipt
        sink.wait_for(2)
        m.stop()
        m.log.close()
        assert len(sink.mail) == 2 and len(m.events("accepted")) == 2
        assert {to for _, tos, _ in sink.mail for to in tos} == {"one@recipient.test", "two@xn--bcher-kva.test"}
        for _, _, raw_message in sink.mail:
            msg = BytesParser(policy=policy.default).parsebytes(raw_message)
            assert msg["Subject"] == content["subject"] and msg["From"] == BASE["envelope_sender"]
            assert msg["To"] == "undisclosed-recipients:;"
            plain = msg.get_body(preferencelist=("plain",))
            assert plain.get_payload(decode=True) == content["text"].replace("\n", "\r\n").encode()
            assert msg["Date"] and msg["Message-ID"] and "Bcc" not in msg
            assert b"recipient.test" not in raw_message
            part, = msg.iter_attachments()
            assert part.get_filename() == source.name and part.get_payload(decode=True) == original
            assert all(not part.defects for part in msg.walk())
    print("ok   MIME attachment validation, exact replay, changed bytes and two intact deliveries")


def grouped_lifecycle(config):
    """Queue a burst before poll, then re-open its receipts with grouping disabled."""
    config = config.replace("max_receipts = 3", "max_receipts = 12")
    with Receiver(0) as sink:
        m = ApiMta("grouped", sink.server_address[1], extra=config + "group_receipts = true\n")
        payloads = {f"burst-{i}": json.dumps({**BASE, "content": {"subject": f"test {i}", "text": f"{i}"}}).encode()
                    for i in range(12)}
        clients = []
        m.process.send_signal(signal.SIGSTOP)
        try:
            os.waitpid(m.process.pid, os.WUNTRACED)
            for key, body in [*payloads.items(), ("invalid", b"{}"), *list(payloads.items())[:3]]:
                client = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
                client.request("POST", POST, body, {"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json",
                                                    "Idempotency-Key": key})
                clients.append((key, client))
        finally:
            m.process.send_signal(signal.SIGCONT)
        receipts, statuses = {}, {}
        for key, client in clients:
            with client.getresponse() as r:
                reply = json.loads(r.read())
                if key == "invalid":
                    assert r.status in (422, 503)
                else:
                    assert r.status in (200, 201) and reply["request_sha256"] == hashlib.sha256(payloads[key]).hexdigest()
                    statuses.setdefault(key, []).append(r.status)
                    assert receipts.setdefault(key, reply) == reply
            client.close()
        assert all(sorted(v) == [200] * (len(v) - 1) + [201] for v in statuses.values())
        ids = [i for receipt in receipts.values() for i in receipt["message_ids"]]
        assert len(set(ids)) == len(ids) == 24
        assert request(POST, BODY, "burst-1")[1]["code"] == "idempotency_conflict"
        assert request(POST, BODY, "overflow")[1]["code"] == "receipt_limit"
        delivered = sink.wait_for(24)
        assert sorted((rcpt[0], msg.split(b"\r\n\r\n")[1]) for _, rcpt, msg in delivered) == sorted(
            (rcpt["email"], f"{i}\r\n".encode()) for i in range(12) for rcpt in BASE["recipients"])
        folder = Path(m.dir, "spool", "receipts")
        assert len(list(folder.iterdir())) == 12
        assert any(p.read_bytes().startswith(b"v3\n") for p in folder.iterdir())
        m.stop()
        m.log.close()
        path = Path(m.config)
        path.write_text(path.read_text().replace("group_receipts = true", "group_receipts = false"))
        m.start()
        for key, receipt in receipts.items():
            assert request(POST, payloads[key], key) == request(POST + "/" + key) == (200, receipt)
            status, lookup = request(f"{POST}/{key}/queue")
            assert status == 200 and [row["message_id"] for row in lookup["messages"]] == receipt["message_ids"]
        assert request(POST, BODY, "burst-1")[1]["code"] == "idempotency_conflict"
        assert len(sink.mail) == 24
        m.stop()
        m.log.close()


def delivery_policy(config, reserved=False):
    """Make two independent RSA keys and the matching wire verifier."""
    keys = [Path(WORK, f"outbound-{i}.pem") for i in range(2)]
    public = [key.with_suffix(".pub") for key in keys]
    for key, pub in zip(keys, public):
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                        "-out", key], capture_output=True, check=True)
        subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", pub], check=True)

    def verify(raw):
        # The configured signature headers do not include other DKIM signatures.
        assert raw.count(b"\r\nDKIM-Signature:") == 2
        assert raw.count(b"\r\nMessage-ID:") == 1
        assert dkim_is_valid(raw, public[0])
        assert dkim_is_valid(raw[raw.index(b"DKIM-Signature:", raw.index(b"DKIM-Signature:") + 1):], public[1])

    extra = config + "journal_receipts = true\nsign_on_delivery = true\n"
    if reserved:
        extra += "reserved_journal = true\n"
    for i, key in enumerate(keys):
        extra += f'[[dkim]]\ndomain = "example.org"\nselector = "s{i}"\nkey_file = "{key}"\n'
    return extra, keys, verify


def delivery_signing(config, reserved=False):
    """Kill after 201 but before EHLO, then verify both keys and exact replay."""
    extra, keys, verify = delivery_policy(config, reserved)
    wire = "From: ann@example.org\r\nSubject: unique\r\nContent-Transfer-Encoding: base64\r\n\r\n" + ("QUJD"*19 + "\r\n") * 650
    payload = json.dumps(dict(BASE, recipients=BASE["recipients"][:1], content=wire)).encode()
    with socket.create_server(("127.0.0.1", 0)) as blocked:
        port = blocked.getsockname()[1]
        m = ApiMta("reserved-signing" if reserved else "delivery-signing", port, relay="[]", extra=extra)
        cfg = Path(m.config)
        original = cfg.read_text()
        assert request("/v1/validate", payload)[0] == 200
        duplicate = json.dumps(dict(BASE, content="From: a\nFrom: b\n\ninvalid", recipients=BASE["recipients"][:1]))
        assert request(POST, duplicate, "malformed")[0] == 422
        assert request(POST + "/malformed")[0] == 404
        # A preference alone cannot change synchronous acceptance.
        status, receipt = request(POST, payload, "held", prefer="respond-async")
        assert status == 201
        # The event log is drained after the HTTP reply. Wait for the event
        # asserted below while the receiver still withholds its greeting.
        deadline = time.monotonic() + 5
        while '"event":"accepted"' not in m.text() and time.monotonic() < deadline:
            time.sleep(.005)
        assert len(m.events("accepted")) == 1
        m.stop(signal.SIGKILL)
        m.log.close()
        assert Path(m.dir, "spool/LOCK", "v14" if reserved else "v13").is_file()
        if reserved:
            assert next(Path(m.dir, "spool").glob("seg-*.log")).stat().st_size == 8 * 1024 * 1024
            cfg.write_text(original.replace("reserved_journal = true", "reserved_journal = false"))
            proc = subprocess.run([BIN, "serve", cfg], capture_output=True, timeout=5)
            assert proc.returncode == 1 and b"listening on" not in proc.stderr, proc.stderr
        for invalid in ("async_submissions = true", 'async_submissions = "true"\nsign_on_delivery = true'):
            cfg.write_text(original.replace("sign_on_delivery = true", invalid))
            proc = subprocess.run([BIN, "check", cfg], capture_output=True, timeout=5)
            assert proc.returncode != 0 and b"async_submissions" in proc.stderr, proc.stderr
        for change in ("async_group = 8", "async_delay_ms = 2", "async_pipeline = true", *(
                f"async_submissions = true\n{setting}" for setting in (
                    'async_pipeline = "true"',
                    "async_group = 1", "async_group = 65", 'async_group = "16"',
                    "async_delay_ms = 0", "async_delay_ms = 11", "async_delay_ms = true"))):
            cfg.write_text(original.replace("sign_on_delivery = true", "sign_on_delivery = true\n" + change))
            proc = subprocess.run([BIN, "check", cfg], capture_output=True, timeout=5)
            assert proc.returncode != 0 and b"async_" in proc.stderr, proc.stderr
        # Check both the layout lock and policy identity with live queued mail.
        for changed in (original.replace("sign_on_delivery = true", "sign_on_delivery = false"),
                        original.replace('selector = "s1"', 'selector = "other"'),
                        original.replace(str(keys[1]), str(keys[0])),
                        original.replace('["example.org"]', '["example.org", "missing.test"]')):
            cfg.write_text(changed)
            proc = subprocess.run([BIN, "serve", cfg], capture_output=True, timeout=5)
            assert proc.returncode == 1 and b"listening on" not in proc.stderr, proc.stderr
        cpus = sorted(os.sched_getaffinity(0))[:3] if hasattr(os, "sched_getaffinity") else []
        if len(cpus) >= 2 and max(cpus) < 1024:
            # Changing placement must leave queued mail and policy identity intact.
            cfg.write_text(original.replace("[api]\n", f"[api]\ndelivery_cpus = {cpus}\n"))
            m.env["BLOOD_THREADS"] = str(len(cpus))
            for args in (["check", cfg], ["check", cfg, "--json"], ["serve", cfg]):
                proc = subprocess.run([BIN, *args], env=dict(m.env, BLOOD_THREADS="1"), capture_output=True, timeout=5)
                assert proc.returncode == 1 and b"delivery_cpus" in proc.stdout + proc.stderr, proc
            subprocess.run([BIN, "check", cfg], env=m.env, capture_output=True, timeout=5, check=True)
            restricted = subprocess.run(
                [sys.executable, "-c", "import os,sys; os.sched_setaffinity(0, {int(sys.argv[1])}); "
                 "os.execv(sys.argv[2], sys.argv[2:])", str(cpus[0]), BIN, "check", cfg],
                env=m.env, capture_output=True, timeout=5)
            assert restricted.returncode == 1 and b"affinity mask" in restricted.stderr, restricted
        else:
            cpus = []
            cfg.write_text(original)
    # A connection queued before SIGKILL can still own the old port.
    # Bind the retry receiver first and retain its port across restarts.
    with Receiver(0) as sink:
        old = f"remote_port = {port}\n"
        new = f"remote_port = {sink.server_address[1]}\n"
        assert original.count(old) == cfg.read_text().count(old) == 1
        original = original.replace(old, new)
        cfg.write_text(cfg.read_text().replace(old, new))
        sink.rules["one@recipient.test"] = ["451 4.2.0 retry"]
        m.start()
        if cpus:
            pid = m.process.pid
            assert os.sched_getaffinity(pid) == {cpus[0]}
            masks = [os.sched_getaffinity(int(t.name)) for t in Path(f"/proc/{pid}/task").iterdir()]
            assert all({cpu} in masks for cpu in cpus), masks
        assert request(POST, payload, "held") == (200, receipt)
        assert request(POST, payload + b" ", "held")[1]["code"] == "idempotency_conflict"
        assert request(POST + "/held/queue")[1]["messages"][0]["state"] == "queued"
        raw = sink.wait_for(1)[0][2]
        assert raw.endswith(wire.encode()) and len(m.events("deferred")) == 1
        verify(raw)
        # Multiple recipients share the signature produced before the commit.
        assert request(POST, BODY, "both")[0] == 201
        for _, _, raw in sink.wait_for(3)[1:]:
            assert raw.endswith(b"a\r\n.\r\n..z\r\n")
            verify(raw)
        m.stop()
        m.log.close()
        assert len(sink.mail) == 3 and len(m.events("accepted")) == 3
        # The policy can change after the outstanding work is gone.
        cfg.write_text(original.replace('selector = "s1"', 'selector = "new"'))
        m.start()
        assert request(POST, payload, "held") == (200, receipt)
        m.stop()
        m.log.close()
        assert len(sink.mail) == 3
    print("ok   delivery signing, crash before EHLO, key and layout guards, retry, fanout and replay")
    if not reserved:
        async_submissions(extra, verify)
        async_submissions(extra, verify, pipeline=True)


def async_submissions(extra, verify, pipeline=False):
    """Keep one request outstanding, including a lost client after a pending response."""
    count = 40
    extra = extra.replace("max_receipts = 3", f"max_receipts = {count}\nkeep_alive = true\nasync_submissions = true\nasync_group = 32\nasync_delay_ms = 6")
    if pipeline:
        extra = extra.replace("async_group = 32", "async_pipeline = true\nasync_group = 8")
    payloads, expected, receipts = {}, {}, {}
    for i in range(count):
        to = f"async-{i}@recipient.test"
        content = message(f"order {i}", f"item {i}\r\n.\r\n..amount\r\n")
        expected[to] = content.encode()
        payloads[i] = json.dumps(dict(BASE, recipients=[{"email": to}], content=content)).encode()

    def exchange(i, data=None, *, preferences=("respond-async",), path=POST):
        key = f"async-{i}"
        client.putrequest("GET" if data is None else "POST", f"{path}/{key}" if data is None else path)
        client.putheader("Authorization", "Bearer " + TOKEN)
        if data is not None:
            client.putheader("Content-Type", "application/json")
            client.putheader("Content-Length", str(len(data)))
            client.putheader("Idempotency-Key", key)
            for value in preferences:
                client.putheader("Prefer", value)
        client.endheaders(data)
        with client.getresponse() as r:
            raw = r.read()
            reply = json.loads(raw)
            assert int(r.getheader("Content-Length")) == len(raw) and TOKEN.encode() not in raw
            applied = r.getheader("Preference-Applied")
            if r.status == 202:
                assert applied == "respond-async" and preferences == ("respond-async",)
                assert path == POST and data is not None
                assert reply == {"state": "pending", "request_sha256": hashlib.sha256(data).hexdigest()}
            else:
                assert applied is None
                if path == POST and r.status in (200, 201):
                    assert reply["state"] == "queued" and len(reply["message_ids"]) == 1
                    assert reply["request_sha256"] == hashlib.sha256(payloads[i]).hexdigest()
                    assert receipts.setdefault(i, reply) == reply
            return r.status, reply

    # A process kill leaves the kernel page cache intact. Block SMTP to avoid
    # a lost delivery verdict and require the complete written tail on restart.
    with socket.create_server(("127.0.0.1", 0)) as blocked:
        port = blocked.getsockname()[1]
        m = ApiMta("pipeline" if pipeline else "async", port, relay="[]", extra=extra)
        client = http.client.HTTPConnection("127.0.0.1", PORT, timeout=7)
        assert exchange(0, payloads[0])[0] == 202
        if pipeline:
            # Cross the early sync boundary several times on one connection.
            for i in range(8, 21):
                assert exchange(i, payloads[i])[0] in (201, 202)
        m.stop(signal.SIGKILL)
        client.close()
        m.log.close()
        if pipeline:
            # Also kill immediately after a strict reply, with the SMTP
            # greeting still withheld. No log or receipt barrier in between.
            m.start()
            client = http.client.HTTPConnection("127.0.0.1", PORT, timeout=7)
            assert exchange(21, payloads[21])[0] == 202
            assert exchange(22, payloads[22], preferences=())[0] == 201
            m.stop(signal.SIGKILL)
            client.close()
            m.log.close()

    # As in delivery_signing, a connection from before SIGKILL can still
    # own the blocked port. Bind the new receiver before configuring it.
    with Receiver(0) as sink:
        cfg = Path(m.config)
        original = cfg.read_text()
        old = f"remote_port = {port}\n"
        assert original.count(old) == 1
        cfg.write_text(original.replace(old, f"remote_port = {sink.server_address[1]}\n"))
        m.start()
        client = http.client.HTTPConnection("127.0.0.1", PORT, timeout=7)
        assert exchange(0)[0] == 200 and exchange(0, payloads[0]) == (200, receipts[0])
        if pipeline:
            for i in range(8, 23):
                assert exchange(i)[0] == 200 and exchange(i, payloads[i]) == (200, receipts[i])
        assert exchange(1, payloads[1], path="/v1/validate") == (200, {"state": "valid", "recipient_count": 1})
        assert exchange(1)[0] == 404
        assert exchange(1, b"{}")[0] == 422
        assert exchange(1, payloads[1])[0] == 202
        assert exchange(1)[0] == 200  # A lookup forces the pending group to commit.
        assert exchange(2, payloads[2])[0] == 202
        assert exchange(2, payloads[2])[0] == 200  # So does an identical submit.
        assert exchange(3, payloads[3])[0] == 202
        status, problem = exchange(3, payloads[3] + b" ")
        assert status == 409 and problem["code"] == "idempotency_conflict"
        assert exchange(3)[0] == 200
        # Preferences are per request, including on an already authenticated connection.
        assert exchange(4, payloads[4])[0] == 202
        sock = client.sock
        for i, prefs in [(5, ()), (6, ("respond-async, wait=1",)), (7, ("respond-async", "respond-async"))]:
            assert exchange(i, payloads[i], preferences=prefs)[0] == 201
            assert sock and client.sock is sock
        statuses = [exchange(i, payloads[i])[0] for i in range(23 if pipeline else 8, count)]
        assert 202 in statuses and set(statuses) <= {201, 202} and client.sock is sock
        observed = lookup(client, [f"async-{i}" for i in reversed(range(count))])
        assert client.sock is sock
        for i in range(count):
            assert exchange(i) == (200, observed[count - 1 - i])
            assert exchange(i, payloads[i]) == (200, receipts[i])
        assert len({r["message_ids"][0] for r in receipts.values()}) == count
        assert exchange(count, payloads[0])[1]["code"] == "receipt_limit"
        client.close()
        sink.wait_for(count)
        m.stop()
        m.log.close()
        assert len(sink.mail) == count
        for sender, recipients, raw in sink.mail:
            to, = recipients
            assert sender == BASE["envelope_sender"] and raw.endswith(expected.pop(to))
            verify(raw)
        assert not expected
    print(f"ok   async preference, pipeline={pipeline}, pending crash recovery, durable replay and exact signed delivery")


def journal_lifecycle(config):
    """Reuse sockets, contend for duplicate keys, then replay after SIGKILL."""
    config = config.replace("max_receipts = 3", "max_receipts = 33")
    extra = config + "keep_alive = true\njournal_receipts = true\n"
    with Receiver(0) as sink:
        m = ApiMta("journal", sink.server_address[1], relay="[]", extra=extra)
        def post(conn, i, body=BODY, close=False):
            headers = {"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json",
                       "Idempotency-Key": f"j-{i}"}
            if close:
                headers["Connection"] = "close"
            conn.request("POST", POST, body, headers)
            with conn.getresponse() as r:
                reply = json.loads(r.read())
                assert r.will_close == (close or r.status >= 400)
                return r.status, reply

        def submit(i):
            c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
            try:
                first = post(c, i)
                sock = c.sock
                assert first[0] in (200, 201) and sock
                assert post(c, i) == (200, first[1]) and c.sock is sock
                assert post(c, i, close=True) == (200, first[1]) and c.sock is None
                return i, first
            finally:
                c.close()

        with ThreadPoolExecutor(max_workers=12) as pool:
            outcomes = list(pool.map(submit, [0] * 8 + list(range(1, 33))))
        receipts = {i: r for i, (status, r) in outcomes if status == 201}
        assert len(receipts) == sum(status == 201 for _, (status, _) in outcomes) == 33
        assert all(receipts[i] == r for i, (_, r) in outcomes)
        assert len({mid for r in receipts.values() for mid in r["message_ids"]}) == 66
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=7)
        assert post(c, 0) == (200, receipts[0])
        sock = c.sock
        assert lookup(c, ["j-32", "j-33", "j-0"]) == [receipts[32], None, receipts[0]]
        many = ["x"*125 + f"{i:03d}" for i in range(128)]
        assert lookup(c, many) == [None]*128 and c.sock is sock
        assert lookup(c, ["j-0"], 401, token=None) == "unauthorized"
        assert lookup(c, ["j-0"], 400, key="unused") == "unexpected_key"
        assert lookup(c, many + ["overflow"], 422) == "invalid_key_count"
        assert lookup(c, ["j-0", "j-0"], 422) == "duplicate_key"
        assert lookup(c, ["j-0", "bad.key"], 422) == "invalid_key"
        assert lookup(c, b'["j-0"][]', 422) == "invalid_json"
        assert post(c, 0) == (200, receipts[0])
        c.request("GET", POST + "/j-0")
        with c.getresponse() as r:
            assert r.status == 401 and r.will_close
            r.read()
        assert post(c, 0, BODY+b" ")[1]["code"] == "idempotency_conflict"
        assert post(c, 33)[1]["code"] == "receipt_limit"
        c.close()
        sink.wait_for(66)
        m.stop(signal.SIGKILL)
        m.log.close()
        m.start()
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=7)
        assert lookup(c, [f"j-{i}" for i in receipts]) == list(receipts.values())
        c.request("GET", "/v1/capabilities", headers={"Authorization": "Bearer " + TOKEN})
        with c.getresponse() as r:
            assert r.status == 200 and json.load(r)["max_receipt_lookup_keys"] == 128
        assert cli("capabilities")["max_receipt_lookup_keys"] == 128
        assert cli("lookup", data=b'["j-32","j-33","j-0"]') == {"receipts": [
            {"key": "j-32", "receipt": receipts[32]}, {"key": "j-33", "receipt": None},
            {"key": "j-0", "receipt": receipts[0]}]}
        for i, receipt in receipts.items():
            assert post(c, i) == (200, receipt)
            for suffix in ("", "/queue"):
                c.request("GET", f"{POST}/j-{i}{suffix}", headers={"Authorization": "Bearer " + TOKEN})
                with c.getresponse() as r:
                    data = json.loads(r.read())
                    assert r.status == 200 and not r.will_close
                    if suffix:
                        assert [row["message_id"] for row in data["messages"]] == receipt["message_ids"]
                    else:
                        assert data == receipt
        assert len(m.events("accepted")) == 66
        m.stop()
        c.close()
        m.log.close()
    print("ok   journal keys, per-request authentication, duplicate bursts, capacity, SIGKILL and replay")


def main():
    config = f'[api]\nport = {PORT}\nusername = "demo"\ntoken_sha256 = "{DIGEST}"\nsender_domains = ["example.org"]\nmax_receipts = 3\n'
    delivery_signing(config)
    delivery_signing(config, reserved=True)
    journal_lifecycle(config)
    grouped_lifecycle(config)
    queue_lifecycle(config)
    attachment_lifecycle(config)
    with Receiver(free_port()) as sink:
        m = ApiMta("http", sink.server_address[1], extra=config)
        folder = Path(m.dir, "spool", "receipts")
        assert folder.stat().st_mode & 0o077 == 0
        for token in (None, "bm1_" + "0" * 64, DIGEST):
            assert request("/v1/capabilities", token=token)[0] == 401
        assert request("/v1/health") == (200, {"live": True, "ready": True})
        capabilities = cli("capabilities")
        assert capabilities["max_request_bytes"] == 1048576
        assert capabilities["max_receipt_lookup_keys"] == 0
        assert request("/v1/capabilities")[1]["max_receipt_lookup_keys"] == 0
        assert request(LOOKUP, b'["key"]')[0] == 404
        assert cli("lookup", data=b'["key"]', expected_exit=1)["code"] == "not_found"
        assert cli() == {"state": "valid", "recipient_count": 2}
        assert request(POST, BODY)[0] == 400
        assert request(POST + "/absent")[0] == 404
        assert request(POST + "/../escape")[0] == 400
        assert request(POST, b"{}", "bad")[0] == 422
        assert request(POST, json.dumps(dict(BASE, envelope_sender="me@other.test")), "bad")[0] == 403
        assert request(POST, json.dumps(dict(BASE, content={"subject": "a\r\nBcc: other", "text": ""})), "bad")[0] == 422
        assert request(POST, json.dumps(dict(BASE, content="Received: loop\n" * 101 + "From: ann@example.org\n\nHi")), "bad")[0] == 422
        head = (f"POST /v1/validate HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\n"
                f"Content-Type: application/json\r\nContent-Length: {len(BODY)}\r\n").encode()
        assert raw(head + b"\r\n" + BODY, 3)[0] == 200
        unauthorized = head.replace(TOKEN.encode(), b"expired").replace(str(len(BODY)).encode() + b"\r\n", b"1048576\r\n")
        assert raw(unauthorized + b"\r\n")[0] == 401  # no body sent
        idn = dict(BASE, recipients=[{"email": "user@bücher.test"}])
        assert request("/v1/validate", json.dumps(idn))[0] == 200
        idn["recipients"].append({"email": "user@xn--bcher-kva.test"})
        assert request("/v1/validate", json.dumps(idn))[1]["code"] == "duplicate_recipient"
        assert raw(head + b"Content-Length: 0\r\n\r\n")[0] == 400
        assert raw(head + b"Transfer-Encoding: chunked\r\n\r\n")[0] == 400
        assert raw(head.replace(str(len(BODY)).encode() + b"\r\n", b"1048577\r\n") + b"\r\n")[0] == 413
        assert not list(folder.iterdir()) and not sink.mail
        # A partial HTTP request must not block a complete SMTP conversation.
        with socket.create_connection(("127.0.0.1", PORT), 5) as slow:
            slow.sendall(head[:30])
            m.send("ann@example.org", ["smtp@recipient.test"], message("smtp"))
            assert sink.wait_for(1)[0][1] == ["smtp@recipient.test"]
        with ThreadPoolExecutor(8) as pool:
            replies = list(pool.map(lambda _: request(POST, BODY, "key1"), range(8)))
        assert sorted(status for status, _ in replies) == [200] * 7 + [201], replies
        receipt = replies[0][1]
        assert receipt["request_sha256"] == hashlib.sha256(BODY).hexdigest()
        assert len(set(receipt["message_ids"])) == 2 and all(r == receipt for _, r in replies)
        assert cli("submit", "--key", "key1") == cli("status", "--key", "key1") == receipt
        assert request(POST, BODY + b" ", "key1") == (409, {"code": "idempotency_conflict", "field": "idempotency_key", "retryable": False})
        batch = sink.wait_for(3)[1:]
        assert sorted(rcpts for _, rcpts, _ in batch) == [["one@recipient.test"], ["two@recipient.test"]]
        for _, _, body in batch:
            assert b" with HTTP id " in body and b"\r\nDate: " in body and b"\r\nMessage-ID:" in body
            assert b"recipient.test" not in body and body.endswith(b"a\r\n.\r\n..z\r\n"), body
        assert {e["id"] for e in m.events("accepted") if e["to"] != "smtp@recipient.test"} == set(receipt["message_ids"])
        # Leave time for the outgoing finish commit before killing this process.
        time.sleep(0.2)
        m.stop(signal.SIGKILL)
        m.log.close()
        temp = folder / ("." + "a" * 64 + ".blood-tmp-123-456")
        temp.write_bytes(b"unfinished")
        keep = folder / "notes"
        keep.write_bytes(b"keep")
        m.start()
        assert not temp.exists() and keep.read_bytes() == b"keep"
        assert request(POST + "/key1") == request(POST, BODY, "key1") == (200, receipt)
        content = "From: Ann <ann@example.org>\nDate: Wed, 10 Jun 2026 10:00:00 +0000\nSubject: raw\n\nraw\n"
        data = json.dumps(dict(BASE, content=content, recipients=BASE["recipients"][:1])).encode()
        assert request(POST, data, "raw")[0] == 201
        got = sink.wait_for(4)[3][2]
        assert got.count(b"\r\nDate:") == 1 and got.endswith(content.replace("\n", "\r\n").encode()), got
        # Lose a response. The client may look up the original key without re-enqueueing.
        wire = head.replace(b"/v1/validate", POST.encode()).replace(str(len(BODY)).encode() + b"\r\n", str(len(data)).encode() + b"\r\n")
        with socket.create_connection(("127.0.0.1", PORT), 5) as lost:
            lost.sendall(wire + b"Idempotency-Key: lost\r\n\r\n" + data)
        sink.wait_for(5)
        assert request(POST + "/lost") == request(POST, data, "lost")
        assert request(POST, data, "fourth")[1]["code"] == "receipt_limit"
        assert request("/v1/health") == (503, {"live": True, "ready": False})
        assert b"blodmta_receipts 3\n" in request("/v1/metrics")[1]
        assert request("/v1/validate", BODY)[0] == 200
        assert TOKEN not in m.text() and DIGEST not in m.text()
        for file in folder.iterdir():
            assert TOKEN.encode() not in file.read_bytes() and b"example.org" not in file.read_bytes()
        m.stop()
        m.log.close()
        # Simulate both a crash after a durable intent and corrupted metadata.
        path = folder / hashlib.sha256(b"demo\nkey1").hexdigest()
        assert path.is_file()
        intent = f'v1\n{receipt["request_sha256"]}\npending'
        checksum = hashlib.sha256(f"{path.name}\n{intent}".encode()).hexdigest()
        path.write_text(f"{intent}\n{checksum}\n")
        (folder / hashlib.sha256(b"demo\nraw").hexdigest()).write_bytes(b"damaged")
        m.start()
        for key, body in (("key1", BODY), ("raw", data)):
            assert request(POST + "/" + key) == request(POST, body, key) == (409, {"code": "outcome_unknown", "field": "idempotency_key", "retryable": False})
            assert request(POST + "/" + key + "/queue") == request(POST + "/" + key)
        m.stop()
        m.log.close()
        assert len(sink.mail) == 5, len(sink.mail)
    print("ok   HTTP authorization, framing, validation, concurrency, retries, CLI, delivery, restart and damaged receipts")


if __name__ == "__main__":
    try:
        main()
    finally:
        cleanup_servers()
    shutil.rmtree(WORK)
