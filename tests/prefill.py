#!/usr/bin/env python3
"""Run both v7 and v9 prefill crash tests using local files and loopback SMTP.

    python3 tests/prefill.py PATH_TO_BLOODMTA

The v9 run also checks the offline event export after recovery.
"""
from contextlib import closing
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import time

from api import ApiMta, BASE, DIGEST, PORT, POST, TOKEN, delivery_policy, lookup
from e2e import BIN, Receiver, WORK, cleanup_servers, message

CONFIG = f"""
[api]
port = {PORT}
username = "demo"
token_sha256 = "{DIGEST}"
sender_domains = ["example.org"]
keep_alive = true
prefill_journal = true
delivery_cpus = []
"""
SEGMENT = 8 * 1024 * 1024


def prepared(target):
    """Observe the background worker while the old segment is still active."""
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        assert not target.exists(), f"prematurely published {target.name}"
        for path in target.parent.glob(f".{target.name}.blood-tmp-*"):
            if path.stat().st_size == SEGMENT:
                return path
        time.sleep(.005)
    raise AssertionError(f"no full reservation for {target.name}")


def exercise(retain_events=False):
    layout = "v16" if retain_events else "v14"
    # Allow for two committed segments, a prefill and fresh writes on restart.
    config = CONFIG + (f"event_journal_bytes = {8 * SEGMENT}\n" if retain_events else "")
    extra, _, verify = delivery_policy(config, reserved=True)
    receipts, expected = {}, {}

    def post(client, i, status):
        key = f"prefill-{i}"
        to = f"{key}@recipient.test"
        # Ten of these dot-stuffed messages fit per segment. They cannot
        # use the reversible Base64 packing path.
        data = hashlib.shake_256(key.encode()).hexdigest(400_000)
        wire = message(key, "".join("." + data[j:j + 800] + "\r\n" for j in range(0, len(data), 800)))
        payload = json.dumps(dict(BASE, recipients=[{"email": to}], content=wire)).encode()
        headers = {"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json", "Idempotency-Key": key}
        client.request("POST", POST, payload, headers)
        with client.getresponse() as r:
            raw = r.read()
            assert r.status == status and not r.will_close, (i, r.status, raw)
            assert r.getheader("Preference-Applied") is None and int(r.getheader("Content-Length")) == len(raw)
            receipt = json.loads(raw)
        assert receipt["state"] == "queued" and len(receipt["message_ids"]) == 1
        assert receipt["request_sha256"] == hashlib.sha256(payload).hexdigest()
        if status == 201:
            assert key not in receipts
            receipts[key] = receipt
            expected[to] = wire.encode()
        else:
            assert receipts[key] == receipt

    # A passive listener never greets the MTA, so no SMTP delivery can
    # precede the crash. SIGKILL tests process recovery, not power loss.
    with socket.create_server(("127.0.0.1", 0)) as blocked:
        port = blocked.getsockname()[1]
        m = ApiMta(f"prefill-{layout}", port, relay="[]", extra=extra, env={"BLOOD_THREADS": "4"})
        spool = Path(m.dir, "spool")
        assert (spool / "LOCK" / layout).is_file()
        second = spool / "seg-0000000000000002.log"
        third = spool / "seg-0000000000000003.log"
        with closing(http.client.HTTPConnection("127.0.0.1", PORT, timeout=15)) as c:
            c.connect()
            sock = c.sock
            for i in range(7):
                post(c, i, 201)
            temp = prepared(second)
            # Pin the inode. If the foreground fallback discarded the file
            # and created another, the filesystem cannot reuse its number.
            with temp.open("rb") as pinned:
                assert lookup(c, list(receipts)) == list(receipts.values())
                for i in range(7, 11):
                    post(c, i, 201)
                assert os.path.samestat(os.fstat(pinned.fileno()), second.stat())
                assert not temp.exists() and second.stat().st_nlink == 1
            for i in range(11, 17):
                post(c, i, 201)
            orphan = prepared(third)
            post(c, 17, 201)
            m.stop(signal.SIGKILL)
            assert m.process.returncode == -signal.SIGKILL and c.sock is sock
        m.log.close()
        assert orphan.is_file() and not third.exists()

    with Receiver(0) as sink:
        cfg = Path(m.config)
        old = f"remote_port = {port}\n"
        assert cfg.read_text().count(old) == 1
        cfg.write_text(cfg.read_text().replace(old, f"remote_port = {sink.server_address[1]}\n"))
        offset = len(m.text())
        m.start()
        assert f", {len(receipts)} messages in the spool" in m.text()[offset:]
        assert not orphan.exists() and not third.exists()
        with closing(http.client.HTTPConnection("127.0.0.1", PORT, timeout=15)) as c:
            assert lookup(c, list(receipts)) == list(receipts.values())
            sock = c.sock
            for i in range(18):
                post(c, i, 200)
            # Recovery must also leave new idempotency keys usable.
            post(c, 18, 201)
            assert c.sock is sock
        sink.wait_for(len(receipts))
        m.stop()
        m.log.close()
        offset = len(m.text())
        m.start()
        assert ", 0 messages in the spool" in m.text()[offset:] and "spool damage:" not in m.text()
        with closing(http.client.HTTPConnection("127.0.0.1", PORT, timeout=15)) as c:
            assert lookup(c, list(receipts)) == list(receipts.values())
        m.stop()
        m.log.close()
        sink.shutdown()
        assert len(sink.mail) == len(receipts) == len(m.events("delivered"))
        ids = {receipt["message_ids"][0]: key + "@recipient.test" for key, receipt in receipts.items()}
        assert len(ids) == len(receipts)
        assert {event["id"]: event["to"] for event in m.events("delivered")} == ids
        if retain_events:
            data = subprocess.run([BIN, "export-events", cfg], check=True, capture_output=True, timeout=15).stdout
            events = [json.loads(line) for line in data.splitlines()]
            assert len(events) == 2 * len(ids)
            for ident, address in ids.items():
                assert [(e["event"], e["to"]) for e in events if e["id"] == ident] == [
                    ("accepted", address), ("delivered", address)]
        for sender, recipients, raw in sink.mail:
            to, = recipients
            assert sender == BASE["envelope_sender"] and raw.endswith(expected.pop(to))
            verify(raw)
        assert not expected
    print(f"ok   {layout} prefill inode rollover, abandoned reservation cleanup, 18 crash replays and 19 double-signed deliveries"
          + (", 38 exported events" if retain_events else ""))


if __name__ == "__main__":
    try:
        if not __debug__:
            raise RuntimeError("run without -O to enable verification")
        os.umask(0o077)
        exercise()
        exercise(retain_events=True)
    finally:
        cleanup_servers()
        shutil.rmtree(WORK)
