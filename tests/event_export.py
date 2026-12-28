#!/usr/bin/env python3
"""Exercise v8 and v9 admission, restart and offline export with synthetic loopback deliveries."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess

from api import ApiMta, BASE, DIGEST, PORT, POST, TOKEN, delivery_policy, request
from e2e import BIN, WORK, Receiver, cleanup_servers, free_port
from queue_admin import eventually as wait_for
from receipt_monitor import monitor

SEGMENT = 8 * 1024 * 1024


def export(config, status=0, output=subprocess.PIPE):
    proc = subprocess.run([BIN, "export-events", config], stdout=output, stderr=subprocess.PIPE, timeout=15)
    assert TOKEN.encode() not in proc.stderr + (proc.stdout or b"")
    assert proc.returncode == status, (proc.returncode, proc.stderr)
    if status:
        assert not proc.stdout
    return proc.stdout


def preflight(extra, layout):
    config = Path(WORK, "preflight.toml")
    spool = Path(WORK, f"missing-{layout}")
    config.write_text(f'hostname = "mx.example.org"\nlisten = ["127.0.0.1:{free_port()}"]\n'
                      f'relay_from = []\nspool = "{spool}"\n' + extra)
    export(config, 1)
    assert not spool.exists()
    (spool / "LOCK").mkdir(parents=True)
    (spool / "LOCK" / "v6").touch()
    export(config, 1)
    assert [item.name for item in (spool / "LOCK").iterdir()] == ["v6"]


def refuse_other_layout(config, reserved, budget):
    wrong = config.with_name("wrong-layout.toml")
    source = config.read_text()
    if reserved:
        source = source.replace("reserved_journal = true\n", "")
    else:
        # A v9 configuration needs more than one 8 MiB segment for admission.
        source = source.replace(f"event_journal_bytes = {budget}",
                                f"event_journal_bytes = {2 * SEGMENT}\nreserved_journal = true")
    wrong.write_text(source)
    subprocess.run([BIN, "check", wrong], check=True, capture_output=True, timeout=5)
    export(wrong, 1)
    # Both listeners are free here. Opening the incompatible layout must
    # fail even though this is a valid configuration for an empty spool.
    result = subprocess.run([BIN, "serve", wrong], capture_output=True, timeout=5)
    assert result.returncode == 1, (result.returncode, result.stderr)


def verify_export(config, receipts):
    data = export(config)
    assert data.endswith(b"\n") and export(config) == data
    rows = [json.loads(line) for line in data.splitlines()]
    assert len(rows) == 2 * len(receipts)
    for key, (_, receipt) in receipts.items():
        ident, = receipt["message_ids"]
        events = [row for row in rows if row["id"] == ident]
        assert [row["event"] for row in events] == ["accepted", "delivered"]
        assert all(row["to"] == key + "@recipient.test" for row in events)
        assert events[0]["from"] == BASE["envelope_sender"] and events[1]["reply"].startswith("250 ")
    read, write = os.pipe()
    os.close(read)
    with os.fdopen(write, "wb") as stream:
        export(config, 1, stream)
    if Path("/dev/full").is_char_device():
        with open("/dev/full", "wb") as stream:
            export(config, 1, stream)
    # Neither a complete nor an interrupted read consumes any events.
    assert export(config) == data
    return data


def exercise(reserved=False):
    layout = "v16" if reserved else "v15"
    # v8 crosses 1 MiB with the second message. In v9 the first fourteen
    # messages fit in the startup reservation. The fifteenth needs a second
    # segment, charging the full 16 MiB even after all deliveries finish.
    budget = 2 * SEGMENT if reserved else 1024 * 1024
    keys = "abcdefghijklmno" if reserved else "ab"
    config = f'''[api]
port = {PORT}
username = "demo"
token_sha256 = "{DIGEST}"
sender_domains = ["example.org"]
event_journal_bytes = {budget}
'''
    extra, _, verify = delivery_policy(config, reserved)
    preflight(extra, layout)
    with Receiver(0) as sink:
        mta = ApiMta(f"export-{layout}", sink.server_address[1], relay="[]", extra=extra)
        config = Path(mta.config)
        spool = Path(mta.dir, "spool")
        assert (spool / "LOCK" / layout).is_file()
        assert request("/v1/health")[0] == 200
        initial = SEGMENT if reserved else 0
        charge = f"blodmta_event_journal_charged_bytes {initial}".encode()
        assert charge in request("/v1/metrics")[1].splitlines()
        assert monitor("--journal-reserve-bytes", str(budget - initial))["code"] == "capacity_ok"
        assert monitor("--journal-reserve-bytes", str(budget - initial + 1), status=1) == {
            "code": "insufficient_journal_capacity"}
        export(config, 1)
        receipts, expected = {}, {}
        for key in keys:
            if reserved:
                assert [path.stat().st_size for path in spool.glob("seg-*.log")] == [SEGMENT]
            raw = "From: a@example.org\r\nSubject: unique\r\n\r\n" + (key * 900 + "\r\n") * 640
            address = key + "@recipient.test"
            payload = json.dumps(dict(BASE, recipients=[{"email": address}], content=raw)).encode()
            status, receipt = request(POST, payload, key, prefer="respond-async")
            assert status == 201 and receipt["request_sha256"] == hashlib.sha256(payload).hexdigest()
            assert receipt["state"] == "queued" and len(receipt["message_ids"]) == 1
            receipts[key] = payload, receipt
            expected[address] = raw.encode()
        assert len({receipt["message_ids"][0] for _, receipt in receipts.values()}) == len(keys)
        if reserved:
            assert [path.stat().st_size for path in spool.glob("seg-*.log")] == [SEGMENT, SEGMENT]
        assert request("/v1/health") == (503, {"live": True, "ready": False})
        gauges = request("/v1/metrics")[1].splitlines()
        assert b"blodmta_event_journal_full 1" in gauges
        assert f"blodmta_event_journal_limit_bytes {budget}".encode() in gauges
        assert monitor(status=1) == {"code": "event_journal_full"}
        assert request(POST, b"{}", "overflow") == (503, dict(code="event_journal_full", field="request", retryable=True))
        assert request(POST + "/overflow")[0] == 404
        for key, (payload, receipt) in receipts.items():
            assert request(POST, payload, key) == (200, receipt)
            assert request(POST, payload + b" ", key)[0] == 409
        sink.wait_for(len(keys))
        wait_for(lambda: b"blodmta_queued_messages 0\n" in request("/v1/metrics")[1])
        export(config, 1)
        mta.stop()
        mta.log.close()
        refuse_other_layout(config, reserved, budget)
        # Both listeners are unavailable even though the spool lock is free.
        with socket.create_server(("127.0.0.1", PORT)), socket.create_server(("127.0.0.1", mta.port)):
            disabled = Path(WORK, "disabled.toml")
            disabled.write_text(config.read_text().replace(f"event_journal_bytes = {budget}", ""))
            export(disabled, 1)
            data = verify_export(config, receipts)
        mta.start()
        assert request("/v1/health")[0] == 503
        total = sum(path.stat().st_size for path in spool.glob("seg-*.log"))
        assert total >= budget
        assert f"blodmta_event_journal_charged_bytes {total}".encode() in request("/v1/metrics")[1].splitlines()
        for key, (payload, receipt) in receipts.items():
            assert request(POST + "/" + key) == request(POST, payload, key) == (200, receipt)
        mta.stop()
        mta.log.close()
        sink.shutdown()
        assert len(sink.mail) == len(keys)
        for sender, addresses, message in sink.mail:
            address, = addresses
            assert sender == BASE["envelope_sender"] and message.endswith(expected.pop(address))
            verify(message)
        assert not expected and export(config) == data
    print(f"ok   {layout} threshold, full restart, replay, locked writer, layout refusal, offline export, failed output, "
          f"{len(keys)} deliveries, {2 * len(keys)} DKIM signatures, {2 * len(keys)} journal events")


if __name__ == "__main__":
    try:
        if not __debug__:
            raise RuntimeError("run without -O to enable verification")
        os.umask(0o077)
        exercise()
        exercise(reserved=True)
    finally:
        cleanup_servers()
        shutil.rmtree(WORK)
