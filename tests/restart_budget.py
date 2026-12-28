#!/usr/bin/env python3
"""A clean v9 restart must leave the same capacity as continuous operation."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil

if not __debug__:
    raise RuntimeError("assertions required")
import api
from queue_admin import eventually
from event_export import export

BUDGET = 64 << 20
SETTINGS = f"""[api]
port = {api.PORT}
username = "demo"
token_sha256 = "{api.DIGEST}"
sender_domains = ["example.org"]
event_journal_bytes = {BUDGET}
"""


def charge():
    status, metrics = api.request("/v1/metrics")
    assert status == 200
    return int(re.search(rb"^blodmta_event_journal_charged_bytes ([0-9]+)$", metrics, re.M)[1])


def experiment(mode, extra, verify):
    receipts, rows, expected = {}, [], {}
    with api.Receiver(0) as sink:
        mta = api.ApiMta(mode, sink.server_address[1], relay="[]", extra=extra)
        spool = Path(mta.dir, "spool")
        assert (spool / "LOCK" / "v11").is_file()
        for i in range(10):
            if i and mode != "continuous":
                mta.start()
            ready, _ = api.request("/v1/health")
            before = charge()
            for key, (body, receipt) in receipts.items():
                assert api.request(api.POST, body, key) == (200, receipt)
            assert charge() == before
            status = None
            if mode != "idle":
                key = f"test{i}"
                to = f"{key}@example.test"
                text = f"hi-{i}"
                body = json.dumps(dict(api.BASE, recipients=[{"email": to}],
                                       content={"subject": key, "text": text})).encode()
                status, result = api.request(api.POST, body, key)
                assert status == 201, (mode, i, status, result)
                assert ready == 200 and result["state"] == "queued"
                assert result["request_sha256"] == hashlib.sha256(body).hexdigest()
                ident, = result["message_ids"]
                assert ident.isdecimal() and int(ident) > 0
                receipts[key] = (body, result)
                expected[to] = text.encode() + b"\r\n"
                sink.wait_for(len(receipts))
                eventually(lambda: b"blodmta_queued_messages 0\n" in api.request("/v1/metrics")[1])
            segments = list(spool.glob("seg-*.log"))
            after = charge()
            file_bytes = sum(item.stat().st_size for item in segments)
            assert file_bytes == after
            rows.append(dict(step=i + 1, health_before=ready, post_status=status,
                             charged_before=before, charged_after=after, segments=len(segments)))
            if mode != "continuous" or i == 9:
                mta.stop()
                mta.log.close()
        sink.shutdown()
        assert len(sink.mail) == len(receipts)
        for sender, (address,), raw in sink.mail:
            assert sender == api.BASE["envelope_sender"] and raw.endswith(expected.pop(address))
            verify(raw)
        assert not expected
        events = [json.loads(line) for line in export(mta.config).splitlines()]
        assert len(events) == 2 * len(receipts)
        assert len({r["message_ids"][0] for _, r in receipts.values()}) == len(receipts)
        for key, (_, receipt) in receipts.items():
            assert [(e["id"], e["event"]) for e in events if e["to"] == key + "@example.test"] == [
                (receipt["message_ids"][0], kind) for kind in ("accepted", "delivered")]
        return dict(rows=rows, deliveries=len(sink.mail), verified_signatures=2 * len(sink.mail),
                    events=len(events))


if __name__ == "__main__":
    try:
        os.umask(0o077)
        extra, _, verify = api.delivery_policy(SETTINGS, True)
        results = {mode: experiment(mode, extra, verify) for mode in ("continuous", "restart", "idle")}
        for mode, data in results.items():
            assert data["deliveries"] == (0 if mode == "idle" else 10)
            assert all(row["health_before"] == 200 and row["segments"] == 1
                       and row["charged_before"] == row["charged_after"] == 8 << 20 for row in data["rows"])
        print("ok   v11 continuous, clean restart and idle restart held one segment, 40 signatures verified")
    finally:
        api.cleanup_servers()
        shutil.rmtree(api.WORK)
