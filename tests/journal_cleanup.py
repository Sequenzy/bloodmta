#!/usr/bin/env python3
"""Exercise v10 and v11 automatic journal cleanup, compaction, multi-consumer acks, SIGKILL and tampering."""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import time

from api import BASE, DIGEST, PORT, POST, TOKEN, delivery_policy, request
from e2e import BIN, WORK, free_port
from live_feed import QuickPeer, inbox
from queue_admin import ADMIN, ADMIN_HASH, admin, eventually
from retained_crash import HOST, TEMPORARY, TOOLS, address, serve

SEGMENT = 8 * 1024 * 1024
ACK_PATH = "/api/admin/events/v1/ack"
FEED_PATH = "/api/admin/events/v1/"


def parse_metrics():
    status, raw = request("/v1/metrics")
    assert status == 200, (status, raw)
    out = {}
    for line in raw.decode("ascii").splitlines():
        if line.startswith("blodmta_"):
            k, v = line.split()
            out[k] = int(v)
    return out


def submit_sized(key, payload_bytes):
    # Ensure distinct non-compressible body per key so segments fill predictably.
    chunk = (hashlib.sha256(key.encode()).hexdigest() + "\r\n")
    repeats = max(1, payload_bytes // len(chunk))
    raw = (f"From: Ann <ann@example.org>\r\nTo: {address(key)}\r\nSubject: {key}\r\n"
           f"Message-ID: <{key}@example.org>\r\n\r\n" + chunk * repeats)
    body = json.dumps(dict(BASE, recipients=[{"email": address(key)}], content=raw)).encode()
    status, result = request(POST, body, key)
    return status, body, result


def configure_cleanup(root, smtp_port, reserved, budget, retention=0, kumo_static=False):
    extra_lines = f'''[api]
port = {PORT}
username = "demo"
token_sha256 = "{DIGEST}"
admin_token_sha256 = "{ADMIN_HASH}"
sender_domains = ["example.org"]
event_journal_bytes = {budget}
'''
    if retention:
        extra_lines += f"event_retention_seconds = {retention}\n"
    if kumo_static:
        extra_lines += "kumo_static = true\n"
    extra, _, verify = delivery_policy(extra_lines, reserved)
    config = root / "relay.toml"
    config.write_text(f'''hostname = "mx.relay.test"
listen = ["127.0.0.1:{free_port()}"]
relay_from = []
spool = "{root}/spool"
smart_host = "127.0.0.1"
remote_port = {smtp_port}
max_outbound = 1
[limits]
backoff_seconds = 1
[retry]
first_seconds = 1
longest_seconds = 2
{extra}''')
    return config, verify


def export_raw(config, expected_status=0):
    proc = subprocess.run([BIN, "export-events", config], capture_output=True, timeout=20)
    assert TOKEN.encode() not in proc.stdout + proc.stderr
    assert ADMIN.encode() not in proc.stdout + proc.stderr
    assert proc.returncode == expected_status, (proc.returncode, proc.stderr)
    return proc.stdout, proc.stderr


def exercise_layout(reserved):
    layout = "v11" if reserved else "v10"
    budget = 2 * SEGMENT if reserved else 2 * 1024 * 1024
    msg_bytes = 600_000 if reserved else 200_000
    root = Path(WORK, "cleanup-" + layout)
    root.mkdir()
    spool = root / "spool"
    receipts = {}

    with QuickPeer(0) as sink, inbox(root) as (inbox_port, env):
        smtp_port = sink.server_address[1]
        config, verify = configure_cleanup(root, smtp_port, reserved, budget)
        live_cmd = [sys.executable, "-B", TOOLS / "live_events.py", "--state", root / "live",
                    "--api-port", str(PORT), "--port", str(inbox_port), "--ack", "--ack-consumer", "live"]

        def run_live(init=False):
            args = ["--once"] + (["--init"] if init else [])
            proc = subprocess.run(live_cmd + args, env=env, capture_output=True, timeout=30)
            assert proc.returncode == 0 and not proc.stderr, (proc.returncode, proc.stdout, proc.stderr)
            return json.loads(proc.stdout)

        # Defer "stuck" repeatedly until we release it after Segment 1 is compacted and reclaimed.
        sink.rules = {address("stuck"): [TEMPORARY] * 20}
        sink.release.set()
        try:
            with serve(config) as proc:
                assert (spool / "LOCK" / layout).is_file()
                # Auth check on ack endpoint.
                admin(ACK_PATH, token=TOKEN, status=401)

                # Submit "stuck" first so it lives in Segment 1.
                st, body, rec = submit_sized("stuck", 4096)
                assert st == 201, (st, rec)
                receipts["stuck"] = (body, rec)

                # Fill until event_journal_full (503).
                idx = 0
                while True:
                    key = f"msg-{idx}"
                    st, body, rec = submit_sized(key, msg_bytes)
                    if st == 503:
                        assert rec["code"] == "event_journal_full", rec
                        break
                    assert st == 201, (st, rec)
                    receipts[key] = (body, rec)
                    idx += 1
                    assert idx < 40, "did not reach event_journal_full"

                # Wait until every message except "stuck" has been delivered.
                eventually(lambda: parse_metrics()["blodmta_queued_messages"] == 1)
                m = parse_metrics()
                assert m["blodmta_event_journal_full"] == 1
                assert m["blodmta_event_journal_acked_cursor"] == 0
                assert m["blodmta_event_journal_reclaimable_bytes"] == 0
                assert m["blodmta_event_journal_oldest_event_seconds"] > 0
                assert m["blodmta_event_journal_floor_cursor"] == 0
                assert request("/v1/health") == (503, {"live": True, "ready": False})

                # Register a slow second consumer at cursor 1 before live_events acks.
                ack_state = admin(ACK_PATH)
                stream = ack_state["stream"]
                assert ack_state["acknowledged"] == 0 and ack_state["floor"] == 0
                admin(ACK_PATH, {"stream": stream, "cursor": 1, "consumer": "slow"})
                # Regression fails with 409; exact repeat succeeds with 200.
                admin(ACK_PATH, {"stream": stream, "cursor": 0, "consumer": "slow"}, status=409)
                admin(ACK_PATH, {"stream": stream, "cursor": 1, "consumer": "slow"}, status=200)

                # Run live_events.py --ack: delivers all events to signed inbox and acks consumer "live".
                live_row = run_live(init=True)
                assert live_row["caught_up"] and live_row["pending"] == 0
                live_cursor = live_row["cursor"]
                ack_state = admin(ACK_PATH)
                assert ack_state["acknowledged"] == 1, ack_state  # slowest consumer decides!
                assert parse_metrics()["blodmta_event_journal_acked_cursor"] == 1
                assert parse_metrics()["blodmta_event_journal_reclaimable_bytes"] == 0

                # Remove the slow consumer so "live" becomes the effective floor -> compaction + reclaim!
                admin(ACK_PATH, {"stream": stream, "consumer": "slow"}, delete=True)
                eventually(lambda: parse_metrics()["blodmta_event_journal_floor_cursor"] > 0)
                eventually(lambda: request("/v1/health")[0] == 200)

                m2 = parse_metrics()
                floor = m2["blodmta_event_journal_floor_cursor"]
                assert floor > 0 and m2["blodmta_event_journal_bytes"] < budget
                assert m2["blodmta_event_journal_full"] == 0
                assert m2["blodmta_queued_messages"] == 1  # "stuck" was compacted forward and stays live!
                assert (spool / "event-floor-v1").is_file()
                assert (spool / "event-ack-v1").is_file()
                assert (spool / "receipts-0000000000000001.log").is_file()
                assert not (spool / "seg-0000000000000001.log").exists()

                # Live feed returns 410 Gone for reclaimed cursor 0, and 200 OK at floor.
                gone = admin(FEED_PATH + "0", status=410)
                assert gone["code"] == "events_reclaimed" and gone["floor"] == floor and gone["stream"] == stream
                page = admin(FEED_PATH + str(floor), status=200)
                assert page["start"] == floor and page["stream"] == stream

                # Every old receipt from reclaimed Segment 1 still replays identically and detects conflicts.
                for key, (body, rec) in receipts.items():
                    assert request(POST, body, key) == (200, rec)
                    assert request(POST + "/" + key) == (200, rec)
                    assert request(POST, body + b" ", key)[0] == 409

                # New mail is accepted again and delivered; release "stuck" too, then SIGKILL!
                sink.rules.clear()
                for extra_i in range(3):
                    key = f"after-{extra_i}"
                    st, body, rec = submit_sized(key, 4096)
                    assert st == 201, (st, rec)
                    receipts[key] = (body, rec)

                # Wait for "stuck" and all new messages to be delivered, then SIGKILL mid-lifecycle.
                eventually(lambda: parse_metrics()["blodmta_queued_messages"] == 0)
                proc.kill()
                assert proc.wait(5) == -signal.SIGKILL

            # Restart after SIGKILL on real disk!
            with serve(config) as proc:
                m3 = parse_metrics()
                assert m3["blodmta_queued_messages"] == 0
                assert m3["blodmta_event_journal_floor_cursor"] == floor
                assert m3["blodmta_event_journal_acked_cursor"] == live_cursor
                # All historical receipts still replay after SIGKILL + restart!
                for key, (body, rec) in receipts.items():
                    assert request(POST, body, key) == (200, rec)
                # live_events.py --ack handles 410 Gone rewind after SIGKILL + restart cleanly!
                final_live = run_live(init=False)
                assert final_live["caught_up"] and final_live["pending"] == 0 and final_live["active"] == 0
                proc.terminate()
                assert proc.wait(15) == 0

            # Verify every single message (including compacted "stuck") was delivered with valid DKIM!
            delivered_keys = set()
            for sender, (rcpt,), raw in sink.mail:
                assert sender == BASE["envelope_sender"]
                verify(raw)
                delivered_keys.add(rcpt.split("@")[0])
            assert delivered_keys == set(receipts), (delivered_keys ^ set(receipts))

            # Verify signed inbox received accepted + delivered for every single key, with no duplicate accepted!
            with closing(sqlite3.connect((root / "inbox/receiver.sqlite3").as_uri() + "?mode=ro", uri=True)) as db:
                rows = [json.loads(r[0]) for r in db.execute("SELECT record FROM events ORDER BY seq")]
            accepted_ids = [r["id"] for r in rows if r["event"] == "accepted"]
            delivered_ids = [r["id"] for r in rows if r["event"] == "delivered"]
            expected_ids = {rec["message_ids"][0] for _, rec in receipts.values()}
            assert len(accepted_ids) == len(expected_ids) and set(accepted_ids) == expected_ids
            assert len(delivered_ids) == len(expected_ids) and set(delivered_ids) == expected_ids

            # Offline export-events succeeds after cleanup and reports cleanup boundary on stderr!
            out, err = export_raw(config, expected_status=0)
            summary = json.loads(err.decode("utf-8"))
            assert summary["stream"] == stream and summary["reclaimed_through_segment"] >= 1
            assert summary["first_retained_cursor"] == floor and summary["reclaimed_events"] > 0
            retained_rows = [json.loads(line) for line in out.splitlines()]
            assert len(retained_rows) + summary["reclaimed_events"] == len(rows)

            # Tamper checks: deleting/corrupting floor, ack, archive, or oldest retained segment fails export & serve!
            first_seg = spool / f"seg-{summary['first_retained_segment']:016x}.log"
            for target in (spool / "event-floor-v1", spool / "event-ack-v1",
                           spool / "receipts-0000000000000001.log", first_seg):
                saved = target.read_bytes()
                try:
                    target.unlink()
                    export_raw(config, expected_status=1)
                    if target != first_seg:
                        bad = bytearray(saved)
                        bad[len(bad) // 2] ^= 0x55
                        target.write_bytes(bytes(bad))
                        export_raw(config, expected_status=1)
                finally:
                    target.write_bytes(saved)
            # Healthy again once restored!
            export_raw(config, expected_status=0)
        finally:
            sink.release.set()
            sink.shutdown()
    print(f"ok   {layout} automatic cleanup, compaction, multi-consumer ack, 410 rewind, SIGKILL recovery, "
          f"tamper rejection ({len(receipts)} receipts)")


def exercise_retention():
    root = Path(WORK, "cleanup-retention")
    root.mkdir()
    with QuickPeer(0) as sink:
        config, _ = configure_cleanup(root, sink.server_address[1], False, 1024 * 1024, retention=3)
        sink.release.set()
        try:
            with serve(config) as proc:
                for i in range(4):
                    st, _, _ = submit_sized(f"ret-{i}", 260_000)
                    if st == 503:
                        break
                    assert st == 201
                eventually(lambda: parse_metrics()["blodmta_queued_messages"] == 0)
                ack_state = admin(ACK_PATH)
                admin(ACK_PATH, {"stream": ack_state["stream"], "cursor": ack_state["head"], "consumer": "c"})
                # Immediately after ack, minimum retention (3s) holds segments back.
                assert parse_metrics()["blodmta_event_journal_floor_cursor"] == 0
                assert parse_metrics()["blodmta_event_journal_reclaimable_bytes"] == 0
                # After retention expires, relay automatically reclaims.
                eventually(lambda: parse_metrics()["blodmta_event_journal_floor_cursor"] > 0)
                proc.terminate()
                assert proc.wait(15) == 0
        finally:
            sink.release.set()
            sink.shutdown()
    print("ok   v10 minimum retention window (3s) holds acknowledged segments until expiry")


def exercise_legacy():
    for reserved in (False, True):
        marker = "v9" if reserved else "v8"
        root = Path(WORK, "legacy-" + marker)
        spool = root / "spool"
        (spool / "LOCK").mkdir(parents=True)
        (spool / "LOCK" / marker).touch()
        os.chmod(spool, 0o700)
        os.chmod(spool / "LOCK", 0o700)
        with QuickPeer(0) as sink:
            budget = 2 * SEGMENT if reserved else 1024 * 1024
            config, _ = configure_cleanup(root, sink.server_address[1], reserved, budget)
            sink.release.set()
            try:
                with serve(config) as proc:
                    assert (spool / "LOCK" / marker).is_file()
                    assert not (spool / "LOCK" / ("v11" if reserved else "v10")).exists()
                    st, _, _ = submit_sized("leg-0", 4096)
                    assert st == 201
                    eventually(lambda: parse_metrics()["blodmta_queued_messages"] == 0)
                    ack_state = admin(ACK_PATH)
                    bad = admin(ACK_PATH, {"stream": ack_state["stream"], "cursor": ack_state["head"]}, status=409)
                    assert bad["code"] == "layout_not_reclaimable", bad
                    proc.terminate()
                    assert proc.wait(15) == 0
                out, err = export_raw(config, expected_status=0)
                assert len(out.splitlines()) == 2 and not err
            finally:
                sink.release.set()
                sink.shutdown()
    print("ok   existing v8 and v9 spools remain untouched and refuse cleanup")


def parse_admin_metrics():
    text = admin("/metrics")
    assert text.endswith("\n") and "\r" not in text
    current = None
    result = {}
    for line in text.splitlines():
        if line.startswith("# TYPE "):
            _, _, current, kind = line.split()
            assert current not in result
            assert kind == ("counter" if current.startswith("total_messages_") else "gauge")
            result[current] = {}
            continue
        name, _, value, count = re.fullmatch(r'(\w+)(?:\{(\w+)="([^"]*)"\})? (\d+)', line).groups()
        assert name == current and value not in result[name]
        result[name][value] = int(count)
    return result


def kumo_inject(key, recipients, payload_bytes, deferred=False):
    chunk = (hashlib.sha256(key.encode()).hexdigest() + "\r\n")
    repeats = max(1, payload_bytes // len(chunk))
    raw = (f"From: Ann <ann@example.org>\r\nTo: {recipients[0]}\r\nSubject: {key} {{{{literal}}}}\r\n"
           f"Message-ID: <{key}@example.org>\r\n\r\n" + chunk * repeats)
    job = dict(envelope_sender="ann@example.org", template_dialect="Static",
               recipients=[{"email": r} for r in recipients], content=raw)
    if deferred:
        job["deferred_generation"] = True
    body = json.dumps(job, ensure_ascii=False).encode()
    status, result = request("/api/inject/v1", body, key)
    return status, body, result


def exercise_kumo_native_and_monitor(reserved):
    layout = "v11" if reserved else "v10"
    budget = 2 * SEGMENT if reserved else 2 * 1024 * 1024
    msg_bytes = 600_000 if reserved else 200_000
    root = Path(WORK, "cleanup-kumo-" + layout)
    root.mkdir()
    spool = root / "spool"
    submitted = {}
    expected_rcpts = set()
    total_rcpts = 0

    with QuickPeer(0) as sink:
        config, verify = configure_cleanup(root, sink.server_address[1], reserved, budget, kumo_static=True)
        stuck_rcpt = address("kumo-stuck")
        multi_rcpts = [address("kumo-m1"), address("kumo-m2")]
        # Defer both kumo-stuck (Kind.Message) and kumo-m2 (second recipient of >=16 KiB Kind.Shared).
        sink.rules = {stuck_rcpt: [TEMPORARY] * 50, multi_rcpts[1]: [TEMPORARY] * 50}
        sink.release.set()
        try:
            with serve(config) as proc:
                assert (spool / "LOCK" / layout).is_file()
                assert request("/v1/capabilities")[1]["kumo_static"] is True
                info = admin("/api/machine-info")
                assert info["process_kind"] == "bloodmta" and info["version"] == "BloodMTA experimental"
                assert info["online_since"].endswith("Z") and info["hostname"] == ""

                # Submit live Static message in Segment 1 (deferred -> must relocate forward),
                # a 20 KiB 2-recipient Static batch (Kind.Shared; m1 finishes while m2 relocates),
                # and a deferred_generation Static request.
                st, body, ans = kumo_inject("kumo-stuck", [stuck_rcpt], 4096)
                assert st == 200 and ans["success_count"] == 1, (st, ans)
                submitted["kumo-stuck"] = (body, 1, request(POST + "/kumo-stuck")[1])
                expected_rcpts.add(stuck_rcpt)
                total_rcpts += 1

                st, body, ans = kumo_inject("kumo-multi", multi_rcpts, 20_000)
                assert st == 200 and ans["success_count"] == 2, (st, ans)
                submitted["kumo-multi"] = (body, 2, request(POST + "/kumo-multi")[1])
                expected_rcpts.update(multi_rcpts)
                total_rcpts += 2

                def_rcpt = address("kumo-def")
                st, body, ans = kumo_inject("kumo-def", [def_rcpt], 4096, deferred=True)
                assert st == 200 and ans["success_count"] == 0, (st, ans)
                submitted["kumo-def"] = (body, 0, request(POST + "/kumo-def")[1])
                expected_rcpts.add(def_rcpt)
                total_rcpts += 1

                idx = 0
                while True:
                    key = f"kumo-fill-{idx}"
                    rcpt = address(key)
                    st, body, ans = kumo_inject(key, [rcpt], msg_bytes)
                    if st == 503:
                        assert ans["code"] == "event_journal_full", ans
                        break
                    assert st == 200 and ans["success_count"] == 1, (st, ans)
                    submitted[key] = (body, 1, request(POST + "/" + key)[1])
                    expected_rcpts.add(rcpt)
                    total_rcpts += 1
                    idx += 1
                    assert idx < 40, "did not reach event_journal_full"

                eventually(lambda: parse_metrics()["blodmta_queued_messages"] == 2)
                eventually(lambda: parse_admin_metrics()["total_messages_transfail"]["smtp_client"] >= 2)
                eventually(lambda: parse_admin_metrics()["scheduled_count_total"][None] == 2)
                before = parse_admin_metrics()
                assert before["blodmta_event_journal_full"][None] == 1
                assert before["blodmta_event_journal_floor_cursor"][None] == 0
                assert before["total_messages_received"]["http_listener"] == total_rcpts
                assert before["total_messages_delivered"]["smtp_client"] == total_rcpts - 2
                assert before["blodmta_queued_messages"][None] == 2

                # Acknowledge all committed events -> relocate kumo-stuck + kumo-m2 (Kind.Shared) and reclaim Segment 1.
                ack_state = admin(ACK_PATH)
                admin(ACK_PATH, {"stream": ack_state["stream"], "cursor": ack_state["head"], "consumer": "kumo"})
                eventually(lambda: parse_admin_metrics()["blodmta_event_journal_floor_cursor"][None] > 0)
                eventually(lambda: request("/v1/health")[0] == 200)
                eventually(lambda: parse_admin_metrics()["scheduled_count_total"][None] == 2)

                after = parse_admin_metrics()
                floor = after["blodmta_event_journal_floor_cursor"][None]
                assert floor > 0 and after["blodmta_event_journal_full"][None] == 0
                assert after["blodmta_event_journal_bytes"][None] < budget
                # Relocating live messages forward must NOT double-count received or delivered traffic.
                assert after["total_messages_received"]["http_listener"] == total_rcpts
                assert after["total_messages_delivered"]["smtp_client"] == total_rcpts - 2
                assert after["blodmta_queued_messages"][None] == 2
                assert admin("/api/machine-info") == info
                assert not (spool / "seg-0000000000000001.log").exists()

                # Replay every cleaned-up Static key while running: exact counters, no duplicate sends, 409 on conflict.
                for key, (body, count, rec) in submitted.items():
                    st, ans = request("/api/inject/v1", body, key)
                    assert st == 200 and ans["success_count"] == count, (key, st, ans)
                    assert request(POST + "/" + key) == (200, rec)
                    assert request("/api/inject/v1", body + b" ", key)[0] == 409

                # Release kumo-stuck and accept one more Static message after cleanup.
                sink.rules.clear()
                after_rcpt = address("kumo-after")
                st, body, ans = kumo_inject("kumo-after", [after_rcpt], 4096)
                assert st == 200 and ans["success_count"] == 1, (st, ans)
                submitted["kumo-after"] = (body, 1, request(POST + "/kumo-after")[1])
                expected_rcpts.add(after_rcpt)
                total_rcpts += 1

                eventually(lambda: parse_admin_metrics()["total_messages_delivered"]["smtp_client"] == total_rcpts)
                drained = parse_admin_metrics()
                assert drained["total_messages_received"]["http_listener"] == total_rcpts
                assert drained["scheduled_count_total"][None] == 0
                proc.terminate()
                assert proc.wait(15) == 0

            # Restart after cleanup: floor persists, traffic resets, online_since updates, replays still work.
            with serve(config) as proc:
                restarted = parse_admin_metrics()
                assert restarted["blodmta_event_journal_floor_cursor"][None] == floor
                assert restarted["total_messages_received"]["http_listener"] == 0
                assert restarted["total_messages_delivered"]["smtp_client"] == 0
                assert admin("/api/machine-info")["online_since"] != info["online_since"]
                for key, (body, count, rec) in submitted.items():
                    st, ans = request("/api/inject/v1", body, key)
                    assert st == 200 and ans["success_count"] == count, (key, st, ans)
                    assert request(POST + "/" + key) == (200, rec)
                    assert request("/api/inject/v1", body + b" ", key)[0] == 409
                assert parse_admin_metrics()["total_messages_received"]["http_listener"] == 0
                proc.terminate()
                assert proc.wait(15) == 0

            delivered = [rcpt for _, (rcpt,), _ in sink.mail]
            assert len(delivered) == len(expected_rcpts) and set(delivered) == expected_rcpts
            for sender, _, raw in sink.mail:
                assert sender == "ann@example.org"
                verify(raw)
        finally:
            sink.release.set()
            sink.shutdown()
    print(f"ok   {layout} native Kumo Static injection + monitoring gauges/counters survive cleanup & restart "
          f"({len(submitted)} keys, {total_rcpts} recipients)")


if __name__ == "__main__":
    try:
        if not __debug__:
            raise RuntimeError("assertions required")
        os.umask(0o077)
        exercise_layout(False)
        exercise_layout(True)
        exercise_retention()
        exercise_legacy()
        exercise_kumo_native_and_monitor(False)
        exercise_kumo_native_and_monitor(True)
    finally:
        shutil.rmtree(WORK)
