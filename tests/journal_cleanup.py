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


def exercise_webhooks_join():
    from webhooks import WebhookCollector
    root = Path(WORK, "cleanup-webhooks-v10")
    root.mkdir()
    spool = root / "spool"
    secret = secrets.token_hex(32)
    secret_file = root / "wh.secret"
    secret_file.write_text(secret)
    dead_port = free_port()
    rx_fast = WebhookCollector(secret.encode())
    rx_slow = WebhookCollector(secret.encode())
    receipts = {}
    budget = 2 * 1024 * 1024

    with QuickPeer(0) as sink:
        smtp_port = sink.server_address[1]
        base_cfg, verify = configure_cleanup(root, smtp_port, False, budget)
        base_text = base_cfg.read_text()

        def write_wh_cfg(slow_port):
            cfg = root / "relay-wh.toml"
            cfg.write_text(
                base_text
                + f'\n[[webhook]]\nname = "fast_hook"\nurl = "http://127.0.0.1:{rx_fast.port}/fast"\n'
                f'secret_file = "{secret_file}"\nbatch_size = 10\nbatch_timeout_ms = 50\nretry_first_ms = 100\n'
                + f'\n[[webhook]]\nname = "slow_hook"\nurl = "http://127.0.0.1:{slow_port}/slow"\n'
                f'secret_file = "{secret_file}"\nbatch_size = 10\nbatch_timeout_ms = 50\nretry_first_ms = 100\n'
            )
            return cfg

        sink.rules = {address("wh-stuck"): [TEMPORARY] * 50}
        sink.release.set()
        try:
            cfg_outage = write_wh_cfg(dead_port)
            with serve(cfg_outage) as proc:
                assert (spool / "LOCK" / "v10").is_file()
                st, body, rec = submit_sized("wh-stuck", 4096)
                assert st == 201, (st, rec)
                receipts["wh-stuck"] = (body, rec)
                idx = 0
                while True:
                    key = f"wh-msg-{idx}"
                    st, body, rec = submit_sized(key, 200_000)
                    if st == 503:
                        assert rec["code"] == "event_journal_full", rec
                        break
                    assert st == 201, (st, rec)
                    receipts[key] = (body, rec)
                    idx += 1
                    assert idx < 40, "did not reach event_journal_full"

                eventually(lambda: parse_metrics()["blodmta_queued_messages"] == 1)
                # fast_hook receives every accepted + delivered event and advances its durable ack.
                rx_fast.wait_events(lambda evs: sum(1 for e in evs if e["type"] == "accepted") == len(receipts)
                                    and sum(1 for e in evs if e["type"] == "delivered") == len(receipts) - 1, timeout=15.0)
                eventually(lambda: any(c["name"] == "webhook.fast_hook" and c["cursor"] > 0
                                       for c in admin(ACK_PATH)["consumers"]))
                # Even with an external admin consumer acked to head, slow_hook (at 0) holds back all cleanup!
                ack_state = admin(ACK_PATH)
                stream = ack_state["stream"]
                admin(ACK_PATH, {"stream": stream, "cursor": ack_state["head"], "consumer": "live"})
                ack_state = admin(ACK_PATH)
                by_name = {c["name"]: c["cursor"] for c in ack_state["consumers"]}
                assert by_name["webhook.fast_hook"] > 0 and by_name["live"] == ack_state["head"]
                assert by_name["webhook.slow_hook"] == 0 and ack_state["acknowledged"] == 0
                assert parse_metrics()["blodmta_event_journal_floor_cursor"] == 0
                assert parse_metrics()["blodmta_event_journal_full"] == 1
                assert (spool / "seg-0000000000000001.log").is_file()
                proc.terminate()
                assert proc.wait(15) == 0

            # Bring slow_hook online (spool is still full until slow_hook catches up, so /v1/health starts at 503):
            # it catches up on Segment 1+, advances webhook.slow_hook, unlocking compaction + reclaim of Segment 1!
            cfg_live = write_wh_cfg(rx_slow.port)
            errors = cfg_live.with_suffix(".stderr")
            with errors.open("ab") as log:
                proc = subprocess.Popen([BIN, "serve", cfg_live], stdout=subprocess.DEVNULL, stderr=log)
                try:
                    deadline = time.monotonic() + 10
                    while True:
                        assert proc.poll() is None and time.monotonic() < deadline, errors.read_text()[-500:]
                        try:
                            st, body = request("/v1/health")
                            assert st in (200, 503) and body["live"] is True
                            break
                        except ConnectionRefusedError:
                            time.sleep(.01)
                    rx_slow.wait_events(lambda evs: sum(1 for e in evs if e["type"] == "accepted") == len(receipts)
                                        and sum(1 for e in evs if e["type"] == "delivered") == len(receipts) - 1, timeout=15.0)
                    eventually(lambda: parse_metrics()["blodmta_event_journal_floor_cursor"] > 0)
                    eventually(lambda: request("/v1/health")[0] == 200)
                    assert not (spool / "seg-0000000000000001.log").exists()
                    # Release relocated wh-stuck and submit one more message after cleanup.
                    sink.rules.clear()
                    st, body, rec = submit_sized("wh-after", 4096)
                    assert st == 201, (st, rec)
                    receipts["wh-after"] = (body, rec)
                    eventually(lambda: parse_metrics()["blodmta_queued_messages"] == 0)
                    # Both endpoints must receive all accepted + delivered events (zero duplicate accepted for relocated wh-stuck!),
                    # and wh-stuck's delivered event after Segment 1 reclaim must preserve sender & tenant metadata.
                    expected_rcpts = {address(k) for k in receipts}
                    for rx in (rx_fast, rx_slow):
                        evs = rx.wait_events(
                            lambda rows: sum(1 for e in rows if e["type"] == "delivered") == len(receipts),
                            timeout=15.0,
                        )
                        acc = [e for e in evs if e["type"] == "accepted"]
                        deliv = [e for e in evs if e["type"] == "delivered"]
                        assert len(acc) == len(receipts) and {e["recipient"] for e in acc} == expected_rcpts
                        assert len(deliv) == len(receipts) and {e["recipient"] for e in deliv} == expected_rcpts
                        stuck_deliv = [e for e in deliv if e["recipient"] == address("wh-stuck")]
                        assert len(stuck_deliv) == 1
                        assert stuck_deliv[0]["sender"] == BASE["envelope_sender"]
                        assert stuck_deliv[0]["queue"]["tenant"] == "demo" and stuck_deliv[0]["created_ms"] > 0
                    # Old receipts from reclaimed Segment 1 still replay cleanly.
                    for key, (body, rec) in receipts.items():
                        assert request(POST, body, key) == (200, rec)
                    proc.terminate()
                    assert proc.wait(15) == 0
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(5)
        finally:
            rx_fast.close()
            rx_slow.close()
            sink.release.set()
            sink.shutdown()
    print(f"ok   v10 remote webhooks join journal cleanup (slowest endpoint gates reclaim, relocated metadata intact, {len(receipts)} receipts)")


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
        exercise_webhooks_join()
    finally:
        shutil.rmtree(WORK)
