#!/usr/bin/env python3
"""Exercise live receipt expiry, >max_receipts indefinite run, SIGKILL recovery, tamper rejection, and legacy spools."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import subprocess
import sys
import time

from api import BASE, DIGEST, PORT, POST, TOKEN, delivery_policy, request
from e2e import BIN, WORK, free_port
from journal_cleanup import ACK_PATH, export_raw, parse_metrics, submit_sized
from live_feed import QuickPeer
from queue_admin import ADMIN_HASH, admin
from retained_crash import TEMPORARY, address, serve
from webhooks import WebhookCollector

SEGMENT = 8 * 1024 * 1024
CAP_TOOL = Path(__file__).resolve().parents[1] / "tools/receipt_capacity.py"


def eventually(pred, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return
        time.sleep(0.05)
    assert pred(), "condition did not become true within timeout"


def configure_expiry(root, smtp_port, *, reserved, retain_events, max_receipts, retention=3, explicit=True, allow_short=True):
    extra_lines = f'''[api]
port = {PORT}
username = "demo"
token_sha256 = "{DIGEST}"
admin_token_sha256 = "{ADMIN_HASH}"
sender_domains = ["example.org"]
max_receipts = {max_receipts}
'''
    if retain_events:
        budget = 3 * SEGMENT if reserved else 2 * 1024 * 1024
        extra_lines += f"event_journal_bytes = {budget}\n"
    if explicit:
        extra_lines += f"receipt_retention_seconds = {retention}\n"
    if allow_short:
        extra_lines += "allow_short_receipt_retention = true\n"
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


def run_capacity(*args, status=0):
    proc = subprocess.run([sys.executable, "-B", CAP_TOOL, "--port", str(PORT), *args],
                          env={"BLOODMTA_TOKEN": TOKEN}, capture_output=True, timeout=15)
    assert TOKEN.encode() not in proc.stdout + proc.stderr
    assert not proc.stderr and proc.returncode == status, (proc.returncode, proc.stdout, proc.stderr)
    return json.loads(proc.stdout)


def exercise_retained_expiry_and_sigkill(reserved):
    layout = "v16" if reserved else "v15"
    max_receipts = 12
    retention = 3
    root = Path(WORK, "expiry-" + layout)
    root.mkdir()
    spool = root / "spool"
    expected_rcpts = set()

    with QuickPeer(0) as sink:
        config, verify = configure_expiry(root, sink.server_address[1], reserved=reserved,
                                          retain_events=True, max_receipts=max_receipts, retention=retention)
        sink.rules = {address("stuck"): [TEMPORARY] * 30}
        sink.release.set()
        try:
            with serve(config) as proc:
                assert (spool / "LOCK" / layout).is_file()
                # 1. Submit "stuck" + 11 more messages to hit max_receipts = 12.
                st, stuck_body, stuck_rec = submit_sized("stuck", 4096)
                assert st == 201, (st, stuck_rec)
                expected_rcpts.add(address("stuck"))
                wave1 = {"stuck": (stuck_body, stuck_rec)}
                for i in range(1, max_receipts):
                    k = f"w1-{i}"
                    st, b, r = submit_sized(k, 4096)
                    assert st == 201, (k, st, r)
                    wave1[k] = (b, r)
                    expected_rcpts.add(address(k))

                # 2. Hitting max_receipts returns retryable 503 receipt_limit and health 503.
                st, err = submit_sized("over-limit", 4096)[0::2]
                assert st == 503 and err == {"code": "receipt_limit", "field": "idempotency_key", "retryable": True}, (st, err)
                assert request("/v1/health") == (503, {"live": True, "ready": False})
                m = parse_metrics()
                assert m["blodmta_receipts"] == max_receipts
                assert m["blodmta_receipts_remaining"] == 0
                assert m["blodmta_receipts_expired"] == 0
                assert m["blodmta_receipt_oldest_seconds"] > 0
                assert m["blodmta_receipt_retention_seconds"] == retention

                # Replays and conflicts still work while full.
                assert request(POST, stuck_body, "stuck") == (200, stuck_rec)
                assert request(POST, stuck_body + b" ", "stuck")[0] == 409

                # Wait for w1-1..w1-11 to deliver while "stuck" stays queued.
                eventually(lambda: parse_metrics()["blodmta_queued_messages"] == 1)

                # 3. Wait past retention (4s) WITHOUT consumer ack: zero receipts may expire!
                time.sleep(retention + 1)
                m = parse_metrics()
                assert m["blodmta_receipts"] == max_receipts and m["blodmta_receipts_expired"] == 0

                # 4. Ack events while "stuck" is STILL queued: its receipt MUST NOT expire!
                ack_state = admin(ACK_PATH)
                stream = ack_state["stream"]
                admin(ACK_PATH, {"stream": stream, "cursor": ack_state["head"], "consumer": "c"})
                time.sleep(0.5)
                assert request(POST, stuck_body, "stuck") == (200, stuck_rec)
                assert parse_metrics()["blodmta_queued_messages"] == 1

                # 5. Release "stuck", let it deliver, ack head, and wait for expiry to free all 12 slots!
                sink.rules.clear()
                eventually(lambda: parse_metrics()["blodmta_queued_messages"] == 0)
                ack_state = admin(ACK_PATH)
                admin(ACK_PATH, {"stream": stream, "cursor": ack_state["head"], "consumer": "c"})
                eventually(lambda: parse_metrics()["blodmta_receipts_expired"] == max_receipts, timeout=15)
                eventually(lambda: request("/v1/health")[0] == 200, timeout=10)

                m2 = parse_metrics()
                assert m2["blodmta_receipts"] == 0 and m2["blodmta_receipts_remaining"] == max_receipts
                assert m2["blodmta_receipt_oldest_seconds"] == 0
                assert (spool / "receipt-floor-v1").is_file()

                # Expired key returns 404 on lookup and can now be accepted as a brand-new submission!
                assert request(POST + "/w1-1")[0] == 404
                st, b_reused, r_reused = submit_sized("w1-1", 4096)
                assert st == 201 and r_reused["message_ids"] != wave1["w1-1"][1]["message_ids"]

                # 6. Submit more waves so total accepted = 36 (3x max_receipts = 12)!
                # Keep wave 3 at max_receipts - 1 so the relay restarts ready after SIGKILL
                # and we can verify post-crash replay of retained wave 3 keys.
                total_submitted = max_receipts + 1  # wave1 + reused w1-1
                wave3_sample = None
                for wave, wave_count in ((2, max_receipts), (3, max_receipts - 1)):
                    for i in range(wave_count):
                        k = f"w{wave}-{i}"
                        st, b, r = submit_sized(k, 4096)
                        if st == 503:
                            # Wait briefly for earlier wave to finish, ack & expire.
                            eventually(lambda: parse_metrics()["blodmta_queued_messages"] == 0, timeout=15)
                            a = admin(ACK_PATH)
                            admin(ACK_PATH, {"stream": stream, "cursor": a["head"], "consumer": "c"})
                            eventually(lambda: parse_metrics()["blodmta_receipts_remaining"] > 0, timeout=15)
                            st, b, r = submit_sized(k, 4096)
                        assert st == 201, (k, st, r)
                        if wave == 3 and i == wave_count - 1:
                            wave3_sample = (k, b, r)
                        expected_rcpts.add(address(k))
                        total_submitted += 1
                    eventually(lambda: parse_metrics()["blodmta_queued_messages"] == 0, timeout=15)
                    a = admin(ACK_PATH)
                    admin(ACK_PATH, {"stream": stream, "cursor": a["head"], "consumer": "c"})
                    if wave == 2:
                        time.sleep(retention + 0.5)
                        eventually(lambda: parse_metrics()["blodmta_receipts_expired"] >= 2 * max_receipts, timeout=15)

                # Check receipt_capacity.py CLI against the live expiring server!
                cap_report = run_capacity("--budget", "1", "--reserve", "1", status=0 if parse_metrics()["blodmta_receipts_remaining"] >= 2 else 1)
                assert cap_report["expired"] >= max_receipts and cap_report["retention_seconds"] == retention

                # Record final live state and SIGKILL!
                m_before_kill = parse_metrics()
                assert total_submitted == 3 * max_receipts
                assert m_before_kill["blodmta_receipts_expired"] >= max_receipts
                proc.kill()
                assert proc.wait(5) == -signal.SIGKILL

            # 7. Restart after real-disk SIGKILL!
            with serve(config) as proc:
                m_after = parse_metrics()
                assert m_after["blodmta_queued_messages"] == 0
                assert m_after["blodmta_receipts_expired"] >= m_before_kill["blodmta_receipts_expired"], (
                    m_after["blodmta_receipts_expired"], m_before_kill["blodmta_receipts_expired"]
                )
                # Expired key from wave 1 did NOT resurrect!
                assert request(POST + "/w1-2")[0] == 404
                # Retained key from wave 3 still replays after SIGKILL!
                k3, b3, r3 = wave3_sample
                assert request(POST, b3, k3) == (200, r3)
                proc.terminate()
                assert proc.wait(15) == 0

            # Verify offline export-events succeeds after receipt expiry and rejects tampered receipt-floor-v1.
            export_raw(config, expected_status=0)
            rf = spool / "receipt-floor-v1"
            saved_rf = rf.read_bytes()
            try:
                bad = bytearray(saved_rf)
                bad[30] ^= 0x5A
                rf.write_bytes(bytes(bad))
                export_raw(config, expected_status=1)
                rf.unlink()
                export_raw(config, expected_status=1)
            finally:
                rf.write_bytes(saved_rf)
            export_raw(config, expected_status=0)

            # Verify every single message was delivered with valid DKIM!
            delivered = [rcpt for _, (rcpt,), _ in sink.mail]
            for sender, _, raw in sink.mail:
                assert sender == BASE["envelope_sender"]
                verify(raw)
            assert set(delivered) == expected_rcpts
            assert len(delivered) == total_submitted, (len(delivered), total_submitted)
        finally:
            sink.release.set()
            sink.shutdown()
    print(f"ok   {layout} live receipt expiry, {total_submitted} msgs (>3x max_receipts={max_receipts}), "
          f"SIGKILL recovery, tamper rejection")


def exercise_non_retained_expiry():
    root = Path(WORK, "expiry-v13")
    root.mkdir()
    spool = root / "spool"
    max_receipts = 6
    with QuickPeer(0) as sink:
        config, verify = configure_expiry(root, sink.server_address[1], reserved=False,
                                          retain_events=False, max_receipts=max_receipts, retention=2)
        sink.release.set()
        try:
            with serve(config) as proc:
                assert (spool / "LOCK" / "v13").is_file()
                for wave in range(3):
                    for i in range(max_receipts):
                        st, _, _ = submit_sized(f"nr-{wave}-{i}", 4096)
                        assert st == 201, (wave, i, st)
                    assert submit_sized(f"over-{wave}", 4096)[0] == 503
                    eventually(lambda: parse_metrics()["blodmta_queued_messages"] == 0, timeout=10)
                    time.sleep(2.5)
                    eventually(lambda: parse_metrics()["blodmta_receipts"] == 0, timeout=15)
                assert parse_metrics()["blodmta_receipts_expired"] == 3 * max_receipts
                proc.terminate()
                assert proc.wait(15) == 0
            assert len(sink.mail) == 3 * max_receipts
            for _, _, raw in sink.mail:
                verify(raw)
        finally:
            sink.release.set()
            sink.shutdown()
    print("ok   v13 non-retained journal expiry ran 18 msgs (3x max_receipts=6) indefinitely")


def exercise_legacy_refusal():
    for marker, reserved, retain_events in (("v6", False, False), ("v10", False, True), ("v11", True, True)):
        root = Path(WORK, "legacy-rf-" + marker)
        spool = root / "spool"
        (spool / "LOCK").mkdir(parents=True)
        (spool / "LOCK" / marker).touch()
        os.chmod(spool, 0o700)
        os.chmod(spool / "LOCK", 0o700)
        with QuickPeer(0) as sink:
            # Explicit receipt_retention_seconds MUST refuse to open pre-existing legacy spool!
            cfg_explicit, _ = configure_expiry(root, sink.server_address[1], reserved=reserved,
                                               retain_events=retain_events, max_receipts=10,
                                               retention=3600, explicit=True, allow_short=False)
            proc = subprocess.run([BIN, "serve", cfg_explicit], capture_output=True, timeout=15)
            assert proc.returncode != 0, (marker, proc.stdout, proc.stderr)
            assert (spool / "LOCK" / marker).is_file()

            # Omitting receipt_retention_seconds opens legacy spool cleanly in permanent mode!
            cfg_default, _ = configure_expiry(root, sink.server_address[1], reserved=reserved,
                                              retain_events=retain_events, max_receipts=10,
                                              explicit=False, allow_short=False)
            sink.release.set()
            try:
                with serve(cfg_default) as p:
                    assert (spool / "LOCK" / marker).is_file()
                    m = parse_metrics()
                    assert m["blodmta_receipt_retention_seconds"] == 0
                    p.terminate()
                    assert p.wait(15) == 0
            finally:
                sink.release.set()
                sink.shutdown()
    print("ok   pre-existing v6/v10/v11 spools refuse explicit receipt_retention_seconds and keep legacy mode by default")


def exercise_webhook_pins_receipt_expiry():
    """Verify an unacknowledged [[webhook]] endpoint blocks receipt expiry until caught up."""
    root = Path(WORK, "expiry-webhook-v15")
    root.mkdir()
    spool = root / "spool"
    secret = secrets.token_hex(32)
    secret_file = root / "wh.secret"
    secret_file.write_text(secret)
    dead_port = free_port()
    rx_fast = WebhookCollector(secret.encode())
    rx_slow = WebhookCollector(secret.encode())
    receipts = {}

    with QuickPeer(0) as sink:
        base_cfg, verify = configure_expiry(root, sink.server_address[1], reserved=False,
                                            retain_events=True, max_receipts=6, retention=1)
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

        sink.release.set()
        try:
            with serve(write_wh_cfg(dead_port)) as proc:
                assert (spool / "LOCK" / "v15").is_file()
                for i in range(4):
                    key = f"wh-pin-{i}"
                    st, body, rec = submit_sized(key, 4096)
                    assert st == 201, (st, rec)
                    receipts[key] = (body, rec)
                eventually(lambda: parse_metrics()["blodmta_queued_messages"] == 0, timeout=10)
                rx_fast.wait_events(lambda evs: sum(1 for e in evs if e["type"] == "delivered") == 4, timeout=15.0)
                ack_state = admin(ACK_PATH)
                admin(ACK_PATH, {"stream": ack_state["stream"], "cursor": ack_state["head"], "consumer": "live"})
                # Wait past receipt_retention_seconds (1s): slow_hook at cursor 0 MUST block expiry!
                time.sleep(2.5)
                m = parse_metrics()
                assert m["blodmta_receipts"] == 4 and m["blodmta_receipts_expired"] == 0, m
                for key, (body, rec) in receipts.items():
                    assert request(POST, body, key) == (200, rec)
                proc.terminate()
                assert proc.wait(15) == 0

            # Bring slow_hook online: once it catches up and acks, all 4 aged receipts expire!
            with serve(write_wh_cfg(rx_slow.port)) as proc:
                rx_slow.wait_events(lambda evs: sum(1 for e in evs if e["type"] == "delivered") == 4, timeout=15.0)
                eventually(lambda: parse_metrics()["blodmta_receipts_expired"] >= 4
                           and parse_metrics()["blodmta_receipts"] == 0, timeout=20)
                for key in receipts:
                    assert request(POST + "/" + key)[0] == 404
                proc.terminate()
                assert proc.wait(15) == 0

            assert len(sink.mail) == 4
            for _, _, raw in sink.mail:
                verify(raw)
        finally:
            rx_fast.close()
            rx_slow.close()
            sink.release.set()
            sink.shutdown()
    print("ok   v15 unacknowledged [[webhook]] blocks receipt expiry past retention until caught up")


if __name__ == "__main__":
    try:
        if not __debug__:
            raise RuntimeError("assertions required")
        os.umask(0o077)
        exercise_retained_expiry_and_sigkill(False)
        exercise_retained_expiry_and_sigkill(True)
        exercise_non_retained_expiry()
        exercise_webhook_pins_receipt_expiry()
        exercise_legacy_refusal()
    finally:
        shutil.rmtree(WORK)
