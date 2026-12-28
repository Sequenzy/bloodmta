"""Synthetic native metrics only. No spool, running MTA or real token required."""
import contextlib
import io
import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import receipt_capacity as capacity


TOKEN = "bm1_" + "a" * 64


def metrics(used=10, limit=100, failed=0):
    return (f'# TYPE blodmta_queued_messages gauge\nblodmta_queued_messages 0\n'
            f'# TYPE blodmta_smtp_connections gauge\n'
            f'blodmta_smtp_connections{{direction="in"}} 0\n'
            f'blodmta_smtp_connections{{direction="out"}} 1\n'
            f'# TYPE blodmta_receipts gauge\nblodmta_receipts {used}\n'
            f'# TYPE blodmta_event_log_failed gauge\nblodmta_event_log_failed {failed}\n'
            f'# TYPE blodmta_receipt_limit gauge\nblodmta_receipt_limit {limit}\n').encode()


def response(body):
    return (b"HTTP/1.1 200 OK\r\nConnection: close\r\nCache-Control: no-store\r\n"
            b"Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)


class Peer(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(3)
        request = bytearray()
        while not request.endswith(b"\r\n\r\n"):
            chunk = self.rfile.readline(8192)
            if not chunk or len(request) > 8192:
                return
            request.extend(chunk)
        self.server.requests.append(bytes(request))
        if self.server.replies:
            self.wfile.write(self.server.replies.pop(0))


class NativeWire(unittest.TestCase):
    def setUp(self):
        self.peer = socketserver.TCPServer(("127.0.0.1", 0), Peer)
        self.port = self.peer.server_address[1]
        self.peer.requests, self.peer.replies = [], []
        thread = threading.Thread(target=self.peer.serve_forever, args=(.01,), daemon=True)
        thread.start()
        self.addCleanup(self.peer.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(self.peer.shutdown)

    def cli(self, *args, status=0, token=TOKEN, legacy=None):
        proxy = "http://127.0.0.1:1"
        env = {"HTTP_PROXY": proxy, "http_proxy": proxy, "ALL_PROXY": proxy, "no_proxy": ""}
        if token is not None:
            env["BLOODMTA_TOKEN"] = token
        if legacy is not None:
            env["BLODMTA_TOKEN"] = legacy
        result = subprocess.run([sys.executable, "-B", capacity.__file__, "--port", str(self.port), *args],
                                env=env, input=b"", capture_output=True, timeout=9)
        self.assertNotIn(TOKEN.encode(), result.stdout + result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(result.returncode, status, result.stdout)
        self.assertEqual(len(result.stdout.splitlines()), 1)
        return json.loads(result.stdout)

    def assert_reads(self, count):
        expected = (f"GET /v1/metrics HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
                    f"Authorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n").encode()
        self.assertEqual(self.peer.requests, [expected] * count)
        self.assertFalse(self.peer.replies)

    def test_exact_budget_and_one_slot_short(self):
        self.peer.replies = [response(metrics())] * 2
        args = ["--budget", "70", "--rate-per-hour", "361", "--min-seconds", "99"]
        result = self.cli(*args, "--reserve", "10")
        self.assertEqual(result, dict(code="capacity_ok", used=10, limit=100, remaining=90,
                                      reserve=10, budget=70, required=90, rate_per_hour=361,
                                      seconds_to_exhaustion=897))
        self.assertEqual(self.cli(*args, "--reserve", "11", status=1)["code"], "insufficient_capacity")
        self.assert_reads(2)

    def test_empty_queue_does_not_restore_slots(self):
        self.peer.replies = [response(metrics(99)), response(metrics(99)), response(metrics(100))]
        self.assertIsNone(self.cli()["seconds_to_exhaustion"])
        self.assertEqual(self.cli("--budget", "1", status=1)["remaining"], 1)
        self.assertEqual(self.cli("--sample-seconds", "3600", status=1)["seconds_to_exhaustion"], 0)
        self.assert_reads(3)

    def test_retained_journal_can_block_an_empty_queue_with_receipt_headroom(self):
        body = metrics(1, 100000) + b"blodmta_event_journal_limit_bytes 1048576\n"
        self.peer.replies = [response(body + b"blodmta_event_journal_full 0\n"),
                             response(body + b"blodmta_event_journal_full 1\n")]
        self.assertEqual(self.cli()["code"], "capacity_ok")
        self.assertEqual(self.cli(status=1), {"code": "event_journal_full"})
        self.assert_reads(2)

    def test_sampling_performs_two_authenticated_reads(self):
        self.peer.replies = [response(metrics(5)), response(metrics(51))]
        result = self.cli("--sample-seconds", "1", "--budget", "49", status=1)
        self.assertEqual(result["used"], 51)
        self.assertGreater(result["rate_per_hour"], 0)
        self.assert_reads(2)

    def test_retained_charge_requires_matching_gauges_and_enough_bytes(self):
        body = metrics() + b"blodmta_event_journal_limit_bytes 1048576\nblodmta_event_journal_full 0\n"
        charge = b"blodmta_event_journal_charged_bytes 1048500\n"
        self.peer.replies = [response(case) for case in (
            body + charge, body + charge, body, metrics(), metrics() + charge,
            body + charge.replace(b"1048500", b"1048576"),
            body.replace(b"_full 0", b"_full 1") + charge,
            body + charge, body + charge.replace(b"1048500", b"1048550"),
        )]
        self.assertEqual(self.cli("--journal-reserve-bytes", "76")["code"], "capacity_ok")
        self.assertEqual(self.cli("--journal-reserve-bytes", "77", status=1)["code"], "insufficient_journal_capacity")
        for _ in range(2):
            self.assertEqual(self.cli("--journal-reserve-bytes", "1", status=3)["code"], "journal_charge_unavailable")
        for _ in range(3):
            self.assertEqual(self.cli(status=3)["code"], "invalid_metrics")
        result = self.cli("--journal-reserve-bytes", "50", "--sample-seconds", "1", status=1)
        self.assertEqual(result["code"], "insufficient_journal_capacity")
        self.assert_reads(9)

    def test_credentials_and_invalid_arguments_fail_before_connect(self):
        for token in (None, "", TOKEN + "\r\nInjected: yes", TOKEN.upper(), TOKEN[:-1], TOKEN + "a"):
            result = self.cli(status=2, token=token, legacy=TOKEN if token is not None else None)
            self.assertEqual(result, {"code": "invalid_token"})
        for args in (["--token", TOKEN], ["--port", "1"], ["--budget", TOKEN],
                     ["--host", "127.0.0.1"], ["--drop-keys"], ["--budget", "9", "--budget", "1"]):
            self.assertEqual(self.cli(*args, status=2), {"code": "invalid_arguments"})
        self.assert_reads(0)
        self.peer.replies.append(response(metrics()))
        self.assertEqual(self.cli(token=None, legacy=TOKEN)["code"], "capacity_ok")
        self.assert_reads(1)

    def test_no_redirect_retry_or_leaked_server_data(self):
        redirect = f"HTTP/1.1 307 {TOKEN}\r\nLocation: http://127.0.0.1:{self.port}/bad\r\n\r\n"
        for raw, code, status in (
                (redirect.encode(), "invalid_response", 3),
                (response(metrics()).replace(b"200 OK", b"401 " + TOKEN.encode()), "unauthorized", 3),
                (response(metrics() + TOKEN.encode() + b"\n"), "invalid_metrics", 3),
                (response(metrics(failed=1)), "event_log_failed", 1),
                (b"", "invalid_response", 3)):
            self.peer.replies.append(raw)
            self.assertEqual(self.cli(status=status), {"code": code})
        self.assert_reads(5)


class Checks(unittest.TestCase):
    def test_invalid_inputs(self):
        cases = ["--journal-reserve-bytes 0", "--journal-reserve-bytes 1099511627777",
                 "--budget 0", "--budget +2", "--budget ١", "--budget 1_000", "--budget -1",
                 "--bud 10", "--reserve 0", "--reserve 10000001", "--port 0", "--port 65536",
                 "--port 127.0.0.1", "--sample-seconds 3601", "--sample-seconds 0", "--min-seconds 1",
                 "--rate-per-hour 1 --sample-seconds 1", "--rate-per-hour 0", "--rate-per-hour NaN",
                 "--rate-per-hour 1.0", "--rate-per-hour inf", "--rate-per-hour 1e5", "--budget " + "9" * 5000,
                 "--help --drop-keys", "--port 1 -h", "--budget 1 --budget 2 --help"]
        for case in cases:
            with self.subTest(case=case), self.assertRaises(capacity.Failure):
                capacity.options(case.split())

    def test_invalid_gauges(self):
        self.assertEqual(capacity.gauges(metrics(0, 10_000_000)), (0, 10_000_000))
        cases = [metrics(101), metrics(0, 0), metrics(limit=10_000_001), metrics(failed=2),
                 metrics()[:-1], metrics() + b"\r\n", metrics() + b"\xff", metrics() * 2,
                 b"# TYPE blodmta_receipts gauge\n" + metrics(), metrics() + b"blodmta_extra 18446744073709551616\n",
                 metrics(10, 100) + b"blodmta_receipts_remaining 89\n",
                 metrics(0, 100) + b"blodmta_receipt_oldest_seconds 1700000000\n",
                 metrics(10, 100) + b"blodmta_receipt_retention_seconds 31536001\n"]
        for name in (b"blodmta_receipts 10", b"blodmta_receipt_limit 100", b"blodmta_event_log_failed 0"):
            cases.extend([metrics().replace(name + b"\n", b""), metrics() + name + b"\n",
                          metrics() + name.replace(b" ", b'{} ') + b"\n"])
        for value in ("-1", "+0", "010", "1.0", "1e1", "10 0", "NaN", "inf", " 10", "10\t",
                      "1\x00", "1\r", "١", "9" * 5000):
            cases.append(metrics(value))
        for body in cases:
            with self.subTest(body=body[-100:]), self.assertRaises(capacity.Failure):
                capacity.gauges(body)

    def test_retained_journal_gauges_require_a_valid_pair(self):
        full = b"blodmta_event_journal_full 0\n"
        limit = b"blodmta_event_journal_limit_bytes 1099511627776\n"
        self.assertEqual(capacity.gauges(metrics() + full + limit), (10, 100))
        for pair in (full, limit, full + full + limit, full + limit + limit,
                     full + b"blodmta_event_journal_limit_bytes 1048575\n",
                     full + b"blodmta_event_journal_limit_bytes 1099511627777\n",
                     limit + b"blodmta_event_journal_full 2\n"):
            with self.subTest(pair=pair), self.assertRaisesRegex(capacity.Failure, "invalid_metrics"):
                capacity.gauges(metrics() + pair)

    def test_reject_ambiguous_framing_and_bad_media(self):
        good = response(metrics())
        length = str(len(metrics())).encode()
        cases = [good[:-1], good + b"x", good + good, b"x" * (capacity.MAX_REPLY + 1),
                 good.replace(b"200 OK", b"503 Error"), good.replace(b"text/plain", b"text/html"),
                 good.replace(b"\r\n", b"\n"), good.replace(b"Content-Length: ", b"Content-Length: 0"),
                 good.replace(b"Content-Length: " + length, b""), good.replace(b"\r\n\r\n", b"\r\n")]
        for header in (b"Transfer-Encoding: chunked", b"Content-Encoding: gzip", b"Content-Type: text/plain",
                       b"Content-Length: " + length, b"Content-length: 0", b" bad: header"):
            cases.append(good.replace(b"\r\n\r\n", b"\r\n" + header + b"\r\n\r\n"))
        with patch("socket.socket") as factory:
            conn = factory.return_value.__enter__.return_value
            for case in cases:
                conn.recv.side_effect = [case, b""]
                with self.subTest(head=case[:200]), self.assertRaises(capacity.Failure):
                    capacity.read_metrics(8000, TOKEN)
            factory.assert_called_with(socket.AF_INET, socket.SOCK_STREAM)
            conn.connect.assert_called_with(("127.0.0.1", 8000))

    def test_slow_trickle_hits_total_deadline_without_disclosing_error(self):
        with patch.dict(os.environ, BLOODMTA_TOKEN=TOKEN), patch("socket.socket") as factory, \
                patch("time.monotonic", side_effect=[0, 0, 0, 1, 4, 6]), contextlib.redirect_stdout(io.StringIO()) as out:
            conn = factory.return_value.__enter__.return_value
            conn.recv.side_effect = [b"H", b"T", b"T"]
            self.assertEqual(capacity.main([]), 3)
            self.assertEqual(conn.recv.call_count, 2)
            self.assertEqual(json.loads(out.getvalue()), {"code": "unavailable"})

    def test_fragmented_reply_and_failure_of_second_read(self):
        body = response(metrics())
        with patch("socket.socket") as factory:
            conn = factory.return_value.__enter__.return_value
            conn.recv.side_effect = [body[:8], body[8:-1], body[-1:], b""]
            self.assertEqual(capacity.read_metrics(8000, TOKEN), (10, 100))
        with patch.object(capacity, "read_snapshot", side_effect=[(10, 100), OSError(TOKEN)]), \
                patch("time.sleep"), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(capacity.main(["--sample-seconds", "1"]), 3)
            self.assertEqual(json.loads(out.getvalue()), {"code": "unavailable"})

    def sample(self, end, elapsed=2_500_000_000, start=(10, 100)):
        with patch.object(capacity, "read_snapshot", side_effect=[start, end]), \
                patch("time.sleep") as delay, patch("time.monotonic_ns", side_effect=[0, elapsed]):
            result = capacity.run(["--sample-seconds", "2", "--min-seconds", "5"])
            delay.assert_called_once_with(2)
            return result

    def test_sample_uses_elapsed_time_and_latest_count(self):
        status, result = self.sample((13, 100))
        self.assertEqual(status, 0)
        self.assertEqual(result["remaining"], 87)
        self.assertEqual(result["rate_per_hour"], 4320)
        self.assertEqual(result["required"], 7)
        self.assertEqual(result["seconds_to_exhaustion"], 72)

    def test_sample_handles_receipt_expiry_offsetting_growth(self):
        s1 = dict(used=50, limit=100, expired=10, oldest_receipt_seconds=1000, retention_seconds=604800)
        # Expiry freed 20 receipts while 15 new ones arrived: retained dropped from 50 to 45.
        s2 = dict(used=45, limit=100, expired=30, oldest_receipt_seconds=1010, retention_seconds=604800)
        status, result = self.sample(s2, start=s1)
        self.assertEqual(status, 0)
        self.assertEqual(result["code"], "capacity_ok")
        self.assertEqual(result["used"], 45)
        self.assertEqual(result["remaining"], 55)
        self.assertEqual(result["expired"], 30)
        self.assertEqual(result["oldest_receipt_seconds"], 1010)
        self.assertEqual(result["retention_seconds"], 604800)
        self.assertEqual(result["rate_per_hour"], 0)
        self.assertIsNone(result["seconds_to_exhaustion"])
        # Regression in expired count or total (used + expired) is still rejected.
        for bad in (
            dict(used=45, limit=100, expired=9, oldest_receipt_seconds=1010, retention_seconds=604800),
            dict(used=45, limit=100, expired=10, oldest_receipt_seconds=1010, retention_seconds=604800),
        ):
            with self.assertRaisesRegex(capacity.Failure, "inconsistent_samples"):
                self.sample(bad, start=s1)

    def test_no_infinite_runway_or_cross_reset_projection(self):
        status, result = self.sample((10, 100))
        self.assertEqual((status, result["code"]), (3, "no_observed_growth"))
        self.assertIsNone(result["seconds_to_exhaustion"])
        self.assertIsNone(result["required"])
        for end, elapsed in [((9, 100), 2_000_000_000), ((11, 101), 2_000_000_000), ((12, 100), 0)]:
            with self.assertRaisesRegex(capacity.Failure, "inconsistent_samples"):
                self.sample(end, elapsed)


if __name__ == "__main__":
    unittest.main()
