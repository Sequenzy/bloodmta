"""Offline checks for the paired driver. No relay, SMTP or HTTP sockets."""
import asyncio
from contextlib import asynccontextmanager, redirect_stderr
import hashlib
import io
import json
import time
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import signing_delivery as delivery


class Driver(unittest.TestCase):
    def test_options(self):
        required = "--root spool --output result --baseline before --candidate after".split()
        args = delivery.parse_args(required)
        self.assertEqual(args.mode, list(delivery.MODES))
        self.assertEqual(args.case, ["text:2"])
        self.assertFalse(args.parallel_dkim)
        self.assertEqual(args.delivery_cpus, [])
        args = delivery.parse_args(required + "--mode sparse --messages 1 --delivery-cpus 5,7,0 --parallel-dkim".split())
        self.assertEqual(args.delivery_cpus, [5, 7, 0])
        self.assertTrue(args.parallel_dkim)
        allowed = [1023, *range(16)]
        args = delivery.parse_args(required + ["--delivery-cpus", ", ".join(map(str, allowed))])
        self.assertEqual(args.delivery_cpus, allowed)
        for extra in ("--mode mixed --messages 15", "--mode saturated --messages 7", "--delivery-cpus 1,1",
                      "--delivery-cpus 1", "--delivery-cpus 0,-1", "--delivery-cpus 0,",
                      "--delivery-cpus 0,1024", "--delivery-cpus 1024,1", "--delivery-cpus 1_0,2",
                      "--delivery-cpus 0,+1", "--delivery-cpus " + ",".join(map(str, range(18))),
                      "--case text:2 --case text:2", "--mode sparse --mode sparse"):
            with self.subTest(extra=extra), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                delivery.parse_args(required + extra.split())

    def test_api_settings_are_scoped(self):
        template = '[api]\nsign_on_delivery = true\n[[dkim]]\ndomain = "example.org"\n'
        for cpus in ([], [5, 7, 0]):
            for parallel in (False, True):
                work = MagicMock()
                config = work / "config.toml"
                config.read_text.return_value = template
                original = Mock(return_value=("cmd", {}))
                self.assertEqual(delivery.configure(original, cpus, parallel, work, 42), ("cmd", {}))
                original.assert_called_once_with(work, 42)
                if not cpus and not parallel:
                    config.write_text.assert_not_called()
                    continue
                actual = tomllib.loads(config.write_text.call_args.args[0])
                self.assertEqual(actual["api"].get("delivery_cpus"), cpus or None)
                self.assertEqual(actual["api"].get("parallel_dkim"), parallel or None)
                self.assertEqual(actual["dkim"], [{"domain": "example.org"}])
        config.read_text.return_value = template + "parallel_dkim = true\n"
        with self.assertRaises(ValueError):
            delivery.configure(original, [], False, work, 42)

    def test_recipient_clocks_are_independent(self):
        # Recipient zero has SMTP before HTTP, recipient one has HTTP before SMTP.
        data = delivery.latencies([2, 1], [6, 2], [3, 7], [0, 1])
        self.assertEqual(data["http_p50_us"], 2_500_000)
        self.assertEqual(data["smtp_p50_us"], 3_500_000)
        self.assertEqual(data["confirmed_p50_us"], 5_000_000)
        self.assertEqual(data["confirmed_p99_us"], 6_000_000)
        data = delivery.latencies([0] * 100, range(1, 101), range(100), range(100))
        self.assertEqual(data["http_p99_us"], 99_000_000)

    def test_duplicate_and_unknown_recipients(self):
        mail = delivery.TimedMail(["a"])
        mail["a"] = b"data"
        self.assertTrue(mail.ready["a"].is_set())
        for recipient in ("a", "other"):
            with self.assertRaises(ValueError):
                mail[recipient] = b"data"

    def test_namespace_guard_precedes_harness(self):
        with patch.object(delivery, "parse_args"), patch.object(delivery.socket, "if_nameindex",
                return_value=[(1, "lo"), (2, "eth0")]), patch.object(delivery.groups.evidence, "harness") as harness:
            with self.assertRaises(SystemExit):
                delivery.main()
            harness.assert_not_called()


class SplitCounts(unittest.TestCase):
    def test_exact_gauges_in_either_order_including_zero(self):
        data = (b"# TYPE blodmta_parallel_dkim_backoffs gauge\nblodmta_parallel_dkim_backoffs 1\n"
                b"blodmta_parallel_dkim_pairs_total 999\n# TYPE blodmta_parallel_dkim_pairs gauge\n"
                b"blodmta_parallel_dkim_pairs 8\n")
        self.assertEqual(delivery.split_counts(data, 8), dict(parallel_pairs=8, parallel_backoffs=1))
        zero = b"blodmta_parallel_dkim_pairs 0\nblodmta_parallel_dkim_backoffs 0\n"
        self.assertEqual(delivery.split_counts(zero, 8), dict(parallel_pairs=0, parallel_backoffs=0))

    def test_missing_duplicate_malformed_and_impossible_samples(self):
        pairs = b"blodmta_parallel_dkim_pairs 2\n"
        backoffs = b"blodmta_parallel_dkim_backoffs 1\n"
        good = pairs + backoffs
        for bad in (b"", pairs, backoffs, good + pairs, good + backoffs,
                    good + b"blodmta_parallel_dkim_pairs\t1\n", good + b" " + pairs,
                    good + b'blodmta_parallel_dkim_backoffs{cpu="1"} 1\n',
                    good.replace(b" 2", b" 3"), good.replace(b" 2", b" 0")):
            with self.subTest(data=bad), self.assertRaises(ValueError):
                delivery.split_counts(bad, 2)
        for bad in (b"", b"+1", b"-1", b"0.5", b"nan", b"1 0", b"0" * 5000):
            with self.subTest(value=bad[:12]), self.assertRaisesRegex(ValueError, "invalid parallel DKIM gauge"):
                delivery.split_counts(good.replace(b" 1", b" " + bad), 2)


class Pairs(unittest.IsolatedAsyncioTestCase):
    async def test_candidate_only_option_survives_order_reversal(self):
        args = delivery.parse_args(["--baseline", __file__, "--candidate", __file__, "--parallel-dkim",
                                    "--root", "unused", "--output", "unused", "--rounds", "2",
                                    "--mode", "sparse", "--messages", "1"])
        args.root = MagicMock()
        args.output = MagicMock()
        compare = SimpleNamespace(__file__=__file__, now=Mock(return_value="time"), save=Mock())
        load = SimpleNamespace(__file__=__file__, signing_key=Mock(side_effect=[1, 2]))
        original = Mock()
        bench = SimpleNamespace(__file__=__file__, compare=compare, load=load, configure=original,
                                inputs=lambda _: {"baseline": "same", "candidate": "same"},
                                message=lambda profile, i: (profile, i))
        invocations = []

        async def trial(bench, binary, root, expected, keys, clients, route):
            work = MagicMock()
            config = work / "config.toml"
            config.read_text.return_value = "[api]\nsign_on_delivery = true\n"
            bench.configure(work)
            enabled = config.write_text.called
            self.assertEqual(delivery.groups.measure.keywords["parallel"], enabled)
            invocations.append((expected, enabled))
            self.assertEqual((keys, clients, route), ([1, 2], 1, "native"))
            return dict(confirmed=1, pinned_cpus=[])

        before = delivery.groups.measure
        with patch.object(delivery.groups, "trial", trial), patch.object(delivery.subprocess, "check_output",
                return_value="ext4"), patch.object(delivery.os, "sched_getaffinity", return_value={0, 1}), \
                patch("builtins.print"):
            await delivery.compare(bench, args)
        self.assertIs(bench.configure, original)
        self.assertIs(delivery.groups.measure, before)
        self.assertEqual(invocations, [([("text", 0)], False), ([("text", 0)], True),
                                       ([("text", 1)], True), ([("text", 1)], False)])
        report = compare.save.call_args.args[1]
        self.assertTrue(report["complete"])
        self.assertEqual([r["bin"] for r in report["trials"]], ["baseline", "candidate", "candidate", "baseline"])


class Pacing(unittest.IsolatedAsyncioTestCase):
    async def simulate(self, mode, widths, status=201, fail_at=None, metrics=None):
        n = sum(widths)
        bodies = [json.dumps({"recipients": [{"email": str(i)}]}).encode() for i in range(n)]
        receiver = SimpleNamespace(done=asyncio.Event(), errors=[])
        pending = set()
        replies = asyncio.Queue()
        clients = 1 if mode == "sparse" else 8
        sessions = []

        @asynccontextmanager
        async def session(headers):
            sent = []
            sessions.append(sent)

            @asynccontextmanager
            async def post(url, data, headers, allow_redirects):
                to = json.loads(data)["recipients"][0]["email"]
                self.assertEqual(headers, {"Idempotency-Key": f"send-{to}"})
                self.assertNotIn(to, pending)
                pending.add(to)
                sent.append(to)

                async def read():
                    await asyncio.sleep(0)
                    return json.dumps(dict(state="queued", request_sha256=hashlib.sha256(data).hexdigest(),
                                           message_ids=[str(int(to) + 1)])).encode()

                yield SimpleNamespace(status=status, read=read)
                replies.put_nowait(to)

            @asynccontextmanager
            async def get(url, allow_redirects):
                self.assertIsNotNone(metrics)
                self.assertTrue(receiver.done.is_set() and not pending)
                self.assertEqual(bench.counters.call_count, 2)
                self.assertEqual(bench.load.memory_bytes.call_count, 1)
                self.assertEqual(headers["Authorization"], "Bearer fixture")
                self.assertFalse(allow_redirects)
                self.assertEqual(url, "http://127.0.0.1:0/v1/metrics")
                sent.append("metrics")
                code, payload = metrics
                yield SimpleNamespace(status=code, read=AsyncMock(return_value=payload))

            yield SimpleNamespace(post=post, get=get)

        async def sink():
            offset = 0
            for width in widths:
                expected = {str(i) for i in range(offset, offset + width)}
                received = [await replies.get() for _ in range(width)]
                await asyncio.sleep(0)
                self.assertEqual(set(received), expected)
                self.assertEqual(pending, expected, "next wave began before the sink drained")
                if offset == fail_at:
                    # The real receiver records an error without delivering the waiting body.
                    receiver.errors.append("bad envelope")
                    receiver.done.set()
                    return
                for to in reversed(received):
                    pending.remove(to)
                    receiver.mail[to] = b"message"
                offset += width
            receiver.finished = time.perf_counter()
            receiver.done.set()

        bench = SimpleNamespace(HOST="127.0.0.1", Session=session, counters=Mock(side_effect=[(0, 0), (n * 1000, n)]),
                                load=SimpleNamespace(memory_bytes=Mock(return_value=2**20)))
        with patch.object(delivery, "pinned_cpus", return_value=[1, 3]):
            async with asyncio.timeout(2):
                measure = delivery.measure(bench, 0, 0, bodies, "fixture", receiver, clients, "native",
                                           mode=mode, parallel=metrics is not None)
                (row, receipts), _ = await asyncio.gather(measure, sink())
        if metrics is not None:
            self.assertEqual(sessions.pop(), ["metrics"])
        else:
            self.assertNotIn("parallel_pairs", row)
            self.assertNotIn("parallel_backoffs", row)
        self.assertEqual(len(sessions), clients)
        self.assertTrue(all(sessions))
        self.assertEqual([r["message_ids"][0] for r in receipts], [str(i + 1) for i in range(n)])
        self.assertEqual(row["count"], n)
        self.assertEqual((row["cpu_us"], row["write_bytes"], row["rss"]), (1, 1, 1))
        self.assertGreaterEqual(row["accept"], row["confirmed"])
        self.assertGreaterEqual(row["confirmed_p99_us"], row["smtp_p99_us"])
        return row

    async def test_sparse(self):
        await self.simulate("sparse", [1] * 5)

    async def test_split_gauges_read_after_timing_and_resource_snapshots(self):
        gauges = b"blodmta_parallel_dkim_pairs 2\nblodmta_parallel_dkim_backoffs 1\n"
        row = await self.simulate("sparse", [1] * 3, metrics=(200, gauges))
        self.assertEqual((row["parallel_pairs"], row["parallel_backoffs"]), (2, 1))

    async def test_bad_metrics_fail_the_trial(self):
        for code, payload, reason in ((403, b"", "metrics unavailable"), (200, b"", "missing or duplicate"),
                                      (200, b"blodmta_parallel_dkim_pairs 2\nblodmta_parallel_dkim_backoffs 0\n",
                                       "invalid split counts")):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                await self.simulate("sparse", [1], metrics=(code, payload))

    async def test_saturated_does_not_wait_for_delivery_between_requests(self):
        await self.simulate("saturated", [24])

    async def test_mixed_drains_each_wave_and_handles_a_partial_tail(self):
        row = await self.simulate("mixed", [1] * 8 + [8] + [1] * 8 + [7])
        self.assertEqual(row["phases"]["sparse"]["count"], 16)
        self.assertEqual(row["phases"]["burst"]["count"], 15)

    async def test_pending_receipt_fails(self):
        with self.assertRaisesRegex(ValueError, "HTTP status 202"):
            await self.simulate("sparse", [1], status=202)

    async def test_receiver_error_interrupts_pending_recipient_waits(self):
        for mode, widths, fail_at in (("sparse", [1], 0), ("mixed", [1] * 8 + [8], 8)):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "SMTP receiver error"):
                await self.simulate(mode, widths, fail_at=fail_at)

    async def test_rates_and_latency_use_distinct_completion_points(self):
        body = b'{"recipients":[{"email":"a"}]}'
        raw = json.dumps(dict(state="queued", request_sha256=hashlib.sha256(body).hexdigest(),
                              message_ids=["1"])).encode()
        # The trial starts at 10 and the POST starts at 11 in both orders.
        for http, smtp_body, smtp_drain in ((14, 16, 20), (18, 13, 15)):
            receiver = SimpleNamespace(done=asyncio.Event(), errors=[])

            def deliver():
                receiver.mail["a"] = b"message"
                receiver.finished = smtp_drain
                receiver.done.set()

            @asynccontextmanager
            async def post(*args, **kwargs):
                async def read():
                    if smtp_drain < http:
                        deliver()
                        await asyncio.sleep(0)
                    return raw

                yield SimpleNamespace(status=201, read=read)
                if smtp_drain > http:
                    deliver()

            @asynccontextmanager
            async def session(headers):
                yield SimpleNamespace(post=post)

            bench = SimpleNamespace(HOST="127.0.0.1", Session=session, counters=lambda _: (0, 0),
                                    load=SimpleNamespace(memory_bytes=lambda *_: 0))
            clock = SimpleNamespace(perf_counter=Mock(side_effect=[10, 11, *sorted((http, smtp_body))]))
            with self.subTest(http=http), patch.object(delivery, "time", clock), \
                    patch.object(delivery, "pinned_cpus", return_value=[]):
                async with asyncio.timeout(2):
                    row, _ = await delivery.measure(bench, 0, 0, [body], "", receiver, 1, "native", mode="sparse")
                self.assertEqual(row["accept"], 1 / (http - 10))
                self.assertEqual(row["seconds"], max(http, smtp_drain) - 10)
                self.assertEqual(row["confirmed"], 1 / (max(http, smtp_drain) - 10))
                self.assertEqual(row["http_p50_us"], (http - 11) * 1_000_000)
                self.assertEqual(row["smtp_p50_us"], (smtp_body - 11) * 1_000_000)
                self.assertEqual(row["confirmed_p50_us"], (max(http, smtp_body) - 11) * 1_000_000)


if __name__ == "__main__":
    unittest.main()
