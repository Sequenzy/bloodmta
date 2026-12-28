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


class Sustained(unittest.TestCase):
    def options(self, extra):
        return delivery.parse_args("--root spool --output result --baseline before --candidate after".split()
                                   + extra.split())

    def test_long_runs_are_separate_and_check_the_server_limits(self):
        args = self.options("--mode sustained --messages 32768 --clients 8 --clients 16 --rate-per-second 100000")
        self.assertEqual((args.clients, args.warmup, args.rate_per_second), ([8, 16], 4096, 100000))
        self.assertFalse(args.wait_delivery)
        self.assertTrue(self.options("--mode sustained --wait-delivery --sign-on-submit").wait_delivery)
        self.assertEqual(self.options("--mode sustained --messages 24").warmup, 8)
        self.assertEqual(self.options("--rate-per-second 1000000000").rate_per_second, 1_000_000_000)
        for extra in ("--messages 32769", "--messages 23", "--warmup 7", "--warmup 125",
                      "--clients 0", "--clients 17", "--clients 1 --clients 1",
                      "--case text:1", "--case html:2", "--mode mixed", "--rate-per-second 0",
                      "--rate-per-second 1000000001", "--candidate-delivery-cpus 1,1",
                      "--baseline-delivery-cpus 1,1024"):
            with self.subTest(extra=extra), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.options("--mode sustained " + extra)
        for extra in ("--messages 1025", "--clients 16", "--warmup 1", "--baseline-parallel-dkim", "--sign-on-submit",
                      "--baseline-delivery-cpus 2,3", "--candidate-delivery-cpus 2,3", "--wait-delivery"):
            with self.subTest(extra=extra), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.options(extra)

    def test_submit_time_signing_keeps_journal_receipts_without_retained_events(self):
        opts = "--mode sustained --sign-on-submit --rate-per-second 100000"
        self.assertTrue(self.options(opts).sign_on_submit)
        for other in ("--parallel-dkim", "--baseline-parallel-dkim", "--delivery-cpus 1,2",
                      "--baseline-delivery-cpus 1,2", "--candidate-delivery-cpus 1,2"):
            with self.subTest(other=other), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.options(opts + " " + other)
        base = ('[api]\njournal_receipts = true\nkeep_alive = true\nsign_on_delivery = true\n'
                'message_rate = "100000/s"\n[[dkim]]\n[[dkim]]\n')
        for early in (False, True):
            settings = tomllib.loads(delivery.groups.journal_config(base, 2, 384 << 20, early))["api"]
            self.assertTrue(settings["journal_receipts"] and settings["keep_alive"])
            self.assertEqual(settings["message_rate"], "100000/s")
            self.assertEqual(settings["sign_on_delivery"], not early)
            self.assertEqual(settings.get("reserved_journal"), None if early else True)
            self.assertEqual(settings.get("prefill_journal"), None if early else True)
            self.assertEqual(settings.get("event_journal_bytes"), None if early else 384 << 20)
        with self.assertRaisesRegex(ValueError, "unexpected template"):
            delivery.groups.journal_config(base.replace("journal_receipts = true", ""), 2, 0, True)

    def test_stdout_requires_one_complete_ordered_event_pair_per_receipt(self):
        fixture = SimpleNamespace(FROM="alice", payload=lambda _, to, mail: mail)
        receipts = [dict(state="queued", request_sha256=hashlib.sha256(b"body").hexdigest(), message_ids=["3"])]
        accepted = b'{"event":"accepted","from":"alice","to":"bob","id":"3"}\n'
        delivered = b'{"event":"delivered","to":"bob","id":"3"}\n'
        good = accepted + delivered

        def verify(raw):
            return delivery.groups.verify_stdout(fixture, raw, [("bob", b"body")], receipts)

        self.assertEqual(verify(good), dict(observed_accepted=1, observed_delivered=1,
                                            stdout_sha256=hashlib.sha256(good).hexdigest()))
        for raw in (b"", good[:-1], accepted, delivered + accepted, good + delivered,
                    good.replace(b"alice", b"bob"), good.replace(b'"3"', b'"4"'), good.replace(b"bob", b"chris")):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                verify(raw)

    def test_complete_pairs_sorted_by_confirmation_and_clipped_at_both_ends(self):
        # Completion times by original request are 6, 1, 3, 5, 2, 4.
        # The steady window starts at 1 and counts completions 2 through 5.
        row = delivery.sustained_window([0] * 6, [2, 1, 3, 2, 2, 4], [6, 1, 2, 5, 1, 3], 1, 0, 7)
        self.assertEqual((row["warmup_seconds"], row["steady_seconds"], row["steady_confirmed"]), (1, 4, 1))
        self.assertEqual(row["steady_latency"]["confirmed_p50_us"], 3500000)
        self.assertEqual(row["steady_latency"]["confirmed_p99_us"], 5000000)
        self.assertEqual((row["submit_seconds"], row["drain_seconds"], row["steady_post_overlap"]), (4, 3, 3))
        self.assertEqual(row["samples"], [dict(count=1, seconds=1, confirmed=1)] * 4)

    def test_slices_partition_an_uneven_backlog_and_expose_post_overlap(self):
        arrivals = [n * n for n in range(1, 28)]
        for accepted, overlap in (([1] * 27, 0), (arrivals, 24 ** 2 - 3 ** 2)):
            row = delivery.sustained_window([0] * 27, accepted, arrivals, 3, 0, 27 ** 2)
            self.assertEqual(row["steady_post_overlap"], overlap)
            self.assertEqual(sum(r["count"] for r in row["samples"]), 21)
            self.assertEqual(sum(r["seconds"] for r in row["samples"]), row["steady_seconds"])
            self.assertEqual(len(row["samples"]), 8)
            self.assertEqual(row["steady_confirmed"], 21 / (24 ** 2 - 3 ** 2))
            self.assertEqual(row["steady_latency"]["count"], 21)
            self.assertGreater(row["samples"][0]["confirmed"], row["samples"][-1]["confirmed"])

    def test_invalid_windows_fail_before_publishing_a_rate(self):
        samples = [1, 2, 3, 4]
        for warmup, stamps, elapsed in ((0, samples, 4), (2, samples, 4), (1, samples, 3),
                                         (1, [1, 1, 3, 4], 4), (1, samples[:-1], 4)):
            with self.subTest(stamps=stamps, warmup=warmup), self.assertRaises(ValueError):
                delivery.sustained_window([0] * 4, stamps, stamps, warmup, 0, elapsed)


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
    async def test_v5_recovered_receipts_must_match_exactly_across_batches(self):
        receipts = [dict(state="queued", request_sha256=hashlib.sha256(str(i).encode()).hexdigest(),
                         message_ids=[str(i + 1)]) for i in range(129)]
        responses = list(receipts)
        sizes = []
        health = (200, b'{"live":true,"ready":true}')
        metrics = (200, b"blodmta_queued_messages 0\nblodmta_receipts 129\n")

        @asynccontextmanager
        async def session(headers):
            self.assertEqual(headers["Authorization"], "Bearer test")

            @asynccontextmanager
            async def post(url, **kwargs):
                self.assertEqual(url, "http://127.0.0.1:42/v1/receipts/lookup")
                self.assertFalse(kwargs["allow_redirects"])
                keys = kwargs["json"]
                sizes.append(len(keys))
                rows = [dict(key=k, receipt=responses[int(k.removeprefix("send-"))]) for k in keys]
                yield SimpleNamespace(status=200, read=AsyncMock(return_value=json.dumps(dict(receipts=rows))))

            @asynccontextmanager
            async def get(url, **kwargs):
                self.assertFalse(kwargs["allow_redirects"])
                status, raw = {"http://127.0.0.1:42/v1/health": health,
                               "http://127.0.0.1:42/v1/metrics": metrics}[url]
                yield SimpleNamespace(status=status, read=AsyncMock(return_value=raw))

            yield SimpleNamespace(post=post, get=get)

        bench = SimpleNamespace(HOST="127.0.0.1", Session=session)
        await delivery.groups.check_receipts(bench, 42, "test", receipts)
        self.assertEqual(sizes, [128, 1])
        good_health, good_metrics = health, metrics
        for health in [(503, good_health[1]), (200, b'{"live":true,"ready":false}')]:
            with self.assertRaisesRegex(ValueError, "unready"):
                await delivery.groups.check_receipts(bench, 42, "test", receipts)
        health = good_health
        for metrics in [(503, good_metrics[1]), (200, b""), (200, good_metrics[1] * 2),
                        (200, good_metrics[1].replace(b" 0", b" 1")),
                        (200, good_metrics[1].replace(b"129", b"128"))]:
            with self.assertRaisesRegex(ValueError, "metrics unavailable|recovered queue"):
                await delivery.groups.check_receipts(bench, 42, "test", receipts)
        metrics = good_metrics
        self.assertEqual(sizes, [128, 1])
        responses[-1] = dict(receipts[-1], message_ids=["812"])
        with self.assertRaisesRegex(ValueError, "changed receipt"):
            await delivery.groups.check_receipts(bench, 42, "test", receipts)
        responses[-1] = dict(receipts[-1], message_ids=["1"])
        with self.assertRaisesRegex(ValueError, "duplicate message ID"):
            await delivery.groups.check_receipts(bench, 42, "test", receipts)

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

    async def test_sustained_pairs_preserve_role_placement_and_meter_both_sides(self):
        args = delivery.parse_args(["--baseline", __file__, "--candidate", __file__,
                                    "--root", "unused", "--output", "unused", "--rounds", "2",
                                    "--mode", "sustained", "--messages", "96", "--clients", "8",
                                    "--clients", "16", "--warmup", "16", "--baseline-parallel-dkim",
                                    "--delivery-cpus", "1,3", "--candidate-delivery-cpus", "3,2,1",
                                    "--rate-per-second", "100000", "--wait-delivery"])
        args.root = MagicMock()
        args.output = MagicMock()
        compare = SimpleNamespace(__file__=__file__, now=Mock(return_value="time"), save=Mock())
        load = SimpleNamespace(__file__=__file__, signing_key=Mock(side_effect=[1, 2]))
        original = Mock()
        bench = SimpleNamespace(__file__=__file__, compare=compare, load=load, configure=original,
                                inputs=lambda _: {"baseline": "same", "candidate": "same"},
                                message=lambda profile, i: (profile, i))
        invocations = []

        async def trial(bench, binary, root, expected, keys, clients, route, *, journal_bytes):
            work = MagicMock()
            config = work / "config.toml"
            config.read_text.return_value = "[api]\nsign_on_delivery = true\n"
            bench.configure(work)
            settings = tomllib.loads(config.write_text.call_args.args[0])["api"]
            enabled = settings.get("parallel_dkim", False)
            self.assertEqual(settings["message_rate"], "100000/s")
            self.assertEqual(settings["delivery_cpus"], [1, 3] if enabled else [3, 2, 1])
            self.assertEqual(delivery.groups.measure.keywords["parallel"], enabled)
            self.assertEqual(delivery.groups.measure.keywords["warmup"], 16)
            self.assertTrue(delivery.groups.measure.keywords["wait_delivery"])
            self.assertEqual((keys, route, journal_bytes), ([1, 2], "native", 384 << 20))
            self.assertEqual(len(expected), 96)
            invocations.append((clients, enabled, expected[0]))
            return dict(confirmed=1, steady_confirmed=1, pinned_cpus=settings["delivery_cpus"])

        with patch.object(delivery.groups, "trial", trial), patch.object(delivery.subprocess, "check_output",
                return_value="ext4"), patch.object(delivery.os, "sched_getaffinity", return_value={1, 2, 3}), \
                patch("builtins.print"):
            await delivery.compare(bench, args)
        self.assertIs(bench.configure, original)
        self.assertEqual(invocations, [(8, True, ("text", 0)), (8, False, ("text", 0)),
                                       (8, False, ("text", 96)), (8, True, ("text", 96)),
                                       (16, False, ("text", 192)), (16, True, ("text", 192)),
                                       (16, True, ("text", 288)), (16, False, ("text", 288))])
        report = compare.save.call_args.args[1]
        self.assertTrue(report["complete"])
        self.assertEqual(report["rate_per_second"], 100000)
        self.assertTrue(report["wait_delivery"])
        self.assertEqual(report["delivery_cpus_by_role"], {"baseline": [1, 3], "candidate": [3, 2, 1]})
        self.assertEqual(report["event_journal_bytes"], 384 << 20)


class Pacing(unittest.IsolatedAsyncioTestCase):
    async def simulate(self, mode, widths, status=201, fail_at=None, metrics=None, clients=8, warmup=0,
                       wait_delivery=False):
        n = sum(widths)
        bodies = [json.dumps({"recipients": [{"email": str(i)}]}).encode() for i in range(n)]
        receiver = SimpleNamespace(done=asyncio.Event(), errors=[])
        pending = set()
        replies = asyncio.Queue()
        clients = 1 if mode == "sparse" else clients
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
                                           mode=mode, parallel=metrics is not None, warmup=warmup,
                                           wait_delivery=wait_delivery)
                tasks = [asyncio.create_task(coro) for coro in (measure, sink())]
                try:
                    (row, receipts), _ = await asyncio.gather(*tasks)
                finally:
                    for task in tasks:
                        task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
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

    async def test_sustained_waits_for_each_delivery_with_a_partial_tail(self):
        for clients in (1, 8, 16):
            widths = [clients] * 4 + [1]
            row = await self.simulate("sustained", widths, clients=clients, warmup=clients, wait_delivery=True)
            self.assertEqual(row["steady_latency"]["count"], 2 * clients + 1)
            self.assertEqual(row["steady_post_overlap"], row["steady_seconds"])
        with self.assertRaisesRegex(ValueError, "SMTP receiver error"):
            await self.simulate("sustained", [8] * 4, warmup=8, wait_delivery=True, fail_at=8)

    async def test_sustained_delivery_wait_does_not_stall_other_clients(self):
        last = asyncio.Event()
        sent = []

        async def submit(lane, i, wait):
            self.assertTrue(wait)
            self.assertEqual(lane, i % 2)
            sent.append(i)
            if i == 0:
                await last.wait()
            elif i == 5:
                last.set()

        async with asyncio.timeout(2):
            await delivery.drive("sustained", 6, submit, 2, wait_delivery=True)
        self.assertEqual(sent, [0, 1, 3, 5, 2, 4])

    async def test_sustained_collects_all_receipts_even_when_smtp_lags(self):
        for clients in (1, 8, 16):
            row = await self.simulate("sustained", [53], clients=clients, warmup=16)
            self.assertEqual(row["steady_latency"]["count"], 21)
            self.assertEqual(row["steady_post_overlap"], 0)
            self.assertEqual(sum(part["count"] for part in row["samples"]), 21)
        with self.assertRaises(ExceptionGroup) as failure:
            await self.simulate("sustained", [53], clients=16, warmup=16, status=429)
        for error in failure.exception.exceptions:
            self.assertIsInstance(error, ValueError)
            self.assertIn("HTTP status 429", str(error))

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
