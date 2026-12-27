"""Small harness tests. Set BLOODMTA and KUMOD for the loopback smoke test."""
import argparse
import contextlib
import base64
import io
import json
import os
import random
import select
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import compare
import load

BLOODMTA = os.getenv("BLOODMTA", os.getenv("BLODMTA"))


def trial(speed=200, ticks=200, peak=100, instances=1):
    return dict(instances=instances, delivered_per_s=speed, cpu_s_per_message=ticks / 1e5, cpu_ticks=ticks, peak_bytes=peak)


class LoadTests(unittest.TestCase):
    def test_default_and_distinct_attachment_bytes(self):
        size = 50000
        old = load.message(size, 0)
        self.assertEqual(base64.b64decode(old.split(b"\r\n\r\n", 1)[1]), random.Random(0).randbytes(37500))
        messages = [m for seed in range(load.LOADERS) for m in load.unique_messages(size, 4, seed)]
        self.assertEqual(len(set(messages)), 4 * load.LOADERS)
        self.assertTrue(all(len(m) == len(old) and m.endswith(b"\r\n.\r\n") for m in messages))
        self.assertEqual(messages[:4], load.unique_messages(size, 4, 0))

    def test_unique_workers_start_together_and_send_each_prepared_body_once(self):
        received = []

        class Capture(socketserver.StreamRequestHandler):
            def handle(self):
                self.connection.settimeout(5)
                self.wfile.write(b"220 ready\r\n")
                if self.rfile.readline() != b"EHLO load\r\n":
                    return
                self.wfile.write(b"250 hello\r\n")
                while self.rfile.readline().startswith(b"MAIL FROM:"):
                    if not self.rfile.readline().startswith(b"RCPT TO:") or self.rfile.readline() != b"DATA\r\n":
                        return
                    self.wfile.write(b"250 sender\r\n250 recipient\r\n354 go\r\n")
                    body = bytearray()
                    while line := self.rfile.readline():
                        body.extend(line)
                        if line == b".\r\n":
                            break
                    received.append(bytes(body))
                    self.wfile.write(b"250 ok\r\n")

        o = SimpleNamespace(messages=23, connections=9, timeout=5, size=128, unique_bodies=True)
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Capture) as server:
            with load.workers(server.server_address[1], o) as (_, launch):
                self.assertFalse(select.select([server], [], [], 0.02)[0])
                thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
                thread.start()
                try:
                    self.assertEqual(len(launch().get(timeout=5)), load.LOADERS)
                finally:
                    server.shutdown()
                    thread.join()
        expected = [m for seed in range(load.LOADERS)
                    for m in load.unique_messages(o.size, load.share(o.messages, seed, load.LOADERS), seed)]
        self.assertCountEqual(received, expected)

    def test_impossible_unique_count_fails_before_network(self):
        o = SimpleNamespace(messages=4, connections=2, timeout=5, size=0, unique_bodies=True)
        with self.assertRaisesRegex(RuntimeError, "too small"):
            with load.workers(1, o):
                self.fail("unexpected launch")

    def test_instance_assignment_keeps_loader_seeds_and_uneven_workload_fixed(self):
        o = SimpleNamespace(messages=203, connections=21, size=50000)
        original = load.loader_tasks([0], o)
        self.assertEqual(len(original), 4)
        for count in (1, 2, 4):
            tasks = load.loader_tasks(list(range(count)), o)
            self.assertEqual([task.port for task in tasks], [seed % count for seed in range(4)])
            self.assertEqual([task._replace(port=0) for task in tasks], original)
            self.assertEqual(sum(task.messages for task in tasks), o.messages)
            self.assertEqual(sum(task.connections for task in tasks), o.connections)

    def test_cpu_list_is_nonempty_distinct_and_within_the_runner_mask(self):
        with patch.object(os, "sched_getaffinity", return_value={2, 4, 5}):
            self.assertEqual(load.cpu_list("5,2"), [2, 5])
            self.assertEqual(load.cpu_list("2,4,5"), [2, 4, 5])
            for value in ("", "2,", "2,,5", "2,2", "02,2", "2,3", "-1", "2-5", "2, 4"):
                with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                    load.cpu_list(value)

    def test_worker_config_has_one_listener_and_the_full_connection_cap(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(load.subprocess, "Popen") as launch:
            work = Path(tmp)
            for count in range(1, 9):
                o = SimpleNamespace(blodmta_workers=count, out=50, dkim=False, hold=False)
                load.start_server("blodmta", "/candidate", work, 2525, 2626, o, None)
                self.assertEqual(launch.call_args.args[0], ["/candidate", "serve", work / "config.toml"])
                expected = f"workers = {count}\n" if count != 1 else ""
                text = (work / "config.toml").read_text()
                self.assertEqual(text.count("listen ="), 1)
                self.assertIn('listen = ["127.0.0.1:2525"]', text)
                self.assertEqual(text.split("remote_port = 2626\n")[1], f"{expected}[limits]\nconnections = 50\n")
                self.assertEqual(text.count("workers ="), int(count != 1))
            o.dkim = True
            load.start_server("blodmta", "/candidate", work, 2525, 2626, o, None)
            text = (work / "config.toml").read_text()
            self.assertIn("workers = 8\n", text)
            self.assertIn(f'[[dkim]]\ndomain = "example.org"\nselector = "s"\nkey_file = "{work}/key"', text)
            load.start_server("kumod", "/kumod", work, 2525, 2626, o, None)
            self.assertEqual(launch.call_args.kwargs["env"]["BENCH_CONNECTIONS"], "50")

    def test_independent_spools_share_one_sink_and_cleanup_on_partial_startup(self):
        o = SimpleNamespace(messages=500, connections=200, out=50, blodmta_instances=4,
                            hold=False, dkim=True, sink="/sink")
        spools, incoming, outgoing, caps = set(), set(), set(), []
        processes = []

        def start(name, program, work, port_in, port_out, options, log):
            self.assertEqual((name, program), ("blodmta", "/candidate"))
            self.assertEqual((work / "key").read_bytes(), b"same key")
            self.assertEqual((work / "key").stat().st_mode & 0o777, 0o600)
            spools.add(work)
            incoming.add(port_in)
            outgoing.add(port_out)
            caps.append(options.out)
            child = Mock()
            processes.append(child)
            return child

        with tempfile.TemporaryDirectory() as tmp, patch.object(Path, "home", return_value=Path(tmp)), \
                patch.object(load.subprocess, "Popen") as receiver, patch.object(load, "start_server", side_effect=start), \
                patch.object(load, "wait_for", side_effect=[None] * 4 + [RuntimeError("last server failed")]):
            with self.assertRaisesRegex(RuntimeError, "last server failed"):
                load.run("blodmta", "/candidate", o, b"same key")
            self.assertEqual((len(spools), len(incoming), len(outgoing)), (4, 4, 1))
            self.assertEqual(caps, [13, 13, 12, 12])
            self.assertEqual(o.out, 50)
            receiver.assert_called_once()
            self.assertEqual(receiver.call_args.args[0], ["/sink", "sink", f"127.0.0.1:{next(iter(outgoing))}"])
            for child in [receiver.return_value, *processes]:
                child.kill.assert_called_once()
                child.wait.assert_called_once()
            self.assertEqual(list((Path(tmp) / ".cache").iterdir()), [])

    def test_aggregate_resources_include_every_server_once_and_exclude_sink(self):
        o = SimpleNamespace(messages=400, connections=200, out=50, timeout=20,
                            dkim=False, size=50000, unique_bodies=False)
        servers = [Mock(pid=i) for i in range(1, 5)]
        sink = Mock(pid=5)
        for child in [*servers, sink]:
            child.poll.return_value = None
        pending = Mock()
        pending.get.return_value = [101, 102, 101, 101]
        ready = contextlib.nullcontext((None, lambda: pending))
        with patch.object(load, "workers", return_value=ready), patch.object(load, "receive", return_value=103), \
                patch.object(time, "monotonic", return_value=100), \
                patch.object(load, "memory_bytes", side_effect=lambda pid, field: pid * (100 if field == "VmHWM" else 10)), \
                patch.object(load, "cpu_ticks", side_effect=[10, 20, 30, 40, 11, 22, 33, 44, 500]):
            row = load.measure(servers, sink, [1001, 1002, 1003, 1004], o)
        self.assertEqual((row["instances"], row["accepted_s"], row["delivered_s"]), (4, 2, 3))
        self.assertEqual([p["cpu_ticks"] for p in row["per_instance"]], [1, 2, 3, 4])
        self.assertEqual((row["cpu_ticks"], row["idle_bytes"], row["peak_bytes"]), (10, 100, 1000))
        self.assertEqual(row["cpu_s_per_message"], 10 / load.CLOCK_TICKS / o.messages)
        self.assertEqual(row["sink_cpu_s"], 500 / load.CLOCK_TICKS)
        servers[-1].poll.return_value = 1
        with self.assertRaisesRegex(RuntimeError, "server or sink stopped"):
            load.receive(servers, sink, pending, time.monotonic(), o)

    def test_smtp(self):
        load.expect(io.BytesIO(b"250-x\r\n250 y\r\n"), b"250")
        for reply in (b"", b"550 refused\r\n", b"2500\r\n", b"250-x\r\n", b"250 incomplete"):
            with self.assertRaises(RuntimeError):
                load.expect(io.BytesIO(reply), b"250")

    def test_counters(self):
        server = Mock()
        server.poll.return_value = None
        pending = Mock()
        pending.ready.return_value = False
        for data in (b"1\n2\n", b"3\n", b"1\n1\n", b"1\n"):
            r, w = os.pipe()
            with os.fdopen(r, "rb") as stream:
                os.write(w, data)
                os.close(w)
                server.stdout = stream
                start = time.monotonic()
                args = server, server, pending, start, SimpleNamespace(messages=2, timeout=1)
                if data == b"1\n2\n":
                    self.assertGreaterEqual(load.receive(*args), start)
                else:
                    with self.assertRaises(RuntimeError):
                        load.receive(*args)

    def test_startup_error_is_preserved_and_process_reaped(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(Path, "home", return_value=Path(tmp)):
            procs = []
            popen = subprocess.Popen

            def start(*args, **kwargs):
                procs.append(popen(*args, **kwargs))
                return procs[-1]

            with patch.object(load.subprocess, "Popen", side_effect=start):
                with self.assertRaisesRegex(RuntimeError, "exited at startup"):
                    load.run("blodmta", "/unused", SimpleNamespace(hold=False, dkim=False, sink="/bin/false"))
            self.assertEqual(len(procs), 1)
            self.assertEqual(procs[0].returncode, 1)
            self.assertEqual(list((Path(tmp) / ".cache").iterdir()), [])


class GateTests(unittest.TestCase):
    def test_worst_pair_controls_the_gate(self):
        # The median is 5, but one round only reaches 2.
        rounds = [dict(blodmta=trial(s), kumod=trial(100, 300, 150)) for s in (500, 200, 500)]
        result = compare.summarize(rounds, "kumod")
        self.assertEqual(result["median_speedup"], 5)
        self.assertEqual(result["passes"], {"2x": True, "3x": False, "4x": False, "5x": False, "10x": False})
        self.assertAlmostEqual(result["max_cpu_ratio"], 2 / 3)
        self.assertAlmostEqual(result["max_peak_ratio"], 2 / 3)

    def test_equal_resources_and_unsampled_cpu_fail(self):
        for other in (trial(100, 200, 150), trial(100, 300, 100), trial(100, 0, 150)):
            result = compare.summarize([dict(blodmta=trial(600), kumod=other)], "kumod")
            self.assertFalse(any(result["passes"].values()))
        self.assertFalse(compare.paired(trial(ticks=0), trial(100, 300, 150), False)["lower_resources"])

    def test_any_baseline_regression_counts(self):
        self.assertTrue(compare.paired(trial(), trial(), True)["no_regression"])
        for worse in (trial(199), trial(ticks=201), trial(peak=101)):
            self.assertFalse(compare.paired(worse, trial(), True)["no_regression"])

    def gate(self, *args, candidate=sys.executable, kumod="/bin/false"):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "result.json"
            cmd = ["compare.py", "--blodmta", candidate, "--kumod", kumod, "--output", str(output), *args]
            with patch.object(sys, "argv", cmd), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                code = compare.main()
            return code, json.loads(output.read_text())

    def test_order_and_key_reuse_across_modes_and_rounds(self):
        def run(mode, program, o, key):
            return trial(500) if mode == "blodmta" else trial(100, 300, 150)

        with patch.object(load, "signing_key", return_value=b"fake-key") as keys, patch.object(load, "run", side_effect=run) as runs, \
                patch.object(load, "display"):
            code, report = self.gate("--rounds", "2", "--case", "5000:dkim", "--case", "50000:dkim")
        self.assertEqual(code, 0)
        self.assertTrue(report["complete"] and report["passed"] and report["passes"]["5x"])
        self.assertFalse(report["metadata"]["unique_bodies"])
        self.assertEqual(report["metadata"]["instances"], dict.fromkeys(load.SERVERS, 1))
        self.assertEqual(report["metadata"]["blodmta_workers"], 1)
        self.assertIsNone(report["metadata"]["blodmta_cpus"])
        keys.assert_called_once()
        self.assertTrue(all(call.args[-1] == b"fake-key" for call in runs.call_args_list))
        self.assertEqual([call.args[0] for call in runs.call_args_list[:6]], list(load.SERVERS) + list(reversed(load.SERVERS)))

    def test_instance_counts_in_pair_labels_and_baseline(self):
        def run(mode, program, o, key):
            if mode == "blodmta":
                return trial(500, instances=load.instance_count(mode, o))
            return trial(100, 300, 150, instances=load.instance_count(mode, o))

        with patch.object(load, "run", side_effect=run), patch.object(load, "display"), \
                patch.dict(os.environ, {"BLOOD_THREADS": "3"}):
            code, report = self.gate("--rounds", "1", "--case", "50000", "--baseline", "/bin/true",
                                     "--blodmta-instances", "4", "--kumod-instances", "2")
        self.assertEqual(code, 0, report.get("error"))
        self.assertEqual(report["metadata"]["blood_threads"], "3")
        counts = {"blodmta": 4, "baseline": 4, "kumod": 2, "kumod-sync": 2}
        self.assertEqual(report["metadata"]["instances"], counts)
        for name, summary in report["cases"][0]["comparisons"].items():
            for item in [summary, *summary["pairs"]]:
                self.assertEqual((item["candidate_instances"], item["reference_instances"]), (4, counts[name]))

    def test_multiple_workers_are_reported_for_a_single_candidate_process(self):
        rows = [trial(500), trial(100, 300, 150), trial(100, 300, 150)]
        with patch.object(load.subprocess, "Popen"), patch.object(load.socket, "socket"), patch.object(load, "wait_for"), \
                patch.object(time, "sleep"), patch.object(load, "display"), patch.object(load, "measure", side_effect=rows) as measure:
            code, report = self.gate("--rounds", "1", "--case", "50000", "--blodmta-workers", "8", "--out", "8")
        self.assertEqual(code, 0, report.get("error"))
        self.assertEqual(report["metadata"]["blodmta_workers"], 8)
        self.assertEqual(report["metadata"]["loaders"], 4)
        for call in measure.call_args_list:
            servers, _, ports, options = call.args
            self.assertEqual((len(servers), len(ports), options.out), (1, 1, 8))
        case = report["cases"][0]
        self.assertEqual(case["rounds"][0]["blodmta"]["workers"], 8)
        for name in ("kumod", "kumod-sync"):
            self.assertNotIn("workers", case["rounds"][0][name])
            summary = case["comparisons"][name]
            self.assertEqual((summary["candidate_workers"], summary["pairs"][0]["candidate_workers"]), (8, 8))

    def test_cpu_affinity_is_limited_to_candidate_processes_and_verified(self):
        rows = [trial(500, instances=2), trial(100, 300, 150), trial(100, 300, 150)]
        children = [Mock(pid=i) for i in range(1, 8)]
        masks = {0: {1, 2, 3, 4}, 2: {2, 3}, 3: {2, 3}}
        with patch.object(compare.platform, "platform", return_value="Linux"), \
                patch.object(load.subprocess, "Popen", side_effect=children) as launch, patch.object(load.socket, "socket"), \
                patch.object(load, "wait_for"), patch.object(time, "sleep"), patch.object(load, "display"), \
                patch.object(load, "measure", side_effect=rows), patch.object(os, "sched_getaffinity", side_effect=masks.__getitem__) as check:
            code, report = self.gate("--rounds", "1", "--case", "50000", "--blodmta-instances", "2", "--blodmta-cpus", "3,2")
        self.assertEqual(code, 0, report.get("error"))
        self.assertEqual(report["metadata"]["cpus"], [1, 2, 3, 4])
        self.assertEqual(report["metadata"]["blodmta_cpus"], [2, 3])
        self.assertEqual([call.args[0] for call in check.call_args_list if call.args[0]], [2, 3])
        commands = [call.args[0] for call in launch.call_args_list]
        for i in (0, 3, 5):
            self.assertEqual(commands[i][:2], [Path(sys.executable).resolve(), "sink"])
        for i in (1, 2):
            self.assertEqual(commands[i][:5], ["taskset", "--cpu-list", "2,3", Path(sys.executable).resolve(), "serve"])
        for i in (4, 6):
            self.assertEqual(commands[i][:2], [Path("/bin/false").resolve(), "--policy"])
        records = report["cases"][0]["rounds"][0]
        self.assertEqual(records["blodmta"]["cpus"], [2, 3])
        for name in ("kumod", "kumod-sync"):
            self.assertNotIn("cpus", records[name])

    def test_cpu_mask_rejects_baseline_and_stops_before_timing_a_mismatch(self):
        children = [Mock(pid=i) for i in range(1, 4)]
        masks = {0: {1, 2, 3}, 2: {2, 3}, 3: {2}}
        with patch.object(compare.platform, "platform", return_value="Linux"), \
                patch.object(load.subprocess, "Popen", side_effect=children) as launch, patch.object(load.socket, "socket"), \
                patch.object(load, "wait_for"), patch.object(time, "sleep"), patch.object(load, "measure") as measure, \
                patch.object(os, "sched_getaffinity", side_effect=masks.__getitem__):
            code, report = self.gate("--blodmta-cpus", "2,3", "--baseline", "/bin/true")
            self.assertEqual(code, 2)
            self.assertIn("--baseline", report["error"])
            launch.assert_not_called()
            code, report = self.gate("--case", "50000", "--blodmta-instances", "2", "--blodmta-cpus", "2,3")
            self.assertEqual(code, 2)
            self.assertFalse(report["complete"] or report["passed"])
            self.assertIn("CPU affinity", report["error"])
            measure.assert_not_called()
        for child in children:
            child.wait.assert_called_once()

    def test_signed_workers_and_ten_times_require_every_pair(self):
        for slow, passed in ((999, False), (1000, True)):
            speeds = iter((1200, slow, 1200))
            def measure(mode, program, o, key):
                self.assertTrue(o.dkim)
                self.assertEqual(key, b"one-key")
                if mode == "blodmta":
                    return dict(trial(next(speeds)), workers=load.worker_count(o))
                return trial(100, 300, 150)
            with patch.object(load, "run", side_effect=measure), patch.object(load, "display"), \
                    patch.object(load, "signing_key", return_value=b"one-key"):
                code, report = self.gate("--case", "5000:dkim", "--blodmta-workers", "4", "--target", "10")
            self.assertEqual(code, 0 if passed else 1, report.get("error"))
            self.assertEqual(report["passed"], passed)
            self.assertEqual(report["passes"]["10x"], passed)

    def test_worker_conflicts_fail_before_the_first_trial(self):
        cases = [("--case", "50000", "--baseline", "/bin/true"),
                 ("--case", "50000", "--out", "3"), ("--case", "50000", "--blodmta-instances", "2")]
        with patch.object(load, "run") as run, patch.object(load, "signing_key") as key:
            for args in cases:
                code, report = self.gate("--blodmta-workers", "4", *args)
                self.assertEqual(code, 2)
                self.assertIn("--blodmta-workers", report["error"])
            run.assert_not_called()
            key.assert_not_called()

    def test_insufficient_totals_are_rejected_before_startup(self):
        for option in ("--connections", "--messages", "--out"):
            with patch.object(load, "run") as run:
                code, report = self.gate("--blodmta-instances", "4", option, "3")
            self.assertEqual(code, 2)
            self.assertIn("at least 4", report["error"])
            run.assert_not_called()

    def test_unique_control_is_applied_to_every_trial(self):
        def run(mode, program, o, key):
            self.assertTrue(o.unique_bodies)
            return trial(500) if mode == "blodmta" else trial(100, 300, 150)
        with patch.object(load, "run", side_effect=run), patch.object(load, "display"):
            code, report = self.gate("--rounds", "1", "--case", "50000", "--unique-bodies")
        self.assertEqual(code, 0, report.get("error"))
        self.assertTrue(report["metadata"]["unique_bodies"])

    def test_four_times_is_inclusive_and_still_requires_both_references_and_resources(self):
        for candidate, default, sync, expected in (
            (trial(400), trial(100, 300, 150), trial(100, 300, 150), True),
            (trial(399), trial(100, 300, 150), trial(90, 300, 150), False),
            (trial(400), trial(100, 300, 150), trial(101, 300, 150), False),
            (trial(400), trial(100, 200, 150), trial(100, 300, 150), False),
        ):
            with patch.object(load, "run", side_effect=[candidate, default, sync]), patch.object(load, "display"):
                code, report = self.gate("--rounds", "1", "--case", "50000", "--target", "4")
            self.assertEqual(code, 0 if expected else 1)
            self.assertEqual(report["target"], 4)
            self.assertEqual(report["passes"]["4x"], expected)
            self.assertEqual(report["passed"], expected)
            self.assertFalse(report["passes"]["5x"])

    def test_one_slow_mode_in_one_case_fails(self):
        def run(mode, program, o, key):
            if mode == "blodmta":
                return trial(500)
            return trial(300 if mode == "kumod-sync" and o.size == 50000 else 100, 300, 150)

        with patch.object(load, "run", side_effect=run), patch.object(load, "display"):
            code, report = self.gate("--rounds", "1", "--case", "5000", "--case", "50000")
        self.assertEqual(code, 1)
        self.assertTrue(report["complete"])
        self.assertFalse(report["passed"])

    def test_modified_binary_cannot_pass_a_deployment_comparison(self):
        with tempfile.TemporaryDirectory() as tmp:
            candidate = Path(tmp) / "blodmta"
            candidate.write_text("first")
            candidate.chmod(0o700)

            def run(mode, program, o, key):
                if mode == "blodmta":
                    program.write_text("second")
                    return trial(500, instances=4)
                return trial(100, 300, 150)

            with patch.object(load, "run", side_effect=run), patch.object(load, "display"):
                code, report = self.gate("--rounds", "1", "--case", "50000", "--blodmta-instances", "4",
                                         candidate=str(candidate))
        self.assertEqual(code, 2)
        self.assertFalse(report["complete"] or report["passed"])
        self.assertIn("changed", report["error"])

    def test_partial_run_and_identical_builds_cannot_pass(self):
        with patch.object(load, "run", side_effect=[trial(), TimeoutError("stalled")]), patch.object(load, "display"):
            code, report = self.gate("--case", "5000")
        self.assertEqual(code, 2)
        self.assertFalse(report["complete"] or report["passed"])
        self.assertIn("stalled", report["error"])
        self.assertEqual(list(report["cases"][0]["rounds"][0]), ["blodmta"])
        code, report = self.gate("--baseline", sys.executable)
        self.assertEqual(code, 2)
        self.assertIn("identical", report["error"])

    @unittest.skipUnless(BLOODMTA and os.getenv("KUMOD"), "set BLOODMTA and KUMOD for live smoke")
    def test_loopback(self):
        code, report = self.gate("--rounds", "1", "--case", "5000:dkim", "--messages", "120",
                                 "--connections", "12", "--out", "6", "--timeout", "20",
                                 candidate=BLOODMTA, kumod=os.environ["KUMOD"])
        self.assertIn(code, (0, 1), report.get("error"))
        self.assertTrue(report["complete"])
        rows = report["cases"][0]["rounds"][0]
        self.assertEqual(list(rows), list(load.SERVERS))
        for row in rows.values():
            self.assertEqual(row["messages"], 120)
            self.assertGreater(row["delivered_per_s"], 0)

    @unittest.skipUnless(BLOODMTA and os.getenv("KUMOD"), "set BLOODMTA and KUMOD for live smoke")
    def test_four_instances_per_side_loopback(self):
        code, report = self.gate("--rounds", "1", "--case", "50000", "--messages", "400", "--timeout", "20",
                                 "--blodmta-instances", "4", "--kumod-instances", "4",
                                 candidate=BLOODMTA, kumod=os.environ["KUMOD"])
        self.assertIn(code, (0, 1), report.get("error"))
        self.assertTrue(report["complete"])
        for row in report["cases"][0]["rounds"][0].values():
            self.assertEqual(row["instances"], 4)
            parts = row["per_instance"]
            self.assertEqual([p["seeds"] for p in parts], [[0], [1], [2], [3]])
            self.assertEqual([p["connections"] for p in parts], [50, 50, 50, 50])
            self.assertEqual([p["out"] for p in parts], [13, 13, 12, 12])
            self.assertEqual(row["messages"], 400)
            for field in ("cpu_ticks", "peak_bytes", "idle_bytes", "messages"):
                self.assertEqual(row[field], sum(p[field] for p in parts))


if __name__ == "__main__":
    unittest.main()
