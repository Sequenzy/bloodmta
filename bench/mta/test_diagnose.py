"""Small Linux diagnostic harness checks. BLOODMTA+KUMOD enable the loopback smoke."""
import contextlib
import io
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import diagnose
import load

BLOODMTA = os.getenv("BLOODMTA", os.getenv("BLODMTA"))


class Accounting(unittest.TestCase):
    def test_timeline_captures_gaps_and_last_partial_second(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "worker-0").mkdir()
            segment = root / "worker-0/seg-1.log"
            segment.write_bytes(b"first")
            (root / "server.log").write_bytes(b"unrelated log")
            progress = diagnose.Timeline(80, root)
            progress(0.9, 10)
            progress(1.02, 30)
            segment.unlink()
            progress(3.6, 70)
            progress(3.7, 80)
            self.assertEqual([(r["seconds"], r["delivered"], r["segment_bytes"]) for r in progress.rows],
                             [(1.02, 30, 5), (3.6, 70, 0), (3.7, 80, 0)])

    def test_selected_cpus_ignore_guest_and_exclude_iowait(self):
        lines = ["cpu 900 0 0 0 0 0 0 0 0 0", "cpu0 70 0 2 0 0 0 0 0 0 0", "cpu1 20 1 4 50 5 2 3 1 10 1",
                 "cpu2 10 0 0 3 0 0 0 0 0 0", "ctxt 123"]
        self.assertEqual(diagnose.host_ticks(lines, {1, 2}), (99, 41, 5, 1))

    def test_per_thread_switches_io_and_host_residual(self):
        def proc(n):
            return {"user": 3 * n, "system": n, "rss": 1024, "peak": 2048, "threads": 2,
                    "io": {"read_bytes": 4 * n, "write_bytes": 8 * n}}
        before = (12, (100, 50, 0, 0), {"server": proc(1)}, {"server": {1: (1, 2), 2: (4, 4)}})
        after = (14, (200, 80, 4, 0), {"server": proc(6)}, {"server": {1: (5, 4), 3: (4, 1)}})
        data = diagnose.usage(before, after)
        server = data["processes"]["server"]
        self.assertEqual(server["user_cpu_s"], 15 / load.CLOCK_TICKS)
        self.assertEqual(server["system_cpu_s"], 5 / load.CLOCK_TICKS)
        self.assertEqual(server["io"], {"read_bytes": 20, "write_bytes": 40})
        self.assertEqual((server["voluntary_switches"], server["involuntary_switches"], server["vanished_threads"]),
                         (8, 3, 1))
        self.assertEqual(data["host"]["busy_fraction"], 0.3)
        self.assertEqual(data["host"]["external_busy_cores_estimate"], 5 / load.CLOCK_TICKS)

    def test_paused_child_sends_nothing_until_resumed_and_late_output_fails(self):
        with subprocess.Popen(["cat"], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
            try:
                diagnose.pause(child)
                child.stdin.write(b"42\n")
                child.stdin.flush()
                diagnose.check_quiet(child, 0.02)
                child.send_signal(signal.SIGCONT)
                self.assertTrue(select.select([child.stdout], [], [], 2)[0])
                with self.assertRaises(RuntimeError):
                    diagnose.check_quiet(child, 0)
                self.assertEqual(child.stdout.readline(), b"42\n")
                diagnose.pause(child)
            finally:
                load.stop(child)


class Report(unittest.TestCase):
    def evaluate(self, *args, candidate="/bin/false", kumod="/bin/true"):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report.json"
            command = ["diagnose.py", "--blodmta", candidate, "--kumod", kumod, "--output", str(output), *args]
            with patch.object(sys, "argv", command), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                code = diagnose.main()
            return code, json.loads(output.read_text())

    def test_order_optional_baseline_and_shared_receiver(self):
        seen = []

        def trial(phase, name, program, o, key):
            seen.append((phase, name, o.sink, o.hold))
            proc = dict(user_cpu_s=1, system_cpu_s=2)
            row = dict(messages_per_s={"blodmta": 400, "kumod": 100, "baseline": 300, "direct": 450}[name],
                       resources=dict(processes=dict(sink=proc), host=dict(external_busy_cores_estimate=1)))
            return dict(ingest=row, drain=row) if phase == "split" else {phase: row}

        with patch.object(diagnose, "trial", side_effect=trial):
            code, report = self.evaluate("--baseline", sys.executable, "--sink", "/bin/cat", "--rounds", "2")
        self.assertEqual(code, 0, report.get("error"))
        self.assertTrue(report["complete"])
        self.assertNotIn("passed", report)
        self.assertTrue(all(path == Path("/bin/cat").resolve() and not hold for _, _, path, hold in seen))
        self.assertEqual([name for phase, name, _, _ in seen if phase == "flow"],
                         ["blodmta", "kumod", "baseline", "baseline", "kumod", "blodmta"])
        self.assertEqual([name for phase, name, _, _ in seen if phase == "sink"], ["direct", "direct"])
        first = report["rounds"][0]["summary"]
        self.assertEqual(first["target_4x_per_s"], 400)
        self.assertEqual(first["target_10x_per_s"], 1000)
        self.assertEqual(first["direct_sink_fraction_of_target"], 450 / 400)
        self.assertEqual(first["comparisons"]["blodmta"]["fraction_of_target"], {"flow": 1, "ingest": 1, "drain": 1})

    def test_worker_settings_follow_the_single_candidate(self):
        cpu = min(os.sched_getaffinity(0))
        with patch.object(diagnose, "trial", side_effect=RuntimeError("stop after setup")):
            _, report = self.evaluate("--blodmta-workers", "4", "--blodmta-cpus", str(cpu))
        self.assertEqual(report["metadata"]["blodmta_workers"], 4)
        self.assertEqual(report["metadata"]["blodmta_cpus"], [cpu])
        self.assertEqual(report["metadata"]["instances"], {"blodmta": 1, "kumod": 1})

    def test_failed_phase_is_incomplete(self):
        with patch.object(diagnose, "trial", side_effect=TimeoutError("lost counter")):
            code, report = self.evaluate("--phase", "split")
        self.assertEqual(code, 2)
        self.assertFalse(report["complete"])
        self.assertIn("lost counter", report["error"])

    @unittest.skipUnless(BLOODMTA and os.getenv("KUMOD"), "set BLOODMTA and KUMOD for live smoke")
    def test_real_workers_and_sink(self):
        code, report = self.evaluate("--messages", "32", "--connections", "8", "--out", "4", "--timeout", "20",
                                     candidate=BLOODMTA, kumod=os.environ["KUMOD"])
        self.assertEqual(code, 0, report.get("error"))
        rows = report["rounds"][0]["results"]
        self.assertEqual(rows["direct"]["sink"]["delivered_count"], 32)
        for name in ("blodmta", "kumod"):
            row = rows[name]
            self.assertEqual(row["flow"]["accepted_count"], 32)
            self.assertEqual(row["flow"]["delivered_count"], 32)
            self.assertEqual(row["ingest"]["accepted_count"], 32)
            self.assertEqual(row["ingest"]["delivered_count"], 0)
            self.assertEqual(row["drain"]["delivered_count"], 32)
            self.assertIn("loader_0", row["ingest"]["resources"]["processes"])
            self.assertEqual(set(row["drain"]["resources"]["processes"]), {"server", "driver", "sink"})


if __name__ == "__main__":
    unittest.main()
