"""Offline unit fixtures only. Never launch either MTA, bind sockets or time a run."""
from contextlib import asynccontextmanager
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import tomllib
import unittest
from unittest.mock import AsyncMock, MagicMock, Mock, patch

if __package__:
    from . import pilot_bench as pilot
else:
    import pilot_bench as pilot


# Exercise the saved workload, configuration and validator without installing
# third-party packages. No live HTTP transport or crypto is needed.
with patch.dict(sys.modules, dkim=SimpleNamespace(), uvloop=SimpleNamespace(),
                multidict=SimpleNamespace(CIMultiDict=dict)):
    bench = pilot.harness()


def receipt(item, mid):
    body = bench.payload(False, *item)
    return dict(state="queued", request_sha256=hashlib.sha256(body).hexdigest(), message_ids=[mid])


def evidence(expected):
    receipts, events = [], []
    for i, item in enumerate(expected):
        mid = str(2**64 - 1 - i)
        receipts.append(receipt(item, mid))
        event = dict(id=mid, to=item[0])
        events.append(dict(event, event="accepted", **{"from": bench.FROM}))
        events.append(dict(event, event="delivered"))
    return receipts, events


KUMO = dict(success_count=0, fail_count=0, errors=[], failed_recipients=[])


class Contract(unittest.TestCase):
    def setUp(self):
        self.expected = [bench.message("text", i) for i in range(2)]
        self.receipts, self.events = evidence(self.expected)

    def test_native_response(self):
        first = self.receipts[0]
        digest = first["request_sha256"]
        seen = set()

        def submit(data, status=201):
            return pilot.check_response(status, json.dumps(data), False, digest, seen)

        self.assertEqual(submit(first), first)
        with self.assertRaisesRegex(pilot.Invalid, "duplicate"):
            submit(first)
        for status in (200, 202, 503):
            with self.subTest(status=status), self.assertRaisesRegex(pilot.Invalid, "HTTP"):
                submit(first, status)
        for ids in ([], ["0"], ["01"], [1], ["1", "2"], [str(2**64)], ["１２"], "1"):
            with self.subTest(ids=ids), self.assertRaises(pilot.Invalid):
                submit(dict(first, message_ids=ids))
        for change in (dict(state="pending"), dict(request_sha256="b"*64), dict(extra="sensitive")):
            with self.assertRaises(pilot.Invalid):
                submit(dict(first, message_ids=["2"], **change))
        with self.assertRaises(pilot.Invalid):
            pilot.decode('{"id":"wrong","id":"right"}')

    def test_kumo_generator_contract(self):
        self.assertIsNone(pilot.check_response(200, json.dumps(KUMO), True, None, set()))
        for change in (dict(success_count=1), dict(fail_count=1), dict(errors=["bad"]),
                       dict(failed_recipients=["bad"]), dict(fail_count=False)):
            with self.assertRaises(pilot.Invalid):
                pilot.check_response(200, json.dumps(dict(KUMO, **change)), True, None, set())

    def test_recovery_binds_both_event_sets_to_original_receipts_and_envelopes(self):
        def verify(events, receipts=None):
            return pilot.verify_recovery(bench, self.expected, self.receipts if receipts is None else receipts, events)

        self.assertEqual(verify(self.events), self.events)
        a, b, c, d = self.events
        invalid = [[], [b, a, c, d], [a, b, c], [a, b, c, d, d], [a, b, c, c], [b, b, c, d],
                   [dict(a, event="deferred"), b, c, d], [dict(a, id=int(a["id"])), b, c, d],
                   [dict(a, to=c["to"]), b, dict(c, to=a["to"]), d],
                   [dict(a, to=c["to"]), dict(b, to=d["to"]), dict(c, to=a["to"]), dict(d, to=b["to"])],
                   [a, dict(b, **{"from": "other@example.org"}), c, d],
                   [{k: v for k, v in a.items() if k != "from"}, b, c, d]]
        for index, events in enumerate(invalid):
            with self.subTest(index=index), self.assertRaises(pilot.Invalid):
                verify(events)
        first, second = self.receipts
        for receipts in ([second, first], [first], [first, dict(second, message_ids=first["message_ids"])],
                         [dict(first, message_ids=second["message_ids"]), dict(second, message_ids=first["message_ids"])]):
            with self.assertRaises(pilot.Invalid):
                verify(self.events, receipts)

    def test_export_checks_command_framing_and_excludes_private_data(self):
        raw = b"".join(json.dumps(dict(e, reply="/private/key0")).encode() + b"\n" for e in self.events)
        work = Path("/private")
        row = dict(receipts=self.receipts)
        with patch.object(subprocess, "run") as invoke:
            invoke.return_value.stdout = raw
            pilot.export_events(bench, "binary", work, self.expected, row)
            invoke.assert_called_once_with(["binary", "export-events", work / "config.toml"], cwd=work,
                                           capture_output=True, timeout=60, check=True)
            self.assertEqual(row["events"], self.events)
            self.assertNotIn("/private", json.dumps(row))
            for bad in (raw[:-1], raw + b"\n", b"noise\n" + raw, raw + raw, b""):
                invoke.return_value.stdout = bad
                with self.assertRaises(ValueError):
                    pilot.export_events(bench, "binary", work, self.expected, row)
            invoke.side_effect = subprocess.CalledProcessError(1, ["binary", str(work)])
            with self.assertRaises(subprocess.CalledProcessError):
                pilot.export_events(bench, "binary", work, self.expected, row)

    def test_native_templates_and_payloads(self):
        programs = dict(bloodmta="blood", kumod="kumo")
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)

            def config(role):
                return pilot.configure(bench, work, programs, role, 1234, 1235, 1236, [b"s", b"p"], "token")

            cmd, _ = config("bloodmta")
            self.assertEqual(cmd, ["blood", "serve", work / "config.toml"])
            doc = tomllib.loads(cmd[-1].read_text())
            self.assertEqual(doc["smart_host"], "127.0.0.1")
            self.assertEqual(doc["remote_port"], 1236)
            self.assertEqual(doc["spool"], str(work / "spool"))
            self.assertEqual([k["selector"] for k in doc["dkim"]], ["s", "p"])
            api = doc["api"]
            self.assertEqual(api["event_journal_bytes"], 67108864)
            for name in ("sign_on_delivery", "journal_receipts", "keep_alive"):
                self.assertIs(api[name], True)
            for name in ("reserved_journal", "prefill_journal", "async_submissions", "async_pipeline"):
                self.assertNotIn(name, api)
            cmd, _ = pilot.configure(bench, work, programs, "bloodmta", 1234, 1235, 1236, [b"s", b"p"], "token", True)
            api = tomllib.loads(cmd[-1].read_text())["api"]
            self.assertTrue(api["reserved_journal"] and api["prefill_journal"])
            cmd, env = config("kumod")
            self.assertEqual(cmd, ["kumo", "--policy", pilot.BUNDLE / "synthetic.lua"])
            self.assertEqual(hashlib.sha256(cmd[-1].read_bytes()).hexdigest(), pilot.POLICY)
            self.assertEqual([env["TRIAL_" + k] for k in ("DIR", "KEYS", "HTTP", "SMTP")],
                             [tmp, "2", "1234", "1236"])
        native, kumo = [json.loads(bench.payload(mode, *self.expected[0])) for mode in (False, True)]
        self.assertEqual(kumo, dict(native, template_dialect="Static", deferred_generation=True, deferred_spool=False))
        self.assertEqual(len(native["recipients"]), 1)

    def test_mime_and_both_signature_checks_use_only_local_keys(self):
        to, body = self.expected[0]
        raw = b"DKIM-Signature: fixture1\r\nDKIM-Signature: fixture2\r\n" + body.encode()
        public = {b"s": b"first", b"p": b"second"}
        verifier = Mock()
        verifier.verify.side_effect = lambda idx, dnsfunc: dnsfunc([b"s", b"p"][idx]) == [b"first", b"second"][idx]
        with patch.object(bench.dkim, "DKIM", return_value=verifier, create=True):
            def check(data):
                bench.validate({to: data}, self.expected[:1], public)

            check(raw)
            self.assertEqual(verifier.verify.call_count, 2)
            for changed in (raw + b"x", raw.replace(b"Message-ID:", b"Other:"), raw.split(b"\r\n", 1)[1]):
                with self.assertRaises(RuntimeError):
                    check(changed)
            verifier.verify.side_effect = [True, False]
            with self.assertRaisesRegex(RuntimeError, "invalid DKIM"):
                check(raw)
            verifier.verify.side_effect = lambda idx, dnsfunc: bool(dnsfunc(b"s"))
            with self.assertRaisesRegex(RuntimeError, "identity"):
                check(raw)


class Protocol(unittest.IsolatedAsyncioTestCase):
    async def test_native_kumo_does_not_get_blood_credentials_or_receipt_keys(self):
        body = bench.payload(True, *bench.message("attachment", 5))
        receiver = SimpleNamespace(done=SimpleNamespace(wait=AsyncMock()), errors=[], finished=11.0)
        session = MagicMock()
        session.__aenter__.return_value = session
        session.post.return_value.__aenter__.return_value = bench.Response(200, {}, json.dumps(KUMO).encode())
        clock = SimpleNamespace(perf_counter=Mock(side_effect=[10.0, 12.0]))
        row = dict(role="kumod", receipts=[])
        with patch.object(pilot, "time", clock), patch.object(pilot, "N", 1), \
                patch.object(bench, "Session", return_value=session) as factory, \
                patch.object(bench.load, "memory_bytes", return_value=2**20), \
                patch.object(bench.load, "cpu_ticks", side_effect=[100, 150]):
            await pilot.measure(bench, row, 1, 1234, [body], "secret", receiver, [2, 5], 100)
        factory.assert_called_once_with({"Content-Type": "application/json"})
        session.post.assert_called_once_with("http://127.0.0.1:1234/api/inject/v1", data=body,
                                             headers={}, allow_redirects=False)
        self.assertEqual((row["posts"], row["responses"], row["verified_ids"]), (1, 1, 0))
        self.assertEqual(row["confirmed_seconds"], 2)

    async def test_one_stream_and_no_next_post_before_receipt_check(self):
        expected = [bench.message("html", i) for i in range(3)]
        requests = [bench.payload(False, *item) for item in expected]
        receipts, _ = evidence(expected)
        receiver = SimpleNamespace(done=SimpleNamespace(wait=AsyncMock()), errors=[], finished=11.0)
        session = MagicMock()
        session.__aenter__.return_value = session
        statuses = [201, 201, 201]

        @asynccontextmanager
        async def post(url, *, data, headers, allow_redirects):
            i = len(row["receipts"])
            self.assertEqual(url, "http://127.0.0.1:1234/v1/submissions")
            self.assertFalse(allow_redirects)
            self.assertEqual(data, requests[i])
            self.assertEqual(headers, {"Idempotency-Key": f"send-{i}"})
            yield bench.Response(statuses[i], {}, json.dumps(receipts[i]).encode())
            self.assertEqual(len(row["receipts"]), i + 1)

        session.post = post
        clock = SimpleNamespace(perf_counter=Mock(side_effect=[10.0, 10.75, 12.0]))
        with patch.object(pilot, "time", clock), patch.object(pilot, "N", 3), \
                patch.object(bench, "Session", return_value=session) as factory, \
                patch.object(bench.load, "memory_bytes", return_value=2**20), \
                patch.object(bench.load, "cpu_ticks", side_effect=[100, 150, 200]):
            row = dict(role="bloodmta", receipts=[])
            await pilot.measure(bench, row, 1, 1234, requests, "secret", receiver, [2, 5], 100)
            factory.assert_called_once()
            self.assertEqual(row["receipts"], receipts)
            self.assertEqual((row["posts"], row["responses"], row["verified_ids"]), (3, 3, 3))
            self.assertEqual((row["seconds"], row["cpu_pct"], row["confirmed_per_s"]), (1, 25, 3))
            self.assertNotIn("secret", json.dumps(row))
            statuses[1] = 202
            row = dict(role="bloodmta", receipts=[])
            with self.assertRaisesRegex(pilot.Invalid, "202"):
                await pilot.measure(bench, row, 1, 1234, requests, "secret", receiver, [2, 5], 100)
            self.assertEqual((row["posts"], row["responses"], row["pending_responses"]), (2, 1, 1))

    async def test_export_runs_after_exit_even_if_submission_fails(self):
        server = MagicMock()
        server.sockets[0].getsockname.return_value = (bench.HOST, 1024)
        process = Mock(returncode=0)
        process.poll.side_effect = [None, None, 0]
        process.wait.return_value = 0
        row = dict(role="bloodmta", receipts=[], errors=[])
        expected = [bench.message("text", 0)]

        def export(_, binary, work, items, result):
            process.wait.assert_called_once()
            self.assertTrue((work / "config.toml").is_file())
            self.assertIs(result, row)
            raise subprocess.CalledProcessError(1, [str(work), "secret"])

        with tempfile.TemporaryDirectory() as tmp, patch.object(pilot, "socket", MagicMock()), \
                patch.object(pilot.asyncio, "start_server", return_value=server), \
                patch.object(pilot.asyncio, "sleep", AsyncMock()), \
                patch.object(subprocess, "Popen", return_value=process), patch.object(bench.load, "wait_for"), \
                patch.object(pilot, "measure", side_effect=RuntimeError(tmp + "/private_key secret")), \
                patch.object(pilot, "export_events", side_effect=export) as verify, \
                patch.object(bench, "public_keys", return_value={}), patch.object(bench, "validate"):
            await pilot.trial(bench, Path(tmp), {"bloodmta": "blood"}, row, expected, [b"a", b"b"], [2], 100)
            verify.assert_called_once()
            process.terminate.assert_called_once()
            self.assertEqual(list(Path(tmp).iterdir()), [])
            self.assertEqual([e["stage"] for e in row["errors"]], ["submission and delivery", "export-events"])
            self.assertNotIn(tmp, json.dumps(row))
            self.assertNotIn("secret", json.dumps(row))


def row_fixture(case, number, role, expected):
    kumo = role == "kumod"
    elapsed = 2 if kumo else number
    row = dict(case=case, round=number, role=role, ok=True, exit_code=0, errors=[],
               posts=pilot.N, responses=pilot.N, verified_deliveries=pilot.N, signatures=2,
               verified_signatures=2*pilot.N, verified_ids=0 if kumo else pilot.N,
               request_bytes=sum(len(bench.payload(kumo, *item)) for item in expected),
               pending_responses=0, receipt_requests=0, receipts=[], accepted_seconds=.75,
               idle_rss_mib=1, final_rss_mib=2, peak_mib=6 if kumo else 3,
               **pilot.resources(100 if kumo else 75, 100, elapsed, [2, 5, 7]))
    if not kumo:
        row["receipts"], row["events"] = evidence(expected)
        row.update(recovered_accepted=pilot.N, recovered_delivered=pilot.N, export_sha256="f"*64)
    return row


def report_fixture():
    hashes = {k: "a"*64 for k in ("bloodmta", "runner", "pilot", "load", "compare")}
    hashes.update(policy=pilot.POLICY, kumod="b"*64)
    report = dict(pilot.CONTRACT, cpus=[2, 5, 7], clock_ticks_per_s=100, sha256=hashes,
                  started="fixture", architecture="aarch64", kernel="linux", filesystem="btrfs",
                  complete=True, finished="fixture", trials=[], pairs=[])
    for case, number, order in pilot.schedule():
        expected = pilot.messages(bench, case, number)
        for role in order:
            report["trials"].append(row_fixture(case, number, role, expected))
        report["pairs"].append(pilot.pair(case, number, report["trials"][-2:]))
    return report


class Snapshots(unittest.IsolatedAsyncioTestCase):
    async def test_invalid_resource_sample_keeps_failed_pair_and_later_trials(self):
        report = dict(cpus=[2, 5, 7], clock_ticks_per_s=100, trials=[], pairs=[], complete=False)
        first_two = list(pilot.schedule())[:2]

        async def fake_trial(_, root, programs, row, expected, *args):
            before = pilot.decode(output.read_bytes())["trials"][-1]
            self.assertEqual(before, row)
            self.assertFalse(before["ok"])
            row.update(row_fixture(row["case"], row["round"], row["role"], expected))
            if row["round"] == 1 and row["role"] == "kumod":
                row["final_rss_mib"] = 0

        with tempfile.TemporaryDirectory() as tmp, patch.object(pilot, "schedule", return_value=first_two), \
                patch.object(pilot.os, "sched_getaffinity", return_value={2, 5, 7}), \
                patch.object(pilot, "trial", side_effect=fake_trial) as attempts, patch("builtins.print"):
            output = Path(tmp, "fixture.json")
            await pilot.collect(bench, Path(tmp), output, {}, [], report)
            saved = pilot.decode(output.read_bytes())
        self.assertEqual(attempts.await_count, 4)
        self.assertFalse(saved["complete"])
        self.assertEqual([r["ok"] for r in saved["trials"]], [True, False, True, True])
        self.assertEqual(saved["trials"][1]["errors"][0]["reason"], "inconsistent measurements")
        self.assertIsNone(saved["pairs"][0]["ratios"])
        self.assertEqual(saved["pairs"][1]["ratios"]["confirmed_per_s"], 1)


class Report(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = report_fixture()

    def test_all_nine_pairs_keep_kumo_as_denominator(self):
        report = pilot.decode(json.dumps(self.report))
        self.assertEqual(pilot.validate(bench, report), 1)
        self.assertEqual([r["role"] for r in report["trials"][::2]], ["bloodmta", "kumod"]*4 + ["bloodmta"])
        self.assertEqual([p["ratios"]["confirmed_per_s"] for p in report["pairs"]], [2, 1, 2/3]*3)
        for p in report["pairs"]:
            self.assertEqual(p["ratios"]["peak_mib"], .5)
            self.assertEqual(p["ratios"]["cpu_s"], .75)
        self.assertEqual(report["trials"][0]["cpu_pct"], 25)
        self.assertEqual(len({e["to"] for t in report["trials"] for e in t.get("events", [])}), 9 * pilot.N)

    def test_reject_incomplete_mixed_failed_or_tampered_measurements(self):
        for key, value in [("complete", False), ("mode", 202), ("reserved_journal", True),
                           ("deferred_spool", True), ("cpus", [2, 2]), ("http_transport", "prebuilt"),
                           ("trials", self.report["trials"][:-1]), ("pairs", self.report["pairs"][::-1])]:
            with self.subTest(key=key), self.assertRaises(pilot.Invalid):
                pilot.validate(bench, dict(self.report, **{key: value}))
        for key, value in [("role", "kumod"), ("ok", False), ("errors", ["bad"]), ("exit_code", 1),
                           ("pending_responses", 1), ("posts", 257), ("verified_ids", 255), ("signatures", 1),
                           ("verified_signatures", 511), ("recovered_delivered", 255), ("events", []),
                           ("confirmed_per_s", 42), ("cpu_pct", 75), ("cpu_s", 0), ("peak_mib", 1)]:
            first, *rest = self.report["trials"]
            with self.subTest(key=key), self.assertRaises(pilot.Invalid):
                pilot.validate(bench, dict(self.report, trials=[dict(first, **{key: value}), *rest]))
        rows = copy.deepcopy(self.report["trials"][:2])
        rows[0].update(ok=False, errors=[dict(stage="export-events", reason="failed")])
        self.assertIsNone(pilot.pair("text:2", 1, rows)["ratios"])


if __name__ == "__main__":
    unittest.main()
