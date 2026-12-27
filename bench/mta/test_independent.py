"""Functional checks for independent.py using small scripted SMTP peers."""
import contextlib
from concurrent.futures import ThreadPoolExecutor
import io
import json
from pathlib import Path
import select
import socket
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

import diagnose
import independent
import load


class Protocol(unittest.TestCase):
    def test_fragmented_and_multiline_replies(self):
        for chunk_size in (1, 2, 5, 400):
            client = independent.Client(None, 0)
            for data in (b"250-a\r\n250\r\n250 b\r\n354-go\r\n354 go\r\n", b"250-ok\r\n250 yes\r\n"):
                for start in range(0, len(data), chunk_size):
                    self.assertEqual(client.replies(data[start:start + chunk_size]), start + chunk_size >= len(data))
            self.assertEqual(client.stage, 4)

    def test_reply_bound_and_errors(self):
        good = b"250 " + b"a" * 4090 + b"\r\n"
        client = independent.Client(None, 0)
        self.assertFalse(client.replies(good[:-1]))
        self.assertFalse(client.replies(good[-1:]))
        self.assertEqual(client.stage, 1)
        for reply in (b"", b"250\n", b"2500\r\n", b"250-hello\r\n550 no\r\n", good[:-2] + b"b\r\n",
                      b"x" * 4096, b"250\r\n250\r\n250\r\n", b"250\r\n250\r\n354\r\n250\r\n"):
            with self.subTest(reply=reply[:20]), self.assertRaises(RuntimeError):
                independent.Client(None, 0).replies(reply)

    def test_write_backpressure_and_early_reply(self):
        sock, poll = Mock(), Mock()
        sock.send.side_effect = [2, BlockingIOError(), 3]
        client = independent.Client(sock, 0)
        client.send(poll, b"hello")
        self.assertEqual(client.pending, b"llo")
        client.send(poll, client.pending)
        self.assertEqual(client.pending, b"llo")
        client.send(poll, client.pending)
        self.assertIsNone(client.pending)
        self.assertEqual(sock.send.call_args_list, [call(b"hello"), call(b"llo"), call(b"llo")])
        self.assertEqual(poll.modify.call_args_list,
                         [call(sock, select.POLLIN | select.POLLOUT), call(sock, select.POLLIN)])
        client.pending = b"more"
        with self.assertRaisesRegex(RuntimeError, "premature"):
            client.replies(b"250\r\n250\r\n354\r\n")


class Sessions(unittest.TestCase):
    def setUp(self):
        self.listener = socket.socket()
        self.addCleanup(self.listener.close)
        self.listener.bind(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.listener.listen()
        self.listener.settimeout(3)

    def expect(self, sock, expected):
        got = bytearray()
        while len(got) < len(expected):
            chunk = sock.recv(len(expected) - len(got))
            self.assertTrue(chunk, "unexpected SMTP EOF")
            got.extend(chunk)
        self.assertEqual(got, expected)

    def greet(self, stack):
        sock = stack.enter_context(self.listener.accept()[0])
        sock.settimeout(3)
        sock.sendall(b"220 hi\r\n")
        self.expect(sock, b"EHLO load\r\n")
        sock.sendall(b"250-test\r\n250 PIPELINING\r\n")
        return sock

    def transfer(self, sock, index, body):
        self.expect(sock, b"MAIL FROM:<a@example.org>\r\nRCPT TO:<u@d%d.test>\r\nDATA\r\n" % (index % load.DOMAINS))
        sock.sendall(b"250 yes\r\n250\r\n354 yes\r\n")
        self.expect(sock, body)

    def test_one_slow_verdict_does_not_stop_another_connection(self):
        bodies = load.unique_messages(80, 5, 0)
        with ThreadPoolExecutor(1) as pool, contextlib.ExitStack() as stack:
            done = pool.submit(independent.independent_load, (self.port, 5, 2, 80, 0), bodies)
            a, b = self.greet(stack), self.greet(stack)
            self.transfer(a, 0, bodies[0])
            self.transfer(b, 1, bodies[1])
            b.sendall(b"250 ok\r\n")
            self.transfer(b, 3, bodies[3])
            b.sendall(b"250 ok\r\n")
            self.assertFalse(select.select([a], [], [], 0)[0])
            for i in (2, 4):
                a.sendall(b"250 ok\r\n")
                self.transfer(a, i, bodies[i])
            self.assertFalse(done.done())
            a.sendall(b"250 ok\r\n")
            done.result(timeout=3)
            self.assertEqual(a.recv(1), b"")
            self.assertEqual(b.recv(1), b"")

    def test_surplus_connections_and_failed_final_verdict(self):
        with ThreadPoolExecutor(1) as pool, contextlib.ExitStack() as stack:
            done = pool.submit(independent.independent_load, (self.port, 1, 3, 0, 0))
            peers = [self.greet(stack) for _ in range(3)]
            self.transfer(peers[0], 0, load.message(0, 0))
            peers[0].sendall(b"452 no\r\n")
            with self.assertRaisesRegex(RuntimeError, "452"):
                done.result(timeout=3)
            for sock in peers:
                self.assertEqual(sock.recv(1), b"")

    def test_forked_loader_repeated_and_preloaded(self):
        for unique in (False, True):
            o = SimpleNamespace(connections=1, messages=3, size=48, timeout=5, unique_bodies=unique)
            bodies = load.unique_messages(48, 3, 0) if unique else [load.message(48, 0)] * 3
            with self.subTest(unique=unique), patch.object(load, "load", independent.independent_load):
                with load.workers(self.port, o) as (_, launch), contextlib.ExitStack() as stack:
                    pending = launch()
                    sock = self.greet(stack)
                    for i, body in enumerate(bodies):
                        self.transfer(sock, i, body)
                        sock.sendall(b"250\r\n")
                    self.assertEqual(len(pending.get(timeout=3)), 1)


class Report(unittest.TestCase):
    def test_diagnostic_labels_both_servers_and_restores_standard_loader(self):
        seen = []

        def trial(phase, name, program, o, key):
            self.assertIs(load.load, independent.independent_load)
            seen.append(name)
            proc = dict(user_cpu_s=1, system_cpu_s=2)
            return {phase: dict(messages_per_s=1, resources=dict(processes=dict(sink=proc),
                                                                 host=dict(external_busy_cores_estimate=0)))}

        original = load.load, diagnose.snapshot, diagnose.__doc__
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report.json"
            argv = ["independent.py", "--blodmta", "/bin/true", "--kumod", "/bin/false", "--output", str(output),
                    "--sync", "--unique-bodies", "--phase", "flow", "--phase", "sink"]
            with patch.object(sys, "argv", argv), patch.object(diagnose, "trial", trial), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(independent.main(), 0)
            report = json.loads(output.read_text())
        self.assertEqual(seen, ["blodmta", "kumod", "kumod-sync", "direct"])
        self.assertTrue(report["complete"])
        self.assertNotIn("passed", report)
        self.assertEqual(report["metadata"]["pacing"], "independent")
        self.assertIn("independent.py", report["metadata"]["files"])
        self.assertEqual((load.load, diagnose.snapshot, diagnose.__doc__), original)


if __name__ == "__main__":
    unittest.main()
