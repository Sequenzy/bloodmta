#!/usr/bin/env python3
"""Check local setup and JSON diagnostics. Run with the path to the release binary."""
import concurrent.futures
import contextlib
import hashlib
import json
import os
import secrets
import select
import smtplib
import socket
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path


SECRET = "never-print-me-71b8"
BIN = Path(sys.argv[1]).resolve()
CLIENT = Path(__file__).resolve().parents[1] / "tools" / "submit.py"


@contextlib.contextmanager
def process(*args):
    with subprocess.Popen([BIN, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
        try:
            if not select.select([p.stderr], [], [], 5)[0] or b"listening" not in p.stderr.readline():
                raise RuntimeError(f"{args[0]} did not start")
            yield p
        finally:
            p.kill()
            p.wait(timeout=5)


class DoctorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.config = self.root / "local.toml"

    def record(self, *args, token=None, legacy=None):
        env = os.environ.copy()
        env.pop("BLOODMTA_TOKEN", None)
        env.pop("BLODMTA_TOKEN", None)
        if token is not None:
            env["BLOODMTA_TOKEN"] = token
        if legacy is not None:
            env["BLODMTA_TOKEN"] = legacy
        p = subprocess.run([BIN, *args], cwd=self.root, env=env, timeout=10, capture_output=True)
        if token:
            self.assertNotIn(os.fsencode(token), p.stdout + p.stderr)
        self.assertNotIn(SECRET.encode(), p.stdout + p.stderr)
        self.assertEqual(p.stderr, b"")
        self.assertEqual(len(p.stdout.splitlines()), 1)
        event = json.loads(p.stdout)
        self.assertIsInstance(event["ok"], bool)
        self.assertEqual(p.returncode, 0 if event["ok"] else 1)
        for key in ("code", "message", "hint"):
            self.assertTrue(isinstance(event[key], str) and event[key].strip())
        self.assertEqual(event["ok"], event["code"] in ("ok", "init_created"))
        return event["code"]

    def test_create_and_quote(self):
        path = self.root / 'ö."quote"\\test\n#\t\x7f.toml'
        self.assertEqual(self.record("init", path.name), "init_created")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(tomllib.loads(path.read_text()), {
            "hostname": "local.test", "listen": ["127.0.0.1:2525"], "relay_from": ["127.0.0.1"],
            "smart_host": "127.0.0.1", "remote_port": 2626, "spool": str(path) + ".spool",
        })
        self.assertEqual(self.record("check", path, "--json"), "ok")
        self.assertEqual(list(self.root.iterdir()), [path])

    def test_competing_creators(self):
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            codes = list(pool.map(lambda _: self.record("init", self.config), range(8)))
        self.assertEqual(codes.count("init_created"), 1)
        self.assertEqual(codes.count("init_exists"), 7)
        self.assertEqual(self.record("check", self.config, "--json"), "ok")
        self.assertEqual(list(self.root.iterdir()), [self.config])

    def test_api_requires_token(self):
        for token in (None, "", SECRET, b"bm1_" + b"\xff" * 64, "bm2_" + "a" * 64,
                      "bm1_" + "a" * 63, "bm1_" + "a" * 65, "bm1_" + "A" * 64,
                      "bm1_" + "g" * 64, "bm1_" + "1" * 63 + "\n"):
            self.assertEqual(self.record("init", self.config, "--api", token=token), "init_token")
            self.assertEqual(list(self.root.iterdir()), [])
        missing = subprocess.run([BIN, "init", "--api"], cwd=self.root, capture_output=True, timeout=5)
        self.assertEqual(missing.returncode, 2)
        duplicate = subprocess.run([BIN, "init", "--api", "--api"], cwd=self.root, capture_output=True, timeout=5)
        self.assertEqual(duplicate.returncode, 2)
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual(self.record("init", self.config, token=SECRET), "init_created")
        self.assertNotIn("api", tomllib.loads(self.config.read_text()))

    def test_legacy_token_is_used_only_when_new_name_is_absent(self):
        token = "bm1_" + secrets.token_hex(32)
        self.assertEqual(self.record("init", self.config, "--api", token="", legacy=token), "init_token")
        self.assertEqual(self.record("init", self.config, "--api", legacy=token), "init_created")
        digest = tomllib.loads(self.config.read_text())["api"]["token_sha256"]
        self.assertEqual(digest, hashlib.sha256(token.encode()).hexdigest())

    def test_api_port_conflict(self):
        token = "bm1_" + secrets.token_hex(32)
        self.assertEqual(self.record("init", self.config, "--api", token=token), "init_created")
        data = self.config.read_text()
        for address in ("127.0.0.1:8000", "0.0.0.0:8000"):
            self.config.write_text(data.replace("127.0.0.1:2525", address))
            self.assertEqual(self.record("check", self.config, "--json"), "config_invalid")

    def test_api_setup_and_delivery(self):
        token = "bm1_" + secrets.token_hex(32)
        digest = hashlib.sha256(token.encode()).hexdigest()
        self.assertEqual(self.record("init", self.config, "--api", token=token), "init_created")
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o600)
        content = self.config.read_text()
        self.assertNotIn(token, content)
        self.assertEqual(tomllib.loads(content), {
            "hostname": "local.test", "listen": ["127.0.0.1:2525"], "relay_from": [],
            "spool": str(self.config) + ".spool", "smart_host": "127.0.0.1", "remote_port": 2626,
            "api": {"username": "demo", "sender_domains": ["example.org"], "port": 8000, "token_sha256": digest},
        })
        self.assertEqual(self.record("init", self.config, "--api", token=token), "init_exists")
        self.assertEqual(self.record("check", self.config, "--json"), "ok")
        with socket.socket() as smtp, socket.socket() as sink, socket.socket() as api:
            for sock in (smtp, sink, api):
                sock.bind(("127.0.0.1", 0))
            a, b, port = (sock.getsockname()[1] for sock in (smtp, sink, api))
        content = content.replace(":2525", f":{a}").replace("remote_port = 2626", f"remote_port = {b}")
        self.config.write_text(content.replace("port = 8000", f"port = {port}"))
        with process("sink", f"127.0.0.1:{b}") as sink, process("serve", self.config):
            with smtplib.SMTP("127.0.0.1", a, timeout=5) as client:
                self.assertEqual(client.helo()[0], 250)
                self.assertEqual(client.mail("ann@example.org")[0], 250)
                self.assertEqual(client.rcpt("bob@example.net")[0], 550)
            body = {"envelope_sender": "ann@example.org", "recipients": [{"email": "bob@example.net"}],
                    "content": {"subject": "local", "text": "hello"}}
            result = subprocess.run([sys.executable, "-B", CLIENT, "--port", str(port), "submit", "--key", "local"],
                                    input=json.dumps(body).encode(), env={**os.environ, "BLOODMTA_TOKEN": token},
                                    capture_output=True, timeout=12)
            self.assertNotIn(token.encode(), result.stdout + result.stderr)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertEqual(json.loads(result.stdout)["state"], "queued")
            self.assertTrue(select.select([sink.stdout], [], [], 5)[0])
            self.assertEqual(sink.stdout.readline(), b"1\n")

    def test_never_replace(self):
        self.config.write_text(SECRET)
        self.assertEqual(self.record("init", self.config), "init_exists")
        self.assertEqual(self.config.read_text(), SECRET)
        for target in (self.config, self.root / "absent"):
            link = self.root / ("link-" + target.name)
            link.symlink_to(target)
            self.assertEqual(self.record("init", link), "init_exists")
            self.assertTrue(link.is_symlink())
        self.assertFalse(target.exists())
        spool = self.root / "new.toml.spool"
        spool.mkdir()
        (spool / "undelivered").write_text(SECRET)
        self.assertEqual(self.record("init", "new.toml"), "init_exists")
        self.assertFalse((self.root / "new.toml").exists())
        self.assertEqual((spool / "undelivered").read_text(), SECRET)
        self.assertEqual(self.record("init", "missing/dir/config"), "init_failed")

    def test_private_diagnostics(self):
        self.assertEqual(self.record("check", SECRET, "--json"), "config_read")
        self.assertEqual(self.record("init", self.config), "init_created")
        good = self.config.read_bytes()
        self.config.write_bytes(b"\xff")
        self.assertEqual(self.record("check", self.config, "--json"), "config_utf8")
        for text in (f'{SECRET} = true', f'[[provider]]\nname = "{SECRET}"', f'[tls]\ncert_file = "{SECRET}"',
                     f'[[auth]]\nusername = "user"\ntoken_sha256 = "{SECRET}"', 'invalid = ]'):
            self.config.write_bytes(good + text.encode())
            self.assertEqual(self.record("check", self.config, "--json"), "config_invalid")
        (self.root / SECRET).write_text(SECRET)
        for section, code in (('[tls]\ncert_file', 'tls_identity'),
                              ('[[dkim]]\ndomain = "local.test"\nselector', 'dkim_key')):
            text = f'{section} = "{SECRET}"\nkey_file = "{SECRET}"\n'
            self.config.write_bytes(good + text.encode())
            self.assertEqual(self.record("check", self.config, "--json"), code)
        self.config.write_bytes(good)
        old = subprocess.run([BIN, "check", self.config], check=True, capture_output=True, timeout=5)
        self.assertIn(b"fine", old.stderr)
        self.assertEqual(old.stdout, b"")

    def test_local_delivery(self):
        self.assertEqual(self.record("init", self.config), "init_created")
        # Use private ephemeral ports so this can run alongside a real local test server.
        with socket.socket() as incoming, socket.socket() as outgoing:
            incoming.bind(("127.0.0.1", 0))
            outgoing.bind(("127.0.0.1", 0))
            a, b = incoming.getsockname()[1], outgoing.getsockname()[1]
        text = self.config.read_text().replace(":2525", f":{a}").replace("remote_port = 2626", f"remote_port = {b}")
        self.config.write_text(text)
        with process("sink", f"127.0.0.1:{b}") as sink, process("serve", self.config):
            with smtplib.SMTP("127.0.0.1", a, timeout=5) as client:
                self.assertEqual(client.sendmail("a@example.test", ["b@example.test"],
                                                 "From: a@example.test\r\nSubject: local\r\n\r\nhello\r\n"), {})
            self.assertTrue(select.select([sink.stdout], [], [], 5)[0])
            self.assertEqual(sink.stdout.readline(), b"1\n")


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0], *sys.argv[2:]])
