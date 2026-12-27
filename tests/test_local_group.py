#!/usr/bin/env python3
"""Exercise the local group creator without binding ports or requiring a Blood build."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest


TOOL = Path(__file__).resolve().parents[1] / "tools" / "local_group.py"

# Stand in for only the two allowed subcommands. Record the calls outside
# the created directory so tests can also check rollback after a failure.
FAKE = r'''
import json, os, sys
from pathlib import Path
action, name, *flags = sys.argv[1:]
path = Path(name)
with Path(__file__).with_suffix(".log").open("a") as log:
    print(json.dumps(sys.argv[1:]), file=log)
assert "BLOODMTA_TOKEN" not in os.environ and "BLODMTA_TOKEN" not in os.environ
mode = os.environ.get("FAULT")
if action == "init":
    assert not flags
    host = "192.0.2.1" if mode == "external" else "127.0.0.1"
    with path.open("x") as f:
        path.chmod(0o600)
        print('hostname = "local.test"', file=f)
        print('listen = ["127.0.0.1:2525"]', file=f)
        print('relay_from = ["127.0.0.1"]', file=f)
        print(f'smart_host = "{host}"\nremote_port = 2626', file=f)
        print("spool =", json.dumps(name + ".spool"), file=f)
    if mode == "spool":
        Path(name + ".spool").mkdir()
    print('{"ok":true,"code":"init_created"}')
else:
    assert action == "check" and flags == ["--json"]
    if path.name == "queue-2.toml" and mode == "fail":
        print("private diagnostic", file=sys.stderr)
        sys.exit(1)
    if mode == "invalid":
        print("not JSON")
    else:
        print(json.dumps({"ok": mode != "reject", "code": "ok"}))
'''


class LocalGroup(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.binary = self.root / "fake bloodmta"
        self.binary.write_text(f"#!{sys.executable}\n" + FAKE)
        self.binary.chmod(0o700)

    def cli(self, folder, *args, fault="", status=0):
        env = dict(os.environ, FAULT=fault, BLOODMTA_TOKEN="private", BLODMTA_TOKEN="private diagnostic")
        p = subprocess.run([sys.executable, "-B", TOOL, "create", folder, "--binary", self.binary, *args],
                           cwd=self.root, env=env, capture_output=True, timeout=15)
        self.assertEqual(p.stderr, b"")
        self.assertNotIn(b"private diagnostic", p.stdout)
        self.assertEqual(len(p.stdout.splitlines()), 1)
        result = json.loads(p.stdout)
        self.assertIs(result["ok"], p.returncode == 0)
        if status is not None:
            self.assertEqual(p.returncode, status, result)
        return result

    def test_exact_caps_private_configs_and_commands(self):
        calls = []
        for args, caps in [((), [13, 13, 12, 12]), (("--instances", "2", "--connections", "7"), [4, 3])]:
            folder = self.root / f'group "{len(caps)}"\\test\nö'
            result = self.cli(folder.name, *args)
            self.assertEqual(result["directory"], str(folder))
            self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
            self.assertEqual(result["connections"], sum(caps))
            self.assertEqual(result["sink"], {"endpoint": "127.0.0.1:2626",
                                              "argv": [str(self.binary), "sink", "127.0.0.1:2626"]})
            self.assertEqual(len(result["instances"]), len(caps))
            self.assertEqual(len(list(folder.iterdir())), len(caps))
            for i, instance in enumerate(result["instances"]):
                config = folder / f"queue-{i + 1}.toml"
                endpoint = f"127.0.0.1:{2525 + i}"
                spool = str(config) + ".spool"
                calls.extend([["init", str(config)], ["check", str(config), "--json"]])
                self.assertEqual(instance, {"endpoint": endpoint, "connections": caps[i], "spool": spool,
                                            "argv": [str(self.binary), "serve", str(config)]})
                self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o600)
                self.assertEqual(tomllib.loads(config.read_text()), {
                    "hostname": "local.test", "listen": [endpoint], "relay_from": ["127.0.0.1"],
                    "spool": spool, "smart_host": "127.0.0.1", "remote_port": 2626,
                    "default_providers": False, "limits": {"connections": caps[i]},
                })
        self.assertEqual([json.loads(line) for line in self.binary.with_suffix(".log").read_text().splitlines()], calls)

    def test_invalid_inputs_create_nothing(self):
        for args in [("--instances", "3"), ("--connections", "3"), ("--connections", "40001"),
                     ("--instances", "2", "--connections", "20001"), ("--sink", "example.org:25")]:
            self.cli("queues", *args, status=2)
            self.assertFalse((self.root / "queues").exists())
        self.assertFalse(self.binary.with_suffix(".log").exists())

    def test_existing_paths_and_competing_creators(self):
        (self.root / "link").symlink_to(self.root / "missing")
        self.assertEqual(self.cli("link", status=1)["code"], "directory_exists")
        self.assertFalse((self.root / "missing").exists())
        with ThreadPoolExecutor(2) as pool:
            outcomes = list(pool.map(lambda _: self.cli("queues", status=None), range(2)))
        self.assertCountEqual([row.get("code") for row in outcomes], [None, "directory_exists"])
        config = self.root / "queues" / "queue-1.toml"
        before = config.read_bytes()
        self.assertEqual(self.cli("queues", status=1)["code"], "directory_exists")
        self.assertEqual(config.read_bytes(), before)

    def test_fail_closed_and_preserve_unrecognized_files(self):
        for fault in ("fail", "reject", "invalid", "external"):
            result = self.cli("queues", fault=fault, status=1)
            self.assertEqual(result["code"], "unsafe_config" if fault == "external" else "check_failed")
            self.assertFalse((self.root / "queues").exists())
        self.assertEqual(self.cli("queues", fault="spool", status=1)["code"], "unsafe_config")
        self.assertTrue((self.root / "queues" / "queue-1.toml.spool").is_dir())


if __name__ == "__main__":
    unittest.main()
