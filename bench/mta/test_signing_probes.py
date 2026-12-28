"""Small integration checks for the Linux signing probes. No rate thresholds."""
import csv
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless(sys.platform == "linux" and shutil.which("clang"), "requires Linux and Clang")
class SigningProbes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cache = Path.home() / ".cache"
        cache.mkdir(mode=0o700, exist_ok=True)
        tmp = tempfile.TemporaryDirectory(dir=cache)
        cls.addClassCleanup(tmp.cleanup)
        cls.work = Path(tmp.name)
        for name in ("signing_provider", "signing_latency"):
            subprocess.run([
                "clang", "-O2", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-pthread",
                f"bench/mta/{name}.c", "pkg/ossl/ossl_shim.c", "-lcrypto", "-o", cls.work / name,
            ], cwd=ROOT, check=True, timeout=180)

    def invoke(self, name, *args):
        return subprocess.run([self.work / name, *args], capture_output=True, text=True, timeout=90)

    def test_default_provider_verifies_all_jobs_and_alternates(self):
        result = self.invoke("signing_provider", "--provider", "default", "--threads", "1,2",
                             "--rounds", "2", "--pairs", "3")
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = list(csv.DictReader(result.stdout.splitlines()))
        self.assertEqual([(r["round"], r["threads"], r["library"]) for r in rows], [
            (r, t, lib) for r, widths, libs in (
                ("1", "12", ("production", "provider/default")),
                ("2", "21", ("provider/default", "production")),
            ) for t in widths for lib in libs
        ])
        for row in rows:
            self.assertEqual(row["verified_signatures"], "6")

    def test_rsa_cannot_fall_back_to_default(self):
        # The OpenSSL base provider can load but has no RSA signing operation.
        for provider in ("base", "missing_bloodmta_provider"):
            with self.subTest(provider=provider):
                result = self.invoke("signing_provider", "--provider", provider, "--threads", "1",
                                     "--rounds", "1", "--pairs", "1")
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn(provider, result.stderr)
                if provider == "base":
                    self.assertIn("did not initialize RSA-SHA256 signing", result.stderr)

    def test_invalid_widths_and_placement(self):
        for name, args in (
            ("signing_provider", ["--threads", "1,1"]),
            ("signing_provider", ["--threads", "65"]),
            ("signing_provider", ["--threads", "2", "--pairs", "1"]),
            ("signing_latency", ["0", "0"]),
            ("signing_latency", ["0", "-1"]),
            ("signing_latency", ["x", "2"]),
        ):
            with self.subTest(name=name, args=args):
                result = self.invoke(name, *args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
