"""Small integration checks for the Linux signing probes. No rate thresholds."""
import csv
import os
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
        flags = ["clang", "-O2", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-pthread"]

        def build(*args):
            subprocess.run([*flags, *args], cwd=ROOT, check=True, timeout=180)

        baseline = cls.work / "baseline.o"
        candidate = cls.work / "candidate.o"
        source = "pkg/ossl/ossl_shim.c"
        build("-c", source, "-o", baseline)
        for name in ("signing_provider", "signing_latency"):
            build(f"bench/mta/{name}.c", baseline, "-lcrypto", "-o", cls.work / name)
        build("-DRSA_NO_LANES", "-Dblodmta_rsa_load=candidate_load",
              "-Dblodmta_rsa_free=candidate_free", "-Dblodmta_rsa_sign=candidate_sign",
              "-Dblodmta_rsa_verify=candidate_verify", "-c", source, "-o", candidate)
        linked = ["-DSIGNING_CANDIDATE", "bench/mta/signing_provider.c", baseline, candidate]
        build(*linked, "-lcrypto", "-o", cls.work / "paired")
        # Simulate a candidate that clobbers the digest before or after signing.
        fault = cls.work / "wrong_input.c"
        fault.write_text("""
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
int64_t __real_candidate_sign(uint64_t, const uint8_t *, size_t, uint8_t *, size_t);
int64_t __wrap_candidate_sign(uint64_t key, const uint8_t *digest, size_t n, uint8_t *out, size_t cap) {
    const char *mode = getenv("PROBE_CLOBBER_AFTER");
    int after = mode && mode[0] == '1';
    if (!after) ((uint8_t *)digest)[0] ^= 1;
    int64_t result = __real_candidate_sign(key, digest, n, out, cap);
    if (after) ((uint8_t *)digest)[0] ^= 1;
    return result;
}
""")
        build(*linked, fault, "-Wl,--wrap=candidate_sign", "-lcrypto", "-o", cls.work / "fault")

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

    def test_same_keys_and_production_verifier(self):
        args = ("--threads", "2", "--rounds", "2", "--pairs", "7")
        result = self.invoke("paired", *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = list(csv.DictReader(result.stdout.splitlines()))
        self.assertEqual([r["library"] for r in rows],
                         ["production", "candidate", "candidate", "production"])
        self.assertEqual([r["verified_signatures"] for r in rows], ["14"] * 4)
        for mode, check in (("0", "blodmta_rsa_verify"), ("1", "memcmp")):
            result = subprocess.run([self.work / "fault", *args], capture_output=True,
                                    env=dict(os.environ, PROBE_CLOBBER_AFTER=mode), text=True, timeout=90)
            self.assertEqual(result.returncode, 1)
            self.assertIn(check, result.stderr)
            self.assertEqual([r["library"] for r in csv.DictReader(result.stdout.splitlines())],
                             ["production"])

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
            ("paired", ["--provider", "default"]),
            ("paired", ["--provider", "default", "--help"]),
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
