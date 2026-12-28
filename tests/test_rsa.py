#!/usr/bin/env python3
"""Compile the RSA signer and compare it with OpenSSL. Usage: tests/test_rsa.py [KEYS]"""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
KEYS = "6"


class Rsa(unittest.TestCase):
    def compiled(self, compiler, *flags):
        if not shutil.which(compiler):
            self.skipTest(f"no {compiler}")
        cache = Path.home() / ".cache"
        cache.mkdir(mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=cache) as work:
            program = f"{work}/rsa"
            subprocess.run([compiler, "-Wall", "-Wextra", "-Werror", *flags, str(HERE / "rsa_fast.c"), "-lcrypto", "-lpthread", "-o", program], check=True)
            keys = KEYS if "-O2" in flags else "2"
            done = subprocess.run([program, keys], capture_output=True, text=True, timeout=300)
            self.assertEqual(done.returncode, 0, done.stderr)
            print(compiler, *flags, done.stdout.strip())

    def test_clang(self): self.compiled("clang", "-O2")
    def test_gcc(self): self.compiled("gcc", "-O2")
    def test_memory_and_overflow(self): self.compiled("clang", "-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all")
    def test_races(self): self.compiled("clang", "-O1", "-g", "-fsanitize=thread")
    def test_portable_signer_without_neon(self): self.compiled("clang", "-O2", "-DRSA_NO_LANES")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        KEYS = sys.argv.pop(1)
    unittest.main()
