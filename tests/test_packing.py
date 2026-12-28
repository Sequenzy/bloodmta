#!/usr/bin/env python3
"""Compare the native and forced scalar MIME codecs with OpenSSL."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class Packing(unittest.TestCase):
    def compiled(self, compiler, *flags):
        if not shutil.which(compiler):
            self.skipTest(f"no {compiler}")
        cache = Path.home() / ".cache"
        cache.mkdir(mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=cache) as work:
            program = Path(work) / "packing"
            for mode in ("native", "scalar"):
                with self.subTest(mode=mode):
                    selector = ["-DBLODMTA_PACK_SCALAR"] if mode == "scalar" else []
                    subprocess.run([
                        compiler, "-Wall", "-Wextra", "-Werror", *flags,
                        "-DBLODMTA_PACK_TEST", *selector, "pkg/spool/packing.c",
                        "tests/packing.c", "-lcrypto", "-o", program,
                    ], cwd=ROOT, check=True)
                    subprocess.run([program], check=True, timeout=300)

    def test_optimized(self):
        self.compiled("gcc", "-O3")

    def test_sanitized(self):
        self.compiled("clang", "-O1", "-g", "-fsanitize=address,undefined",
                      "-fno-sanitize-recover=all", "-fno-omit-frame-pointer")


if __name__ == "__main__":
    unittest.main()
