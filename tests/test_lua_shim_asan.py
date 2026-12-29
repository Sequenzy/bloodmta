#!/usr/bin/env python3
"""Compile and run the Lua 5.4 C shim torture test under GCC -O2 and Clang ASan/UBSan."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class LuaShimSanitized(unittest.TestCase):
    def compiled(self, compiler, *flags, env=None):
        if not shutil.which(compiler):
            self.skipTest(f"no {compiler}")
        cache = Path.home() / ".cache"
        cache.mkdir(mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=cache) as work:
            program = Path(work) / "lua_shim_asan"
            subprocess.run([
                compiler, "-Wall", "-Wextra", "-Werror", *flags,
                "-Ipkg/lua/vendor/lua",
                "pkg/lua/lua_vendor.c",
                "pkg/lua/lua_shim.c",
                "tests/lua_shim_asan.c",
                "-lm", "-o", str(program),
            ], cwd=ROOT, check=True)
            subprocess.run([str(program)], check=True, timeout=120, env=env)

    def test_optimized_gcc(self):
        self.compiled("gcc", "-O2")

    def test_sanitized_clang(self):
        env = dict(os.environ)
        detect_leaks = "1" if sys.platform.startswith("linux") else "0"
        env["ASAN_OPTIONS"] = f"detect_leaks={detect_leaks}:halt_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        self.compiled(
            "clang", "-O1", "-g",
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all",
            "-fno-omit-frame-pointer",
            env=env,
        )


if __name__ == "__main__":
    unittest.main()
