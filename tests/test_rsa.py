#!/usr/bin/env python3
"""Compile the RSA signer and compare it with OpenSSL. Usage: tests/test_rsa.py [KEYS]"""
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
KEYS = "6"

DIV_RE = re.compile(r"\b(udiv|sdiv)\b")
BRANCH_RE = re.compile(r"\b(b\.[a-z]+|cbz|cbnz|tbz|tbnz)\b")
MEM_REG_IDX_RE = re.compile(r"\b(ldr|ldp|ld1|ld2|ld3|ld4|str|stp|st1)\w*\s+.*\[[^\]]*,\s*[xw]\d+")
STRAIGHT_KERNELS = (
    "lanes_raw_mul_12",
    "lanes_raw_mul_18",
    "lanes_raw_sqr_18",
    "lanes_mul_683",
    "lanes_sqr_683",
    "lanes_mul_1024",
    "lanes_sqr_1024",
    "scalar_mul_683",
    "lanes_mul_683_p3_rev",
    "lanes_sqr_683_p3",
)
LOOKUP_KERNELS = ("lanes_lookup_683", "lanes_lookup_1024", "lanes_lookup_683_p3")


def parse_disassembly(obj_path):
    out = subprocess.check_output(["objdump", "-d", str(obj_path)], text=True)
    fns = {}
    cur = None
    for line in out.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:$", line)
        if m:
            cur = m.group(1)
            fns[cur] = []
        elif cur is not None:
            fns[cur].append(line)
    return fns


class Rsa(unittest.TestCase):
    def compiled(self, compiler, *flags):
        if not shutil.which(compiler):
            self.skipTest(f"no {compiler}")
        cache = Path.home() / ".cache"
        cache.mkdir(mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=cache) as work:
            program = f"{work}/rsa"
            subprocess.run(
                [
                    compiler,
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    *flags,
                    str(HERE / "rsa_fast.c"),
                    str(REPO / "pkg/ossl/verify_shim.c"),
                    "-lcrypto",
                    "-lpthread",
                    "-o",
                    program,
                ],
                check=True,
            )
            keys = KEYS if "-O2" in flags else "2"
            done = subprocess.run([program, keys], capture_output=True, text=True, timeout=300)
            self.assertEqual(done.returncode, 0, done.stderr)
            print(compiler, *flags, done.stdout.strip())

    def test_clang(self): self.compiled("clang", "-O2")
    def test_clang_no_gnu_inline_asm(self): self.compiled("clang", "-O2", "-fno-gnu-inline-asm")
    def test_gcc(self): self.compiled("gcc", "-O2")
    def test_memory_and_overflow(self): self.compiled("clang", "-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all")
    def test_races(self): self.compiled("clang", "-O1", "-g", "-fsanitize=thread")
    def test_portable_signer_without_neon(self): self.compiled("clang", "-O2", "-DRSA_NO_LANES")

    def test_aarch64_constant_time_codegen(self):
        if platform.machine().lower() not in ("aarch64", "arm64") or not shutil.which("objdump"):
            self.skipTest("aarch64 objdump check only")
        cache = Path.home() / ".cache"
        cache.mkdir(mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=cache) as work:
            for compiler, extra in (("clang", ["-fno-gnu-inline-asm"]), ("gcc", [])):
                if not shutil.which(compiler):
                    continue
                obj = Path(work) / f"ossl_{compiler}.o"
                subprocess.run(
                    [compiler, "-O2", "-Wall", "-Wextra", "-Werror", *extra, "-c",
                     str(REPO / "pkg/ossl/ossl_shim.c"), "-o", str(obj)],
                    check=True,
                )
                fns = parse_disassembly(obj)
                # Zero hardware integer divisions anywhere in ossl_shim.o
                for fn, lines in fns.items():
                    divs = [l.strip() for l in lines if DIV_RE.search(l)]
                    self.assertEqual(divs, [], f"{compiler} {fn} emitted division: {divs}")
                # Straight-line Montgomery kernels: no branches (except optional __stack_chk_fail) and no reg-indexed loads
                for fn in STRAIGHT_KERNELS:
                    self.assertIn(fn, fns, f"{compiler} missing {fn}")
                    lines = fns[fn]
                    has_stack_chk = any("__stack_chk_fail" in l for l in lines)
                    branches = [l.strip() for l in lines if BRANCH_RE.search(l)]
                    reg_idx = [l.strip() for l in lines if MEM_REG_IDX_RE.search(l)]
                    self.assertEqual(reg_idx, [], f"{compiler} {fn} has reg-indexed mem: {reg_idx}")
                    self.assertLessEqual(
                        len(branches),
                        1 if has_stack_chk else 0,
                        f"{compiler} {fn} has unexpected branches: {branches}",
                    )
                # Table lookups: fixed single loop scanning all 32 entries, zero reg-indexed memory loads
                for fn in LOOKUP_KERNELS:
                    self.assertIn(fn, fns, f"{compiler} missing {fn}")
                    lines = fns[fn]
                    branches = [l.strip() for l in lines if BRANCH_RE.search(l)]
                    reg_idx = [l.strip() for l in lines if MEM_REG_IDX_RE.search(l)]
                    self.assertEqual(len(branches), 1, f"{compiler} {fn} branches: {branches}")
                    self.assertEqual(reg_idx, [], f"{compiler} {fn} reg-indexed mem: {reg_idx}")
                # Stack scrubber must exist and invoke OPENSSL_cleanse
                self.assertIn("fast_scrub_stack", fns, f"{compiler} missing fast_scrub_stack")
                self.assertTrue(
                    any("OPENSSL_cleanse" in l for l in fns["fast_scrub_stack"]),
                    f"{compiler} fast_scrub_stack does not call OPENSSL_cleanse",
                )


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1].isdigit():
        KEYS = sys.argv.pop(1)
    unittest.main()
