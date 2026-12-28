#!/usr/bin/env python3
"""CI-runnable bounded fuzz smoke suite for BloodMTA.

Covers:
1. C/FFI parsers under Clang ASan + UBSan (+ libFuzzer when available):
   - pkg/ossl/tls_shim.c (TLS wire bytes, partial records, PEM/CA loaders)
   - pkg/ossl/verify_shim.c + pkg/ossl/ossl_shim.c (DER SPKI, Ed25519, PEM)
   - pkg/spool/packing.c (differential SIMD vs scalar Base64) + pkg/spool/crc32c.c
2. Blood randomized parser fuzzing suites across every network-byte parser package
   (smtp, mail, dns, server, webhook, reports, mailauth, shaping).
3. Live-binary wire-fuzzing smoke test over loopback (mutated SMTP, STARTTLS,
   HTTP, Static /api/inject/v1, Admin API, and WebSocket streams), verifying the
   process stays alive, clean, and continues delivering valid mail afterward.

Usage:
  python3 fuzz/run_smoke.py [PATH_TO_BLOODMTA] [--runs N] [--seeds N] [--skip-blood]
"""
from pathlib import Path
import argparse, hashlib, json, os, random, shutil, signal, socket, socketserver, subprocess, sys, tempfile, threading, time

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "fuzz" / "corpus"


def probe_libfuzzer(compiler, work):
    probe = Path(work) / "fz_probe.c"
    out = Path(work) / "fz_probe"
    probe.write_text(
        "#include <stddef.h>\n#include <stdint.h>\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n){(void)d;(void)n;return 0;}\n"
    )
    res = subprocess.run(
        [compiler, "-O1", "-fsanitize=fuzzer,address,undefined", str(probe), "-o", str(out)],
        capture_output=True, text=True,
    )
    return res.returncode == 0


def run_c_fuzzers(runs):
    compiler = shutil.which("clang")
    if not compiler:
        raise RuntimeError("clang is required to run ASan/UBSan C/FFI fuzz harnesses")
    cache = Path.home() / ".cache"
    cache.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="bloodmta-cfuzz.", dir=cache) as work:
        has_fuzzer = probe_libfuzzer(compiler, work)
        san_flags = ["-fsanitize=fuzzer,address,undefined"] if has_fuzzer else ["-DBLODMTA_FUZZ_STANDALONE", "-fsanitize=address,undefined"]
        common = [
            compiler, "-Wall", "-Wextra", "-Werror", "-O1", "-g",
            *san_flags, "-fno-sanitize-recover=all", "-fno-omit-frame-pointer",
        ]
        targets = [
            ("fuzz_tls", ["pkg/ossl/tls_shim.c", "fuzz/c/fuzz_tls.c"], ["-lssl", "-lcrypto"], CORPUS / "tls"),
            ("fuzz_verify", ["pkg/ossl/verify_shim.c", "pkg/ossl/ossl_shim.c", "fuzz/c/fuzz_verify.c"], ["-lcrypto", "-lpthread"], CORPUS / "verify"),
            ("fuzz_packing", ["pkg/spool/crc32c.c", "fuzz/c/fuzz_packing.c"], [], CORPUS / "packing"),
        ]
        env = {**os.environ, "ASAN_OPTIONS": "detect_leaks=0:abort_on_error=1", "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1"}
        for name, srcs, libs, corpus_dir in targets:
            binary = Path(work) / name
            subprocess.run([*common, *srcs, *libs, "-o", str(binary)], cwd=ROOT, check=True)
            if has_fuzzer:
                # Copy corpus to a temp dir so libFuzzer never dirties tracked fuzz/corpus/.
                tmp_corpus = Path(work) / f"corp_{name}"
                shutil.copytree(corpus_dir, tmp_corpus)
                cmd = [str(binary), str(tmp_corpus), f"-runs={runs}", "-max_len=4096", "-seed=20261228", "-print_final_stats=1"]
                res = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=180)
                if res.returncode != 0:
                    sys.stderr.write(res.stdout + "\n" + res.stderr)
                    raise RuntimeError(f"C fuzzer {name} failed (exit {res.returncode})")
                print(f"[c-fuzz] {name}: OK ({runs} libFuzzer+ASan+UBSan runs)")
            else:
                seeds = sorted(str(p) for p in corpus_dir.iterdir() if p.is_file())
                res = subprocess.run([str(binary), *seeds], cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
                if res.returncode != 0:
                    sys.stderr.write(res.stdout + "\n" + res.stderr)
                    raise RuntimeError(f"C standalone corpus replay {name} failed")
                print(f"[c-fuzz] {name}: OK (standalone ASan+UBSan corpus replay, {len(seeds)} seeds)")


def run_blood_fuzz_tests(seeds):
    blood = shutil.which("blood") or str(ROOT / ".blood" / "toolchain" / "blood")
    if not Path(blood).exists():
        raise RuntimeError(f"blood binary not found at {blood}")
    # First run all fuzz tests (including non-seeded adversarial complexity tests),
    # then sweep additional seeds on all seeded fuzz suites.
    for cmd in ([blood, "test", "-k", "fuzz"], [blood, "test", "-k", "fuzz", "--seeds", str(seeds)]):
        res = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=300)
        if res.returncode != 0:
            sys.stderr.write(res.stdout + "\n" + res.stderr)
            raise RuntimeError(f"Blood parser fuzz tests failed ({cmd}, exit {res.returncode})")
    summary = [line for line in res.stdout.splitlines() if line.startswith("ok ")]
    print(f"[blood-fuzz] OK (seeds={seeds}): {summary[-1] if summary else 'passed'}")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Sink(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port):
        self.received = []
        self.lock = threading.Lock()
        super().__init__(("127.0.0.1", port), SinkHandler)
        threading.Thread(target=self.serve_forever, daemon=True).start()


class SinkHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 sink.example.org\r\n")
        sender, rcpts = "", []
        while line := self.rfile.readline():
            up = line.strip().upper()
            if up.startswith(b"EHLO") or up.startswith(b"HELO"):
                self.wfile.write(b"250-sink.example.org\r\n250 SIZE 10485760\r\n")
            elif up.startswith(b"MAIL"):
                sender, rcpts = line.decode("latin1"), []
                self.wfile.write(b"250 ok\r\n")
            elif up.startswith(b"RCPT"):
                rcpts.append(line.decode("latin1"))
                self.wfile.write(b"250 ok\r\n")
            elif up == b"DATA":
                self.wfile.write(b"354 go\r\n")
                parts = []
                while (part := self.rfile.readline()) and part != b".\r\n":
                    parts.append(part)
                with self.server.lock:
                    self.server.received.append((sender, rcpts, b"".join(parts)))
                self.wfile.write(b"250 2.0.0 ok\r\n")
            elif up == b"QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            else:
                self.wfile.write(b"250 ok\r\n")


def mutate_bytes(rng, data):
    buf = bytearray(data)
    for _ in range(rng.randint(1, 5)):
        op = rng.randint(0, 4)
        if op == 0 and buf:
            i = rng.randrange(len(buf))
            buf[i] ^= 1 << rng.randrange(8)
        elif op == 1 and buf:
            buf[rng.randrange(len(buf))] = rng.choice([0, 10, 13, 32, 34, 46, 58, 60, 62, 127, 255])
        elif op == 2:
            i = rng.randrange(len(buf) + 1)
            buf[i:i] = bytes([rng.randrange(256) for _ in range(rng.randint(1, 8))])
        elif op == 3 and len(buf) > 2:
            a = rng.randrange(len(buf))
            b = min(len(buf), a + rng.randint(1, 16))
            del buf[a:b]
        elif buf:
            buf = buf[:rng.randrange(len(buf) + 1)]
    return bytes(buf[:4096])


def run_live_wire_fuzz(binary):
    binary = Path(binary).resolve()
    if not binary.exists():
        print(f"[live-fuzz] skipped (binary {binary} not found)")
        return
    cache = Path.home() / ".cache"
    cache.mkdir(mode=0o700, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="bloodmta-livefuzz.", dir=cache))
    sink = Sink(free_port())
    smtp_port = free_port()
    api_port = free_port()
    cert, key = work / "cert.pem", work / "key.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-days", "2", "-keyout", str(key), "-out", str(cert),
        "-subj", "/CN=mx.example.org", "-addext", "subjectAltName=DNS:mx.example.org",
    ], check=True, capture_output=True)
    tok = "bm1_" + ("1" * 64)
    adm = "bm1_" + ("2" * 64)
    tok_sha = hashlib.sha256(tok.encode()).hexdigest()
    adm_sha = hashlib.sha256(adm.encode()).hexdigest()
    cfg = work / "bloodmta.toml"
    cfg.write_text(
        f'hostname = "mx.example.org"\n'
        f'listen = ["127.0.0.1:{smtp_port}"]\n'
        f'relay_from = ["127.0.0.0/8"]\n'
        f'spool = "{work}/spool"\n'
        f'smart_host = "127.0.0.1"\n'
        f'remote_port = {sink.server_address[1]}\n'
        f'[tls]\ncert_file = "{cert}"\nkey_file = "{key}"\n'
        f'[api]\nport = {api_port}\nusername = "fuzz"\n'
        f'token_sha256 = "{tok_sha}"\n'
        f'admin_token_sha256 = "{adm_sha}"\n'
        f'sender_domains = ["example.org"]\n'
        f'max_receipts = 1000\n'
        f'journal_receipts = true\n'
        f'kumo_static = true\n'
    )
    log = open(work / "log", "ab")
    proc = subprocess.Popen([str(binary), "serve", str(cfg)], stdout=log, stderr=log)
    try:
        for _ in range(300):
            assert proc.poll() is None, "BloodMTA died on startup"
            try:
                socket.create_connection(("127.0.0.1", smtp_port), 1).close()
                break
            except OSError:
                time.sleep(0.01)

        rng = random.Random(20261228)
        smtp_seeds = [p.read_bytes() for p in sorted((CORPUS / "smtp").iterdir())]
        http_seeds = [
            f"POST /v1/submissions HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nIdempotency-Key: k1\r\nContent-Length: 2\r\n\r\n{{}}".encode(),
            f"POST /api/inject/v1 HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nIdempotency-Key: k2\r\nContent-Length: 2\r\n\r\n{{}}".encode(),
            f"POST /api/admin/suspend/v1 HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nAuthorization: Bearer {adm}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}".encode(),
            f"GET /api/admin/trace-smtp-server/v1 HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nAuthorization: Bearer {adm}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n\x81\x82\x01\x02\x03\x04\x7a\x7f".encode(),
        ]

        # Blast 120 mutated wire sessions at SMTP (including STARTTLS garbage) and HTTP/Admin/WS.
        for i in range(60):
            payload = mutate_bytes(rng, smtp_seeds[i % len(smtp_seeds)])
            if i % 6 == 0:
                payload = b"EHLO fuzz.example.org\r\nSTARTTLS\r\n" + payload
            try:
                with socket.create_connection(("127.0.0.1", smtp_port), timeout=2) as s:
                    s.settimeout(0.2)
                    try:
                        s.recv(512)
                    except OSError:
                        pass
                    s.sendall(payload)
                    try:
                        s.recv(1024)
                    except OSError:
                        pass
            except OSError:
                pass
            assert proc.poll() is None, f"BloodMTA crashed on SMTP fuzz input #{i}"

        for i in range(60):
            payload = mutate_bytes(rng, http_seeds[i % len(http_seeds)])
            try:
                with socket.create_connection(("127.0.0.1", api_port), timeout=2) as s:
                    s.settimeout(0.2)
                    s.sendall(payload)
                    try:
                        s.recv(1024)
                    except OSError:
                        pass
            except OSError:
                pass
            assert proc.poll() is None, f"BloodMTA crashed on HTTP/Admin fuzz input #{i}"

        # Post-fuzz canary: BloodMTA must still accept and deliver clean mail promptly!
        with socket.create_connection(("127.0.0.1", smtp_port), timeout=5) as s:
            f = s.makefile("rb")
            assert f.readline().startswith(b"220")
            s.sendall(
                b"EHLO canary.example.org\r\nMAIL FROM:<ann@example.org>\r\n"
                b"RCPT TO:<canary@example.net>\r\nDATA\r\n"
                b"From: ann@example.org\r\nSubject: canary\r\n\r\npost-fuzz ok\r\n.\r\nQUIT\r\n"
            )
            lines = []
            while line := f.readline():
                lines.append(line)
                if line.startswith(b"221"):
                    break
            assert any(b"250 2.0.0 Queued" in l for l in lines), lines

        end = time.time() + 10
        while time.time() < end:
            with sink.lock:
                if any(b"post-fuzz ok" in b for _, _, b in sink.received):
                    break
            time.sleep(0.02)
        with sink.lock:
            assert any(b"post-fuzz ok" in b for _, _, b in sink.received), "canary mail not delivered after fuzz storm"
        print("[live-fuzz] OK (120 mutated SMTP/STARTTLS/HTTP/Admin/WS sessions + canary delivery)")
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                code = proc.wait(10)
                assert code == 0, f"non-zero exit {code}"
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
        log.close()
        sink.shutdown()
        sink.server_close()
        shutil.rmtree(work, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description="Bounded BloodMTA parser fuzz smoke suite")
    ap.add_argument("binary", nargs="?", default=str(ROOT / ".blood" / "bloodmta"))
    ap.add_argument("--runs", type=int, default=2000, help="libFuzzer runs per C/FFI target")
    ap.add_argument("--seeds", type=int, default=16, help="seed count for Blood parser fuzz tests")
    ap.add_argument("--skip-blood", action="store_true", help="skip Blood fuzz tests (e.g. if already run)")
    args = ap.parse_args()

    run_c_fuzzers(args.runs)
    if not args.skip_blood:
        run_blood_fuzz_tests(args.seeds)
    run_live_wire_fuzz(args.binary)
    print("ALL FUZZ SMOKE CHECKS PASSED")


if __name__ == "__main__":
    main()
