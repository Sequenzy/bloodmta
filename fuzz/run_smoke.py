#!/usr/bin/env python3
"""CI-runnable bounded fuzz smoke suite for BloodMTA.

Covers:
1. C/FFI parsers under Clang ASan + UBSan + LSan (+ libFuzzer when available):
   - pkg/ossl/tls_shim.c (TLS wire bytes, partial records, PEM/CA loaders)
   - pkg/ossl/verify_shim.c + pkg/ossl/ossl_shim.c (DER SPKI, Ed25519, PEM)
   - pkg/spool/packing.c (differential SIMD vs scalar Base64) + pkg/spool/crc32c.c
2. Blood randomized parser fuzzing suites across every network-byte parser package
   (smtp, mail, dns, server, webhook, reports, mailauth, shaping, spool).
3. Live-binary wire-fuzzing smoke test over loopback:
   - Mutated SMTP command/DATA/BDAT streams
   - Real post-220 STARTTLS garbage/partial-TLS streams into OpenSSL
   - Raw HTTP header-mutation + authenticated HTTP/Static/Admin body-mutation streams
     seeded from fuzz/corpus/http/
   - Real post-101 WebSocket raw-frame and masked-JSON-frame fuzzing on live tracing
   - Post-fuzz canary delivery confirming the process stays healthy.

Usage:
  python3 fuzz/run_smoke.py [PATH_TO_BLOODMTA] [--runs N] [--seeds N] [--skip-blood]
"""
from pathlib import Path
import argparse, hashlib, os, random, shlex, shutil, signal, socket, socketserver, struct, subprocess, sys, tempfile, threading, time

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "fuzz" / "corpus"


def openssl_flags():
    """Resolve OpenSSL compiler/linker flags via pkg-config with -lssl -lcrypto fallback."""
    if shutil.which("pkg-config"):
        res = subprocess.run(["pkg-config", "--cflags", "--libs", "openssl"], capture_output=True, text=True)
        if res.returncode == 0 and res.stdout.strip():
            return shlex.split(res.stdout.strip())
    return ["-lssl", "-lcrypto"]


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
    ossl_flags = openssl_flags()
    with tempfile.TemporaryDirectory(prefix="bloodmta-cfuzz.", dir=cache) as work:
        has_fuzzer = probe_libfuzzer(compiler, work)
        san_flags = ["-fsanitize=fuzzer,address,undefined"] if has_fuzzer else ["-DBLODMTA_FUZZ_STANDALONE", "-fsanitize=address,undefined"]
        common = [
            compiler, "-Wall", "-Wextra", "-Werror", "-O1", "-g",
            *san_flags, "-fno-sanitize-recover=all", "-fno-omit-frame-pointer",
        ]
        # Suppress only verify_shim.c's intentional main-thread TSD verify cache (freed on worker
        # pthread exit; main thread does not run pthread_key destructors before LSan atexit).
        lsan_supp = Path(work) / "lsan.supp"
        lsan_supp.write_text("leak:thread_verify_cache\n")
        detect_leaks = "1" if sys.platform.startswith("linux") else "0"

        targets = [
            ("fuzz_tls", ["pkg/ossl/tls_shim.c", "fuzz/c/fuzz_tls.c"], ossl_flags, CORPUS / "tls", False),
            ("fuzz_verify", ["pkg/ossl/verify_shim.c", "pkg/ossl/ossl_shim.c", "fuzz/c/fuzz_verify.c"], [*ossl_flags, "-lpthread"], CORPUS / "verify", True),
            ("fuzz_packing", ["pkg/spool/crc32c.c", "fuzz/c/fuzz_packing.c"], [], CORPUS / "packing", False),
        ]
        for name, srcs, libs, corpus_dir, use_lsan_supp in targets:
            binary = Path(work) / name
            subprocess.run([*common, *srcs, *libs, "-o", str(binary)], cwd=ROOT, check=True)
            env = {
                **os.environ,
                "ASAN_OPTIONS": f"detect_leaks={detect_leaks}:abort_on_error=1",
                "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
            }
            if use_lsan_supp and detect_leaks == "1":
                env["LSAN_OPTIONS"] = f"suppressions={lsan_supp}"
            if has_fuzzer:
                # Copy corpus to a temp dir so libFuzzer never dirties tracked fuzz/corpus/.
                tmp_corpus = Path(work) / f"corp_{name}"
                shutil.copytree(corpus_dir, tmp_corpus)
                cmd = [str(binary), str(tmp_corpus), f"-runs={runs}", "-max_len=4096", "-seed=20261228", "-print_final_stats=1"]
                res = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=180)
                if res.returncode != 0:
                    sys.stderr.write(res.stdout + "\n" + res.stderr)
                    raise RuntimeError(f"C fuzzer {name} failed (exit {res.returncode})")
                print(f"[c-fuzz] {name}: OK ({runs} libFuzzer+ASan+UBSan+LSan runs)")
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


def verify_corpus_integrity():
    """Confirm every tracked corpus directory is non-empty and CRLF seeds retained CRLF."""
    expected_dirs = ("dns", "http", "mailauth", "packing", "reports", "shaping", "smtp", "tls", "verify")
    total = 0
    for d in expected_dirs:
        files = [p for p in sorted((CORPUS / d).iterdir()) if p.is_file()]
        assert files, f"corpus directory fuzz/corpus/{d} is empty"
        total += len(files)
    # Verify CRLF-sensitive seeds were not normalized to LF by git.
    for rel in ("smtp/01_session_basic.txt", "http/01_submit_req.txt", "packing/01_canonical_b64.bin", "reports/01_dsn.eml"):
        assert b"\r\n" in (CORPUS / rel).read_bytes(), f"CRLF stripped in fuzz/corpus/{rel}"
    print(f"[corpus] OK ({len(expected_dirs)} families, {total} seed files)")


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


def ws_masked_frame(opcode, payload, mask=b"\x13\x37\xca\xfe"):
    plen = len(payload)
    head = bytearray([0x80 | (opcode & 0x0F)])
    if plen < 126:
        head.append(0x80 | plen)
    elif plen <= 65535:
        head.append(0x80 | 126)
        head.extend(struct.pack("!H", plen))
    else:
        head.append(0x80 | 127)
        head.extend(struct.pack("!Q", plen))
    head.extend(mask)
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    return bytes(head) + masked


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
        ready = False
        for _ in range(500):
            assert proc.poll() is None, "BloodMTA died on startup"
            try:
                socket.create_connection(("127.0.0.1", smtp_port), 1).close()
                socket.create_connection(("127.0.0.1", api_port), 1).close()
                ready = True
                break
            except OSError:
                time.sleep(0.01)
        assert ready, "BloodMTA did not bind both SMTP and API ports"

        rng = random.Random(20261228)
        smtp_seeds = [p.read_bytes() for p in sorted((CORPUS / "smtp").iterdir())]
        tls_seeds = [p.read_bytes()[1:] for p in sorted((CORPUS / "tls").iterdir()) if len(p.read_bytes()) > 1]
        submit_body_seed = (CORPUS / "http" / "01_submit_req.txt").read_bytes().partition(b"\r\n\r\n")[2]
        static_body_seed = (CORPUS / "http" / "02_static_inject.json").read_bytes()
        admin_body_seed = (CORPUS / "http" / "03_admin_suspend.json").read_bytes()

        # 1. Raw SMTP command/DATA/BDAT wire fuzzing (40 sessions).
        for i in range(40):
            payload = mutate_bytes(rng, smtp_seeds[i % len(smtp_seeds)])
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

        # 2. Genuine post-220 STARTTLS wire fuzzing (wait for 220 Ready before sending TLS bytes).
        starttls_hit = 0
        for i in range(20):
            payload = mutate_bytes(rng, tls_seeds[i % len(tls_seeds)])
            try:
                with socket.create_connection(("127.0.0.1", smtp_port), timeout=2) as s:
                    s.settimeout(1.0)
                    f = s.makefile("rb")
                    assert f.readline().startswith(b"220")
                    s.sendall(b"EHLO fuzz.example.org\r\n")
                    while f.readline()[3:4] == b"-":
                        pass
                    s.sendall(b"STARTTLS\r\n")
                    resp = f.readline()
                    f.close()
                    if resp.startswith(b"220"):
                        starttls_hit += 1
                        s.settimeout(0.2)
                        s.sendall(payload)
                        try:
                            s.recv(1024)
                        except OSError:
                            pass
            except OSError:
                pass
            assert proc.poll() is None, f"BloodMTA crashed on STARTTLS fuzz input #{i}"
        assert starttls_hit == 20

        # 3. Authenticated HTTP body-mutation fuzzing (valid Authorization & Content-Length so
        #    mutated JSON reaches /v1/validate, /api/inject/v1, and /api/admin/suspend/v1) +
        #    raw HTTP header-mutation fuzzing.
        body_targets = [
            ("/v1/validate", tok, submit_body_seed),
            ("/api/inject/v1", tok, static_body_seed),
            ("/api/admin/suspend/v1", adm, admin_body_seed),
        ]
        clean_hits = {p: 0 for p, _, _ in body_targets}
        for i in range(48):
            path, bearer, seed_body = body_targets[i % len(body_targets)]
            mut_body = mutate_bytes(rng, seed_body)
            # Admin endpoints reject Idempotency-Key before invoking admin_input().
            idem_hdr = "" if path.startswith("/api/admin/") else f"Idempotency-Key: fuzz-{i}\r\n"
            req = (
                f"POST {path} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{api_port}\r\n"
                f"Authorization: Bearer {bearer}\r\n"
                f"Content-Type: application/json\r\n"
                f"{idem_hdr}"
                f"Content-Length: {len(mut_body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode() + mut_body
            # Stride 4 is coprime to len(body_targets)==3 so every endpoint gets both
            # clean-framed body mutations (12 each) and raw header-framing mutations (4 each).
            raw_mut = (i % 4 == 3)
            if raw_mut:
                req = mutate_bytes(rng, req)
            resp = b""
            try:
                with socket.create_connection(("127.0.0.1", api_port), timeout=2) as s:
                    s.settimeout(0.5)
                    s.sendall(req)
                    try:
                        resp = s.recv(1024)
                    except OSError:
                        pass
            except OSError:
                pass
            if not raw_mut:
                assert resp.startswith(b"HTTP/1.1 "), f"missing HTTP response for {path}: {resp!r}"
                assert not resp.startswith(b"HTTP/1.1 401"), f"auth rejected on {path}: {resp!r}"
                assert b"unexpected_key" not in resp, f"early key rejection on {path}: {resp!r}"
                clean_hits[path] += 1
            assert proc.poll() is None, f"BloodMTA crashed on HTTP/Admin fuzz input #{i}"
        for path, hits in clean_hits.items():
            assert hits >= 10, f"insufficient clean-framed body fuzz hits on {path}: {hits}"

        # 4. Genuine post-101 WebSocket live-trace fuzzing (valid Upgrade -> wait for 101 ->
        #    send mutated raw frames and mutated JSON inside valid masked text frames).
        ws_upgraded = 0
        ws_json_seed = b'{"source_addr":["127.0.0.1/32"],"terse":true,"only_new":true,"max_events":10}'
        for i in range(16):
            upgrade_req = (
                f"GET /api/admin/trace-smtp-server/v1 HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{api_port}\r\n"
                f"Authorization: Bearer {adm}\r\n"
                f"Connection: Upgrade\r\n"
                f"Upgrade: websocket\r\n"
                f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                f"Sec-WebSocket-Version: 13\r\n\r\n"
            ).encode()
            try:
                with socket.create_connection(("127.0.0.1", api_port), timeout=2) as s:
                    s.settimeout(1.0)
                    s.sendall(upgrade_req)
                    resp = b""
                    while b"\r\n\r\n" not in resp:
                        chunk = s.recv(1024)
                        if not chunk:
                            break
                        resp += chunk
                    if resp.startswith(b"HTTP/1.1 101 "):
                        ws_upgraded += 1
                        if i % 2 == 0:
                            frame = ws_masked_frame(1, mutate_bytes(rng, ws_json_seed))
                        else:
                            frame = mutate_bytes(rng, ws_masked_frame(1, ws_json_seed))
                        s.settimeout(0.2)
                        s.sendall(frame)
                        try:
                            s.recv(1024)
                        except OSError:
                            pass
            except OSError:
                pass
            assert proc.poll() is None, f"BloodMTA crashed on WebSocket fuzz input #{i}"
        assert ws_upgraded >= 8, f"expected WebSocket 101 upgrades, got {ws_upgraded}"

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
        print(f"[live-fuzz] OK (40 SMTP + {starttls_hit} post-220 STARTTLS + 48 HTTP/Static/Admin + {ws_upgraded} post-101 WS + canary)")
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

    verify_corpus_integrity()
    run_c_fuzzers(args.runs)
    if not args.skip_blood:
        run_blood_fuzz_tests(args.seeds)
    run_live_wire_fuzz(args.binary)
    print("ALL FUZZ SMOKE CHECKS PASSED")


if __name__ == "__main__":
    main()
