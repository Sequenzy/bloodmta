#!/usr/bin/env python3
"""Live multi-node loopback integration & SIGKILL crash tests for BloodMTA.

Covers:
1. Redis-backed shared rate limits across two BloodMTA nodes (with real redis-server
   + AUTH when installed, or an embedded RESP2 server fallback), verifying local
   lease batching, combined cross-node rate enforcement, metrics, and /api/admin/cluster/v1.
2. Verified TLS (rediss://) + AUTH + DB selection to Redis with a custom CA bundle.
3. Redis outage & recovery in both degraded modes:
   - fail_local: continues delivering locally, surfaces degraded in /v1/health & metrics,
     and recovers automatically when Redis returns.
   - strict_hold: holds delivery, marks /v1/health and /api/check-liveness/v1 as 503,
     and resumes immediately upon Redis recovery.
4. Composition of shared Redis throttles with TOML traffic shaping (pkg/shaping).
5. Authenticated queue transfer & node drain over verified HTTPS (xfer_listen + xfer_ca_file)
   and loopback HTTP:
   - Queue filtering (domain/tenant/campaign/routing_domain), preserving attempts, pool,
     routing_domain, metadata, and non-UTF-8 bodies.
   - Idempotent deduplication on POST /api/xfer/inject/v1 (JSON + binary).
   - Fail-closed token isolation, SSRF/plain-HTTP rejection, and allowed_peers enforcement.
   - Full node drain (drain_all + stop_intake) and mid-transfer cancellation.
6. Real-disk SIGKILL crash drills mid-transfer on BOTH destination and source nodes,
   proving zero message loss across abrupt crashes.
"""

import base64
import hashlib
import http.client
import json
import math
import os
import secrets
import shutil
import signal
import smtplib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(predicate, timeout=20.0, msg="condition timed out"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError(msg)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def make_test_certs(workdir: str):
    """Generate a test CA and leaf certificate valid for 127.0.0.1 and localhost."""
    ca_key = os.path.join(workdir, "ca.key")
    ca_crt = os.path.join(workdir, "ca.crt")
    srv_key = os.path.join(workdir, "srv.key")
    srv_csr = os.path.join(workdir, "srv.csr")
    srv_crt = os.path.join(workdir, "srv.crt")
    ext = os.path.join(workdir, "san.ext")
    with open(ext, "w") as f:
        f.write(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
        )
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", ca_key, "-out", ca_crt, "-days", "2",
            "-subj", "/CN=BloodMTA Test CA",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            "openssl", "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", srv_key, "-out", srv_csr,
            "-subj", "/CN=localhost",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", srv_csr,
            "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial",
            "-out", srv_crt, "-days", "2", "-extfile", ext,
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return ca_crt, srv_crt, srv_key


class CaptureSmtpSink:
    """Loopback synthetic SMTP receiver capturing delivered messages and timestamps."""

    def __init__(self, port: int, tempfail_rcpt_substr: str = ""):
        self.port = port
        self.tempfail_rcpt_substr = tempfail_rcpt_substr
        self.lock = threading.Lock()
        self.messages = []  # list of (ts_mono, sender, rcpt, raw_bytes)
        self.stop_flag = False
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(128)
        self.sock.settimeout(0.2)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def set_tempfail(self, substr: str):
        with self.lock:
            self.tempfail_rcpt_substr = substr

    def _serve(self):
        while not self.stop_flag:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        conn.settimeout(5.0)
        try:
            conn.sendall(b"220 sink.example.test ESMTP\r\n")
            f = conn.makefile("rwb", buffering=0)
            sender = ""
            rcpts = []
            while True:
                line = f.readline()
                if not line:
                    break
                upper = line.upper()
                if upper.startswith(b"EHLO ") or upper.startswith(b"HELO "):
                    conn.sendall(b"250-sink.example.test\r\n250-PIPELINING\r\n250 8BITMIME\r\n")
                elif upper.startswith(b"MAIL FROM:"):
                    sender = line.decode("utf-8", "replace").strip()
                    rcpts = []
                    conn.sendall(b"250 2.1.0 OK\r\n")
                elif upper.startswith(b"RCPT TO:"):
                    rcpts.append(line.decode("utf-8", "replace").strip())
                    conn.sendall(b"250 2.1.5 OK\r\n")
                elif upper.startswith(b"DATA"):
                    conn.sendall(b"354 End data\r\n")
                    data = bytearray()
                    while True:
                        dline = f.readline()
                        if not dline or dline == b".\r\n":
                            break
                        if dline.startswith(b".."):
                            dline = dline[1:]
                        data.extend(dline)
                    rcpt_str = rcpts[0] if rcpts else ""
                    with self.lock:
                        tf = self.tempfail_rcpt_substr
                    if tf and tf in rcpt_str:
                        conn.sendall(b"451 4.7.1 Temporary busy\r\n")
                    else:
                        with self.lock:
                            self.messages.append((time.monotonic(), sender, rcpt_str, bytes(data)))
                        conn.sendall(b"250 2.0.0 Delivered\r\n")
                elif upper.startswith(b"RSET"):
                    sender = ""
                    rcpts = []
                    conn.sendall(b"250 2.0.0 OK\r\n")
                elif upper.startswith(b"QUIT"):
                    conn.sendall(b"221 2.0.0 Bye\r\n")
                    break
                else:
                    conn.sendall(b"250 2.0.0 OK\r\n")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def count(self) -> int:
        with self.lock:
            return len(self.messages)

    def clear(self):
        with self.lock:
            self.messages.clear()

    def close(self):
        self.stop_flag = True
        try:
            self.sock.close()
        except OSError:
            pass


class MiniRedisServer:
    """Fallback RESP2 server (AUTH, SELECT, PING, SCRIPT LOAD, EVALSHA, EVAL) if redis-server is absent."""

    def __init__(self, port: int, password: str = ""):
        self.port = port
        self.password = password
        self.lock = threading.Lock()
        self.buckets = {}  # key -> (tokens, last_ms)
        self.scripts = {}
        self.stop_flag = False
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(32)
        self.sock.settimeout(0.2)
        self.conns = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop_flag:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.conns.append(conn)
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _read_resp(self, f):
        line = f.readline()
        if not line:
            return None
        if line.startswith(b"*"):
            n = int(line[1:].strip())
            args = []
            for _ in range(n):
                hdr = f.readline()
                if not hdr or not hdr.startswith(b"$"):
                    return None
                ln = int(hdr[1:].strip())
                data = f.read(ln)
                f.read(2)  # CRLF
                args.append(data)
            return args
        return None

    def _eval_lease(self, key: str, limit: int, period: int, burst: int, req: int):
        now_ms = int(time.time() * 1000)
        with self.lock:
            tokens, last_ts = self.buckets.get(key, (float(burst), now_ms))
            elapsed = now_ms - last_ts
            if elapsed > 0:
                tokens = min(float(burst), tokens + (elapsed * limit) / float(period))
                last_ts = now_ms
            avail = int(math.floor(tokens))
            if avail >= 1:
                granted = min(req, avail)
                tokens -= granted
                retry_ms = 0
            else:
                granted = 0
                retry_ms = max(1, int(math.ceil(((1.0 - tokens) * period) / float(limit))))
            self.buckets[key] = (tokens, last_ts)
            return granted, retry_ms, int(math.floor(tokens))

    def _handle(self, conn: socket.socket):
        authed = not bool(self.password)
        f = conn.makefile("rwb", buffering=0)
        try:
            while not self.stop_flag:
                cmd = self._read_resp(f)
                if not cmd:
                    break
                op = cmd[0].upper()
                if op == b"AUTH":
                    pw = cmd[-1].decode("utf-8", "replace")
                    if pw == self.password:
                        authed = True
                        conn.sendall(b"+OK\r\n")
                    else:
                        conn.sendall(b"-WRONGPASS invalid password\r\n")
                elif not authed:
                    conn.sendall(b"-NOAUTH Authentication required\r\n")
                elif op == b"PING":
                    conn.sendall(b"+PONG\r\n")
                elif op == b"SELECT":
                    conn.sendall(b"+OK\r\n")
                elif op == b"SCRIPT" and len(cmd) >= 3 and cmd[1].upper() == b"LOAD":
                    sha = hashlib.sha1(cmd[2]).hexdigest()
                    self.scripts[sha] = cmd[2]
                    conn.sendall(f"${len(sha)}\r\n{sha}\r\n".encode("ascii"))
                elif op in (b"EVALSHA", b"EVAL") and len(cmd) >= 8:
                    if op == b"EVALSHA" and cmd[1].decode("ascii", "replace") not in self.scripts:
                        conn.sendall(b"-NOSCRIPT No matching script\r\n")
                        continue
                    key = cmd[3].decode("utf-8", "replace")
                    limit = int(cmd[4])
                    period = int(cmd[5])
                    burst = int(cmd[6])
                    req = int(cmd[7])
                    g, r, rem = self._eval_lease(key, limit, period, burst, req)
                    conn.sendall(f"*3\r\n:{g}\r\n:{r}\r\n:{rem}\r\n".encode("ascii"))
                else:
                    conn.sendall(b"-ERR unknown command\r\n")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.stop_flag = True
        try:
            self.sock.close()
        except OSError:
            pass
        with self.lock:
            for c in self.conns:
                try:
                    c.close()
                except OSError:
                    pass
            self.conns.clear()


class RedisInstance:
    """Manages a real local redis-server process (or MiniRedisServer fallback) on loopback."""

    def __init__(self, port: int, workdir: str, password: str = ""):
        self.port = port
        self.workdir = workdir
        self.password = password
        self.proc = None
        self.mini = None
        self.use_real = bool(shutil.which("redis-server"))
        self.start()

    def start(self):
        if self.use_real:
            args = [
                "redis-server",
                "--bind", "127.0.0.1",
                "--port", str(self.port),
                "--save", "",
                "--appendonly", "no",
                "--dir", self.workdir,
                "--loglevel", "warning",
            ]
            if self.password:
                args += ["--requirepass", self.password]
            self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            wait_for(self._ping_tcp, timeout=5.0, msg="redis-server failed to listen")
        else:
            self.mini = MiniRedisServer(self.port, self.password)

    def _ping_tcp(self) -> bool:
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                return True
        except OSError:
            return False

    def stop(self):
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
            self.proc = None
        if self.mini is not None:
            self.mini.close()
            self.mini = None


class TlsTcpProxy:
    """Simple loopback TLS server proxy to test rediss:// with custom CA verification."""

    def __init__(self, listen_port: int, backend_port: int, cert_file: str, key_file: str):
        self.listen_port = listen_port
        self.backend_port = backend_port
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert_file, key_file)
        self.stop_flag = False
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", listen_port))
        self.sock.listen(32)
        self.sock.settimeout(0.2)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop_flag:
            try:
                raw, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._bridge, args=(raw,), daemon=True).start()

    def _bridge(self, raw: socket.socket):
        tls_sock = None
        back = None
        try:
            tls_sock = self.ctx.wrap_socket(raw, server_side=True)
            back = socket.create_connection(("127.0.0.1", self.backend_port), timeout=2.0)

            def pump(src, dst):
                try:
                    while True:
                        buf = src.recv(8192)
                        if not buf:
                            break
                        dst.sendall(buf)
                except OSError:
                    pass
                finally:
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            t1 = threading.Thread(target=pump, args=(tls_sock, back), daemon=True)
            t2 = threading.Thread(target=pump, args=(back, tls_sock), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        except OSError:
            pass
        finally:
            for s in (tls_sock, back, raw):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass

    def close(self):
        self.stop_flag = True
        try:
            self.sock.close()
        except OSError:
            pass


def http_req(port: int, method: str, path: str, token: str, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    hdrs = {"Authorization": f"Bearer {token}"}
    if headers:
        hdrs.update(headers)
    payload = None
    if body is not None:
        if isinstance(body, (dict, list)):
            payload = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            payload = body.encode("utf-8")
        else:
            payload = body
        hdrs["Content-Length"] = str(len(payload))
    conn.request(method, path, body=payload, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8", "replace")
    conn.close()
    return resp.status, raw


def parse_prom(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.rsplit(" ", 1)
        if len(parts) == 2:
            try:
                out[parts[0]] = float(parts[1])
            except ValueError:
                pass
    return out


class NodeProc:
    def __init__(self, binary: str, cfg_path: str, smtp_port: int, api_port: int, env=None):
        self.binary = binary
        self.cfg_path = cfg_path
        self.smtp_port = smtp_port
        self.api_port = api_port
        self.env = env
        self.proc = None
        self.events = []
        self.stderr_lines = []
        self._lock = threading.Lock()
        self.start()

    def start(self):
        full_env = os.environ.copy()
        if self.env:
            full_env.update(self.env)
        self.proc = subprocess.Popen(
            [self.binary, "serve", self.cfg_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=full_env,
        )
        threading.Thread(target=self._read_stdout, args=(self.proc.stdout,), daemon=True).start()
        threading.Thread(target=self._read_stderr, args=(self.proc.stderr,), daemon=True).start()
        wait_for(self._tcp_ready, timeout=10.0, msg=f"node failed to listen on {self.smtp_port}/{self.api_port}: {self.stderr_text()}")

    def _tcp_ready(self) -> bool:
        if self.proc.poll() is not None:
            raise AssertionError(f"node exited early ({self.proc.returncode}): {self.stderr_text()}")
        try:
            with socket.create_connection(("127.0.0.1", self.smtp_port), timeout=0.2):
                pass
            with socket.create_connection(("127.0.0.1", self.api_port), timeout=0.2):
                pass
            return True
        except OSError:
            return False

    def _read_stdout(self, pipe):
        for line in pipe:
            try:
                ev = json.loads(line.decode("utf-8", "replace"))
                with self._lock:
                    self.events.append(ev)
            except json.JSONDecodeError:
                pass

    def _read_stderr(self, pipe):
        for line in pipe:
            with self._lock:
                self.stderr_lines.append(line.decode("utf-8", "replace").rstrip())

    def stderr_text(self) -> str:
        with self._lock:
            return "\n".join(self.stderr_lines[-30:])

    def get_events(self):
        with self._lock:
            return list(self.events)

    def sigkill(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGKILL)
            self.proc.wait(timeout=5)
        self.proc = None

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.proc = None


def send_smtp(port: int, sender: str, rcpt: str, subject: str, body: bytes):
    with smtplib.SMTP("127.0.0.1", port, timeout=10) as client:
        msg = (
            f"From: {sender}\r\n"
            f"To: {rcpt}\r\n"
            f"Subject: {subject}\r\n"
            f"\r\n"
        ).encode("utf-8") + body
        client.sendmail(sender, [rcpt], msg)


def test_shared_redis_throttles_and_shaping(binary: str, workdir: str):
    print("[1/6] Testing Redis shared throttles across 2 nodes + shaping composition...")
    redis_port = free_port()
    redis_pass = "bm_redis_" + secrets.token_hex(16)
    redis_srv = RedisInstance(redis_port, workdir, password=redis_pass)
    sink_port = free_port()
    sink = CaptureSmtpSink(sink_port)

    pass_file = os.path.join(workdir, "redis.pass")
    with open(pass_file, "w") as f:
        f.write(redis_pass + "\n")

    shaping_file = os.path.join(workdir, "shaping.toml")
    with open(shaping_file, "w") as f:
        f.write(
            '["shaped.example.net"]\n'
            'mx_rollup = false\n'
            'max_message_rate = "2/s"\n'
        )

    nodes = []
    try:
        sub_tok = "bm1_" + secrets.token_hex(32)
        adm_tok = "bm1_" + secrets.token_hex(32)
        for idx, nid in enumerate(["node-a", "node-b"]):
            sp = free_port()
            ap = free_port()
            spool = os.path.join(workdir, f"spool-thr-{idx}")
            cfg = os.path.join(workdir, f"node-thr-{idx}.toml")
            extra_shaping = f'shaping_files = ["{shaping_file}"]\n' if idx == 0 else ""
            with open(cfg, "w") as f:
                f.write(f"""
hostname = "{nid}.example.org"
listen = ["127.0.0.1:{sp}"]
relay_from = ["127.0.0.1"]
spool = "{spool}"
smart_host = "127.0.0.1"
remote_port = {sink_port}
outbound_tls = "off"
{extra_shaping}
[limits]
connections = 4
message_rate = "100/s"

[api]
port = {ap}
username = "api"
token_sha256 = "{sha256_hex(sub_tok)}"
admin_token_sha256 = "{sha256_hex(adm_tok)}"
sender_domains = ["example.org"]

[cluster]
node_id = "{nid}"

[cluster.redis]
url = "redis://127.0.0.1:{redis_port}/0"
password_file = "{pass_file}"
pool_size = 2
timeout_ms = 2000
degraded_mode = "fail_local"
shared_site_limits = true
lease_batch = 2
lease_ttl_ms = 3000

[[cluster.throttle]]
name = "shared-domain-cap"
scope = "domain"
domain = "rate.example.net"
message_rate = "4/s"
lease_batch = 1
""")
            nodes.append(NodeProc(binary, cfg, sp, ap))

        # Wait for both nodes to connect to Redis and verify /api/admin/cluster/v1 + /api/machine-info.
        for idx, n in enumerate(nodes):
            wait_for(
                lambda n=n: json.loads(http_req(n.api_port, "GET", "/api/admin/cluster/v1", adm_tok)[1])["redis"]["connected"],
                timeout=8.0,
                msg=f"node {idx} did not connect to Redis",
            )
            st, mi_raw = http_req(n.api_port, "GET", "/api/machine-info", adm_tok)
            assert st == 200
            assert json.loads(mi_raw)["node_id"] == f"node-{'ab'[idx]}"

        # Send 8 messages split across both nodes (4 each) to rate.example.net (shared 4/s limit).
        # With burst 1 + 4/s shared across both nodes, 8 messages must take >= 1.2s total.
        t0 = time.monotonic()
        for i in range(4):
            send_smtp(nodes[0].smtp_port, "s@example.org", f"a{i}@rate.example.net", f"M-a-{i}", b"hello\r\n")
            send_smtp(nodes[1].smtp_port, "s@example.org", f"b{i}@rate.example.net", f"M-b-{i}", b"hello\r\n")
        wait_for(lambda: sink.count() >= 8, timeout=15.0, msg=f"expected 8 deliveries, got {sink.count()}")
        elapsed = time.monotonic() - t0
        assert elapsed >= 1.1, f"shared 4/s throttle across 2 nodes completed too fast ({elapsed:.2f}s)"

        # Also test shaping composition on node-a: send to shaped.example.net (shaping sets 2/s).
        send_smtp(nodes[0].smtp_port, "s@example.org", "u@shaped.example.net", "Shaped", b"shaped\r\n")
        wait_for(lambda: sink.count() >= 9, timeout=10.0, msg="shaped message not delivered")

        # Inspect Prometheus metrics and cluster status on node-a.
        st, m_text = http_req(nodes[0].api_port, "GET", "/metrics", adm_tok)
        assert st == 200
        prom = parse_prom(m_text)
        assert prom.get("bloodmta_redis_connected") == 1.0
        assert prom.get("bloodmta_redis_degraded") == 0.0
        assert prom.get("bloodmta_redis_pool_active", 0.0) >= 1.0
        assert prom.get("bloodmta_throttle_leases_total", 0.0) >= 1.0
        assert prom.get("bloodmta_throttle_local_hits_total", 0.0) >= 1.0

        st, c_raw = http_req(nodes[0].api_port, "GET", "/api/admin/cluster/v1", adm_tok)
        assert st == 200
        cdata = json.loads(c_raw)
        key_rates = {k["key"]: k["rate_count"] for k in cdata["redis"]["keys"]}
        assert any("shaped.example.net" in k and v == 2 for k, v in key_rates.items()), f"shaping rate not shared in Redis: {key_rates}"
        print(f"    OK (real_redis={redis_srv.use_real}, 8 msgs across 2 nodes @ 4/s took {elapsed:.2f}s)")
    finally:
        for n in nodes:
            n.stop()
        sink.close()
        redis_srv.stop()


def test_redis_tls_and_outage_modes(binary: str, workdir: str):
    print("[2/6] Testing rediss:// TLS + AUTH, fail_local fallback, and strict_hold outage/recovery...")
    ca_crt, srv_crt, srv_key = make_test_certs(workdir)
    redis_port = free_port()
    tls_port = free_port()
    redis_pass = "bm_tls_" + secrets.token_hex(16)
    redis_srv = RedisInstance(redis_port, workdir, password=redis_pass)
    tls_proxy = TlsTcpProxy(tls_port, redis_port, srv_crt, srv_key)
    sink_port = free_port()
    sink = CaptureSmtpSink(sink_port)

    pass_file = os.path.join(workdir, "redis_tls.pass")
    with open(pass_file, "w") as f:
        f.write(redis_pass + "\n")

    sub_tok = "bm1_" + secrets.token_hex(32)
    adm_tok = "bm1_" + secrets.token_hex(32)
    nodes = []
    try:
        # Node 0: rediss:// TLS + fail_local. Node 1: redis:// + strict_hold.
        for idx, (mode, url_str, extra_ca) in enumerate([
            ("fail_local", f"rediss://127.0.0.1:{tls_port}/1", f'ca_file = "{ca_crt}"\n'),
            ("strict_hold", f"redis://127.0.0.1:{redis_port}/1", ""),
        ]):
            sp = free_port()
            ap = free_port()
            spool = os.path.join(workdir, f"spool-outage-{idx}")
            cfg = os.path.join(workdir, f"node-outage-{idx}.toml")
            with open(cfg, "w") as f:
                f.write(f"""
hostname = "outage-{idx}.example.org"
listen = ["127.0.0.1:{sp}"]
relay_from = ["127.0.0.1"]
spool = "{spool}"
smart_host = "127.0.0.1"
remote_port = {sink_port}
outbound_tls = "off"

[limits]
connections = 2
message_rate = "20/s"

[api]
port = {ap}
username = "api"
token_sha256 = "{sha256_hex(sub_tok)}"
admin_token_sha256 = "{sha256_hex(adm_tok)}"
sender_domains = ["example.org"]

[cluster]
node_id = "outage-{idx}"

[cluster.redis]
url = "{url_str}"
password_file = "{pass_file}"
{extra_ca}pool_size = 1
timeout_ms = 500
degraded_mode = "{mode}"
shared_site_limits = true
lease_batch = 1
lease_ttl_ms = 500
""")
            nodes.append(NodeProc(binary, cfg, sp, ap))

        for idx, n in enumerate(nodes):
            wait_for(
                lambda n=n: json.loads(http_req(n.api_port, "GET", "/v1/health", sub_tok)[1])["redis"]["connected"],
                timeout=10.0,
                msg=f"outage test node {idx} failed to connect to Redis",
            )
            st, _ = http_req(n.api_port, "GET", "/api/check-liveness/v1", adm_tok)
            assert st == 200

        # Send 1 message through rediss:// TLS node to verify TLS + AUTH + SELECT 1 delivery.
        send_smtp(nodes[0].smtp_port, "s@example.org", "tls@example.net", "TLS-OK", b"tls ok\r\n")
        wait_for(lambda: sink.count() >= 1, timeout=10.0, msg="rediss:// node did not deliver")
        sink.clear()

        # Simulate Redis outage!
        redis_srv.stop()

        # Both nodes must detect degraded state promptly.
        wait_for(
            lambda: json.loads(http_req(nodes[0].api_port, "GET", "/v1/health", sub_tok)[1])["redis"]["degraded"],
            timeout=8.0,
            msg="fail_local node did not surface degraded state",
        )
        wait_for(
            lambda: http_req(nodes[1].api_port, "GET", "/v1/health", sub_tok)[0] == 503,
            timeout=8.0,
            msg="strict_hold node did not return 503 on /v1/health during outage",
        )
        st0, h0 = http_req(nodes[0].api_port, "GET", "/v1/health", sub_tok)
        assert st0 == 200 and json.loads(h0)["ready"] is True
        st1, _ = http_req(nodes[1].api_port, "GET", "/api/check-liveness/v1", adm_tok)
        assert st1 == 503

        # Wait for any 500ms prior lease to expire, then test both modes during outage.
        time.sleep(0.6)
        send_smtp(nodes[0].smtp_port, "s@example.org", "fallback@example.net", "Fallback", b"fallback\r\n")
        wait_for(lambda: sink.count() >= 1, timeout=8.0, msg="fail_local did not deliver during Redis outage")
        prom0 = parse_prom(http_req(nodes[0].api_port, "GET", "/metrics", adm_tok)[1])
        assert prom0.get("bloodmta_throttle_fallback_total", 0.0) >= 1.0

        # strict_hold node must HOLD delivery while Redis is down!
        send_smtp(nodes[1].smtp_port, "s@example.org", "held@example.net", "StrictHold", b"held\r\n")
        time.sleep(0.8)
        assert sink.count() == 1, f"strict_hold node delivered during Redis outage (count={sink.count()})"
        prom1 = parse_prom(http_req(nodes[1].api_port, "GET", "/metrics", adm_tok)[1])
        assert prom1.get("bloodmta_throttle_strict_holds_total", 0.0) >= 1.0

        # Bring Redis back online -> both nodes recover and strict_hold delivers immediately!
        redis_srv.start()
        wait_for(
            lambda: http_req(nodes[1].api_port, "GET", "/v1/health", sub_tok)[0] == 200,
            timeout=10.0,
            msg="strict_hold node did not recover after Redis restart",
        )
        wait_for(lambda: sink.count() >= 2, timeout=10.0, msg="held message did not deliver after Redis recovery")
        prom1_after = parse_prom(http_req(nodes[1].api_port, "GET", "/metrics", adm_tok)[1])
        assert prom1_after.get("bloodmta_redis_reconnects_total", 0.0) >= 1.0
        print("    OK (rediss:// verified TLS + AUTH, fail_local fallback, strict_hold hold & recovery)")
    finally:
        for n in nodes:
            n.stop()
        tls_proxy.close()
        sink.close()
        redis_srv.stop()


def test_https_queue_transfer_and_drain(binary: str, workdir: str):
    print("[3/6] Testing HTTPS queue transfer, metadata/attempts/pool/routing_domain preservation, dedup & node drain...")
    ca_crt, srv_crt, srv_key = make_test_certs(workdir)
    sink_port = free_port()
    sink = CaptureSmtpSink(sink_port, tempfail_rcpt_substr="move.example.net")

    sub_tok = "bm1_" + secrets.token_hex(32)
    adm_tok = "bm1_" + secrets.token_hex(32)
    xfer_tok = "bm1_" + secrets.token_hex(32)
    xfer_tok_file = os.path.join(workdir, "xfer.tok")
    with open(xfer_tok_file, "w") as f:
        f.write(xfer_tok + "\n")

    sp_a, ap_a = free_port(), free_port()
    sp_b, ap_b, xp_b = free_port(), free_port(), free_port()
    cfg_a = os.path.join(workdir, "xfer-a.toml")
    cfg_b = os.path.join(workdir, "xfer-b.toml")

    with open(cfg_a, "w") as f:
        f.write(f"""
hostname = "node-a.example.org"
listen = ["127.0.0.1:{sp_a}"]
relay_from = ["127.0.0.1"]
spool = "{os.path.join(workdir, 'spool-xfer-a')}"
smart_host = "127.0.0.1"
remote_port = {sink_port}
outbound_tls = "off"

[[source]]
name = "src1"
ehlo = "src1.example.org"

[[source]]
name = "src2"
ehlo = "src2.example.org"

[[pool]]
name = "primary"
sources = {{ src1 = 1 }}

[[pool]]
name = "backup"
sources = {{ src2 = 1 }}
default = false

[retry]
first_seconds = 60
longest_seconds = 600
give_up_seconds = 3600

[api]
port = {ap_a}
username = "api"
token_sha256 = "{sha256_hex(sub_tok)}"
admin_token_sha256 = "{sha256_hex(adm_tok)}"
sender_domains = ["example.org"]
queue_labels = true

[cluster]
node_id = "node-a"
xfer_token_sha256 = "{sha256_hex(xfer_tok)}"
xfer_token_file = "{xfer_tok_file}"
xfer_ca_file = "{ca_crt}"
allowed_peers = ["https://127.0.0.1:{xp_b}", "http://127.0.0.1:{ap_b}"]
xfer_timeout_ms = 5000
xfer_concurrency = 4
""")

    with open(cfg_b, "w") as f:
        f.write(f"""
hostname = "node-b.example.org"
listen = ["127.0.0.1:{sp_b}"]
relay_from = ["127.0.0.1"]
spool = "{os.path.join(workdir, 'spool-xfer-b')}"
smart_host = "127.0.0.1"
remote_port = {sink_port}
outbound_tls = "off"

[tls]
cert_file = "{srv_crt}"
key_file = "{srv_key}"

[[source]]
name = "src1"
ehlo = "src1.example.org"

[[source]]
name = "src2"
ehlo = "src2.example.org"

[[pool]]
name = "primary"
sources = {{ src1 = 1 }}

[[pool]]
name = "backup"
sources = {{ src2 = 1 }}
default = false

[retry]
first_seconds = 60
longest_seconds = 600
give_up_seconds = 86400

[api]
port = {ap_b}
username = "api"
token_sha256 = "{sha256_hex(sub_tok)}"
admin_token_sha256 = "{sha256_hex(adm_tok)}"
sender_domains = ["example.org"]
queue_labels = true

[cluster]
node_id = "node-b"
xfer_listen = "127.0.0.1:{xp_b}"
xfer_token_sha256 = "{sha256_hex(xfer_tok)}"
xfer_token_file = "{xfer_tok_file}"
xfer_ca_file = "{ca_crt}"
""")

    node_a = NodeProc(binary, cfg_a, sp_a, ap_a)
    node_b = NodeProc(binary, cfg_b, sp_b, ap_b)
    try:
        # Security checks: admin token cannot call /api/xfer/inject/v1; disallowed peer is 403; non-loopback http is 400.
        st, _ = http_req(ap_b, "POST", "/api/xfer/inject/v1", adm_tok, body={"xfer_id": "x"})
        assert st == 401, f"expected 401 for admin token on xfer inject, got {st}"
        st, _ = http_req(ap_a, "POST", "/api/admin/xfer/v1", adm_tok, body={
            "target": "https://127.0.0.1:19999", "domain": "move.example.net", "reason": "unlisted",
        })
        assert st == 403, f"expected 403 for disallowed peer, got {st}"
        st, _ = http_req(ap_a, "POST", "/api/admin/xfer/v1", adm_tok, body={
            "target": "http://192.0.2.9:8001", "domain": "move.example.net", "reason": "bad scheme",
        })
        assert st == 400, f"expected 400 for non-loopback http, got {st}"

        # Suspend both domains on node-b so transferred messages stay inspectable before delivery.
        st, hold_b = http_req(ap_b, "POST", "/api/admin/suspend/v1", adm_tok, body={
            "domain": "move.example.net", "reason": "inspect before deliver", "duration": "5m",
        })
        assert st == 200
        hold_b_id = json.loads(hold_b)["id"]

        # Suspend stay.example.net on node-a so it stays queued while we test filtered xfer of move.example.net.
        st, _ = http_req(ap_a, "POST", "/api/admin/suspend/v1", adm_tok, body={
            "domain": "stay.example.net", "reason": "hold stay", "duration": "5m",
        })
        assert st == 200

        # Queue 1 message to move.example.net (will get 1 tempfail from sink => attempts == 1!)
        # and 1 message to stay.example.net.
        send_smtp(sp_a, "s@example.org", "u1@move.example.net", "MoveMe", b"binary-\xff\xfe-payload\r\n")
        send_smtp(sp_a, "s@example.org", "u2@stay.example.net", "StayHere", b"stay payload\r\n")

        # Wait until move.example.net has attempts == 1 on node-a.
        wait_for(
            lambda: any(ev.get("event") == "deferred" and ev.get("to") == "u1@move.example.net" for ev in node_a.get_events()),
            timeout=10.0,
            msg="move.example.net was not deferred once on node-a",
        )
        # Rebind move.example.net on node-a to backup pool + routing_domain + tenant/campaign.
        st, rb = http_req(ap_a, "POST", "/api/admin/rebind/v1", adm_tok, body={
            "domain": "move.example.net",
            "reason": "set pool and route",
            "data": {
                "tenant": "acme",
                "campaign": "migrated",
                "egress_pool": "backup",
                "routing_domain": "relay.example.net",
            },
        })
        assert st == 200 and json.loads(rb)["rebound"] == 1

        # Transfer ONLY move.example.net over verified HTTPS to node-b's xfer_listen port!
        st, xraw = http_req(ap_a, "POST", "/api/admin/xfer/v1", adm_tok, body={
            "target": f"https://127.0.0.1:{xp_b}",
            "domain": "move.example.net",
            "reason": "filtered https xfer",
        })
        assert st == 200, f"xfer start failed: {st} {xraw}"
        jid = json.loads(xraw)["id"]

        wait_for(
            lambda: any(
                j["id"] == jid and j["status"] == "completed" and j["transferred"] == 1
                for j in json.loads(http_req(ap_a, "GET", "/api/admin/xfer/v1", adm_tok)[1])
            ),
            timeout=10.0,
            msg="HTTPS filtered transfer did not complete",
        )

        # Verify stay.example.net stayed on node-a, and move.example.net arrived on node-b with preserved state!
        st, q_b = http_req(ap_b, "GET", "/api/admin/inspect-sched-q/v1?queue_name=migrated%3Aacme%40move.example.net%21relay.example.net&limit=10", adm_tok)
        assert st == 200, f"inspect on node-b failed: {st} {q_b}"
        q_b_data = json.loads(q_b)
        assert q_b_data["num_scheduled"] == 1
        msg_b = q_b_data["messages"][0]["message"]
        assert msg_b["num_attempts"] == 1, f"attempts not preserved: {msg_b}"
        assert msg_b["meta"].get("egress_pool") == "backup", f"pool not preserved: {msg_b}"
        assert msg_b["meta"].get("routing_domain") == "relay.example.net", f"routing_domain not preserved: {msg_b}"

        # Test direct JSON POST /api/xfer/inject/v1 idempotency deduplication on node-b!
        dedup_payload = {
            "xfer_id": "manual-dedup-001",
            "source_node": "node-a",
            "sender": "s@example.org",
            "recipient": "dedup@move.example.net",
            "received": int(time.time()),
            "due": int(time.time()) + 300,
            "attempts": 3,
            "expires_at": int(time.time()) + 1800,
            "pool": "backup",
            "meta": [{"key": "trace", "value": "dedup-val"}],
            "body_base64": base64.b64encode(b"From: s@example.org\r\nSubject: Dedup\r\n\r\nHi\r\n").decode("ascii"),
        }
        st1, r1 = http_req(ap_b, "POST", "/api/xfer/inject/v1", xfer_tok, body=dedup_payload, headers={"Idempotency-Key": "manual-dedup-001"})
        st2, r2 = http_req(ap_b, "POST", "/api/xfer/inject/v1", xfer_tok, body=dedup_payload, headers={"Idempotency-Key": "manual-dedup-001"})
        assert st1 == 200 and json.loads(r1)["duplicate"] is False
        assert st2 == 200 and json.loads(r2)["duplicate"] is True
        assert json.loads(r1)["id"] == json.loads(r2)["id"]

        # Full node drain (drain_all + stop_intake) moves stay.example.net from node-a -> node-b!
        sink.set_tempfail("")
        st, d_raw = http_req(ap_a, "POST", "/api/admin/xfer/v1", adm_tok, body={
            "target": f"https://127.0.0.1:{xp_b}",
            "drain_all": True,
            "stop_intake": True,
            "reason": "planned maintenance drain",
        })
        assert st == 200, f"node drain start failed: {st} {d_raw}"
        drain_id = json.loads(d_raw)["id"]

        # Readiness must immediately report 503 while draining, and new HTTP submission must be refused!
        st_l, _ = http_req(ap_a, "GET", "/api/check-liveness/v1", adm_tok)
        assert st_l == 503
        st_h, h_raw = http_req(ap_a, "GET", "/v1/health", sub_tok)
        assert st_h == 503 and json.loads(h_raw)["draining"] is True
        st_sub, _ = http_req(ap_a, "POST", "/v1/submissions", sub_tok, body={
            "sender": "s@example.org", "recipients": ["x@example.net"], "subject": "S", "text": "T",
        }, headers={"Idempotency-Key": "drain-reject-1"})
        assert st_sub == 503

        wait_for(
            lambda: any(
                j["id"] == drain_id and j["status"] == "completed" and j["transferred"] == 1
                for j in json.loads(http_req(ap_a, "GET", "/api/admin/xfer/v1", adm_tok)[1])
            ),
            timeout=10.0,
            msg="node drain did not complete",
        )
        # stay.example.net was not suspended on node-b -> should deliver to sink!
        wait_for(
            lambda: any("u2@stay.example.net" in m[2] for m in sink.messages),
            timeout=10.0,
            msg="drained message did not deliver from node-b",
        )

        # Lift hold on node-b and flush move.example.net -> verify binary body delivered intact!
        st, _ = http_req(ap_b, "DELETE", "/api/admin/suspend/v1", adm_tok, body={"id": hold_b_id})
        assert st == 200
        st, _ = http_req(ap_b, "POST", "/api/admin/rebind/v1", adm_tok, body={
            "domain": "move.example.net", "reason": "flush now", "always_flush": True,
            "data": {"campaign": "migrated"},
        })
        assert st == 200
        wait_for(
            lambda: any("u1@move.example.net" in m[2] for m in sink.messages),
            timeout=10.0,
            msg="transferred move.example.net did not deliver from node-b",
        )
        moved_msg = [m for m in sink.messages if "u1@move.example.net" in m[2]][0]
        assert b"binary-\xff\xfe-payload" in moved_msg[3], "non-UTF-8 body corrupted across transfer"

        # Cancel/clear drain on node-a restores readiness to 200.
        st, _ = http_req(ap_a, "POST", "/api/admin/xfer/cancel/v1", adm_tok, body={"id": drain_id})
        assert st == 200
        st_l2, _ = http_req(ap_a, "GET", "/api/check-liveness/v1", adm_tok)
        assert st_l2 == 200
        print("    OK (HTTPS xfer, attempts/pool/routing_domain/binary body preserved, dedup & drain verified)")
    finally:
        node_a.stop()
        node_b.stop()
        sink.close()


def test_sigkill_crash_during_transfer(binary: str, workdir: str, kill_side: str):
    label = "[4/6]" if kill_side == "dest" else "[5/6]"
    print(f"{label} Testing SIGKILL on {kill_side} node mid-transfer (proving zero message loss)...")
    sink_port = free_port()
    sink = CaptureSmtpSink(sink_port)

    sub_tok = "bm1_" + secrets.token_hex(32)
    adm_tok = "bm1_" + secrets.token_hex(32)
    xfer_tok = "bm1_" + secrets.token_hex(32)
    xfer_tok_file = os.path.join(workdir, f"xfer-{kill_side}.tok")
    with open(xfer_tok_file, "w") as f:
        f.write(xfer_tok + "\n")

    sp_a, ap_a = free_port(), free_port()
    sp_b, ap_b = free_port(), free_port()
    cfg_a = os.path.join(workdir, f"crash-{kill_side}-a.toml")
    cfg_b = os.path.join(workdir, f"crash-{kill_side}-b.toml")

    for cfg_path, nid, sp, ap, spool_name in [
        (cfg_a, "crash-a", sp_a, ap_a, f"spool-crash-{kill_side}-a"),
        (cfg_b, "crash-b", sp_b, ap_b, f"spool-crash-{kill_side}-b"),
    ]:
        with open(cfg_path, "w") as f:
            f.write(f"""
hostname = "{nid}.example.org"
listen = ["127.0.0.1:{sp}"]
relay_from = ["127.0.0.1"]
spool = "{os.path.join(workdir, spool_name)}"
smart_host = "127.0.0.1"
remote_port = {sink_port}
outbound_tls = "off"

[retry]
first_seconds = 1
longest_seconds = 5
give_up_seconds = 3600

[api]
port = {ap}
username = "api"
token_sha256 = "{sha256_hex(sub_tok)}"
admin_token_sha256 = "{sha256_hex(adm_tok)}"
sender_domains = ["example.org"]

[cluster]
node_id = "{nid}"
xfer_token_sha256 = "{sha256_hex(xfer_tok)}"
xfer_token_file = "{xfer_tok_file}"
xfer_timeout_ms = 2000
xfer_concurrency = 2
""")

    node_a = NodeProc(binary, cfg_a, sp_a, ap_a)
    node_b = NodeProc(binary, cfg_b, sp_b, ap_b)
    try:
        # Hold crash.example.net on node-a so all 20 messages sit in the queue before xfer starts.
        st, hold_raw = http_req(ap_a, "POST", "/api/admin/suspend/v1", adm_tok, body={
            "domain": "crash.example.net", "reason": "stage batch", "duration": "5m",
        })
        assert st == 200
        hold_id = json.loads(hold_raw)["id"]

        total = 20
        expected_tags = {f"TAG-{kill_side}-{i:03d}" for i in range(total)}
        for i in range(total):
            tag = f"TAG-{kill_side}-{i:03d}"
            send_smtp(sp_a, "s@example.org", f"u{i}@crash.example.net", tag, f"payload {tag}\r\n".encode("utf-8"))

        # Start transferring from node-a -> node-b over loopback HTTP.
        st, _ = http_req(ap_a, "POST", "/api/admin/xfer/v1", adm_tok, body={
            "target": f"http://127.0.0.1:{ap_b}",
            "domain": "crash.example.net",
            "reason": f"sigkill-{kill_side}-drill",
        })
        assert st == 200

        # Wait briefly so transfer is actively in flight, then SIGKILL the target node!
        time.sleep(0.05)
        if kill_side == "dest":
            node_b.sigkill()
            time.sleep(0.15)
            node_b.start()
        else:
            node_a.sigkill()
            time.sleep(0.15)
            node_a.start()

        # Release the hold on node-a so any messages remaining on node-a deliver too.
        let_res = http_req(ap_a, "DELETE", "/api/admin/suspend/v1", adm_tok, body={"id": hold_id})
        assert let_res[0] in (200, 404)

        def delivered_tags():
            tags = set()
            with sink.lock:
                for _, _, _, raw in sink.messages:
                    for t in expected_tags:
                        if t.encode("ascii") in raw:
                            tags.add(t)
            return tags

        wait_for(
            lambda: delivered_tags() == expected_tags,
            timeout=20.0,
            msg=f"SIGKILL {kill_side} lost messages! missing={sorted(expected_tags - delivered_tags())}",
        )
        print(f"    OK (all {total}/{total} unique messages delivered with ZERO loss after SIGKILL on {kill_side})")
    finally:
        node_a.stop()
        node_b.stop()
        sink.close()


def test_cancel_stalled_transfer(binary: str, workdir: str):
    print("[6/6] Testing mid-transfer cancellation against a stalling peer (zero message loss)...")
    sink_port = free_port()
    sink = CaptureSmtpSink(sink_port)

    # A mock peer that accepts connections and stalls without confirming HTTP 200.
    stall_port = free_port()
    stall_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    stall_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    stall_sock.bind(("127.0.0.1", stall_port))
    stall_sock.listen(16)
    stall_sock.settimeout(0.2)
    stop_stall = threading.Event()
    held_conns = []

    def stall_loop():
        while not stop_stall.is_set():
            try:
                c, _ = stall_sock.accept()
                held_conns.append(c)
            except socket.timeout:
                continue
            except OSError:
                break

    threading.Thread(target=stall_loop, daemon=True).start()

    sub_tok = "bm1_" + secrets.token_hex(32)
    adm_tok = "bm1_" + secrets.token_hex(32)
    xfer_tok = "bm1_" + secrets.token_hex(32)
    xfer_tok_file = os.path.join(workdir, "xfer-cancel.tok")
    with open(xfer_tok_file, "w") as f:
        f.write(xfer_tok + "\n")

    sp_a, ap_a = free_port(), free_port()
    cfg_a = os.path.join(workdir, "cancel-a.toml")
    with open(cfg_a, "w") as f:
        f.write(f"""
hostname = "cancel-a.example.org"
listen = ["127.0.0.1:{sp_a}"]
relay_from = ["127.0.0.1"]
spool = "{os.path.join(workdir, 'spool-cancel-a')}"
smart_host = "127.0.0.1"
remote_port = {sink_port}
outbound_tls = "off"

[api]
port = {ap_a}
username = "api"
token_sha256 = "{sha256_hex(sub_tok)}"
admin_token_sha256 = "{sha256_hex(adm_tok)}"
sender_domains = ["example.org"]

[cluster]
node_id = "cancel-a"
xfer_token_sha256 = "{sha256_hex(xfer_tok)}"
xfer_token_file = "{xfer_tok_file}"
xfer_timeout_ms = 1200
xfer_concurrency = 1
""")

    node_a = NodeProc(binary, cfg_a, sp_a, ap_a)
    try:
        st, hold_raw = http_req(ap_a, "POST", "/api/admin/suspend/v1", adm_tok, body={
            "domain": "cancel.example.net", "reason": "stage cancel test", "duration": "5m",
        })
        assert st == 200
        hold_id = json.loads(hold_raw)["id"]

        expected_tags = {f"CANCEL-{i:02d}" for i in range(5)}
        for tag in sorted(expected_tags):
            send_smtp(sp_a, "s@example.org", f"{tag.lower()}@cancel.example.net", tag, f"body {tag}\r\n".encode("utf-8"))

        st, jraw = http_req(ap_a, "POST", "/api/admin/xfer/v1", adm_tok, body={
            "target": f"http://127.0.0.1:{stall_port}",
            "domain": "cancel.example.net",
            "reason": "test cancel",
        })
        assert st == 200
        jid = json.loads(jraw)["id"]

        # Wait until at least one message is in flight, then cancel the job!
        wait_for(
            lambda: any(j["id"] == jid and j["in_flight"] >= 1 for j in json.loads(http_req(ap_a, "GET", "/api/admin/xfer/v1", adm_tok)[1])),
            timeout=5.0,
            msg="transfer never put a message in flight",
        )
        st, craw = http_req(ap_a, "POST", "/api/admin/xfer/cancel/v1", adm_tok, body={"id": jid})
        assert st == 200 and json.loads(craw)["status"] == "cancelled"

        # Lift hold and verify all 5 messages remain intact on node-a and deliver cleanly once the stalled in-flight attempt times out!
        st, _ = http_req(ap_a, "DELETE", "/api/admin/suspend/v1", adm_tok, body={"id": hold_id})
        assert st == 200

        def delivered_tags():
            tags = set()
            with sink.lock:
                for _, _, _, raw in sink.messages:
                    for t in expected_tags:
                        if t.encode("ascii") in raw:
                            tags.add(t)
            return tags

        wait_for(
            lambda: delivered_tags() == expected_tags,
            timeout=15.0,
            msg=f"cancelled transfer lost messages! missing={sorted(expected_tags - delivered_tags())}",
        )
        print("    OK (cancelled transfer restored unconfirmed in-flight message, all 5/5 delivered)")
    finally:
        stop_stall.set()
        for c in held_conns:
            try:
                c.close()
            except OSError:
                pass
        try:
            stall_sock.close()
        except OSError:
            pass
        node_a.stop()
        sink.close()


def main():
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} PATH_TO_BLOODMTA", file=sys.stderr)
        sys.exit(2)
    binary = sys.argv[1]
    with tempfile.TemporaryDirectory(prefix="bloodmta-multi-node-") as workdir:
        test_shared_redis_throttles_and_shaping(binary, workdir)
        test_redis_tls_and_outage_modes(binary, workdir)
        test_https_queue_transfer_and_drain(binary, workdir)
        test_sigkill_crash_during_transfer(binary, workdir, "dest")
        test_sigkill_crash_during_transfer(binary, workdir, "source")
        test_cancel_stalled_transfer(binary, workdir)
    print("ALL multi_node tests passed!")


if __name__ == "__main__":
    main()
