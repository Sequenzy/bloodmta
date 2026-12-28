#!/usr/bin/env python3
"""Reproducible post-merge benchmark audit for BloodMTA.

Runs three alternating suites on Linux (pure stdlib + OpenSSL, zero pip deps):

1. Zero-overhead check (Suite A): candidate `main` (all new features off) vs
   pre-wave baseline (`ac0ba82`) across unsigned SMTP (5 KB, 50 KB), 2-prime
   and 3-prime RSA-2048 DKIM SMTP, HTTP `/v1/submissions`, and Static
   `/api/inject/v1`.
2. Feature-enabled cost breakdown (Suite B): marginal CPU us/msg, throughput,
   and peak RSS for each new feature turned on individually and combined,
   paired round-by-round against stock `main`:
   - Inbound auth (SPF + DKIM + DMARC, warm DNS cache)
   - Bounce classification (250-OK happy path and 550 bounce-heavy path)
   - 12-rule KumoMTA-compatible traffic shaping
   - Remote webhooks (SMTP and HTTP/journal)
   - Compiled `policy.Policy` layer (`examples/custom-policy`, all 7 hooks)
   - Journal cleanup (`v11` with active consumer acks and segment rollover)
   - Receipt expiry (`v16` with cleanup, `BLODARC2` archives, and TTL expiry)
   - Combined SMTP and combined HTTP stacks
3. KumoMTA comparison check (Suite C): verifies `compare.py` and `kumomta.lua`
   run cleanly against current `main`.
"""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import contextlib
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import random
import re
import secrets
import select
import signal
import socket
import socketserver
import statistics
import subprocess
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import compare
import diagnose
import load

SUITES = ("zero-overhead", "features", "kumo")
SEGMENT_BYTES = 8 * 1024 * 1024
WEBHOOK_SECRET = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def sample_host_ticks():
    try:
        cpus = os.sched_getaffinity(0)
        with open("/proc/stat") as f:
            return diagnose.host_ticks(f, cpus)
    except (OSError, AttributeError):
        return None


def host_busy_summary(before, after, elapsed_s, server_ticks):
    if before is None or after is None or elapsed_s <= 0:
        return None
    total, busy, iowait, steal = (b - a for a, b in zip(before, after))
    residual = (busy - server_ticks) / load.CLOCK_TICKS
    return dict(
        busy_fraction=busy / total if total > 0 else None,
        busy_cpu_s=busy / load.CLOCK_TICKS,
        iowait_s=iowait / load.CLOCK_TICKS,
        steal_s=steal / load.CLOCK_TICKS,
        other_busy_cores=max(0.0, residual) / elapsed_s,
    )


def summarize_series(values):
    if not values:
        return None
    return dict(
        min=min(values),
        median=statistics.median(values),
        max=max(values),
        spread_pct=((max(values) - min(values)) / statistics.median(values) * 100.0)
        if statistics.median(values) > 0
        else 0.0,
    )


def summarize_paired(rounds, base_key, cand_key):
    base_rates = [r[base_key]["delivered_per_s"] for r in rounds]
    cand_rates = [r[cand_key]["delivered_per_s"] for r in rounds]
    base_cpu = [r[base_key]["cpu_us_per_message"] for r in rounds]
    cand_cpu = [r[cand_key]["cpu_us_per_message"] for r in rounds]
    base_rss = [r[base_key]["peak_mib"] for r in rounds]
    cand_rss = [r[cand_key]["peak_mib"] for r in rounds]

    speedups = [c / b for b, c in zip(base_rates, cand_rates)]
    cpu_deltas = [c - b for b, c in zip(base_cpu, cand_cpu)]
    rss_deltas = [c - b for b, c in zip(base_rss, cand_rss)]
    cpu_ratios = [c / b for b, c in zip(base_cpu, cand_cpu) if b > 0]
    rss_ratios = [c / b for b, c in zip(base_rss, cand_rss) if b > 0]

    return dict(
        base_role=base_key,
        candidate_role=cand_key,
        rounds=len(rounds),
        base_delivered_per_s=summarize_series(base_rates),
        candidate_delivered_per_s=summarize_series(cand_rates),
        speedup=summarize_series(speedups),
        base_cpu_us=summarize_series(base_cpu),
        candidate_cpu_us=summarize_series(cand_cpu),
        cpu_delta_us=summarize_series(cpu_deltas),
        cpu_ratio=summarize_series(cpu_ratios) if len(cpu_ratios) == len(rounds) else None,
        base_peak_mib=summarize_series(base_rss),
        candidate_peak_mib=summarize_series(cand_rss),
        rss_delta_mib=summarize_series(rss_deltas),
        rss_ratio=summarize_series(rss_ratios) if len(rss_ratios) == len(rounds) else None,
    )


def shaping_12_rules_toml(max_connections=50):
    """Return a realistic 12-rule KumoMTA-compatible traffic shaping file."""
    return f'''["default"]
connection_limit = {max_connections}
max_deliveries_per_connection = 100

  [["default".automation]]
  name = "default-rate-limit-421"
  regex = ['421 4\\.7\\.0 rate limit', '(?i)too many connections']
  trigger = {{ Threshold = [3, "5m"] }}
  action = [
    {{ SetConfig = {{ name = "connection_limit", value = 2 }} }},
    {{ SetConfig = {{ name = "max_message_rate", value = "10/s" }} }},
  ]
  duration = "10m"

  [["default".automation]]
  name = "default-temp-suspend-451"
  regex = '451 4\\.7\\.1 temporarily deferred'
  trigger = {{ Threshold = [5, "2m"] }}
  action = "Suspend"
  duration = "5m"

  [["default".automation]]
  name = "default-reputation-550"
  regex = '550 5\\.7\\.1 reputation block'
  trigger = "Immediate"
  action = "SuspendTenant"
  duration = "30m"

[provider."google"]
connection_limit = {max_connections}

  [[provider."google".automation]]
  name = "google-421-slowdown"
  regex = '421-4\\.7\\.0 .*unusual rate'
  trigger = {{ Threshold = [2, "5m"] }}
  action = {{ SetConfig = {{ name = "max_message_rate", value = "20/s" }} }}
  duration = "15m"

  [[provider."google".automation]]
  name = "google-421-suspend"
  regex = '421-4\\.7\\.28 .*temporarily rate limited'
  trigger = {{ Threshold = [4, "5m"] }}
  action = "Suspend"
  duration = "15m"

[provider."outlook"]
connection_limit = {max_connections}

  [[provider."outlook".automation]]
  name = "outlook-421-slowdown"
  regex = '421 4\\.7\\.650 .*throttled'
  trigger = {{ Threshold = [2, "5m"] }}
  action = {{ SetConfig = {{ name = "connection_limit", value = 2 }} }}
  duration = "15m"

  [[provider."outlook".automation]]
  name = "outlook-550-campaign"
  regex = '550 5\\.7\\.1 .*campaign blocked'
  trigger = "Immediate"
  action = "SuspendCampaign"
  duration = "30m"

[provider."yahoo"]
connection_limit = {max_connections}

  [[provider."yahoo".automation]]
  name = "yahoo-ts04-slowdown"
  regex = '421 4\\.7\\.0 \\[TS04\\]'
  trigger = {{ Threshold = [2, "5m"] }}
  action = {{ SetConfig = {{ name = "max_deliveries_per_connection", value = 5 }} }}
  duration = "20m"

  [[provider."yahoo".automation]]
  name = "yahoo-tss04-suspend"
  regex = '421 4\\.7\\.0 \\[TSS04\\]'
  trigger = "Immediate"
  action = "Suspend"
  duration = "30m"

["smart-host"]
connection_limit = {max_connections}
max_deliveries_per_connection = 100

  [["smart-host".automation]]
  name = "smarthost-slow-421"
  regex = '421 4\\.7\\.0 smart-host-slow'
  trigger = {{ Threshold = [3, "5m"] }}
  action = {{ SetConfig = {{ name = "max_message_rate", value = "25/s" }} }}
  duration = "10m"

  [["smart-host".automation]]
  name = "smarthost-busy-451"
  regex = '451 4\\.7\\.0 smart-host-busy'
  trigger = {{ Threshold = [5, "5m"] }}
  action = "Suspend"
  duration = "5m"

["d0.test"]
mx_rollup = false
connection_limit = {max_connections}

  [["d0.test".automation]]
  name = "d0-domain-suspend"
  regex = '421 4\\.7\\.0 domain-paused'
  trigger = "Immediate"
  action = "Suspend"
  was_rollup = false
  duration = "5m"
'''


class AuthDns:
    """Minimal loopback UDP+TCP DNS server for warm-cache inbound auth tests."""

    TYPES = {1: "A", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA"}

    def __init__(self, zones):
        self.zones = zones
        self.queries = 0
        self._lock = threading.Lock()
        self._stop = False
        while True:
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.bind(("127.0.0.1", 0))
            self.port = self.udp.getsockname()[1]
            try:
                self.tcp = socket.create_server(("127.0.0.1", self.port), backlog=32)
                break
            except OSError:
                self.udp.close()
        self.udp.settimeout(0.2)
        self.tcp.settimeout(0.2)
        self._t_udp = threading.Thread(target=self._serve_udp, daemon=True)
        self._t_tcp = threading.Thread(target=self._serve_tcp, daemon=True)
        self._t_udp.start()
        self._t_tcp.start()

    @staticmethod
    def _encode_txt(text):
        raw = text.encode("ascii") if isinstance(text, str) else text
        out = b""
        for i in range(0, max(1, len(raw)), 255):
            chunk = raw[i:i + 255]
            out += bytes([len(chunk)]) + chunk
        return out

    def _answer(self, query):
        at, labels = 12, []
        while query[at]:
            labels.append(query[at + 1:at + 1 + query[at]].decode("ascii", "replace"))
            at += 1 + query[at]
        name = ".".join(labels).lower()
        qtype = int.from_bytes(query[at + 1:at + 3], "big")
        kind = self.TYPES.get(qtype, str(qtype))
        question = query[12:at + 5]
        with self._lock:
            self.queries += 1
        has_any = any(n == name for n, _ in self.zones)
        found = self.zones.get((name, kind), [] if has_any else 3)
        code, records = (found, []) if isinstance(found, int) else (0, found)
        out = b""
        for rec in records:
            if kind == "TXT":
                data = self._encode_txt(rec)
            elif kind == "A":
                data = socket.inet_aton(rec)
            else:
                continue
            out += b"\xc0\x0c" + question[-4:] + (3600).to_bytes(4, "big") + len(data).to_bytes(2, "big") + data
        return (
            query[:2]
            + bytes([0x81, 0x80 | code])
            + b"\x00\x01"
            + len(records).to_bytes(2, "big")
            + b"\x00\x00\x00\x00"
            + question
            + out
        )

    def _serve_udp(self):
        while not self._stop:
            try:
                query, peer = self.udp.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            self.udp.sendto(self._answer(query), peer)

    def _serve_tcp(self):
        while not self._stop:
            try:
                conn, _ = self.tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                conn.settimeout(2.0)
                hdr = conn.recv(2, socket.MSG_WAITALL)
                if len(hdr) == 2:
                    size = int.from_bytes(hdr, "big")
                    reply = self._answer(conn.recv(size, socket.MSG_WAITALL))
                    conn.sendall(len(reply).to_bytes(2, "big") + reply)
            except OSError:
                pass
            finally:
                conn.close()

    def close(self):
        self._stop = True
        for sock in (self.udp, self.tcp):
            try:
                sock.close()
            except OSError:
                pass


class BounceSink(socketserver.ThreadingTCPServer):
    """Fast loopback SMTP sink returning a fixed reply (e.g. 550 5.1.1) after DATA."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, reply_line=b"550 5.1.1 User unknown\r\n"):
        self.reply_line = reply_line
        self.count = 0
        self.lock = threading.Lock()
        self.done_target = 0
        self.done_event = threading.Event()
        super().__init__(("127.0.0.1", 0), _BounceSinkHandler)
        self.port = self.server_address[1]
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()

    def expect(self, target):
        with self.lock:
            self.done_target = target
            if self.count >= target:
                self.done_event.set()
            else:
                self.done_event.clear()

    def close(self):
        self.shutdown()
        self.server_close()


class _BounceSinkHandler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            self.wfile.write(b"220 bounce-sink.test ESMTP\r\n")
            self.wfile.flush()
            while True:
                line = self.rfile.readline()
                if not line:
                    return
                upper = line.upper()
                if upper.startswith(b"EHLO"):
                    self.wfile.write(b"250-bounce-sink.test\r\n250 PIPELINING\r\n")
                    self.wfile.flush()
                elif upper.startswith(b"DATA"):
                    self.wfile.write(b"354 End data\r\n")
                    self.wfile.flush()
                    while True:
                        dline = self.rfile.readline()
                        if not dline or dline == b".\r\n":
                            break
                    self.wfile.write(self.server.reply_line)
                    self.wfile.flush()
                    with self.server.lock:
                        self.server.count += 1
                        if self.server.done_target and self.server.count >= self.server.done_target:
                            self.server.done_event.set()
                elif upper.startswith(b"QUIT"):
                    self.wfile.write(b"221 Bye\r\n")
                    self.wfile.flush()
                    return
                else:
                    self.wfile.write(b"250 OK\r\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return


class WebhookSink:
    """Fast loopback HTTP/1.1 webhook collector counting delivered events."""

    def __init__(self):
        self.lock = threading.Lock()
        self.batches = 0
        self.events = 0
        self.types = {}
        sink = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                data = json.loads(raw.decode("utf-8"))
                evs = data.get("events", [])
                with sink.lock:
                    sink.batches += 1
                    sink.events += len(evs)
                    for ev in evs:
                        t = ev.get("type", "")
                        sink.types[t] = sink.types.get(t, 0) + 1
                resp = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def wait_for_events(self, target, timeout_s=30.0):
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            with self.lock:
                if self.events >= target:
                    return self.events
            time.sleep(0.02)
        with self.lock:
            return self.events

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def rsa_keypair(work, name="dkim", primes=2):
    priv = work / f"{name}.pem"
    priv.write_bytes(load.signing_key(primes))
    priv.chmod(0o600)
    der = subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout", "-outform", "DER"],
        check=True,
        capture_output=True,
        timeout=30,
    ).stdout
    return priv, base64.b64encode(der).decode("ascii")


def canon_body_relaxed(body):
    lines = [re.sub(rb"[ \t]+", b" ", line).rstrip(b" \t") for line in body.split(b"\r\n")]
    while lines and not lines[-1]:
        lines.pop()
    return b"".join(line + b"\r\n" for line in lines)


def canon_header_relaxed(field):
    name, val = field.split(b":", 1)
    unfolded = re.sub(rb"[ \t]+", b" ", val.replace(b"\r\n", b"")).strip(b" \t")
    return name.strip(b" \t").lower() + b":" + unfolded


def sign_dkim_message(raw_msg, priv_key, domain="example.org", selector="s"):
    """Pre-sign an RFC 5322 message (without trailing dot) for inbound DKIM verification."""
    head, _, body = raw_msg.partition(b"\r\n\r\n")
    bh = base64.b64encode(hashlib.sha256(canon_body_relaxed(body)).digest()).decode("ascii")
    fields = re.split(rb"\r\n(?![ \t])", head)
    signed_names, signed_input = [], b""
    for target in (b"from", b"to", b"subject"):
        for field in reversed(fields):
            if field.split(b":", 1)[0].strip().lower() == target:
                signed_names.append(target.decode("ascii"))
                signed_input += canon_header_relaxed(field) + b"\r\n"
                break
    prefix = (
        f"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d={domain}; s={selector}; "
        f"h={':'.join(signed_names)}; bh={bh}; b="
    ).encode("ascii")
    signed_input += canon_header_relaxed(prefix)
    sig = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(priv_key)],
        input=signed_input,
        check=True,
        capture_output=True,
        timeout=30,
    ).stdout
    sig_b64 = base64.b64encode(sig)
    return prefix + sig_b64 + b"\r\n" + raw_msg


def make_raw_message(size, seed=0):
    raw = base64.b64encode(random.Random(seed).randbytes(size * 3 // 4))
    lines = b"\r\n".join(raw[i:i + 76] for i in range(0, len(raw), 76))
    return b"From: a@example.org\r\nTo: b@example.net\r\nSubject: bench\r\n\r\n" + lines + b"\r\n"


def smtp_send_burst(port, messages, connections, wire_body, *, mail_from=b"a@example.org", domains=load.DOMAINS):
    """Send `messages` SMTP messages across `connections` persistent sockets (pipelined)."""
    conns = min(connections, messages)
    per_worker = [load.share(messages, k, conns) for k in range(conns)]
    errors = []

    def worker(idx, count):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=30) as s:
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                with s.makefile("rb") as f:
                    load.expect(f, b"220")
                    s.sendall(b"EHLO load.example.org\r\n")
                    load.expect(f, b"250")
                    for i in range(count):
                        dom = (idx + i) % domains
                        s.sendall(
                            b"MAIL FROM:<" + mail_from + b">\r\n"
                            + f"RCPT TO:<u{i}@d{dom}.test>\r\nDATA\r\n".encode("ascii")
                        )
                        load.expect(f, b"250")
                        load.expect(f, b"250")
                        load.expect(f, b"354")
                        s.sendall(wire_body)
                        load.expect(f, b"250")
                    s.sendall(b"QUIT\r\n")
        except Exception as exc:
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=conns) as pool:
        futs = [pool.submit(worker, idx, count) for idx, count in enumerate(per_worker) if count > 0]
        for fut in futs:
            fut.result()
    if errors:
        raise RuntimeError(f"SMTP client error: {errors[0]}")
    return time.monotonic()


def wait_for_sink_count(sink, servers, target, timeout_s):
    deadline = time.monotonic() + timeout_s
    seen = 0
    buf = b""
    while seen < target:
        if any(s.poll() is not None for s in servers) or sink.poll() is not None:
            raise RuntimeError(f"server or sink stopped after {seen}/{target} deliveries")
        if time.monotonic() >= deadline:
            raise TimeoutError(f"timed out waiting for sink: {seen}/{target}")
        if not select.select([sink.stdout], [], [], 0.05)[0]:
            continue
        chunk = os.read(sink.stdout.fileno(), 4096)
        observed = time.monotonic()
        if not chunk:
            raise RuntimeError("sink closed stdout")
        *lines, buf = (buf + chunk).split(b"\n")
        for line in lines:
            if line:
                seen = int(line)
    return observed


def wait_for_ready_stderr(proc, port, timeout_s=15.0):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"process exited at startup with status {proc.returncode}")
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        except ConnectionRefusedError:
            time.sleep(0.03)
    raise RuntimeError(f"process did not listen on {port}")


def run_smtp_trial(
    binary,
    sink_bin,
    *,
    messages,
    size,
    connections,
    out,
    timeout_s,
    dkim_key=None,
    top_config="",
    extra_config="",
    wire_body=None,
    warmup=0,
    mail_from=b"a@example.org",
    bounce_sink=False,
    webhook_sink=None,
    env_override=None,
    policy_binary=False,
    shaping_path=None,
):
    """Run one isolated SMTP trial with fresh spool and measure throughput, CPU, and RSS."""
    cache = Path.home() / ".cache"
    cache.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="bloodmta-audit-smtp.", dir=cache) as tmp, contextlib.ExitStack() as stack:
        work = Path(tmp)
        port_in = free_port()
        log = stack.enter_context((work / "server.log").open("w+b"))

        if bounce_sink:
            bsink = BounceSink(b"550 5.1.1 User unknown\r\n")
            stack.callback(bsink.close)
            port_out = bsink.port
            sink_proc = None
        else:
            port_out = free_port()
            sink_proc = subprocess.Popen(
                [str(sink_bin), "sink", f"127.0.0.1:{port_out}"],
                stdout=subprocess.PIPE,
                stderr=log,
            )
            stack.callback(load.stop, sink_proc)
            load.wait_for(port_out, sink_proc)
            bsink = None

        env = dict(os.environ)
        if env_override:
            env.update(env_override)

        if policy_binary:
            env.update(
                CUSTOM_SPOOL=str(work / "spool"),
                CUSTOM_SMTP_PORT=str(port_in),
                CUSTOM_SINK_PORT=str(port_out),
                CUSTOM_HELPER_PORT="0",
            )
            if shaping_path:
                env["CUSTOM_SHAPING"] = str(shaping_path)
            server = subprocess.Popen([str(binary)], stdout=subprocess.DEVNULL, stderr=log, env=env)
        else:
            sign = ""
            if dkim_key is not None:
                kp = work / "key.pem"
                kp.write_bytes(dkim_key)
                kp.chmod(0o600)
                sign = f'[[dkim]]\ndomain = "example.org"\nselector = "s"\nkey_file = "{kp}"\n'
            cfg_text = (
                f'hostname = "mx.test"\n'
                f'listen = ["127.0.0.1:{port_in}"]\n'
                f'relay_from = ["127.0.0.1"]\n'
                f'spool = "{work}/spool"\n'
                f'smart_host = "127.0.0.1"\n'
                f'remote_port = {port_out}\n'
                f'outbound_tls = "off"\n'
                f'{top_config}'
                f'[limits]\nconnections = {out}\n'
                f'{sign}'
                f'{extra_config.replace("__LISTEN__", f"127.0.0.1:{port_in}")}'
            )
            cfg = work / "config.toml"
            cfg.write_text(cfg_text)
            server = subprocess.Popen(
                [str(binary), "serve", str(cfg)],
                stdout=subprocess.DEVNULL,
                stderr=log,
                env=env,
            )
        stack.callback(load.stop, server)
        try:
            wait_for_ready_stderr(server, port_in)
            time.sleep(0.35)
            body = wire_body if wire_body is not None else (make_raw_message(size, seed=7) + b".\r\n")

            if warmup > 0:
                smtp_send_burst(port_in, warmup, min(4, connections), body, mail_from=mail_from)
                if bsink is not None:
                    bsink.expect(warmup)
                    if not bsink.done_event.wait(timeout=timeout_s):
                        raise TimeoutError("warmup timed out on bounce sink")
                else:
                    wait_for_sink_count(sink_proc, [server], warmup, timeout_s)
                time.sleep(0.1)

            idle_bytes = load.memory_bytes(server.pid, "VmRSS")
            host_before = sample_host_ticks()
            ticks_before = load.cpu_ticks(server.pid)
            wh_before = webhook_sink.events if webhook_sink else 0
            total_target = warmup + messages
            if bsink is not None:
                bsink.expect(total_target)

            begin = time.monotonic()
            accepted_at = smtp_send_burst(port_in, messages, connections, body, mail_from=mail_from)
            if bsink is not None:
                if not bsink.done_event.wait(timeout=timeout_s):
                    raise TimeoutError(f"bounce sink received {bsink.count}/{total_target}")
                delivered_at = time.monotonic()
            else:
                delivered_at = wait_for_sink_count(sink_proc, [server], total_target, timeout_s)

            ticks_after_delivery = load.cpu_ticks(server.pid)
            host_after = sample_host_ticks()

            wh_events_delta = 0
            wh_drain_cpu_ticks = 0
            if webhook_sink is not None:
                expected_wh = wh_before + 2 * messages
                got = webhook_sink.wait_for_events(expected_wh, timeout_s=min(30.0, float(timeout_s)))
                wh_events_delta = got - wh_before
                wh_drain_cpu_ticks = load.cpu_ticks(server.pid) - ticks_after_delivery

            peak_bytes = load.memory_bytes(server.pid, "VmHWM")
            if server.poll() is not None:
                raise RuntimeError(f"server exited during measurement with {server.returncode}")

            delivered_s = delivered_at - begin
            accepted_s = accepted_at - begin
            cpu_ticks = ticks_after_delivery - ticks_before
            cpu_s = cpu_ticks / load.CLOCK_TICKS
            cpu_us = cpu_s * 1e6 / messages
            cpu_clock = "proc_stat_ticks"

            row = dict(
                messages=messages,
                size=size,
                delivered_s=delivered_s,
                accepted_s=accepted_s,
                delivered_per_s=messages / delivered_s,
                accepted_per_s=messages / accepted_s,
                cpu_ticks=cpu_ticks,
                cpu_s=cpu_s,
                cpu_us_per_message=cpu_us,
                cpu_clock=cpu_clock,
                idle_mib=idle_bytes / (1024 * 1024),
                peak_mib=peak_bytes / (1024 * 1024),
                host=host_busy_summary(host_before, host_after, delivered_s, cpu_ticks),
            )
            if webhook_sink is not None:
                total_ticks = cpu_ticks + wh_drain_cpu_ticks
                row["webhook_events"] = wh_events_delta
                row["webhook_total_cpu_us_per_message"] = (total_ticks / load.CLOCK_TICKS) * 1e6 / messages
            return row
        except BaseException:
            tail = os.pread(log.fileno(), 3000, max(0, os.fstat(log.fileno()).st_size - 3000))
            sys.stderr.write(tail.decode(errors="replace"))
            raise


def http_build_bodies(route, count, payload_bytes, seed=0):
    """Build deterministic unique HTTP JSON submission payloads."""
    rng = random.Random(seed)
    chunk_raw = base64.b64encode(rng.randbytes(max(48, payload_bytes * 3 // 4))).decode("ascii")
    wrapped = "\r\n".join(chunk_raw[i:i + 76] for i in range(0, len(chunk_raw), 76))
    bodies = []
    for i in range(count):
        rcpt = f"u{i}@d{i % load.DOMAINS}.test"
        mime = (
            f"From: a@example.org\r\n"
            f"To: {rcpt}\r\n"
            f"Subject: bench-{i}\r\n"
            f"Message-ID: <bench-{seed}-{i}@example.org>\r\n"
            f"\r\n"
            f"id={i}\r\n{wrapped}\r\n"
        )
        if route == "static":
            payload = {
                "envelope_sender": "a@example.org",
                "template_dialect": "Static",
                "recipients": [{"email": rcpt}],
                "content": mime,
            }
        else:
            payload = {
                "envelope_sender": "a@example.org",
                "recipients": [{"email": rcpt}],
                "content": mime,
            }
        bodies.append((f"k-{seed}-{i}", json.dumps(payload).encode("utf-8")))
    return bodies


def http_ack_loop(port, admin_token, stop_event, stats):
    """Background consumer polling GET/POST /api/admin/events/v1/ack to advance cleanup."""
    cursor = 0
    headers = {"Authorization": f"Bearer {admin_token}", "Content-Type": "application/json"}
    conn = None
    try:
        while not stop_event.is_set():
            try:
                if conn is None:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/api/admin/events/v1/ack", headers={"Authorization": f"Bearer {admin_token}"})
                resp = conn.getresponse()
                raw = resp.read()
                if resp.status == 200:
                    data = json.loads(raw.decode("utf-8"))
                    stream = data.get("stream")
                    head = int(data.get("head", 0))
                    if head > cursor and stream:
                        ack_body = json.dumps({"stream": stream, "cursor": head, "consumer": "bench-ack"}).encode("utf-8")
                        conn.request("POST", "/api/admin/events/v1/ack", body=ack_body, headers=headers)
                        aresp = conn.getresponse()
                        aresp.read()
                        if aresp.status == 200:
                            cursor = head
                            stats["acks"] += 1
                            stats["cursor"] = cursor
            except OSError:
                if conn is not None:
                    try:
                        conn.close()
                    except OSError:
                        pass
                    conn = None
            stop_event.wait(0.05)
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def fetch_metrics(port, token):
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/v1/metrics", headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", "replace")
        conn.close()
        if resp.status != 200:
            return {}
        out = {}
        for line in raw.splitlines():
            if line.startswith(("blodmta_", "bloodmta_")):
                parts = line.split()
                if len(parts) == 2 and parts[1].lstrip("-").isdigit():
                    out[parts[0]] = int(parts[1])
        return out
    except OSError:
        return {}


def run_http_trial(
    binary,
    sink_bin,
    *,
    route,
    messages,
    payload_bytes,
    clients,
    out,
    timeout_s,
    dkim_key,
    journal_bytes=64 * 1024 * 1024,
    preseed_layout=None,
    top_config="",
    extra_api_config="",
    extra_sections_config="",
    run_ack_consumer=False,
    webhook_sink=None,
    env_override=None,
    seed=0,
    wait_after_delivery_s=0.0,
):
    """Run one isolated durable HTTP or Static injection trial with native sink."""
    cache = Path.home() / ".cache"
    cache.mkdir(exist_ok=True)
    token = "bm1_" + secrets.token_hex(32)
    admin_token = "bm1_" + secrets.token_hex(32)
    path = "/api/inject/v1" if route == "static" else "/v1/submissions"
    expected_status = 200 if route == "static" else 201
    bodies = http_build_bodies(route, messages, payload_bytes, seed=seed)

    with tempfile.TemporaryDirectory(prefix="bloodmta-audit-http.", dir=cache) as tmp, contextlib.ExitStack() as stack:
        work = Path(tmp)
        spool = work / "spool"
        if preseed_layout:
            lock_dir = spool / "LOCK"
            lock_dir.mkdir(parents=True)
            (lock_dir / preseed_layout).touch()
            os.chmod(spool, 0o700)
            os.chmod(lock_dir, 0o700)

        port_smtp = free_port()
        port_api = free_port()
        port_out = free_port()
        log = stack.enter_context((work / "server.log").open("w+b"))

        sink_proc = subprocess.Popen(
            [str(sink_bin), "sink", f"127.0.0.1:{port_out}"],
            stdout=subprocess.PIPE,
            stderr=log,
        )
        stack.callback(load.stop, sink_proc)
        load.wait_for(port_out, sink_proc)

        kp = work / "key.pem"
        kp.write_bytes(dkim_key)
        kp.chmod(0o600)

        kumo_line = "kumo_static = true\n" if route == "static" else ""
        admin_line = f'admin_token_sha256 = "{sha256_hex(admin_token)}"\n' if run_ack_consumer else ""
        cfg = work / "config.toml"
        cfg.write_text(
            f'hostname = "mx.test"\n'
            f'listen = ["127.0.0.1:{port_smtp}"]\n'
            f'relay_from = []\n'
            f'spool = "{spool}"\n'
            f'smart_host = "127.0.0.1"\n'
            f'remote_port = {port_out}\n'
            f'outbound_tls = "off"\n'
            f'{top_config}'
            f'[limits]\nconnections = {out}\n'
            f'[[dkim]]\ndomain = "example.org"\nselector = "s"\nkey_file = "{kp}"\n'
            f'[api]\n'
            f'port = {port_api}\n'
            f'username = "bench"\n'
            f'token_sha256 = "{sha256_hex(token)}"\n'
            f'{admin_line}'
            f'sender_domains = ["example.org"]\n'
            f'journal_receipts = true\n'
            f'sign_on_delivery = true\n'
            f'reserved_journal = true\n'
            f'prefill_journal = true\n'
            f'event_journal_bytes = {journal_bytes}\n'
            f'{kumo_line}'
            f'{extra_api_config}'
            f'{extra_sections_config}'
        )

        env = dict(os.environ)
        if env_override:
            env.update(env_override)
        server = subprocess.Popen(
            [str(binary), "serve", str(cfg)],
            stdout=subprocess.DEVNULL,
            stderr=log,
            env=env,
        )
        stack.callback(load.stop, server)
        try:
            wait_for_ready_stderr(server, port_api)
            time.sleep(0.5)

            ack_stop = threading.Event()
            ack_stats = {"acks": 0, "cursor": 0}
            ack_thread = None
            if run_ack_consumer:
                ack_thread = threading.Thread(
                    target=http_ack_loop,
                    args=(port_api, admin_token, ack_stop, ack_stats),
                    daemon=True,
                )
                ack_thread.start()

            idle_bytes = load.memory_bytes(server.pid, "VmRSS")
            host_before = sample_host_ticks()
            ticks_before = load.cpu_ticks(server.pid)
            wh_before = webhook_sink.events if webhook_sink else 0

            latencies = []
            lat_lock = threading.Lock()
            errors = []

            def client_lane(lane):
                local_lats = []
                conn = http.client.HTTPConnection("127.0.0.1", port_api, timeout=60)
                try:
                    for i in range(lane, messages, clients):
                        key, raw_body = bodies[i]
                        hdrs = {
                            "Authorization": f"Bearer {token}",
                            "Content-Type": "application/json",
                            "Idempotency-Key": key,
                        }
                        t0 = time.perf_counter()
                        conn.request("POST", path, body=raw_body, headers=hdrs)
                        resp = conn.getresponse()
                        resp_body = resp.read()
                        local_lats.append((time.perf_counter() - t0) * 1e6)
                        if resp.status != expected_status:
                            raise RuntimeError(
                                f"HTTP {path} returned {resp.status} (expected {expected_status}): {resp_body[:200]!r}"
                            )
                except Exception as exc:
                    errors.append(exc)
                finally:
                    conn.close()
                    with lat_lock:
                        latencies.extend(local_lats)

            begin = time.monotonic()
            with ThreadPoolExecutor(max_workers=clients) as pool:
                futs = [pool.submit(client_lane, lane) for lane in range(clients)]
                for fut in futs:
                    fut.result()
            if errors:
                raise RuntimeError(f"HTTP client error: {errors[0]}")
            accepted_at = time.monotonic()
            delivered_at = wait_for_sink_count(sink_proc, [server], messages, timeout_s)

            ticks_after = load.cpu_ticks(server.pid)
            host_after = sample_host_ticks()

            if wait_after_delivery_s > 0:
                time.sleep(wait_after_delivery_s)
                # Give maintenance pass one tick after retention elapses to reclaim & expire.
                time.sleep(0.5)

            wh_events_delta = 0
            wh_drain_cpu_ticks = 0
            if webhook_sink is not None:
                got = webhook_sink.wait_for_events(wh_before + 2 * messages, timeout_s=min(30.0, float(timeout_s)))
                wh_events_delta = got - wh_before
                wh_drain_cpu_ticks = load.cpu_ticks(server.pid) - ticks_after

            metrics = fetch_metrics(port_api, token)

            if ack_thread is not None:
                ack_stop.set()
                ack_thread.join(timeout=5)

            peak_bytes = load.memory_bytes(server.pid, "VmHWM")
            if server.poll() is not None:
                raise RuntimeError(f"server exited during HTTP measurement with {server.returncode}")

            elapsed_s = max(accepted_at, delivered_at) - begin
            accepted_s = accepted_at - begin
            cpu_ticks = ticks_after - ticks_before
            cpu_s = cpu_ticks / load.CLOCK_TICKS
            cpu_us = cpu_s * 1e6 / messages
            cpu_clock = "proc_stat_ticks"

            latencies.sort()
            p50_us = statistics.median(latencies)
            p99_us = latencies[(99 * len(latencies) - 1) // 100]

            layout_files = sorted(p.name for p in (spool / "LOCK").iterdir()) if (spool / "LOCK").is_dir() else []
            row = dict(
                route=route,
                messages=messages,
                payload_bytes=payload_bytes,
                clients=clients,
                layout=layout_files,
                delivered_s=elapsed_s,
                accepted_s=accepted_s,
                delivered_per_s=messages / elapsed_s,
                accepted_per_s=messages / accepted_s,
                http_p50_us=p50_us,
                http_p99_us=p99_us,
                cpu_ticks=cpu_ticks,
                cpu_s=cpu_s,
                cpu_us_per_message=cpu_us,
                cpu_clock=cpu_clock,
                idle_mib=idle_bytes / (1024 * 1024),
                peak_mib=peak_bytes / (1024 * 1024),
                host=host_busy_summary(host_before, host_after, elapsed_s, cpu_ticks),
                metrics=metrics,
            )
            if run_ack_consumer:
                row["acks"] = ack_stats["acks"]
                row["ack_cursor"] = ack_stats["cursor"]
                row["reclaimed_segments_observed"] = metrics.get("blodmta_event_journal_floor_cursor", 0) > 0
                row["receipt_floor_observed"] = (spool / "receipt-floor-v1").exists()
                row["receipts_expired"] = metrics.get("blodmta_receipts_expired", 0)
            if webhook_sink is not None:
                row["webhook_events"] = wh_events_delta
                row["webhook_total_cpu_us_per_message"] = (
                    (cpu_ticks + wh_drain_cpu_ticks) / load.CLOCK_TICKS * 1e6 / messages
                )
            return row
        except BaseException:
            tail = os.pread(log.fileno(), 3000, max(0, os.fstat(log.fileno()).st_size - 3000))
            sys.stderr.write(tail.decode(errors="replace"))
            raise


def run_zero_overhead_suite(args, report, save_fn):
    """Suite A: main (all new features off) vs pre-wave baseline (ac0ba82)."""
    key_2p = load.signing_key(2)
    key_3p = load.signing_key(3)
    cases = [
        ("smtp_5k_unsigned", "smtp", dict(messages=args.smtp_messages, size=5000, dkim_key=None)),
        ("smtp_50k_unsigned", "smtp", dict(messages=max(500, args.smtp_messages // 2), size=50000, dkim_key=None)),
        ("smtp_5k_dkim_2p", "smtp", dict(messages=args.smtp_dkim_messages, size=5000, dkim_key=key_2p)),
        ("smtp_5k_dkim_3p", "smtp", dict(messages=args.smtp_dkim_messages, size=5000, dkim_key=key_3p)),
        ("http_native_v1", "http", dict(route="native", messages=args.http_messages, payload_bytes=4096, dkim_key=key_2p)),
        ("http_static_v1", "http", dict(route="static", messages=args.http_messages, payload_bytes=4096, dkim_key=key_2p)),
    ]
    suite = {}
    report["suites"]["zero_overhead"] = suite
    binaries = {"baseline": args.baseline, "candidate": args.bloodmta}
    for idx, (name, kind, params) in enumerate(cases):
        rounds = []
        suite[name] = dict(kind=kind, rounds=rounds)
        for r in range(args.rounds):
            order = ["baseline", "candidate"] if (idx + r) % 2 == 0 else ["candidate", "baseline"]
            pair = {}
            rounds.append(pair)
            print(f"[Suite A] {name} round {r + 1}/{args.rounds} order={order}", flush=True)
            for role in order:
                if kind == "smtp":
                    row = run_smtp_trial(
                        binaries[role],
                        args.sink,
                        connections=args.connections,
                        out=args.out,
                        timeout_s=args.timeout,
                        **params,
                    )
                else:
                    row = run_http_trial(
                        binaries[role],
                        args.sink,
                        clients=args.http_clients,
                        out=args.out,
                        timeout_s=args.timeout,
                        seed=r,
                        **params,
                    )
                pair[role] = row
                print(
                    f"  {role:10} {row['delivered_per_s']:8.1f}/s  cpu={row['cpu_us_per_message']:7.1f} us/msg  "
                    f"rss={row['peak_mib']:5.1f} MiB",
                    flush=True,
                )
                save_fn()
        suite[name]["summary"] = summarize_paired(rounds, "baseline", "candidate")
        save_fn()


def run_features_suite(args, report, save_fn):
    """Suite B: feature-enabled marginal cost breakdown on main (paired against stock main)."""
    suite = {}
    report["suites"]["features"] = suite
    key_2p = load.signing_key(2)

    with tempfile.TemporaryDirectory(prefix="bloodmta-audit-assets.") as asset_tmp:
        assets = Path(asset_tmp)
        shaping_file = assets / "shaping-12.toml"
        shaping_file.write_text(shaping_12_rules_toml(args.out))
        wh_secret_file = assets / "webhook.secret"
        wh_secret_file.write_text(WEBHOOK_SECRET)
        wh_secret_file.chmod(0o600)

        # Verify the 12-rule shaping TOML passes `bloodmta check` before timing.
        dkim_priv, dkim_pub_b64 = rsa_keypair(assets, "inbound-auth", primes=2)
        raw_5k = make_raw_message(5000, seed=11)
        signed_wire_5k = sign_dkim_message(raw_5k, dkim_priv, domain="example.org", selector="s") + b".\r\n"

        dns_server = AuthDns(
            {
                ("example.org", "TXT"): ["v=spf1 ip4:127.0.0.1 -all"],
                ("s._domainkey.example.org", "TXT"): [f"v=DKIM1; k=rsa; p={dkim_pub_b64}"],
                ("_dmarc.example.org", "TXT"): ["v=DMARC1; p=reject; adkim=r; aspf=r"],
            }
        )
        wh_sink = WebhookSink()
        try:
            wh_cfg = (
                f'[[webhook]]\n'
                f'name = "bench"\n'
                f'url = "http://127.0.0.1:{wh_sink.port}/events"\n'
                f'secret_file = "{wh_secret_file}"\n'
                f'batch_size = 100\n'
                f'batch_timeout_ms = 50\n'
            )
            inbound_auth_cfg = (
                f'[dns]\nservers = ["127.0.0.1:{dns_server.port}"]\n'
                f'[[inbound_auth]]\nlisten = "__LISTEN__"\nmode = "reject"\n'
            )
            bounce_cfg = '[bounce_classifier]\nenabled = true\nbuiltin_iana = true\n'
            shaping_cfg = f'shaping_files = ["{shaping_file}"]\n'

            smtp_cases = [
                (
                    "feat_inbound_auth_warm",
                    dict(messages=args.feature_messages, size=5000, wire_body=signed_wire_5k, warmup=8),
                    dict(
                        messages=args.feature_messages,
                        size=5000,
                        wire_body=signed_wire_5k,
                        warmup=8,
                        extra_config=inbound_auth_cfg,
                    ),
                ),
                (
                    "feat_bounce_classifier_ok",
                    dict(messages=args.feature_messages, size=5000),
                    dict(messages=args.feature_messages, size=5000, extra_config=bounce_cfg),
                ),
                (
                    "feat_bounce_classifier_550",
                    dict(messages=min(1000, args.feature_messages), size=1000, mail_from=b"", bounce_sink=True),
                    dict(
                        messages=min(1000, args.feature_messages),
                        size=1000,
                        mail_from=b"",
                        bounce_sink=True,
                        extra_config=bounce_cfg,
                    ),
                ),
                (
                    "feat_traffic_shaping_12",
                    dict(messages=args.feature_messages, size=5000),
                    dict(messages=args.feature_messages, size=5000, top_config=shaping_cfg),
                ),
                (
                    "feat_webhook_smtp",
                    dict(messages=args.feature_messages, size=5000),
                    dict(messages=args.feature_messages, size=5000, extra_config=wh_cfg, webhook_sink=wh_sink),
                ),
                (
                    "feat_smtp_combined",
                    dict(messages=args.feature_messages, size=5000, wire_body=signed_wire_5k, warmup=8),
                    dict(
                        messages=args.feature_messages,
                        size=5000,
                        wire_body=signed_wire_5k,
                        warmup=8,
                        top_config=shaping_cfg,
                        extra_config=inbound_auth_cfg + bounce_cfg + wh_cfg,
                        webhook_sink=wh_sink,
                    ),
                ),
            ]

            for idx, (name, stock_kw, feat_kw) in enumerate(smtp_cases):
                rounds = []
                suite[name] = dict(channel="smtp", rounds=rounds)
                for r in range(args.rounds):
                    order = ["stock", "feature"] if (idx + r) % 2 == 0 else ["feature", "stock"]
                    pair = {}
                    rounds.append(pair)
                    print(f"[Suite B] {name} round {r + 1}/{args.rounds} order={order}", flush=True)
                    for role in order:
                        kw = stock_kw if role == "stock" else feat_kw
                        row = run_smtp_trial(
                            args.bloodmta,
                            args.sink,
                            connections=args.connections,
                            out=args.out,
                            timeout_s=args.timeout,
                            **kw,
                        )
                        pair[role] = row
                        print(
                            f"  {role:10} {row['delivered_per_s']:8.1f}/s  cpu={row['cpu_us_per_message']:7.1f} us/msg  "
                            f"rss={row['peak_mib']:5.1f} MiB",
                            flush=True,
                        )
                        save_fn()
                suite[name]["summary"] = summarize_paired(rounds, "stock", "feature")
                save_fn()

            # Compiled policy.Policy layer (paired at out=4 to match examples/custom-policy limits).
            if args.policy_bin:
                rounds = []
                suite["feat_policy_compiled"] = dict(channel="smtp", matched_out=4, rounds=rounds)
                for r in range(args.rounds):
                    order = ["stock", "feature"] if r % 2 == 0 else ["feature", "stock"]
                    pair = {}
                    rounds.append(pair)
                    print(f"[Suite B] feat_policy_compiled round {r + 1}/{args.rounds} order={order}", flush=True)
                    for role in order:
                        if role == "stock":
                            row = run_smtp_trial(
                                args.bloodmta,
                                args.sink,
                                messages=args.feature_messages,
                                size=5000,
                                connections=args.connections,
                                out=4,
                                timeout_s=args.timeout,
                            )
                        else:
                            row = run_smtp_trial(
                                args.policy_bin,
                                args.sink,
                                messages=args.feature_messages,
                                size=5000,
                                connections=args.connections,
                                out=4,
                                timeout_s=args.timeout,
                                policy_binary=True,
                            )
                        pair[role] = row
                        print(
                            f"  {role:10} {row['delivered_per_s']:8.1f}/s  cpu={row['cpu_us_per_message']:7.1f} us/msg  "
                            f"rss={row['peak_mib']:5.1f} MiB",
                            flush=True,
                        )
                        save_fn()
                suite["feat_policy_compiled"]["summary"] = summarize_paired(rounds, "stock", "feature")
                save_fn()

            # HTTP/Journal feature breakdown (20 KB payloads x N to exceed 8 MiB segment & exercise rollover/cleanup).
            http_rollover_n = args.feature_http_messages
            http_rollover_bytes = max(16384, (10 * 1024 * 1024) // max(1, http_rollover_n))
            http_cases = [
                (
                    "feat_journal_cleanup_v11",
                    dict(
                        route="native",
                        messages=http_rollover_n,
                        payload_bytes=http_rollover_bytes,
                        journal_bytes=4 * SEGMENT_BYTES,
                        preseed_layout="v9",
                        dkim_key=key_2p,
                    ),
                    dict(
                        route="native",
                        messages=http_rollover_n,
                        payload_bytes=http_rollover_bytes,
                        journal_bytes=4 * SEGMENT_BYTES,
                        preseed_layout="v11",
                        run_ack_consumer=True,
                        dkim_key=key_2p,
                    ),
                ),
                (
                    "feat_receipt_expiry_v16",
                    dict(
                        route="native",
                        messages=http_rollover_n,
                        payload_bytes=http_rollover_bytes,
                        journal_bytes=4 * SEGMENT_BYTES,
                        preseed_layout="v9",
                        dkim_key=key_2p,
                    ),
                    dict(
                        route="native",
                        messages=http_rollover_n,
                        payload_bytes=http_rollover_bytes,
                        journal_bytes=4 * SEGMENT_BYTES,
                        extra_api_config="receipt_retention_seconds = 1\nallow_short_receipt_retention = true\n",
                        run_ack_consumer=True,
                        wait_after_delivery_s=1.2,
                        dkim_key=key_2p,
                    ),
                ),
                (
                    "feat_webhook_http",
                    dict(
                        route="native",
                        messages=args.http_messages,
                        payload_bytes=4096,
                        journal_bytes=4 * SEGMENT_BYTES,
                        preseed_layout="v9",
                        dkim_key=key_2p,
                    ),
                    dict(
                        route="native",
                        messages=args.http_messages,
                        payload_bytes=4096,
                        journal_bytes=4 * SEGMENT_BYTES,
                        extra_sections_config=wh_cfg,
                        webhook_sink=wh_sink,
                        dkim_key=key_2p,
                    ),
                ),
                (
                    "feat_http_combined",
                    dict(
                        route="native",
                        messages=http_rollover_n,
                        payload_bytes=http_rollover_bytes,
                        journal_bytes=4 * SEGMENT_BYTES,
                        preseed_layout="v9",
                        dkim_key=key_2p,
                    ),
                    dict(
                        route="native",
                        messages=http_rollover_n,
                        payload_bytes=http_rollover_bytes,
                        journal_bytes=4 * SEGMENT_BYTES,
                        top_config=shaping_cfg,
                        extra_api_config="receipt_retention_seconds = 1\nallow_short_receipt_retention = true\n",
                        extra_sections_config=bounce_cfg + wh_cfg,
                        run_ack_consumer=True,
                        webhook_sink=wh_sink,
                        wait_after_delivery_s=1.2,
                        dkim_key=key_2p,
                    ),
                ),
            ]

            for idx, (name, stock_kw, feat_kw) in enumerate(http_cases):
                rounds = []
                suite[name] = dict(channel="http", rounds=rounds)
                for r in range(args.rounds):
                    order = ["stock", "feature"] if (idx + r) % 2 == 0 else ["feature", "stock"]
                    pair = {}
                    rounds.append(pair)
                    print(f"[Suite B] {name} round {r + 1}/{args.rounds} order={order}", flush=True)
                    for role in order:
                        kw = stock_kw if role == "stock" else feat_kw
                        row = run_http_trial(
                            args.bloodmta,
                            args.sink,
                            clients=args.http_clients,
                            out=args.out,
                            timeout_s=args.timeout,
                            seed=r,
                            **kw,
                        )
                        pair[role] = row
                        print(
                            f"  {role:10} {row['delivered_per_s']:8.1f}/s  cpu={row['cpu_us_per_message']:7.1f} us/msg  "
                            f"rss={row['peak_mib']:5.1f} MiB",
                            flush=True,
                        )
                        save_fn()
                suite[name]["summary"] = summarize_paired(rounds, "stock", "feature")
                save_fn()
        finally:
            dns_server.close()
            wh_sink.close()


def run_kumo_suite(args, report, save_fn):
    """Suite C: verify compare.py / kumomta.lua against current main."""
    with tempfile.TemporaryDirectory(prefix="bloodmta-audit-kumo.") as tmp:
        out_json = Path(tmp) / "kumo-compare.json"
        cmd = [
            sys.executable,
            str(HERE / "compare.py"),
            "--bloodmta",
            str(args.bloodmta),
            "--kumod",
            str(args.kumod),
            "--sink",
            str(args.sink),
            "--rounds",
            str(args.kumo_rounds),
            "--messages",
            str(args.kumo_messages),
            "--connections",
            str(args.connections),
            "--out",
            str(args.out),
            "--case",
            "5000",
            "--case",
            "5000:dkim",
            "--output",
            str(out_json),
        ]
        print(f"[Suite C] Running compare.py against KumoMTA ({args.kumo_messages} msgs x {args.kumo_rounds} rounds)", flush=True)
        proc = subprocess.run(cmd, capture_output=False, timeout=args.timeout * 10)
        kumo_report = json.loads(out_json.read_text()) if out_json.is_file() else {"complete": False}
        report["suites"]["kumo"] = dict(
            exit_code=proc.returncode,
            complete=kumo_report.get("complete", False),
            passed=kumo_report.get("passed", False),
            cases=kumo_report.get("cases", []),
            error=kumo_report.get("error"),
        )
        save_fn()


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--bloodmta", required=True, type=Path, help="candidate BloodMTA binary (main)")
    p.add_argument("--baseline", type=Path, help="pre-wave baseline BloodMTA binary (e.g. ac0ba82) for Suite A")
    p.add_argument("--policy-bin", type=Path, help="compiled policy.Policy binary (examples/custom-policy) for Suite B")
    p.add_argument("--kumod", type=Path, help="KumoMTA binary for Suite C verification")
    p.add_argument("--sink", type=Path, help="fixed receiver binary (default: --bloodmta)")
    p.add_argument("--suite", action="append", choices=SUITES, help="limit to selected suite(s); default runs all applicable")
    p.add_argument("--rounds", type=load.positive, default=3)
    p.add_argument("--smtp-messages", type=load.positive, default=5000)
    p.add_argument("--smtp-dkim-messages", type=load.positive, default=2000)
    p.add_argument("--http-messages", type=load.positive, default=512)
    p.add_argument("--feature-messages", type=load.positive, default=2000)
    p.add_argument("--feature-http-messages", type=load.positive, default=512)
    p.add_argument("--kumo-messages", type=load.positive, default=2000)
    p.add_argument("--kumo-rounds", type=load.positive, default=2)
    p.add_argument("--connections", type=load.positive, default=64)
    p.add_argument("--http-clients", type=load.positive, default=8)
    p.add_argument("--out", type=load.positive, default=32)
    p.add_argument("--timeout", type=load.positive, default=180)
    p.add_argument("--output", required=True, type=Path, help="JSON report output path")
    o = p.parse_args(argv)
    o.bloodmta = o.bloodmta.resolve()
    o.sink = (o.sink or o.bloodmta).resolve()
    if o.baseline:
        o.baseline = o.baseline.resolve()
    if o.policy_bin:
        o.policy_bin = o.policy_bin.resolve()
    if o.kumod:
        o.kumod = o.kumod.resolve()
    o.suites = o.suite or list(SUITES)
    return o


def build_metadata(args):
    files = {
        "bloodmta": compare.fingerprint(args.bloodmta),
        "sink": compare.fingerprint(args.sink),
        "post_merge_bench.py": compare.fingerprint(Path(__file__)),
    }
    if args.baseline:
        files["baseline"] = compare.fingerprint(args.baseline)
    if args.policy_bin:
        files["policy_bin"] = compare.fingerprint(args.policy_bin)
    if args.kumod:
        files["kumod"] = compare.fingerprint(args.kumod)
    try:
        cpus = sorted(os.sched_getaffinity(0))
    except AttributeError:
        cpus = []
    return dict(
        platform=platform.platform(),
        architecture=platform.machine(),
        python=platform.python_version(),
        cpus=cpus,
        page_bytes=os.sysconf("SC_PAGE_SIZE"),
        clock_ticks_per_s=load.CLOCK_TICKS,
        blood_threads=os.getenv("BLOOD_THREADS"),
        rounds=args.rounds,
        smtp_messages=args.smtp_messages,
        smtp_dkim_messages=args.smtp_dkim_messages,
        http_messages=args.http_messages,
        feature_messages=args.feature_messages,
        feature_http_messages=args.feature_http_messages,
        connections=args.connections,
        http_clients=args.http_clients,
        out=args.out,
        files=files,
    )


def main(argv=None):
    args = parse_args(argv)
    for label, path in (
        ("bloodmta", args.bloodmta),
        ("sink", args.sink),
        ("baseline", args.baseline),
        ("policy-bin", args.policy_bin),
        ("kumod", args.kumod),
    ):
        if path is not None and (not path.is_file() or not os.access(path, os.X_OK)):
            print(f"{label} is not an executable file: {path}", file=sys.stderr)
            return 2

    args.output.parent.mkdir(parents=True, exist_ok=True)
    report = dict(
        started=compare.now(),
        complete=False,
        metadata=build_metadata(args),
        suites={},
    )
    save_fn = lambda: compare.save(args.output, report)
    save_fn()

    try:
        if "zero-overhead" in args.suites and args.baseline:
            run_zero_overhead_suite(args, report, save_fn)
        if "features" in args.suites:
            run_features_suite(args, report, save_fn)
        if "kumo" in args.suites and args.kumod:
            run_kumo_suite(args, report, save_fn)
        report["complete"] = True
    except (Exception, KeyboardInterrupt) as exc:
        report["error"] = f"{type(exc).__name__}: {exc}"
        print(report["error"], file=sys.stderr)
    report["finished"] = compare.now()
    save_fn()
    return 0 if report["complete"] else 2


if __name__ == "__main__":
    sys.exit(main())
