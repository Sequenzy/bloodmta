#!/usr/bin/env python3
"""Deterministic real-loopback network-failure simulation suite for BloodMTA.

Usage: python3 tests/network_faults.py PATH_TO_BLOODMTA [PART_OF_A_TEST_NAME]

Tests degraded network conditions on both inbound and outbound loopback paths:
  1. Abrupt TCP resets (SO_LINGER -> kernel RST) mid-command, mid-DATA, mid-BDAT,
     mid-HTTP, and mid-response (including ambiguous reset after DATA '.' before 250).
  2. Half-open stalls & slow byte-by-byte peers (both inbound and outbound) while
     verifying healthy traffic is never wedged.
  3. Partial TLS records (fragmented ciphertext via MemoryBIO) & abrupt TLS close
     without close_notify (inbound & outbound STARTTLS, including required TLS recovery).
  4. DNS UDP timeouts, truncated UDP (TC=1) responses, TCP fallback failures (RST,
     truncated length prefix, slow TCP, malformed compression loops/garbage), and recovery.
  5. Temporary network partitions with recovery across SMTP (250), HTTP (/v1/submissions 201),
     Static (/api/inject/v1 200), and multi-worker relay, plus FD & RSS baseline checks.

Core invariants checked under every fault:
  - Every message answered 250 / 201 / 200 is eventually delivered byte-for-byte intact
    (verified by exact SHA-256 of the user message) once peers recover.
  - Dropped incomplete transactions never leak partial spool records or deliver partial mail.
  - Memory (VmRSS) and open FD counts return to baseline without wedging workers.
"""
import contextlib, hashlib, json, os, re, shutil, signal, smtplib, socket, socketserver, ssl, struct, subprocess, sys, tempfile, threading, time

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else ".blood/bloodmta")
WORK = tempfile.mkdtemp(prefix="bloodmta-netfault.", dir=os.path.expanduser("~/.cache"))
PROCS = []


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def tcp_reset(sock, *wrappers):
    """Close any makefile wrappers first (dropping _io_refs to 0), then send an
    immediate kernel TCP RST via SO_LINGER=(1, 0) without TLS close_notify."""
    for w in wrappers:
        if w is not None:
            with contextlib.suppress(OSError):
                w.close()
    if sock is not None:
        with contextlib.suppress(OSError):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        with contextlib.suppress(OSError):
            sock.close()


def send_slow(sock, data, chunk=1, delay=0.001):
    for i in range(0, len(data), chunk):
        sock.sendall(data[i:i + chunk])
        if delay:
            time.sleep(delay)


def make_cert(name):
    cert = os.path.join(WORK, f"{name}.cert")
    key = os.path.join(WORK, f"{name}.key")
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-days", "2", "-keyout", key, "-out", cert,
        "-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}",
    ], check=True, capture_output=True)
    return cert, key


def make_tls_server_ctx(name):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*make_cert(name))
    return ctx


def make_message(tag, size_lines=6):
    lines = [
        f"From: Ann <ann@example.org>\r\n",
        f"To: recipient-{tag}@example.net\r\n",
        f"Subject: netfault-{tag}\r\n",
        "\r\n",
        f".leading-dot-{tag}\r\n",
        f"..double-dot-{tag}\r\n",
    ]
    for i in range(size_lines):
        lines.append(f"payload-{tag}-line-{i}-0123456789abcdef\r\n")
    return "".join(lines).encode("utf-8")


def extract_user_payload(delivered_body):
    """Strip BloodMTA's prepended Received / Message-ID trace headers."""
    idx = delivered_body.find(b"From: Ann <ann@example.org>\r\n")
    assert idx >= 0, f"missing expected user headers in {delivered_body[:200]!r}"
    return delivered_body[idx:]


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


class Mta:
    def __init__(self, name, remote_port, extra="", limits="", top="", dns=None, api=False, workers=0, env=None):
        self.name = name
        self.port = free_port()
        self.api_port = free_port() if api else 0
        self.dir = os.path.join(WORK, name)
        os.makedirs(self.dir, exist_ok=True)
        self.tok = "bm1_" + ("a" * 64)
        self.tok_sha = hashlib.sha256(self.tok.encode()).hexdigest()
        self.config = os.path.join(self.dir, "bloodmta.toml")
        api_cfg = ""
        if api:
            api_cfg = (
                f'[api]\n'
                f'port = {self.api_port}\n'
                f'username = "nf"\n'
                f'token_sha256 = "{self.tok_sha}"\n'
                f'sender_domains = ["example.org"]\n'
                f'max_receipts = 5000\n'
                f'journal_receipts = true\n'
                f'kumo_static = true\n'
            )
        worker_cfg = f"workers = {workers}\n" if workers else ""
        route_cfg = (
            'smart_host = "127.0.0.1"\n'
            if dns is None else
            f'[dns]\nservers = ["127.0.0.1:{dns}"]\nallow_local_delivery = true\n'
        )
        with open(self.config, "w") as f:
            f.write(
                f'hostname = "mx.example.org"\n'
                f'listen = ["127.0.0.1:{self.port}"]\n'
                f'relay_from = ["127.0.0.0/8"]\n'
                f'spool = "{self.dir}/spool"\n'
                f'remote_port = {remote_port}\n'
                f'{worker_cfg}{top}{route_cfg}'
                f'[limits]\nbackoff_seconds = 1\n{limits}'
                f'[retry]\nfirst_seconds = 1\nlongest_seconds = 2\n'
                f'{api_cfg}{extra}'
            )
        self.env = {**os.environ, **(env or {})}
        self.workers = workers
        self.process = None
        self.log = None
        self.run_log_offset = 0
        self.start()

    def start(self):
        log_path = os.path.join(self.dir, "log")
        self.run_log_offset = os.path.getsize(log_path) if os.path.exists(log_path) else 0
        self.log = open(log_path, "ab")
        self.process = subprocess.Popen([BIN, "serve", self.config], stdout=self.log, stderr=self.log, env=self.env)
        PROCS.append(self.process)
        for _ in range(500):
            assert self.process.poll() is None, f"BloodMTA ({self.name}) died:\n{self.text()}"
            try:
                socket.create_connection(("127.0.0.1", self.port), 1).close()
                if self.api_port:
                    socket.create_connection(("127.0.0.1", self.api_port), 1).close()
                if self.workers <= 1:
                    # Wait for Server.run_ready() to emit the startup spool-count line
                    # so callers checking last_run_text() do not race with started().
                    for _ in range(200):
                        assert self.process.poll() is None, f"BloodMTA ({self.name}) died:\n{self.text()}"
                        if "messages in the spool" in self.last_run_text():
                            return
                        time.sleep(0.01)
                    raise AssertionError(
                        f"BloodMTA ({self.name}) listened without startup log:\n{self.last_run_text()}"
                    )
                return
            except OSError:
                time.sleep(0.01)
        raise AssertionError(f"BloodMTA ({self.name}) did not listen")

    def text(self):
        with open(os.path.join(self.dir, "log"), errors="replace") as f:
            return f.read()

    def last_run_text(self):
        with open(os.path.join(self.dir, "log"), "rb") as f:
            f.seek(self.run_log_offset)
            return f.read().decode("utf-8", errors="replace")

    def events(self, kind):
        out = []
        for line in self.text().splitlines():
            if line.startswith("{"):
                with contextlib.suppress(json.JSONDecodeError):
                    ev = json.loads(line)
                    if ev.get("event") == kind:
                        out.append(ev)
        return out

    def fd_count(self):
        return len(os.listdir(f"/proc/{self.process.pid}/fd"))

    def rss_mb(self):
        with open(f"/proc/{self.process.pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024.0
        return 0.0

    def stop(self, sig=signal.SIGTERM):
        if self.process and self.process.poll() is None:
            self.process.send_signal(sig)
            code = self.process.wait(15)
            assert sig == signal.SIGKILL or code == 0, f"{self.name} exit {code}:\n{self.text()[-1200:]}"
        if self.log:
            self.log.close()

    def send_smtp(self, sender, to, body, timeout=15):
        with smtplib.SMTP("127.0.0.1", self.port, timeout=timeout) as c:
            c.sendmail(sender, [to], body)

    def http_post(self, path, payload_dict, key):
        raw = json.dumps(payload_dict).encode("utf-8")
        req = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.api_port}\r\n"
            f"Authorization: Bearer {self.tok}\r\n"
            f"Content-Type: application/json\r\n"
            f"Idempotency-Key: {key}\r\n"
            f"Content-Length: {len(raw)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("utf-8") + raw
        with socket.create_connection(("127.0.0.1", self.api_port), timeout=10) as s:
            s.sendall(req)
            resp = b""
            while chunk := s.recv(4096):
                resp += chunk
        head, _, body = resp.partition(b"\r\n\r\n")
        status = int(head.split(b" ")[1])
        return status, body


class BioTlsConn:
    """Server-side MemoryBIO TLS wrapper that fragments outgoing TLS ciphertext
    into tiny TCP chunks (exercising partial TLS records on the wire)."""
    def __init__(self, raw_sock, tls_ctx, chunk=7):
        self.raw_sock = raw_sock
        self.chunk = chunk
        self.in_bio = ssl.MemoryBIO()
        self.out_bio = ssl.MemoryBIO()
        self.ssl_obj = tls_ctx.wrap_bio(self.in_bio, self.out_bio, server_side=True)
        self.buf = bytearray()
        while True:
            try:
                self.ssl_obj.do_handshake()
                self._flush()
                break
            except ssl.SSLWantReadError:
                self._flush()
                data = self.raw_sock.recv(4096)
                if not data:
                    raise OSError("EOF during TLS handshake")
                self.in_bio.write(data)

    def _flush(self):
        wire = self.out_bio.read()
        if wire:
            send_slow(self.raw_sock, wire, chunk=self.chunk, delay=0.0002)

    def version(self):
        return self.ssl_obj.version()

    def sendall(self, data):
        self.ssl_obj.write(data)
        self._flush()

    def _fill(self):
        while True:
            try:
                chunk = self.ssl_obj.read(4096)
                if not chunk:
                    return False
                self.buf.extend(chunk)
                return True
            except ssl.SSLWantReadError:
                self._flush()
                wire = self.raw_sock.recv(4096)
                if not wire:
                    return False
                self.in_bio.write(wire)

    def readline(self):
        while True:
            nl = self.buf.find(b"\n")
            if nl >= 0:
                line = bytes(self.buf[:nl + 1])
                del self.buf[:nl + 1]
                return line
            if not self._fill():
                rem = bytes(self.buf)
                self.buf.clear()
                return rem

    def read(self, n):
        while len(self.buf) < n:
            if not self._fill():
                break
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def reset_close(self):
        tcp_reset(self.raw_sock)

    def close(self):
        with contextlib.suppress(OSError):
            self.raw_sock.close()


class FaultReceiver(socketserver.ThreadingTCPServer):
    """Loopback SMTP receiver with scripted fault injection on outbound delivery.

    `faults` is a list of fault strings popped one per connection (once empty, behaves
    cleanly):
      - "rst_accept": immediate TCP RST on accept before 220
      - "rst_banner": send half of 220 banner, then TCP RST
      - "rst_ehlo": send first EHLO line, then TCP RST
      - "rst_mail": accept MAIL, then TCP RST
      - "rst_rcpt": accept RCPT, then TCP RST
      - "rst_data_mid": accept DATA 354, read part of body, then TCP RST
      - "rst_bdat_mid": advertise CHUNKING, read part of BDAT chunk, then TCP RST
      - "rst_after_dot": receive full DATA including '.', KEEP message, then TCP RST before 250!
      - "slow_1byte": deliver every SMTP reply 1 byte at a time
      - "tls_partial": wrap TLS via MemoryBIO and fragment ciphertext records into 7-byte TCP chunks
      - "tls_rst_handshake": send 220 to STARTTLS, feed partial TLS bytes, then raw TCP RST (no close_notify)
      - "tls_rst_mid_data": complete TLS, read part of DATA, then kernel TCP RST without close_notify
      - "tls_rst_after_dot": complete TLS, receive full DATA, KEEP it, then kernel TCP RST without close_notify
      - "stall": accept connection and never write anything (half-open stall)
    """
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port, faults=None, tls_ctx=None, host="127.0.0.1", offers_chunking=False):
        self.faults = list(faults or [])
        self.tls_ctx = tls_ctx
        self.offers_chunking = offers_chunking
        self.mail = []         # all received copies (including unacknowledged rst_after_dot copies)
        self.acked_rcpts = set()  # recipients that received a completed 250 OK reply
        self.faults_fired = []
        self.lock = threading.Lock()
        self.stalled_socks = []
        self.stop_stalls = threading.Event()
        super().__init__((host, port), FaultHandler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def pop_fault(self):
        with self.lock:
            if self.faults:
                f = self.faults.pop(0)
                self.faults_fired.append(f)
                return f
        return None

    def release_stalls(self):
        self.stop_stalls.set()
        with self.lock:
            for s in self.stalled_socks:
                with contextlib.suppress(OSError):
                    s.close()
            self.stalled_socks.clear()

    def wait_for_unique_rcpts(self, expected_rcpts, timeout=25):
        """Wait until EVERY expected recipient has been delivered AND acknowledged with 250 OK."""
        end = time.time() + timeout
        want = set(expected_rcpts)
        while time.time() < end:
            with self.lock:
                if want.issubset(self.acked_rcpts):
                    return list(self.mail)
            time.sleep(0.03)
        with self.lock:
            got = set(self.acked_rcpts)
        raise AssertionError(f"timed out waiting for {len(want)} acked recipients; missing {sorted(want - got)[:10]}")

    def close(self):
        self.release_stalls()
        self.shutdown()
        self.server_close()


class FaultHandler(socketserver.BaseRequestHandler):
    def handle(self):
        srv = self.server
        fault = srv.pop_fault()
        raw_sock = self.request
        raw_sock.settimeout(15)
        conn = raw_sock
        bio_conn = None
        secured = None
        slow = (fault == "slow_1byte")
        tls_partial = (fault == "tls_partial")

        if fault == "rst_accept":
            tcp_reset(raw_sock)
            return
        if fault == "stall":
            with srv.lock:
                srv.stalled_socks.append(raw_sock)
            srv.stop_stalls.wait(timeout=15)
            with contextlib.suppress(OSError):
                raw_sock.close()
            return
        if fault == "rst_banner":
            with contextlib.suppress(OSError):
                conn.sendall(b"220 partial-")
            tcp_reset(raw_sock)
            return

        rfile = conn.makefile("rb")

        def reset_now():
            nonlocal rfile
            if bio_conn is not None:
                bio_conn.reset_close()
            else:
                tcp_reset(conn, rfile)
                rfile = None

        def write_bytes(data):
            if bio_conn is not None:
                bio_conn.sendall(data)
            elif slow:
                send_slow(conn, data, chunk=1, delay=0.001)
            else:
                conn.sendall(data)

        def say(line):
            write_bytes(line.encode() + b"\r\n")

        def read_line():
            return bio_conn.readline() if bio_conn is not None else rfile.readline()

        def read_exact(n):
            return bio_conn.read(n) if bio_conn is not None else rfile.read(n)

        try:
            say("220 receiver.example.net ESMTP")
            sender, rcpts, bdat_parts = "", [], []
            while True:
                line = read_line()
                if not line:
                    return
                text = line.rstrip(b"\r\n").decode("latin1")
                verb = text.split(" ", 1)[0].upper()
                if verb == "EHLO" or verb == "HELO":
                    if fault == "rst_ehlo":
                        with contextlib.suppress(OSError):
                            write_bytes(b"250-receiver.example.net\r\n")
                        reset_now()
                        return
                    caps = [b"250-receiver.example.net\r\n"]
                    if srv.tls_ctx and not secured:
                        caps.append(b"250-STARTTLS\r\n")
                    if srv.offers_chunking or fault == "rst_bdat_mid":
                        caps.append(b"250-CHUNKING\r\n")
                    caps.append(b"250-PIPELINING\r\n250-8BITMIME\r\n250 SIZE 10485760\r\n")
                    write_bytes(b"".join(caps))
                elif verb == "STARTTLS":
                    say("220 Ready for TLS")
                    if fault == "tls_rst_handshake":
                        with contextlib.suppress(OSError):
                            raw_sock.recv(16)
                            raw_sock.sendall(b"\x16\x03\x03\x00\x20\x02\x00")
                        reset_now()
                        return
                    try:
                        if rfile is not None:
                            rfile.close()
                            rfile = None
                        if tls_partial:
                            bio_conn = BioTlsConn(raw_sock, srv.tls_ctx, chunk=7)
                            secured = bio_conn.version()
                        else:
                            conn = srv.tls_ctx.wrap_socket(raw_sock, server_side=True)
                            secured = conn.version()
                            rfile = conn.makefile("rb")
                    except (ssl.SSLError, OSError):
                        return
                elif verb == "MAIL":
                    m = re.search(r"<(.*?)>", text)
                    sender = m.group(1) if m else ""
                    rcpts, bdat_parts = [], []
                    if fault == "rst_mail":
                        reset_now()
                        return
                    say("250 2.1.0 ok")
                elif verb == "RCPT":
                    m = re.search(r"<(.*?)>", text)
                    if m:
                        rcpts.append(m.group(1))
                    if fault == "rst_rcpt":
                        reset_now()
                        return
                    say("250 2.1.5 ok")
                elif verb == "BDAT":
                    parts = text.split()
                    size = int(parts[1])
                    is_last = len(parts) > 2 and parts[2].upper() == "LAST"
                    if fault == "rst_bdat_mid":
                        if size > 2:
                            read_exact(min(size // 2, 16))
                        reset_now()
                        return
                    chunk = read_exact(size)
                    if len(chunk) < size:
                        return
                    bdat_parts.append(chunk)
                    if is_last:
                        full = b"".join(bdat_parts)
                        bdat_parts = []
                        with srv.lock:
                            for to in rcpts:
                                srv.mail.append((sender, to, full, secured))
                        say("250 2.0.0 BDAT kept")
                        with srv.lock:
                            srv.acked_rcpts.update(rcpts)
                    else:
                        say("250 2.0.0 chunk ok")
                elif verb == "DATA":
                    if not rcpts:
                        say("554 no recipients")
                        continue
                    say("354 go")
                    if fault in ("rst_data_mid", "tls_rst_mid_data"):
                        read_line()
                        reset_now()
                        return
                    body_parts = []
                    while True:
                        part = read_line()
                        if not part:
                            return
                        if part == b".\r\n":
                            break
                        body_parts.append(part[1:] if part.startswith(b".") else part)
                    body = b"".join(body_parts)
                    with srv.lock:
                        for to in rcpts:
                            srv.mail.append((sender, to, body, secured))
                    if fault in ("rst_after_dot", "tls_rst_after_dot"):
                        # Ambiguous fault: message was kept, then kernel TCP RST drops the 250!
                        reset_now()
                        return
                    say("250 2.0.0 kept")
                    with srv.lock:
                        srv.acked_rcpts.update(rcpts)
                elif verb == "RSET":
                    sender, rcpts, bdat_parts = "", [], []
                    say("250 ok")
                elif verb == "QUIT":
                    say("221 bye")
                    return
                else:
                    say("250 ok")
        except (OSError, ssl.SSLError):
            pass
        finally:
            if rfile is not None:
                with contextlib.suppress(OSError):
                    rfile.close()
            if bio_conn is not None:
                bio_conn.close()
            else:
                if conn is not raw_sock:
                    with contextlib.suppress(OSError):
                        conn.close()
                with contextlib.suppress(OSError):
                    raw_sock.close()


class FaultDns:
    """Loopback UDP+TCP DNS server with scripted per-query fault phases."""
    TYPES = {1: "A", 28: "AAAA", 15: "MX"}

    def __init__(self, zones):
        self.zones = zones
        self.lock = threading.Lock()
        self.mode = "ok"
        self.tcp_mode = "ok"
        self.udp_faults = []
        self.tcp_faults = []
        self.log = []
        while True:
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.bind(("127.0.0.1", 0))
            self.port = self.udp.getsockname()[1]
            try:
                self.tcp = socket.create_server(("127.0.0.1", self.port), backlog=16)
                break
            except OSError:
                self.udp.close()
        self.stopping = threading.Event()
        self.threads = [
            threading.Thread(target=self.serve_udp, daemon=True),
            threading.Thread(target=self.serve_tcp, daemon=True),
        ]
        for t in self.threads:
            t.start()

    @staticmethod
    def wire_name(name):
        return b"".join(bytes([len(l)]) + l.encode() for l in name.split(".") if l) + b"\x00"

    def parse_q(self, query):
        at, labels = 12, []
        while at < len(query) and query[at]:
            ln = query[at]
            labels.append(query[at + 1:at + 1 + ln].decode("latin1"))
            at += 1 + ln
        name = ".".join(labels).lower()
        qtype = int.from_bytes(query[at + 1:at + 3], "big")
        return name, self.TYPES.get(qtype, str(qtype)), query[12:at + 5]

    def build_reply(self, query, name, kind, question, truncated=False, rcode=0):
        found = self.zones.get((name, kind), 3 if not any(n == name for n, _ in self.zones) else [])
        if rcode:
            code, records = rcode, []
        elif isinstance(found, int):
            code, records = found, []
        else:
            code, records = 0, ([] if truncated else found)
        out = b""
        for r in records:
            if kind == "A":
                rdata = socket.inet_aton(r)
            elif kind == "AAAA":
                rdata = socket.inet_pton(socket.AF_INET6, r)
            elif kind == "MX":
                rdata = r[0].to_bytes(2, "big") + self.wire_name(r[1])
            else:
                continue
            out += b"\xc0\x0c" + question[-4:] + (1).to_bytes(4, "big") + len(rdata).to_bytes(2, "big") + rdata
        flags0 = 0x81 | (0x02 if truncated else 0)
        flags1 = 0x80 | (code & 0x0F)
        return query[:2] + bytes([flags0, flags1]) + b"\x00\x01" + len(records).to_bytes(2, "big") + b"\x00\x00\x00\x00" + question + out

    def pop_udp_fault(self):
        with self.lock:
            if self.udp_faults:
                return self.udp_faults.pop(0)
            return self.mode

    def pop_tcp_fault(self):
        with self.lock:
            if self.tcp_faults:
                return self.tcp_faults.pop(0)
            return self.tcp_mode

    def serve_udp(self):
        while not self.stopping.is_set():
            try:
                query, peer = self.udp.recvfrom(4096)
            except OSError:
                return
            if self.stopping.is_set() or len(query) < 12:
                continue
            name, kind, question = self.parse_q(query)
            action = self.pop_udp_fault()
            with self.lock:
                self.log.append(("udp", name, kind, action))
            if action == "drop":
                continue
            if action == "garbage":
                self.udp.sendto(query[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + question + b"\xc0\x0c\xff", peer)
                continue
            if action == "loop":
                base = query[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + question
                ptr = 0xC000 | len(base)
                self.udp.sendto(base + ptr.to_bytes(2, "big") + b"\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x7f\x00\x00\x01", peer)
                continue
            if action == "servfail":
                self.udp.sendto(self.build_reply(query, name, kind, question, rcode=2), peer)
                continue
            if action == "tc":
                self.udp.sendto(self.build_reply(query, name, kind, question, truncated=True), peer)
                continue
            real = self.build_reply(query, name, kind, question)
            forged_id = ((query[0] ^ 0xFF) << 8) | query[1]
            self.udp.sendto(forged_id.to_bytes(2, "big") + real[2:], peer)
            self.udp.sendto(real, peer)

    def serve_tcp(self):
        while not self.stopping.is_set():
            try:
                c, _ = self.tcp.accept()
            except OSError:
                return
            if self.stopping.is_set():
                c.close()
                return
            threading.Thread(target=self.handle_tcp, args=(c,), daemon=True).start()

    def handle_tcp(self, c):
        c.settimeout(5)
        try:
            action = self.pop_tcp_fault()
            if action == "rst":
                with self.lock:
                    self.log.append(("tcp", "", "", "rst"))
                tcp_reset(c)
                return
            hdr = c.recv(2, socket.MSG_WAITALL)
            if len(hdr) < 2:
                return
            size = int.from_bytes(hdr, "big")
            query = c.recv(size, socket.MSG_WAITALL)
            if len(query) < size:
                return
            name, kind, question = self.parse_q(query)
            with self.lock:
                self.log.append(("tcp", name, kind, action))
            if action == "trunc_len":
                c.sendall(b"\x00")
                tcp_reset(c)
                return
            if action == "garbage":
                bad = query[:2] + b"\x81\x80\x00\x01\x00\x02\x00\x00\x00\x00" + question + b"\xc0\x00"
                c.sendall(len(bad).to_bytes(2, "big") + bad)
                c.close()
                return
            reply = self.build_reply(query, name, kind, question)
            framed = len(reply).to_bytes(2, "big") + reply
            if action == "slow":
                send_slow(c, framed, chunk=1, delay=0.001)
            else:
                c.sendall(framed)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                c.close()

    def close(self):
        self.stopping.set()
        with contextlib.suppress(OSError):
            self.udp.sendto(b"", self.udp.getsockname())
        with contextlib.suppress(OSError):
            with socket.create_connection(self.tcp.getsockname(), timeout=2):
                pass
        for t in self.threads:
            t.join(timeout=2)
        with contextlib.suppress(OSError):
            self.udp.close()
        with contextlib.suppress(OSError):
            self.tcp.close()


# =============================================================================
# Test 1: Inbound TCP resets mid-command / mid-DATA / mid-BDAT / mid-HTTP
# =============================================================================
def test_inbound_tcp_resets_and_no_spool_leak():
    out_port = free_port()
    m = Mta("in-rst", out_port, api=True, limits='connections = 1\nconnect_rate = "2/s"\n')
    expected = {}
    aborted_rcpts = set()

    aborted_payloads = [
        ("ehlo", b"EHLO res"),
        ("mail", b"EHLO c.example.org\r\nMAIL FROM:<ann@ex"),
        ("rcpt", b"EHLO c.example.org\r\nMAIL FROM:<ann@example.org>\r\nRCPT TO:<abort-rcpt@example.net"),
        ("data_hdr", b"EHLO c.example.org\r\nMAIL FROM:<ann@example.org>\r\nRCPT TO:<abort-hdr@example.net>\r\nDATA\r\nFrom: ann@example.org\r\nSubj"),
        ("data_body", b"EHLO c.example.org\r\nMAIL FROM:<ann@example.org>\r\nRCPT TO:<abort-body@example.net>\r\nDATA\r\nFrom: ann@example.org\r\nSubject: partial\r\n\r\nhalf body without dot"),
        ("bdat_half", b"EHLO c.example.org\r\nMAIL FROM:<ann@example.org>\r\nRCPT TO:<abort-bdat@example.net>\r\nBDAT 200 LAST\r\nFrom: ann@example.org\r\nSubject: partial bdat\r\n\r\nonly 60 bytes"),
    ]
    for label, wire in aborted_payloads:
        aborted_rcpts.add(f"abort-{label}@example.net")
        with socket.create_connection(("127.0.0.1", m.port), timeout=5) as s:
            s.recv(512)
            s.sendall(wire)
            time.sleep(0.02)
            tcp_reset(s)
    aborted_rcpts |= {"abort-rcpt@example.net", "abort-hdr@example.net", "abort-body@example.net", "abort-bdat@example.net"}

    for path, key in [("/v1/submissions", "abort-http-1"), ("/api/inject/v1", "abort-static-1")]:
        partial_http = (
            f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{m.api_port}\r\n"
            f"Authorization: Bearer {m.tok}\r\nContent-Type: application/json\r\n"
            f"Idempotency-Key: {key}\r\nContent-Length: 500\r\n\r\n"
            f'{{"envelope_sender":"ann@example.org","recipients":[{{"email":"abort-{key}@example.net"}}]'
        ).encode()
        aborted_rcpts.add(f"abort-{key}@example.net")
        with socket.create_connection(("127.0.0.1", m.api_port), timeout=5) as s:
            s.sendall(partial_http)
            time.sleep(0.02)
            tcp_reset(s)

    for i in range(6):
        rcpt = f"ok-smtp-{i}@example.net"
        body = make_message(f"smtp-{i}")
        m.send_smtp("ann@example.org", rcpt, body)
        expected[rcpt] = sha256_hex(body)

    for i in range(4):
        rcpt = f"ok-http-{i}@example.net"
        body = make_message(f"http-{i}")
        status, resp = m.http_post("/v1/submissions", {
            "envelope_sender": "ann@example.org",
            "recipients": [{"email": rcpt}],
            "content": body.decode("utf-8"),
        }, f"http-ok-{i}")
        assert status == 201, (status, resp)
        expected[rcpt] = sha256_hex(body)

    for i in range(4):
        rcpt = f"ok-static-{i}@example.net"
        body = make_message(f"static-{i}")
        status, resp = m.http_post("/api/inject/v1", {
            "envelope_sender": "ann@example.org",
            "recipients": [{"email": rcpt}],
            "content": body.decode("utf-8"),
            "template_dialect": "Static",
        }, f"static-ok-{i}")
        assert status == 200, (status, resp)
        expected[rcpt] = sha256_hex(body)

    # Restart BloodMTA before starting receiver: verify the restart's OWN log reports
    # EXACTLY len(expected) messages in the spool (zero partial spool leaks!).
    m.stop()
    r = FaultReceiver(out_port)
    try:
        m.start()
        assert f", {len(expected)} messages in the spool" in m.last_run_text(), m.last_run_text()[-800:]
        got = r.wait_for_unique_rcpts(expected.keys())
        time.sleep(0.3)
        seen = {}
        for _, rcpt, raw_body, _ in got:
            assert rcpt not in aborted_rcpts, f"aborted transaction leaked to delivery: {rcpt}"
            seen[rcpt] = sha256_hex(extract_user_payload(raw_body))
        assert seen == expected
        m.stop()
    finally:
        r.close()


# =============================================================================
# Test 2: Outbound TCP resets at every SMTP phase + ambiguous post-DATA reset
# =============================================================================
def test_outbound_tcp_resets_mid_protocol_and_ambiguous_data():
    faults = [
        "rst_accept",
        "rst_banner",
        "rst_ehlo",
        "rst_mail",
        "rst_rcpt",
        "rst_data_mid",
        "rst_bdat_mid",
        "rst_after_dot",  # remote keeps mail, then RST drops 250 -> must retry without loss or corruption!
    ]
    r = FaultReceiver(free_port(), faults=faults)
    m = Mta("out-rst", r.server_address[1], limits='connections = 2\n')
    try:
        expected = {}
        for i in range(8):
            rcpt = f"out-rst-{i}@example.net"
            body = make_message(f"outrst-{i}", size_lines=12)
            m.send_smtp("ann@example.org", rcpt, body)
            expected[rcpt] = sha256_hex(body)

        # Waits until ALL 8 recipients are genuinely acknowledged with 250 OK (including
        # the retry of whichever message hit rst_after_dot!).
        got = r.wait_for_unique_rcpts(expected.keys(), timeout=35)
        time.sleep(0.3)
        assert len(r.faults_fired) == len(faults), f"expected all {len(faults)} faults to fire, got {r.faults_fired}"
        assert "rst_after_dot" in r.faults_fired
        assert len(got) >= len(expected) + 1, "expected at least one duplicate copy from rst_after_dot retry"
        seen = {}
        for _, rcpt, raw_body, _ in got:
            digest = sha256_hex(extract_user_payload(raw_body))
            assert digest == expected[rcpt], f"corrupted mail for {rcpt}"
            seen[rcpt] = digest
        assert seen == expected
        # Restart check against this restart's OWN log slice: queue must be completely empty.
        m.stop()
        m.start()
        assert ", 0 messages in the spool" in m.last_run_text(), m.last_run_text()[-500:]
        m.stop()
    finally:
        r.close()


# =============================================================================
# Test 3: Slow byte-by-byte peers & half-open stalls (no worker wedging)
# =============================================================================
def test_slow_byte_by_byte_peers_and_half_open_stalls():
    port = free_port()
    stall_rx = FaultReceiver(port, faults=["stall", "stall", "stall"], host="127.0.0.2")
    slow_rx = FaultReceiver(port, faults=["slow_1byte", "slow_1byte"], host="127.0.0.3")
    dns = FaultDns({
        ("slow.example.net", "MX"): [(10, "slowmx.example.net")],
        ("slowmx.example.net", "A"): ["127.0.0.3"],
        ("stalled.example.net", "MX"): [(10, "stallmx.example.net")],
        ("stallmx.example.net", "A"): ["127.0.0.2"],
    })
    m = Mta("slow-stall", port, dns=dns.port)
    stalled_in = []
    try:
        for i in range(6):
            s = socket.create_connection(("127.0.0.1", m.port), timeout=5)
            s.recv(512)
            if i % 2 == 0:
                s.sendall(b"EHLO stall.example.org\r\nMAIL FROM:<ann@example.org>\r\nRCPT TO:<stall@slow.example.net>\r\nDATA\r\nFrom: ann@example.org\r\n")
            else:
                s.sendall(b"EHLO hang")
            stalled_in.append(s)

        m.send_smtp("ann@example.org", "u@stalled.example.net", make_message("stalled-out"))
        time.sleep(0.2)

        expected = {}
        for idx, use_bdat in enumerate((False, True)):
            rcpt = f"slow-{idx}@slow.example.net"
            body = make_message(f"slow-{idx}", size_lines=4)
            expected[rcpt] = sha256_hex(body)
            with socket.create_connection(("127.0.0.1", m.port), timeout=15) as s:
                f = s.makefile("rb")
                assert f.readline().startswith(b"220")
                send_slow(s, b"EHLO slow.example.org\r\n", chunk=1, delay=0.0005)
                while f.readline()[3:4] == b"-":
                    pass
                send_slow(s, f"MAIL FROM:<ann@example.org>\r\nRCPT TO:<{rcpt}>\r\n".encode(), chunk=1, delay=0.0005)
                assert f.readline().startswith(b"250")
                assert f.readline().startswith(b"250")
                if use_bdat:
                    half = len(body) // 2
                    send_slow(s, f"BDAT {half}\r\n".encode() + body[:half], chunk=2, delay=0.0005)
                    assert f.readline().startswith(b"250")
                    send_slow(s, f"BDAT {len(body) - half} LAST\r\n".encode() + body[half:], chunk=2, delay=0.0005)
                    assert f.readline().startswith(b"250")
                else:
                    send_slow(s, b"DATA\r\n", chunk=1, delay=0.0005)
                    assert f.readline().startswith(b"354")
                    stuffed = re.sub(rb"(?m)^\.", b"..", body) + b".\r\n"
                    send_slow(s, stuffed, chunk=3, delay=0.0005)
                    assert f.readline().startswith(b"250")
                s.sendall(b"QUIT\r\n")
                f.readline()
                f.close()

        got = slow_rx.wait_for_unique_rcpts(expected.keys(), timeout=20)
        for _, rcpt, raw_body, _ in got:
            assert sha256_hex(extract_user_payload(raw_body)) == expected[rcpt]

        for s in stalled_in:
            tcp_reset(s)
        stalled_in.clear()
        stall_rx.release_stalls()
        m.stop()
    finally:
        for s in stalled_in:
            with contextlib.suppress(OSError):
                s.close()
        stall_rx.close()
        slow_rx.close()
        dns.close()


# =============================================================================
# Test 4: Partial TLS records & abrupt TLS close without close_notify
# =============================================================================
def test_tls_partial_records_and_abrupt_close_without_close_notify():
    in_cert, in_key = make_cert("mx.example.org")
    out_ctx = make_tls_server_ctx("receiver.example.net")
    out_faults = [
        "tls_rst_handshake",  # partial TLS handshake bytes + kernel TCP RST (no close_notify)
        "tls_rst_mid_data",   # encrypted DATA cut off by kernel TCP RST on SSLSocket (no close_notify)
        "tls_rst_after_dot",  # encrypted DATA kept, then kernel TCP RST before 250 (no close_notify)
        "tls_partial",        # MemoryBIO fragmented TLS ciphertext records (7-byte TCP chunks)
    ]
    r = FaultReceiver(free_port(), faults=out_faults, tls_ctx=out_ctx)
    m = Mta(
        "tls-faults", r.server_address[1],
        limits='connections = 2\n',
        top='outbound_tls = "required"\n',
        extra=f'[tls]\ncert_file = "{in_cert}"\nkey_file = "{in_key}"\n',
    )
    trust = ssl.create_default_context(cafile=in_cert)
    trust.check_hostname = False
    try:
        # 1a. Inbound STARTTLS: abrupt TCP RST mid-ClientHello (close makefile wrapper before RST!).
        with socket.create_connection(("127.0.0.1", m.port), timeout=5) as s:
            f = s.makefile("rb")
            assert f.readline().startswith(b"220")
            s.sendall(b"EHLO tls-abort.example.org\r\n")
            while f.readline()[3:4] == b"-":
                pass
            s.sendall(b"STARTTLS\r\n")
            assert f.readline().startswith(b"220")
            s.sendall(b"\x16\x03\x01\x00\x40\x01\x00")
            time.sleep(0.02)
            tcp_reset(s, f)

        # 1b. Inbound STARTTLS: abrupt kernel TCP RST on active SSLSocket mid-encrypted DATA (no close_notify).
        raw = socket.create_connection(("127.0.0.1", m.port), timeout=5)
        f = raw.makefile("rb")
        assert f.readline().startswith(b"220")
        raw.sendall(b"EHLO tls-mid.example.org\r\n")
        while f.readline()[3:4] == b"-":
            pass
        raw.sendall(b"STARTTLS\r\n")
        assert f.readline().startswith(b"220")
        f.close()
        tls_sock = trust.wrap_socket(raw, server_hostname="mx.example.org")
        tf = tls_sock.makefile("rb")
        tls_sock.sendall(b"EHLO tls-mid.example.org\r\n")
        while tf.readline()[3:4] == b"-":
            pass
        tls_sock.sendall(b"MAIL FROM:<ann@example.org>\r\nRCPT TO:<abort-tls@example.net>\r\nDATA\r\n")
        assert tf.readline().startswith(b"250")
        assert tf.readline().startswith(b"250")
        assert tf.readline().startswith(b"354")
        tls_sock.sendall(b"From: ann@example.org\r\nSubject: truncated-tls\r\n\r\nno terminator")
        time.sleep(0.02)
        # Close makefile wrapper first, then RST the active SSLSocket (no TLS close_notify!).
        tcp_reset(tls_sock, tf)

        # 2. Inbound STARTTLS with tiny partial TLS ciphertext records via MemoryBIO (5-byte TCP chunks!).
        expected = {}
        rcpt_frag = "tls-frag@example.net"
        body_frag = make_message("tls-frag", size_lines=10)
        expected[rcpt_frag] = sha256_hex(body_frag)

        in_bio, out_bio = ssl.MemoryBIO(), ssl.MemoryBIO()
        ssl_obj = trust.wrap_bio(in_bio, out_bio, server_hostname="mx.example.org")
        with socket.create_connection(("127.0.0.1", m.port), timeout=10) as raw2:
            f2 = raw2.makefile("rb")
            assert f2.readline().startswith(b"220")
            raw2.sendall(b"EHLO bio.example.org\r\n")
            while f2.readline()[3:4] == b"-":
                pass
            raw2.sendall(b"STARTTLS\r\n")
            assert f2.readline().startswith(b"220")
            f2.close()

            def bio_flush_fragmented(chunk=5):
                data = out_bio.read()
                if data:
                    send_slow(raw2, data, chunk=chunk, delay=0.0002)

            while True:
                try:
                    ssl_obj.do_handshake()
                    bio_flush_fragmented(7)
                    break
                except ssl.SSLWantReadError:
                    bio_flush_fragmented(7)
                    in_bio.write(raw2.recv(4096))

            def bio_send(plain):
                ssl_obj.write(plain)
                bio_flush_fragmented(5)

            def bio_recv_until(needle):
                buf = b""
                while needle not in buf:
                    try:
                        buf += ssl_obj.read(4096)
                    except ssl.SSLWantReadError:
                        chunk = raw2.recv(4096)
                        assert chunk, f"EOF waiting for {needle!r}, got {buf!r}"
                        in_bio.write(chunk)
                return buf

            bio_send(b"EHLO bio.example.org\r\n")
            bio_recv_until(b"250 SIZE ")
            bio_send(f"MAIL FROM:<ann@example.org>\r\nRCPT TO:<{rcpt_frag}>\r\nDATA\r\n".encode())
            bio_recv_until(b"354 ")
            stuffed = re.sub(rb"(?m)^\.", b"..", body_frag) + b".\r\n"
            bio_send(stuffed)
            ack = bio_recv_until(b"250 2.0.0 Queued")
            assert b"250 2.0.0 Queued" in ack
            # Abrupt RST without close_notify AFTER 250 OK: message is already durably accepted!
            tcp_reset(raw2)

        # 3. Send 3 more messages over standard STARTTLS so all 4 outbound TLS faults fire & recover.
        for i in range(3):
            rcpt = f"tls-out-{i}@example.net"
            body = make_message(f"tls-out-{i}", size_lines=8)
            expected[rcpt] = sha256_hex(body)
            with smtplib.SMTP("127.0.0.1", m.port, timeout=10) as c:
                c.starttls(context=trust)
                c.sendmail("ann@example.org", [rcpt], body)

        got = r.wait_for_unique_rcpts(expected.keys(), timeout=35)
        time.sleep(0.3)
        assert len(r.faults_fired) == len(out_faults), f"expected all TLS faults to fire: {r.faults_fired}"
        assert len(got) >= len(expected) + 1, "expected tls_rst_after_dot retry copy"
        seen = {}
        for _, rcpt, raw_body, tls_ver in got:
            assert rcpt != "abort-tls@example.net", "aborted TLS transaction leaked!"
            assert tls_ver in ("TLSv1.2", "TLSv1.3"), f"required TLS bypassed: {tls_ver}"
            digest = sha256_hex(extract_user_payload(raw_body))
            assert digest == expected[rcpt]
            seen[rcpt] = digest
        assert seen == expected
        m.stop()
        m.start()
        assert ", 0 messages in the spool" in m.last_run_text(), m.last_run_text()[-500:]
        m.stop()
    finally:
        r.close()


# =============================================================================
# Test 5: DNS UDP timeouts, truncation (TC=1), TCP fallback failures, malformed
#         replies, and recovery without false permanent bounces
# =============================================================================
def test_dns_faults_truncation_tcp_fallback_malformed_and_recovery():
    r = FaultReceiver(free_port())
    dns = FaultDns({
        ("recover.example.net", "MX"): [(10, "mx.recover.example.net")],
        ("mx.recover.example.net", "A"): ["127.0.0.1"],
        ("mx.recover.example.net", "AAAA"): [],
        ("tcpok.example.net", "MX"): [(10, "mx.tcpok.example.net")],
        ("mx.tcpok.example.net", "A"): ["127.0.0.1"],
        ("mx.tcpok.example.net", "AAAA"): [],
    })
    # Phase 1: UDP drop, compression loop, garbage, SERVFAIL, then 4x TC=1 hitting
    # TCP RST, truncated length prefix, TCP garbage, and slow 1-byte TCP success!
    dns.udp_faults = ["drop", "loop", "garbage", "servfail", "tc", "tc", "tc", "tc"]
    dns.tcp_faults = ["rst", "trunc_len", "garbage", "slow"]

    m = Mta("dns-faults", r.server_address[1], dns=dns.port)
    try:
        expected = {}
        for i in range(4):
            rcpt = f"u{i}@recover.example.net"
            body = make_message(f"dns-{i}")
            m.send_smtp("ann@example.org", rcpt, body)
            expected[rcpt] = sha256_hex(body)

        got = r.wait_for_unique_rcpts(expected.keys(), timeout=35)
        time.sleep(0.3)

        # Phase 2: Explicit TC=1 -> slow 1-byte TCP fallback on a fresh domain.
        with dns.lock:
            dns.udp_faults = ["tc"]
            dns.tcp_faults = ["slow"]
        rcpt_tcp = "u-tcp@tcpok.example.net"
        body_tcp = make_message("dns-tcp-slow")
        expected[rcpt_tcp] = sha256_hex(body_tcp)
        m.send_smtp("ann@example.org", rcpt_tcp, body_tcp)
        got = r.wait_for_unique_rcpts(expected.keys(), timeout=20)

        seen = {}
        for _, rcpt, raw_body, _ in got:
            digest = sha256_hex(extract_user_payload(raw_body))
            assert digest == expected[rcpt]
            seen[rcpt] = digest
        assert seen == expected
        assert not m.events("bounced"), f"DNS faults caused false bounce: {m.events('bounced')}"
        with dns.lock:
            assert any(proto == "tcp" and act == "rst" for proto, _, _, act in dns.log), dns.log
            assert any(proto == "tcp" and act == "trunc_len" for proto, _, _, act in dns.log), dns.log
            assert any(proto == "tcp" and act == "garbage" for proto, _, _, act in dns.log), dns.log
            assert any(proto == "tcp" and act == "slow" for proto, _, _, act in dns.log), dns.log
        m.stop()
    finally:
        r.close()
        dns.close()


# =============================================================================
# Test 6: Temporary network partition, multi-worker recovery, FD & RSS baseline
# =============================================================================
def test_temporary_partition_workers_fd_and_memory_baseline():
    # Part A: Single-worker HTTP journal + SMTP under full outbound partition + inbound RST storm.
    # Bound connections/connect_rate so slow CI disks cannot trigger 10x parallel backoff doublings.
    out_port = free_port()
    m = Mta("partition-api", out_port, api=True, limits='connections = 1\nconnect_rate = "2/s"\n')
    time.sleep(0.2)
    base_fds = m.fd_count()
    base_rss = m.rss_mb()

    expected = {}
    aborted = set()
    for i in range(15):
        rcpt = f"part-smtp-{i}@example.net"
        body = make_message(f"psmtp-{i}")
        m.send_smtp("ann@example.org", rcpt, body)
        expected[rcpt] = sha256_hex(body)
    for i in range(10):
        rcpt = f"part-http-{i}@example.net"
        body = make_message(f"phttp-{i}")
        st, _ = m.http_post("/v1/submissions", {
            "envelope_sender": "ann@example.org",
            "recipients": [{"email": rcpt}],
            "content": body.decode("utf-8"),
        }, f"part-h-{i}")
        assert st == 201
        expected[rcpt] = sha256_hex(body)
    for i in range(10):
        rcpt = f"part-static-{i}@example.net"
        body = make_message(f"pstatic-{i}")
        st, _ = m.http_post("/api/inject/v1", {
            "envelope_sender": "ann@example.org",
            "recipients": [{"email": rcpt}],
            "content": body.decode("utf-8"),
            "template_dialect": "Static",
        }, f"part-s-{i}")
        assert st == 200
        expected[rcpt] = sha256_hex(body)

    for i in range(25):
        aborted.add(f"storm-{i}@example.net")
        with socket.create_connection(("127.0.0.1", m.port), timeout=5) as s:
            s.recv(512)
            s.sendall(
                f"EHLO storm.example.org\r\nMAIL FROM:<ann@example.org>\r\n"
                f"RCPT TO:<storm-{i}@example.net>\r\nDATA\r\n"
                f"From: ann@example.org\r\nSubject: storm\r\n\r\n".encode()
                + b"X" * 16384
            )
            tcp_reset(s)

    # One pre-EHLO fault and one post-EHLO fault so backoff resets once connected instead
    # of stacking two pre-EHLO doublings on top of a slow-disk partition window.
    r = FaultReceiver(out_port, faults=["rst_accept", "rst_data_mid"])
    try:
        got = r.wait_for_unique_rcpts(expected.keys(), timeout=45)
        time.sleep(0.5)
        seen = {}
        for _, rcpt, raw_body, _ in got:
            assert rcpt not in aborted
            digest = sha256_hex(extract_user_payload(raw_body))
            assert digest == expected[rcpt]
            seen[rcpt] = digest
        assert seen == expected

        end = time.time() + 5
        while time.time() < end and m.fd_count() > base_fds + 4:
            time.sleep(0.05)
        after_fds = m.fd_count()
        after_rss = m.rss_mb()
        assert after_fds <= base_fds + 4, f"FD leak: baseline={base_fds}, after={after_fds}"
        assert after_rss < base_rss + 25.0, f"RSS growth: baseline={base_rss:.1f}MB, after={after_rss:.1f}MB"
        m.stop()
    finally:
        r.close()

    # Part B: Multi-worker relay (`workers = 2`) under partition + outbound resets + recovery.
    # Multi-worker mode disallows rate limits (`connect_rate`/`message_rate`) and requires
    # `connections >= workers`; `connections = 2` caps each worker to 1 outbound slot so a
    # short partition cannot multiply exponential backoff via parallel connection failures.
    w_port = free_port()
    mw = Mta("partition-workers", w_port, workers=2, limits='connections = 2\n', env={"BLOOD_THREADS": "4"})
    time.sleep(0.2)
    w_base_fds = mw.fd_count()
    w_expected = {}
    for i in range(20):
        rcpt = f"wrk-{i}@example.net"
        body = make_message(f"wrk-{i}")
        mw.send_smtp("ann@example.org", rcpt, body)
        w_expected[rcpt] = sha256_hex(body)
    rw = FaultReceiver(w_port, faults=["rst_accept", "rst_data_mid", "rst_after_dot"])
    try:
        got = rw.wait_for_unique_rcpts(w_expected.keys(), timeout=35)
        time.sleep(0.5)
        seen = {}
        for _, rcpt, raw_body, _ in got:
            digest = sha256_hex(extract_user_payload(raw_body))
            assert digest == w_expected[rcpt]
            seen[rcpt] = digest
        assert seen == w_expected
        end = time.time() + 5
        while time.time() < end and mw.fd_count() > w_base_fds + 6:
            time.sleep(0.05)
        assert mw.fd_count() <= w_base_fds + 6, f"worker FD leak: base={w_base_fds}, after={mw.fd_count()}"
        mw.stop()
    finally:
        rw.close()


TESTS = [
    test_inbound_tcp_resets_and_no_spool_leak,
    test_outbound_tcp_resets_mid_protocol_and_ambiguous_data,
    test_slow_byte_by_byte_peers_and_half_open_stalls,
    test_tls_partial_records_and_abrupt_close_without_close_notify,
    test_dns_faults_truncation_tcp_fallback_malformed_and_recovery,
    test_temporary_partition_workers_fd_and_memory_baseline,
]


def main():
    want = sys.argv[2] if len(sys.argv) > 2 else ""
    try:
        for fn in TESTS:
            if want and want not in fn.__name__:
                continue
            t0 = time.time()
            fn()
            print(f"ok {fn.__name__} ({time.time() - t0:.2f}s)")
    finally:
        for p in PROCS:
            if p.poll() is None:
                with contextlib.suppress(OSError):
                    p.kill()
                    p.wait(5)
        shutil.rmtree(WORK, ignore_errors=True)


if __name__ == "__main__":
    main()
