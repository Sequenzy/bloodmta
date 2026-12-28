#!/usr/bin/env python3
"""Runs the real program against real sockets. Usage: tests/e2e.py PATH_TO_BLOODMTA [PART_OF_A_TEST_NAME]

The client is Python's smtplib and the receiving server is written here, so a mistake in
BloodMTA's own SMTP code cannot hide by being made on both sides.
"""
from concurrent.futures import ThreadPoolExecutor
import base64, contextlib, email, hashlib, json, os, re, shutil, signal, smtplib, socket, socketserver, ssl, subprocess, sys, tempfile, threading, time

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else ".blood/bloodmta")
servers = []
WORK = tempfile.mkdtemp(prefix="bloodmta-e2e.", dir=os.path.expanduser("~/.cache"))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Receiver(socketserver.ThreadingTCPServer):
    """A mail server that keeps what it gets. `rules` maps a recipient to replies for RCPT, used
    up one by one; without any, the answer is 250. `tls` is a server context, or "broken" or
    "eager" for one that offers TLS and then talks nonsense, a moment later or at once."""
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, port, tls=None, host="127.0.0.1"):
        self.mail, self.rules, self.lock, self.tls, self.secured, self.offers, self.clients = [], {}, threading.Lock(), tls, [], b"", []
        self.open, self.peak, self.connections = 0, 0, 0
        self.address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        super().__init__((host, port), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def wait_for(self, count, seconds=15):
        end = time.time() + seconds
        while time.time() < end:
            with self.lock:
                if len(self.mail) >= count:
                    return list(self.mail)
            time.sleep(0.02)
        raise AssertionError(f"expected {count} messages, got {len(self.mail)}")


class Handler(socketserver.StreamRequestHandler):
    def finish(self):
        try:
            super().finish()
        finally:
            # STARTTLS moves the descriptor to a new socket. The server
            # only closes the original request socket after this handler.
            if self.connection is not self.request:
                self.connection.close()

    def say(self, line):
        self.wfile.write(line.encode() + b"\r\n")

    def handle(self):
        r = self.server
        with r.lock:
            r.open, r.connections = r.open + 1, r.connections + 1
            r.peak = max(r.peak, r.open)
        quit_requested = False
        try:
            quit_requested = self.converse()
        finally:
            # Account for the end of a session atomically with the final reply.
            # A new handler can run as soon as the peer receives the 221.
            with r.lock:
                r.open -= 1
                if quit_requested:
                    self.say("221 bye")

    def converse(self):
        self.say("220 receiver.test")
        sender, rcpt, secured = None, [], False
        while line := self.rfile.readline():
            assert line.endswith(b"\r\n"), line
            text = line[:-2].decode()
            verb = text.split(" ")[0].upper()
            if verb == "EHLO":
                hello = text.split(" ")[1]
                self.wfile.write(b"250-receiver.test\r\n" + (b"250-STARTTLS\r\n" if self.server.tls and not secured else b"") + self.server.offers
                                 + b"250-PIPELINING\r\n250-8BITMIME\r\n250 SIZE 50000000\r\n")
            elif verb == "STARTTLS":
                if self.server.tls == "eager":
                    self.wfile.write(b"220 go\r\nwhat is TLS?\r\n")
                    return
                self.say("220 go")
                if isinstance(self.server.tls, str):
                    if self.server.tls == "broken":
                        time.sleep(0.05)  # otherwise both lines may arrive together
                    self.wfile.write(b"what is TLS?\r\n")
                    return
                try:
                    self.connection = self.server.tls.wrap_socket(self.connection, server_side=True)
                except (ssl.SSLError, OSError):
                    return
                self.rfile, self.wfile = self.connection.makefile("rb"), self.connection.makefile("wb", 0)
                secured = True
            elif verb == "MAIL":
                sender, rcpt = re.search(r"<(.*?)>", text)[1], []
                self.say("250 ok")
            elif verb == "RCPT":
                to = re.search(r"<(.*?)>", text)[1]
                with self.server.lock:
                    rule = self.server.rules.get(to)
                    answer = rule.pop(0) if rule else "250 ok"
                if answer.startswith("2"):
                    rcpt.append(to)
                self.say(answer)
            elif verb == "DATA":
                if not rcpt:
                    self.say("554 no recipients")
                    continue
                self.say("354 go")
                parts = []
                while (part := self.rfile.readline()) != b".\r\n":
                    assert part.endswith(b"\r\n"), part[-80:]
                    parts.append(part[1:] if part.startswith(b".") else part)
                body = b"".join(parts)
                with self.server.lock:
                    self.server.mail.append((sender, rcpt, body))
                    self.server.clients.append((self.client_address[0], hello))
                    self.server.secured.append(secured and self.connection.version())
                self.say("250 2.0.0 kept")
            elif verb == "QUIT":
                return True
            else:
                self.say("250 ok")


class FakeDns:
    """Answers from `zones`: (name, type) -> list of records, an error code, or "drop". `big` names
    are truncated over UDP."""
    TYPES = {1: "A", 28: "AAAA", 15: "MX"}

    def __init__(self, zones, big=()):
        self.zones, self.big, self.log = zones, big, []
        while True:  # until a port is free for both UDP and TCP
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.bind(("127.0.0.1", 0))
            self.port = self.udp.getsockname()[1]
            try:
                self.tcp = socket.create_server(("127.0.0.1", self.port), backlog=1)
                break
            except OSError:
                self.udp.close()
        self.stopping = threading.Event()
        self.threads = [threading.Thread(target=serve, daemon=True) for serve in (self.serve_udp, self.serve_tcp)]
        for thread in self.threads:
            thread.start()

    def close(self):
        # Closing a socket from another thread need not wake recvfrom or
        # accept. Wake both listeners on loopback before releasing them.
        self.stopping.set()
        try:
            self.udp.sendto(b"", self.udp.getsockname())
            if not getattr(self, "deaf", False):
                with socket.create_connection(self.tcp.getsockname(), timeout=2):
                    pass
            for thread in self.threads:
                thread.join(timeout=2)
                assert not thread.is_alive(), "DNS fixture did not stop"
        finally:
            self.udp.close()
            self.tcp.close()
            for sock in getattr(self, "fillers", ()):
                sock.close()

    @staticmethod
    def name(n):
        return b"".join(bytes([len(l)]) + l.encode() for l in n.split(".") if l) + b"\0"

    def answer(self, query, tcp):
        at, labels = 12, []
        while query[at]:
            labels.append(query[at + 1:at + 1 + query[at]].decode())
            at += 1 + query[at]
        name, kind = ".".join(labels).lower(), self.TYPES[int.from_bytes(query[at + 1:at + 3], "big")]
        question = query[12:at + 5]
        self.log.append((name, kind, tcp))
        found = self.zones.get((name, kind), 3 if not any(n == name for n, _ in self.zones) else [])
        if found == "drop":
            return None
        cut = name in self.big and not tcp
        code, records = (found, []) if isinstance(found, int) else (0, [] if cut else found)
        out = b""
        for r in records:
            data = {"A": lambda: socket.inet_aton(r), "AAAA": lambda: socket.inet_pton(socket.AF_INET6, r),
                    "TXT": lambda: bytes([len(r)]) + r, "TLSA": lambda: r,
                    "MX": lambda: r[0].to_bytes(2, "big") + self.name(r[1])}[kind]()
            out += b"\xc0\x0c" + question[-4:] + (60).to_bytes(4, "big") + len(data).to_bytes(2, "big") + data
        return query[:2] + bytes([0x81 | (2 if cut else 0), 0x80 | code]) + b"\0\1" + len(records).to_bytes(2, "big") + b"\0\0\0\0" + question + out

    def serve_udp(self):
        while True:
            query, peer = self.udp.recvfrom(4096)
            if self.stopping.is_set():
                return
            if reply := self.answer(query, False):
                self.udp.sendto(b"\0\0" + reply[2:], peer)  # a forged answer with a wrong id comes first
                self.udp.sendto(reply, peer)

    def close_tcp(self):
        """From now on TCP connections hang: nobody accepts, and the queue is full."""
        self.deaf = True
        for _ in range(4):
            s = socket.socket()
            s.setblocking(False)
            s.connect_ex(("127.0.0.1", self.port))
            self.fillers = getattr(self, "fillers", []) + [s]

    def serve_tcp(self):
        while not getattr(self, "deaf", False):
            c, _ = self.tcp.accept()
            if self.stopping.is_set() or getattr(self, "deaf", False):
                c.close()
                return
            size = int.from_bytes(c.recv(2, socket.MSG_WAITALL), "big")
            reply = self.answer(c.recv(size, socket.MSG_WAITALL), True)
            c.sendall(len(reply).to_bytes(2, "big") + reply)
            c.close()


class Mta:
    def __init__(self, name, remote_port, relay='["127.0.0.0/8"]', extra="", limits="", top="", dns=None, local="true", env=None):
        self.port, self.dir = free_port(), os.path.join(WORK, name)
        os.makedirs(self.dir, exist_ok=True)
        self.config = os.path.join(self.dir, "bloodmta.toml")
        with open(self.config, "w") as f:
            f.write(f'hostname = "mx.bloodmta.test"\nlisten = ["127.0.0.1:{self.port}"]\nrelay_from = {relay}\n'
                    f'spool = "{self.dir}/spool"\nremote_port = {remote_port}\n{top}'
                    + ('smart_host = "127.0.0.1"\n' if dns is None else f'[dns]\nservers = ["127.0.0.1:{dns}"]\nallow_local_delivery = {local}\n') +
                    ''
                    f'[limits]\nbackoff_seconds = 1\n{limits}[retry]\nfirst_seconds = 1\nlongest_seconds = 2\n{extra}')
        self.env = {**os.environ, **(env or {})}
        self.start()

    def start(self):
        self.log = open(os.path.join(self.dir, "log"), "ab")
        self.process = subprocess.Popen([BIN, "serve", self.config], stdout=self.log, stderr=self.log, env=self.env)
        servers.append(self.process)
        for _ in range(500):
            assert self.process.poll() is None, "BloodMTA died:\n" + self.text()
            try:
                socket.create_connection(("127.0.0.1", self.port), 1).close()
                return
            except OSError:
                time.sleep(0.01)
        raise AssertionError("BloodMTA does not listen")

    def text(self):
        with open(os.path.join(self.dir, "log")) as f:
            return f.read()

    def events(self, kind):
        found = [json.loads(l) for l in self.text().splitlines() if l.startswith("{")]
        return [e for e in found if e["event"] == kind]

    def cpu(self):
        with open(f"/proc/{self.process.pid}/stat") as f:
            t = f.read().split()
        return (int(t[13]) + int(t[14])) / os.sysconf("SC_CLK_TCK")

    def memory_mb(self):
        with open(f"/proc/{self.process.pid}/status") as f:
            return next(int(l.split()[1]) / 1024 for l in f if l.startswith("VmRSS"))

    def talk(self):
        """A bare connection after EHLO, for things smtplib would never do."""
        s = socket.create_connection(("127.0.0.1", self.port), 10)
        f = s.makefile("rb")
        f.readline()
        s.sendall(b"EHLO raw\r\n")
        while f.readline()[3:4] == b"-":
            pass
        return s, f

    def stop(self, sig=signal.SIGTERM):
        self.process.send_signal(sig)
        code = self.process.wait(15)
        assert sig == signal.SIGKILL or code == 0, f"exit code {code}\n{self.text()}"

    def send(self, sender, to, body):
        with smtplib.SMTP("127.0.0.1", self.port, timeout=10) as c:
            return c.sendmail(sender, to, body)


def message(subject, body="Hello\r\n"):
    return f"From: Ann <ann@example.org>\r\nTo: you\r\nSubject: {subject}\r\n\r\n{body}"


def without_trace(body):
    """The message as its sender wrote it: without what BloodMTA puts on top."""
    assert body.startswith(b"Received: ")
    return re.sub(rb"\AReceived:.*?\r\n(?![ \t])(Message-ID: <[\d.]+@mx.bloodmta.test>\r\n)?", b"", body, flags=re.S)


def dkim_is_valid(body, public_key):
    """Checks a relaxed/relaxed RSA signature from RFC 6376, with nothing shared with BloodMTA."""
    head, _, content = body.partition(b"\r\n\r\n")
    fields = re.split(rb"\r\n(?![ \t])", head)
    own = next(f for f in fields if f.lower().startswith(b"dkim-signature:"))
    tags = {k.strip(): re.sub(rb"\s", b"", v) for k, v in (t.split(b"=", 1) for t in own.split(b":", 1)[1].split(b";") if t.strip())}
    lines = [re.sub(rb"[ \t]+", b" ", l).rstrip(b" ") for l in content.split(b"\r\n")]
    while lines and not lines[-1]:
        lines.pop()
    canonical = b"".join(l + b"\r\n" for l in lines)
    if base64.b64encode(hashlib.sha256(canonical).digest()) != tags[b"bh"]:
        return False

    def relaxed(field):
        name, value = field.split(b":", 1)
        return name.strip().lower() + b":" + re.sub(rb"[ \t]+", b" ", value.replace(b"\r\n", b"")).strip()

    signed, left = b"", [f for f in fields if f is not own]
    for name in tags[b"h"].split(b":"):
        for f in reversed(left):
            if f.split(b":", 1)[0].strip().lower() == name.lower():
                signed += relaxed(f) + b"\r\n"
                left = [x for x in left if x is not f]
                break
    signed += relaxed(re.sub(rb"([;\s]b=)[^;]*", rb"\1", own))
    with tempfile.NamedTemporaryFile(dir=WORK) as s:
        s.write(base64.b64decode(tags[b"b"]))
        s.flush()
        return subprocess.run(["openssl", "dgst", "-sha256", "-verify", public_key, "-signature", s.name], input=signed, capture_output=True).returncode == 0


def test_delivery():
    r = Receiver(free_port())
    m = Mta("delivery", r.server_address[1])
    tricky = ".starts with a dot\r\n..two\r\n.\r\n\r\ncaf\u00e9 \u4f60\r\n" + "long " * 150 + "\r\n"
    text = message("one", tricky).encode()
    m.send("ann@example.org", ["bob@one.test", "eve@two.test"], text)
    got = r.wait_for(2)
    assert sorted(x[1][0] for x in got) == ["bob@one.test", "eve@two.test"]
    for sender, _, body in got:
        assert sender == "ann@example.org" and body.endswith(text), body[:300]
        added = email.message_from_bytes(body[:-len(text)] + b"\r\n")
        assert added.keys() == ["Received", "Message-ID"] and "127.0.0.1" in added["Received"] and "mx.bloodmta.test" in added["Received"]
    m.stop()
    assert len(m.events("accepted")) == 2 and len(m.events("delivered")) == 2


def test_bounce_and_retry():
    r = Receiver(free_port())
    r.rules = {"gone@x.test": ["550 5.1.1 no such user"], "busy@x.test": ["451 4.2.0 busy", "451 4.2.0 busy"]}
    m = Mta("bounce", r.server_address[1])
    m.send("ann@example.org", ["gone@x.test"], message("lost"))
    m.send("ann@example.org", ["busy@x.test"], message("patient"))
    got = r.wait_for(2)
    time.sleep(0.3)
    assert len(r.mail) == 2 and not any(to == ["gone@x.test"] for _, to, _ in r.mail)
    bounce = next(body for sender, to, body in got if sender == "")
    assert next(to for sender, to, _ in got if sender == "") == ["ann@example.org"]
    parsed = email.message_from_bytes(bounce)
    assert parsed.get_content_type() == "multipart/report" and not parsed.defects
    status = parsed.get_payload()[1].get_payload()
    assert status[1]["Final-Recipient"] == "rfc822; gone@x.test" and status[1]["Status"] == "5.1.1"
    assert "Subject: lost" in parsed.get_payload()[2].get_payload()
    assert next(without_trace(body) for _, to, body in got if to == ["busy@x.test"]) == message("patient").encode()
    m.stop()
    assert len(m.events("deferred")) == 2 and len(m.events("bounced")) == 1


def test_restarts():
    """The receiver is down. Mail survives a clean stop and a kill, then goes out once each."""
    port = free_port()
    m = Mta("restarts", port)
    for i in range(20):
        m.send("ann@example.org", [f"u{i}@x.test"], message(f"n{i}"))
    m.stop()
    m.start()
    for i in range(20, 40):
        m.send("ann@example.org", [f"u{i}@x.test"], message(f"n{i}"))
    m.stop(signal.SIGKILL)
    r = Receiver(port)
    m.start()
    r.wait_for(40)
    time.sleep(0.5)
    want = {f"u{i}@x.test": message(f"n{i}").encode() for i in range(40)}
    assert len(r.mail) == 40 and {to[0]: without_trace(body) for _, to, body in r.mail} == want
    m.stop()


def test_relay_is_closed():
    m = Mta("closed", free_port(), relay="[]")
    try:
        m.send("ann@example.org", ["bob@one.test"], message("spam"))
        raise AssertionError("an open relay")
    except smtplib.SMTPRecipientsRefused as e:
        assert e.recipients["bob@one.test"][0] == 550
    m.stop()


def test_pieces_and_other_alphabets():
    """BDAT and SMTPUTF8, by hand, to a server that knows SMTPUTF8 and then to one that does not."""
    r = Receiver(free_port())
    r.offers = b"250-SMTPUTF8\r\n"
    m = Mta("utf8", r.server_address[1])
    s, f = m.talk()

    def send(recipient, subject, sender="jos\u00e9@example.org"):
        body = f"Subject: {subject}\r\nMessage-ID: <1@x>\r\n\r\n.\r\nQUIT\r\n".encode()
        s.sendall(f"MAIL FROM:<{sender}> SMTPUTF8\r\nRCPT TO:<{recipient}>\r\n".encode()
                  + b"BDAT 11\r\n" + body[:11] + b"BDAT %d LAST\r\n" % (len(body) - 11) + body[11:])
        assert [f.readline()[:3] for _ in range(4)] == [b"250"] * 4
        return body

    body = send("\u7528\u6237@b\u00fccher.test", "\u4f60\u597d")
    (sender, to, got), = r.wait_for(1)
    assert (sender, to) == ("jos\u00e9@example.org", ["\u7528\u6237@xn--bcher-kva.test"]) and got.endswith(b"\r\n" + body)
    assert b" with UTF8SMTP " in got and got.count(b"Message-ID") == 1
    r.offers = b""
    m.stop()
    m.start()
    s, f = m.talk()
    send("\u7528\u6237@other.test", "\u4f60\u597d", "ann@example.org")
    sender, to, got = r.wait_for(2)[1]
    # The one who gets the bounce may have a server without SMTPUTF8 too.
    assert (sender, to) == ("", ["ann@example.org"]) and got.isascii() and b"\\x{7528}\\x{6237}@other.test" in got
    assert "beyond ASCII" in m.events("bounced")[0]["why"]
    m.stop()


def test_dkim():
    key, r = os.path.join(WORK, "key.pem"), Receiver(free_port())
    subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", key], check=True, capture_output=True)
    m = Mta("dkim", r.server_address[1], extra=f'[[dkim]]\ndomain = "example.org"\nselector = "s1"\nkey_file = "{key}"\n')
    m.send("ann@example.org", ["bob@one.test"], message("signed"))
    m.send("ann@other.test", ["bob@one.test"], message("not signed"))
    bodies = [b for _, _, b in r.wait_for(2)]
    signed = email.message_from_bytes(next(b for b in bodies if b"Subject: signed" in b))
    assert "d=example.org" in signed["DKIM-Signature"] and "a=rsa-sha256" in signed["DKIM-Signature"]
    public = os.path.join(WORK, "public.pem")
    subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", public], check=True)
    raw = next(b for b in bodies if b"Subject: signed" in b)
    assert dkim_is_valid(raw, public)
    assert not dkim_is_valid(raw.replace(b"Hello", b"Hullo"), public) and not dkim_is_valid(raw.replace(b"signed", b"Signed"), public)
    assert email.message_from_bytes(next(b for b in bodies if b"not signed" in b))["DKIM-Signature"] is None
    m.stop()


def test_many_at_once():
    r = Receiver(free_port())
    m = Mta("many", r.server_address[1])

    want, problems = {}, []

    def sender(k):
        try:
            with smtplib.SMTP("127.0.0.1", m.port, timeout=20) as c:
                for i in range(50):
                    to, text = f"u{k}-{i}@d{i % 7}.test", message(f"{k}-{i}", f"{k}.{i} " * (i * 20) + "\r\n")
                    want[to] = text.encode()
                    c.sendmail("ann@example.org", [to], text)
        except Exception as e:
            problems.append(e)

    threads = [threading.Thread(target=sender, args=(k,)) for k in range(20)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    got = r.wait_for(1000, 30)
    time.sleep(0.3)
    assert not problems and len(r.mail) == 1000
    assert {to[0]: without_trace(body) for _, to, body in got} == want
    m.stop()


def test_a_client_that_does_not_read():
    m = Mta("deaf", free_port())
    s, _ = m.talk()
    s.setblocking(False)
    end = time.time() + 1
    while time.time() < end:
        try:
            s.send(b"NOOP\r\n" * 10000)
        except BlockingIOError:
            time.sleep(0.01)
    before = m.cpu()
    time.sleep(1)
    assert m.cpu() - before < 0.2, f"busy for {m.cpu() - before:.2f}s of 1s"
    m.talk()[0].close()  # others are still served
    # Once the client reads again, the conversation goes on.
    s.setblocking(True)
    s.settimeout(5)
    got = 0
    while got < 100_000:
        got += len(s.recv(65536))
    m.stop()


def test_rate_limit():
    r = Receiver(free_port())
    m = Mta("rate", r.server_address[1], limits="connections = 1\nmessage_rate = \"10/s\"\n")
    start, before = time.time(), m.cpu()
    for i in range(21):
        m.send("ann@example.org", [f"u{i}@x.test"], message(f"n{i}"))
    r.wait_for(21)
    took = time.time() - start
    assert 1.2 < took < 3 and m.cpu() - before < 0.3, f"{took:.1f}s, {m.cpu() - before:.2f}s busy"
    m.stop()


def test_dropped_clients_give_memory_back():
    m = Mta("memory", free_port())
    for _ in range(12):
        s, f = m.talk()
        s.sendall(b"MAIL FROM:<a@b.test>\r\nRCPT TO:<c@d.test>\r\nDATA\r\n")
        s.sendall((b"x" * 98 + b"\r\n") * 50_000)
        m.held = getattr(m, "held", []) + [(s, f)]
    time.sleep(0.5)
    high = m.memory_mb()
    for s, f in m.held:
        f.close()
        s.close()
    end = time.time() + 5
    while m.memory_mb() >= 25 and time.time() < end:
        time.sleep(0.05)
    assert high > 50 and m.memory_mb() < 25, f"{high:.0f} MB, then {m.memory_mb():.0f} MB"
    m.stop()


def test_stop_with_a_talkative_client():
    m = Mta("talkative", free_port())
    s, f = m.talk()
    one = b"MAIL FROM:<a@b.test>\r\nRCPT TO:<c@d.test>\r\nDATA\r\nSubject: x\r\n\r\n.\r\n"
    s.sendall(one * 400)
    time.sleep(0.02)
    start = time.time()
    m.stop()
    assert time.time() - start < 2, f"took {time.time() - start:.1f}s"
    # What was promised is in the spool, no more and no less.
    promised = sum(l.startswith(b"250 2.0.0 Queued") for l in f)
    m.start()
    assert f"listening on 127.0.0.1:{m.port}, {promised} messages in the spool" in m.text(), promised
    # Clients whose messages are all refused do not hold up the stop either. With many of them,
    # some have a refused message on its way in at any time.
    refused = one.replace(b"Subject: x\r\n", b"Received: x\r\n" * 101) * 40

    def keep_sending(s):
        with contextlib.suppress(OSError):
            for _ in range(200):
                s.sendall(refused)
                s.recv(65536)
    clients = [m.talk()[0] for _ in range(20)]
    for s in clients:
        threading.Thread(target=keep_sending, args=(s,), daemon=True).start()
    time.sleep(0.1)
    start = time.time()
    m.stop()
    assert time.time() - start < 2, f"took {time.time() - start:.1f}s"


def test_mx():
    """Each host has its own loopback address. Only 127.0.0.1 has a server behind it."""
    r = Receiver(free_port())
    d = FakeDns({
        ("backup.test", "MX"): [(20, "good.test"), (10, "down.test")],
        ("good.test", "A"): ["127.0.0.1"], ("down.test", "A"): ["127.0.0.2"],
        ("plain.test", "A"): ["127.0.0.1"],
        ("big.test", "MX"): [(10, "good.test")],
        ("null.test", "MX"): [(0, "")],
        ("empty.test", "MX"): [(10, "nowhere.test")], ("nowhere.test", "TXT"): [],
        ("broken.test", "MX"): 2,
        **{(f"silent{i}.test", "MX"): "drop" for i in range(14)},
        ("deaf.test", "MX"): [(10, "good.test")],
    }, big=("big.test", "deaf.test"))
    m = Mta("mx", r.server_address[1], dns=d.port)
    m.send("ann@example.org", [f"u@silent{i}.test" for i in range(14)] + ["u@broken.test"], message("later"))
    time.sleep(0.2)
    start = time.time()
    m.send("ann@example.org", ["u@backup.test", "u@plain.test", "u@big.test"], message("now"))
    r.wait_for(3)
    assert time.time() - start < 2, "silent name servers held up other domains"
    assert sorted(to[0] for _, to, _ in r.mail) == ["u@backup.test", "u@big.test", "u@plain.test"]
    assert ("big.test", "MX", True) in d.log
    m.send("ann@example.org", ["u@null.test", "u@missing.test", "u@empty.test"], message("never"))
    end = time.time() + 5
    while len(m.events("bounced")) < 3 and time.time() < end:
        time.sleep(0.05)
    why = {e["to"]: e["why"] for e in m.events("bounced")}
    assert why.keys() == {"u@null.test", "u@missing.test", "u@empty.test"}, why
    assert "does not take mail" in why["u@null.test"] and "does not exist" in why["u@missing.test"] and "no address" in why["u@empty.test"]
    assert {e["to"] for e in m.events("deferred")} >= {"u@broken.test"} and not m.events("expired")
    # Lookups that are still waiting, over UDP or for a TCP connection, do not hold up a stop.
    d.close_tcp()
    m.send("ann@example.org", ["u@silent0.test", "u@deaf.test"], message("later"))
    time.sleep(0.3)
    start = time.time()
    m.stop()
    assert time.time() - start < 1.5, f"stopping took {time.time() - start:.1f}s"


def test_sources():
    """Mail leaves from the addresses of its pool, in their shares, with their names."""
    exercise_sources("sources")


def test_worker_sources():
    """Each worker honors the same pool weights, address family and EHLO rules."""
    exercise_sources("worker-sources", top="workers = 4\n", env={"BLOOD_THREADS": "8"})


def exercise_sources(name, **options):
    r = Receiver(free_port())
    m = Mta(name, r.server_address[1], **options, extra="""
        [[source]]
        name = "a"
        ipv4 = "127.0.0.2"
        ehlo = "a.out.test"
        [[source]]
        name = "b"
        ipv4 = "127.0.0.3"
        [[source]]
        name = "news"
        ipv4 = "127.0.0.4"
        [[source]]
        name = "six"
        ipv6 = "::1"
        [[source]]
        name = "gone"
        ipv4 = "192.0.2.1"
        [[pool]]
        sources = { a = 1, b = 3 }
        [[pool]]
        sources = { news = 1 }
        sender_domains = ["News.test"]
        [[pool]]
        sources = { six = 1 }
        sender_domains = ["six.test"]
        [[pool]]
        sources = { gone = 1 }
        sender_domains = ["gone.test"]
        """)
    with smtplib.SMTP("127.0.0.1", m.port, timeout=10) as c:
        for i in range(200):
            c.sendmail("ann@example.org", [f"u{i}@one.test"], message("x"))
        c.sendmail("ann@news.test", ["u@one.test"], message("x"))
    r.wait_for(201)
    shares = {who: r.clients.count(who) for who in set(r.clients)}
    assert shares.pop(("127.0.0.4", "mx.bloodmta.test")) == 1
    assert set(shares) == {("127.0.0.2", "a.out.test"), ("127.0.0.3", "mx.bloodmta.test")} and 25 <= shares[("127.0.0.2", "a.out.test")] <= 80, shares
    assert {e["source"] for e in m.events("delivered")} == {"a", "b", "news"}
    # An address that cannot be used holds up only its own mail, and the log says why.
    for sender, why in [("ann@six.test", "source six has no address of the kind"), ("ann@gone.test", "cannot send from this source address")]:
        m.send(sender, ["u@one.test"], message("x"))
        for _ in range(500):
            if any(why in e["why"] for e in m.events("deferred")):
                break
            time.sleep(0.01)
        assert any(why in e["why"] for e in m.events("deferred")), m.text()[-600:]
    m.send("ann@example.org", ["u@one.test"], message("x"))
    r.wait_for(202)
    m.stop()


def test_providers():
    """All the servers of a provider share its limits, and other mail is not held up by them."""
    def zone(name, host, address):
        return {(name, "MX"): [(1, host)], (host, "A"): [address], (host, "AAAA"): []}

    zones = {}
    for i in range(6):
        zones |= zone(f"d{i}.test", f"mx{i}.big.test", "127.0.0.2")
    zones |= zone("slow.test", "mx.slow.test", "127.0.0.3") | zone("other.test", "mx.other.test", "127.0.0.4")
    port = free_port()
    big, slow, other = [Receiver(port, host=f"127.0.0.{n}") for n in (2, 3, 4)]
    m = Mta("providers", port, dns=FakeDns(zones).port, extra="""
        [[provider]]
        name = "big"
        mx = ["big.test"]
        connections = 2
        messages_per_connection = 5
        [[provider]]
        name = "slow"
        domains = ["slow.test"]
        message_rate = "6/h"
        """)
    start = time.time()
    with smtplib.SMTP("127.0.0.1", m.port, timeout=10) as c:
        for i in range(120):
            c.sendmail("ann@example.org", [f"u{i}@d{i % 6}.test", f"u{i}@slow.test"], message("x"))
        c.sendmail("ann@example.org", ["u@other.test"], message("x"))
    other.wait_for(1)
    big.wait_for(120)
    assert big.peak <= 2 and big.connections >= 24, (big.peak, big.connections)
    # One message now, the next in ten minutes, and no visits in between.
    time.sleep(max(0, start + 2 - time.time()))
    assert len(slow.mail) == 1 and slow.connections == 1, (len(slow.mail), slow.connections)
    m.stop()


def test_source_with_ipv6():
    """Of a domain's servers, only those that the source can reach with its own address are used."""
    r = Receiver(free_port(), host="::1")
    d = FakeDns({("x.test", "MX"): [(1, "mapped.test"), (2, "four.test"), (3, "six.test")], ("mapped.test", "AAAA"): ["::ffff:127.0.0.1"],
                 ("mapped.test", "A"): [], ("four.test", "A"): ["127.0.0.1"], ("four.test", "AAAA"): [], ("six.test", "AAAA"): ["::1"], ("six.test", "A"): []})
    four = Receiver(r.server_address[1])
    m = Mta("source6", r.server_address[1], dns=d.port, extra="""
        [[source]]
        name = "six"
        ipv6 = "::1"
        ehlo = "six.out.test"
        [[pool]]
        sources = { six = 1 }
        """)
    m.send("ann@example.org", ["u@x.test"], message("x"))
    r.wait_for(1)
    assert r.clients == [("::1", "six.out.test")] and not four.mail
    m.stop()


def test_mx_cannot_point_at_ourselves():
    r = Receiver(free_port())
    d = FakeDns({("evil.test", "MX"): [(10, "local.test")], ("local.test", "A"): ["127.0.0.1", "0.0.0.0"], ("local.test", "AAAA"): ["::1"]})
    m = Mta("evil", r.server_address[1], dns=d.port, local="false")
    m.send("ann@example.org", ["u@evil.test"], message("x"))
    end = time.time() + 5
    while not m.events("bounced") and time.time() < end:
        time.sleep(0.05)
    assert len(m.events("bounced")) == 1 and not r.mail
    m.stop()


def certificate(name):
    """A self-signed certificate for a host name: paths of the certificate and its key."""
    cert, key = os.path.join(WORK, name + ".cert"), os.path.join(WORK, name + ".key")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2", "-keyout", key,
                    "-out", cert, "-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}"], check=True, capture_output=True)
    return cert, key


def server_context(name):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*certificate(name))
    return context


def test_tls_in():
    r = Receiver(free_port())
    cert, key = certificate("mx.bloodmta.test")
    m = Mta("tls-in", r.server_address[1], extra=f'[tls]\ncert_file = "{cert}"\nkey_file = "{key}"\n')
    trust = ssl.create_default_context(cafile=cert)
    trust.check_hostname = False
    big = message("big", ("z" * 98 + "\r\n") * 50_000)
    for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        trust.minimum_version = trust.maximum_version = version
        with smtplib.SMTP("127.0.0.1", m.port, timeout=10) as c:
            c.starttls(context=trust)
            for text in (message(version.name), big):
                c.sendmail("ann@example.org", ["bob@one.test"], text)
    got = [body for _, _, body in r.wait_for(4)]
    assert sorted(map(without_trace, got)) == sorted(t.encode() for t in [message("TLSv1_2"), big, message("TLSv1_3"), big])
    assert all(b" with ESMTPS id " in body.split(b"\r\n\r\n")[0] for body in got)
    # Whoever talks nonsense instead of TLS is cut off, and nobody else notices.
    s, f = m.talk()
    s.sendall(b"STARTTLS\r\n")
    assert f.readline().startswith(b"220")
    s.sendall(b"MAIL FROM:<a@b.test>\r\n" * 20)
    f.read()
    m.send("ann@example.org", ["bob@one.test"], message("plain"))
    r.wait_for(5)
    m.stop()


def test_tls_out():
    big = message("big", ("z" * 98 + "\r\n") * 50_000)
    r = Receiver(free_port(), server_context("whoever.test"))
    m = Mta("tls-out", r.server_address[1])
    m.send("ann@example.org", ["u@one.test"], message("small"))
    m.send("ann@example.org", ["u@one.test"], big)
    r.wait_for(2)
    assert sorted(without_trace(b) for _, _, b in r.mail) == sorted([message("small").encode(), big.encode()]) and set(r.secured) == {"TLSv1.3"}
    m.stop()
    # A server whose TLS is broken still gets its mail, without.
    for how in ("broken", "eager"):
        r = Receiver(free_port(), how)
        m = Mta("tls-" + how, r.server_address[1])
        m.send("ann@example.org", ["u@one.test"], message("fallback"))
        r.wait_for(1)
        assert r.secured == [False] and not m.events("deferred"), m.text()
        m.stop()


def test_tls_required_and_verified():
    def outcome(name, mode, tls, trusted=None):
        """Whether a message to `good.test` arrives, and with which TLS."""
        r = Receiver(free_port(), tls)
        d = FakeDns({("x.test", "MX"): [(1, "good.test")], ("good.test", "A"): ["127.0.0.1"]})
        m = Mta(name, r.server_address[1], dns=d.port, top=f'outbound_tls = "{mode}"\n', env={"SSL_CERT_FILE": trusted or "/dev/null"})
        m.send("ann@example.org", ["u@x.test"], message("x"))
        end = time.time() + 5
        while not r.mail and not m.events("deferred") and time.time() < end:
            time.sleep(0.02)
        why = m.events("deferred")[0]["why"] if m.events("deferred") else ""
        m.stop()
        return r.secured, why

    good, wrong = server_context("good.test"), server_context("other.test")
    trust = os.path.join(WORK, "trust.pem")
    with open(trust, "w") as f:
        f.write(open(os.path.join(WORK, "good.test.cert")).read() + open(os.path.join(WORK, "other.test.cert")).read())
    got, why = outcome("req-none", "required", None)
    assert got == [] and "does not offer TLS" in why, (got, why)
    for how in ("broken", "eager"):
        got, why = outcome("req-" + how, "required", how)
        assert got == [] and why, (got, why)
    assert outcome("req-ok", "required", wrong)[0] == ["TLSv1.3"]
    assert outcome("ver-ok", "verified", good, trust)[0] == ["TLSv1.3"]
    got, why = outcome("ver-untrusted", "verified", good)
    assert got == [] and "certificate" in why, (got, why)
    got, why = outcome("ver-wrong", "verified", wrong, trust)
    assert got == [] and "certificate" in why, (got, why)
    assert outcome("off", "off", good)[0] == [False]


def test_verified_relay():
    name = "edge.relay.test"
    good = server_context(name)
    wrong = server_context("wrong.relay.test")
    trust = os.path.join(WORK, "relay-trust.pem")
    with open(trust, "wb") as target:
        for host in (name, "wrong.relay.test"):
            with open(os.path.join(WORK, host + ".cert"), "rb") as cert:
                shutil.copyfileobj(cert, target)

    def trial(label, context, anchors, workers, reason=None):
        names = []
        if context:
            context.set_servername_callback(lambda conn, host, ctx: names.append(host))
        top = f'workers = {workers}\noutbound_tls = "verified"\nsmart_host_name = "EDGE.Relay.Test"\n'
        with Receiver(0, context) as sink:
            m = Mta("relay-" + label, sink.server_address[1], top=top, env={"SSL_CERT_FILE": anchors})
            try:
                m.send("ann@example.org", ["bob@recipient.test"], message(label))
                if reason:
                    deadline = time.monotonic() + 5
                    while not m.events("deferred") and time.monotonic() < deadline:
                        time.sleep(.01)
                    assert not sink.mail and not m.events("delivered"), m.text()
                    assert any(reason in event["why"] for event in m.events("deferred")), m.text()
                else:
                    assert without_trace(sink.wait_for(1)[0][2]) == message(label).encode()
                    assert sink.secured == ["TLSv1.3"]
                if context:
                    assert names and set(names) == {name}, names
            finally:
                m.stop()
                m.log.close()
                sink.shutdown()

    trial("ok", good, trust, 1)
    trial("workers", good, trust, 2)
    trial("mismatch", wrong, trust, 1, "certificate")
    trial("untrusted", good, "/dev/null", 1, "certificate")
    trial("no-tls", None, trust, 1, "does not offer TLS")


def test_bad_configurations():
    good = f'hostname = "mx.test"\nlisten = ["127.0.0.1:2525"]\nspool = "{WORK}/x"\nsmart_host = "127.0.0.1"\n'
    path = os.path.join(WORK, "bad.toml")
    junk = os.path.join(WORK, "junk.pem")
    open(junk, "w").write("hello")

    def check(text):
        with open(path, "w") as f:
            f.write(text)
        done = subprocess.run([BIN, "check", path], capture_output=True, text=True, timeout=10)
        return done.returncode, done.stderr

    assert check(good)[0] == 0, check(good)
    SOURCE, POOL = '[[source]]\nname = "a"\n', "[[pool]]\nsources = { a = 1 }\n"
    PROVIDER = '[[provider]]\nname = "p"\nmx = ["p.test"]\n'
    fine = "default_providers = false\n" + SOURCE + POOL + PROVIDER + 'message_rate = "5/day"\n[[provider]]\nname = "Yahoo"\nconnections = 3\n'
    assert check(good + fine)[0] == 1 and check(good + fine.replace("default_providers = false", ""))[0] == 0, check(good + fine)
    assert check(good + 'relay_from = ["10.0.0.0/8", "::1", "192.0.2.7"]\n[limits]\nconnections = 5\n')[0] == 0
    for extra in ["limits = 42", 'retry = "fast"', 'relay_from = ["10.0.0.0/99"]', 'relay_from = ["garbage"]', "remote_port = 0", "max_inbound = 0",
                  "max_message = 0", "max_message = 900000000", "[limits]\nconnections = 0", "typo = 1", "[limits]\ntypo = 1", "dkim = 3",
                  f'[[dkim]]\ndomain = "a.test"\nselector = "s"\nkey_file = "{junk}"', '[[dkim]]\ndomain = "a.test"', "x = = 1",
                  "dns = 1", 'outbound_tls = "maybe"', f'[tls]\ncert_file = "{junk}"\nkey_file = "{junk}"', "[tls]", '[dns]\nservers = ["x"]',"[dns]\nallow_local_delivery = 1",
                  SOURCE, SOURCE + SOURCE + POOL, POOL, SOURCE + "[[pool]]\nsources = { b = 1 }", SOURCE + "[[pool]]\nsources = { a = 0 }", SOURCE + POOL + POOL,
                  SOURCE + "[[pool]]\nsources = [\"a\"]", SOURCE + 'ipv4 = "x"\n' + POOL, SOURCE + 'ipv4 = "::1"\n' + POOL, SOURCE + "[[pool]]\nsources = { a = 1 }\nsender_domains = []", "source = [1]",
                  PROVIDER + PROVIDER, PROVIDER + PROVIDER.replace('"p"', '"P"'), '[[provider]]\nname = "p"', PROVIDER + "connections = 0", 'default_providers = "x"', PROVIDER.replace("p.test", "a b"),
                  *(PROVIDER + f'message_rate = {r}' for r in ['"5"', '"0/s"', '"5/week"', "5", '"x/s"', '"5/s/s"', '"-1/s"', '""']),
                  SOURCE.replace('"a"', '"a.b"') + '[[pool]]\nsources = { "a.b" = 1 }',
                  *(SOURCE + f'{k} = "{v}"\n' + POOL for k, v in [("ipv4", ""), ("ipv4", "0.0.0.0"), ("ipv4", "224.0.0.1"), ("ipv4", "255.255.255.255"),
                                                                 ("ipv6", ""), ("ipv6", "::"), ("ipv6", "fe80::1"), ("ipv6", "ff02::1"), ("ipv6", "::ffff:127.0.0.1")]), SOURCE + 'ehlo = "a b"\n' + POOL,
                  SOURCE + 2 * (POOL + 'sender_domains = ["A.test"]\n'), "source = 1", '[[source]]\nipv4 = "127.0.0.2"\n' + POOL]:
        code, said = check(good + extra + "\n")
        assert code == 1 and "fine" not in said, (extra, said)
    assert check(good.replace("127.0.0.1:2525", "not-an-address"))[0] == 1


# These measure time, CPU or memory, so they run alone.
ALONE = {"test_a_client_that_does_not_read", "test_rate_limit", "test_dropped_clients_give_memory_back", "test_stop_with_a_talkative_client"}


def run(name):
    started = time.time()
    try:
        globals()[name]()
        print(f"ok   {name} ({time.time() - started:.1f}s)", flush=True)
        return True
    except Exception as e:
        print(f"FAIL {name}: {type(e).__name__}: {e}", flush=True)
        return False


def cleanup_servers():
    for process in servers:
        if process.poll() is None:
            process.kill()
            process.wait()


if __name__ == "__main__":
    only = sys.argv[2] if len(sys.argv) > 2 else ""
    names = [n for n in list(globals()) if n.startswith("test_") and only in n]
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(run, [n for n in names if n not in ALONE]))
    results += [run(n) for n in names if n in ALONE]
    cleanup_servers()
    if all(results):
        shutil.rmtree(WORK)
    else:
        print(f"logs are in {WORK}")
    sys.exit(0 if results and all(results) else 1)
