#!/usr/bin/env python3
"""Alternate two release builds with identical synthetic direct-MX traffic."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import http.server
import shutil
import threading
import smtplib
import socket
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import e2e
from transport_security import Policy, Resolver, context


def trial(binary, name, rpt):
    e2e.BIN = str(Path(binary).resolve())
    dns = Resolver({("example.org", "MX"): [(10, "mx.example.org")],
                    ("mx.example.org", "A"): ["127.0.0.1"]})
    cert, key = e2e.certificate("mx.example.org")
    web_cert, web_key = e2e.certificate("mta-sts.example.org")
    trust = Path(e2e.WORK, "trust.pem")
    trust.write_bytes(Path(cert).read_bytes() + Path(web_cert).read_bytes())
    web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Policy)
    web.socket = context(web_cert, web_key).wrap_socket(web.socket, server_side=True)
    web.requests, web.code = 0, 200
    web.policy = b"version: STSv1\nmode: enforce\nmx: mx.example.org\nmax_age: 86400\n"
    threading.Thread(target=web.serve_forever, daemon=True).start()
    dns.zones["_mta-sts.example.org", "TXT"] = [b"v=STSv1; id=warm"]
    dns.zones["mta-sts.example.org", "A"] = ["127.0.0.1"]
    sink = e2e.Receiver(0, tls=context(cert, key))
    sink.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    extra = f'[transport_security]\ntls_rpt = true\nmta_sts = true\nloopback_https_port = {web.server_port}\n' if rpt else ""
    m = e2e.Mta(name, sink.server_address[1], dns=dns.port, extra=extra, env={"SSL_CERT_FILE": str(trust)})

    def send(batch):
        with smtplib.SMTP("127.0.0.1", m.port, timeout=15) as client:
            for n in range(8):
                recipients = [f"u{batch}-{n}-{i}@example.org" for i in range(64)]
                assert not client.sendmail("", recipients, e2e.message("synthetic", "a" * 800 + "\r\n"))

    try:
        send(0)
        sink.wait_for(512)
        cpu = m.cpu()
        then = time.monotonic()
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(send, range(1, 9)))
        sink.wait_for(4608, seconds=30)
        elapsed = time.monotonic() - then
        print(name, round(4096 / elapsed), round((m.cpu() - cpu) * 1e6 / 4096, 2), flush=True)
        assert any(t == "TXT" for _, t, _ in dns.log) == rpt
        assert web.requests == int(rpt) and all(sink.secured)
        m.stop()
    finally:
        e2e.cleanup_servers()
        m.log.close()
        dns.close()
        web.shutdown()
        web.server_close()
        sink.shutdown()
        sink.server_close()
        shutil.rmtree(m.dir)


if __name__ == "__main__":
    try:
        for i in range(5):
            pair = [(sys.argv[1], "base", False), (sys.argv[2], "off", False)]
            for args in (reversed(pair) if i % 2 else pair):
                trial(*args)
            trial(sys.argv[2], "warm", True)
    finally:
        shutil.rmtree(e2e.WORK)
