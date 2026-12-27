"""Strict 201 diagnostic. One blocking loopback socket and an independent SMTP receiver.

Use the reserved_http.py variant of serial_http.py and the same CLI as
epyc_split.py. The regular measure() still parses and checks each receipt
before the next POST. Only the transport and report metadata change.
"""
import argparse
import asyncio
from contextlib import asynccontextmanager
import os
from pathlib import Path
import socket
from time import monotonic
from unittest.mock import patch
from urllib.parse import urlsplit

import epyc_split

bench = epyc_split.bench
require = bench.require


class BlockingSession:
    """A single persistent connection. No redirects, retries or pipelining."""

    def __init__(self, headers):
        self.headers = headers
        self.sock = None
        self.active = False

    async def __aenter__(self):
        # asyncio.timeout cannot interrupt a blocking socket operation.
        self.trial_deadline = monotonic() + 180
        return self

    async def __aexit__(self, *exc):
        if self.sock is not None:
            self.sock.close()

    def connect(self, url):
        target = urlsplit(url)
        require(target.scheme == "http" and target.hostname == bench.HOST and target.port
                and url == f"http://{bench.HOST}:{target.port}{target.path}"
                and target.path in ("/api/inject/v1", "/v1/submissions"), "expected loopback injection")
        self.url = url
        fields = {"Host": target.netloc, **self.headers}
        lines = [f"POST {target.path} HTTP/1.1", *(f"{k}: {v}" for k, v in fields.items())]
        self.prefix = ("\r\n".join(lines) + "\r\n").encode("ascii")
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock.settimeout(90)
        self.sock.connect((bench.HOST, target.port))

    def receive(self, deadline):
        # A normal reply fits one recv. An extra byte after the response
        # is never part of a second transaction on this serial connection.
        data = self.sock.recv(65536)
        require(data, "empty HTTP response")
        while b"\r\n\r\n" not in data:
            require(len(data) < 65536, "oversize response header")
            data += self.more(65540 - len(data), deadline)
        head, _, body = data.partition(b"\r\n\r\n")
        require(len(head) <= 65536, "oversize response header")
        lines = head.decode("ascii").split("\r\n")
        proto, status, _ = lines[0].split(" ", 2)
        result = bench.CIMultiDict()
        for field in lines[1:]:
            name, value = field.split(":", 1)
            require(name and name.strip() == name, "malformed response header")
            result.add(name, value.strip())
        require(proto == "HTTP/1.1" and "Transfer-Encoding" not in result
                and "Content-Encoding" not in result
                and all(part.strip().lower() != "close" for v in result.getall("Connection", [])
                        for part in v.split(","))
                and len(result.getall("Content-Length", [])) == 1
                and result["Content-Length"].isdigit(), "unsupported response framing")
        size = int(result["Content-Length"])
        require(len(body) <= size <= 1 << 20, "bad length")
        if len(body) < size:
            body = bytearray(body)
            while len(body) < size:
                body.extend(self.more(size - len(body), deadline))
            body = bytes(body)
        return bench.Response(int(status), result, body)

    def more(self, limit, deadline):
        left = deadline - monotonic()
        if left <= 0:
            raise TimeoutError("HTTP response timeout")
        self.sock.settimeout(left)
        try:
            chunk = self.sock.recv(limit)
        finally:
            self.sock.settimeout(90)
        require(chunk, "truncated HTTP response")
        return chunk

    @asynccontextmanager
    async def post(self, url, *, data, headers, allow_redirects):
        require(not self.active and not allow_redirects, "expected serial HTTP")
        self.active = True
        try:
            start = monotonic()
            deadline = min(start + 90, self.trial_deadline)
            if deadline <= start:
                raise TimeoutError("HTTP trial timeout")
            if self.sock is None:
                self.connect(url)
            require(url == self.url, "endpoint changed")
            more = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
            head = self.prefix + f"{more}Content-Length: {len(data)}\r\n\r\n".encode("ascii")
            self.sock.sendall(head + data)
            response = self.receive(deadline)
            if monotonic() > deadline:
                raise TimeoutError("HTTP response timeout")
            yield response
        finally:
            self.active = False


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("bloodmta", "kumod", "root", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--full", action="store_true", help="run all six cases")
    o = parser.parse_args()
    o.mode, o.smoke, o.timeout = 201, False, 180
    os.umask(0o077)
    if not o.full:
        bench.LABELS = ["text", "html"]
    original_inputs, original_save = bench.inputs, bench.compare.save

    def inputs(programs):
        return original_inputs(programs | {"split_receiver": Path(epyc_split.__file__),
                                          "blocking_client": Path(__file__)})

    def save(path, report):
        report.update(http_transport="blocking_socket", smtp_receiver="independent", reserved_journal=True)
        original_save(path, report)

    with patch.object(bench, "Receiver", epyc_split.Independent), \
            patch.object(asyncio, "start_server", epyc_split.proxy), \
            patch.object(bench, "Session", BlockingSession), \
            patch.object(bench, "inputs", inputs), patch.object(bench.compare, "save", save):
        bench.uvloop.run(bench.run(o))
