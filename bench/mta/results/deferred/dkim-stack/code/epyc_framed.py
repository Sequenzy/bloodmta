"""Strict 201 transport diagnostic with one persistent blocking HTTP socket.

Both clients preassemble request bytes from the same runner inputs. The standard
measure loop still verifies each response before submitting the next message.
A cached header is accepted only on an exact byte match and exact body length.
"""
import argparse
import asyncio
import os
from pathlib import Path
from time import monotonic
from unittest.mock import patch

from epyc_client import BlockingSession, bench, epyc_split, require


class Framed(BlockingSession):
    def __init__(self, headers):
        super().__init__(headers)
        self.index = 0
        self.cached = None

    def post(self, url, *, data, headers, allow_redirects):
        require(not self.active and not allow_redirects and url == self.endpoint, "request order")
        payload, extra, frame = self.frames[self.index]
        require(payload is data and extra == headers, "unexpected request")
        self.index += 1
        self.active = True
        if self.sock is None:
            self.connect(url)
        self.sock.sendall(frame)
        return self

    async def __aenter__(self):
        if not self.active:
            return await super().__aenter__()
        deadline = min(monotonic()+90, self.trial_deadline)
        data = self.sock.recv(65536)
        if self.cached and len(data) == self.cached[0] and data.startswith(self.cached[1]):
            _, prefix, status, headers = self.cached
            result = bench.Response(status, headers, data[len(prefix):])
        else:
            result = self.parse_reply(data, deadline)
        require(monotonic() <= deadline, "HTTP timeout")
        return result

    async def __aexit__(self, *exc):
        if self.active and exc[0] is None:
            self.active = False
        else:
            await super().__aexit__(*exc)

    def parse_reply(self, data, deadline):
        require(data, "empty HTTP response")
        while b"\r\n\r\n" not in data:
            require(len(data) < 65536, "oversize response header")
            data += self.more(65540-len(data), deadline)
        head, _, body = data.partition(b"\r\n\r\n")
        require(len(head) <= 65536, "oversize response header")
        lines = head.decode("ascii").split("\r\n")
        proto, status, _ = lines[0].split(" ", 2)
        headers = bench.CIMultiDict()
        for field in lines[1:]:
            name, value = field.split(":", 1)
            require(name and name.strip() == name, "malformed response")
            headers.add(name, value.strip())
        require(proto == "HTTP/1.1" and "Transfer-Encoding" not in headers and
                "Content-Encoding" not in headers and len(headers.getall("Content-Length", [])) == 1
                and headers["Content-Length"].isdigit()
                and all(part.strip().lower() != "close" for v in headers.getall("Connection", [])
                        for part in v.split(",")), "unsupported framing")
        size = int(headers["Content-Length"])
        require(len(body) <= size <= 1 << 20, "bad length")
        while len(body) < size:
            body += self.more(size-len(body), deadline)
        prefix = head + b"\r\n\r\n"
        self.cached = (len(prefix)+size, prefix, int(status), headers)
        return bench.Response(int(status), headers, body)


measure = bench.measure


async def framed(role, pid, port, requests, token, receiver, o):
    kumo = role == "kumod"
    path = "/api/inject/v1" if kumo else "/v1/submissions"
    host = f"{bench.HOST}:{port}"
    require(o.mode == 201 and not o.respond_async, "201 only")

    def session(headers):
        s = Framed(headers)
        s.endpoint = f"http://{host}{path}"
        s.frames = []
        prefix = f"POST {path} HTTP/1.1\r\nHost: {host}\r\n" + "".join(
            f"{k}: {v}\r\n" for k, v in headers.items())
        for i, body in enumerate(requests):
            extra = {} if kumo else {"Idempotency-Key": f"send-{i}"}
            head = prefix + "".join(f"{k}: {v}\r\n" for k, v in extra.items())
            frame = (head + f"Content-Length: {len(body)}\r\n\r\n").encode("ascii") + body
            s.frames.append((body, extra, frame))
        return s

    with patch.object(bench, "Session", session):
        return await measure(role, pid, port, requests, token, receiver, o)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("bloodmta", "kumod", "root", "output"):
        parser.add_argument("--"+name, required=True, type=Path)
    parser.add_argument("--full", action="store_true")
    o = parser.parse_args()
    o.mode, o.smoke, o.timeout = 201, False, 180
    os.umask(0o077)
    if not o.full:
        bench.LABELS = ["text", "html"]
    original_inputs, original_save = bench.inputs, bench.compare.save

    def inputs(programs):
        return original_inputs(programs | {"split_receiver": Path(epyc_split.__file__),
                                          "transport": Path(__file__),
                                          "base_client": Path(__file__).with_name("epyc_client.py")})

    def save(path, report):
        report.update(http_transport="preframed_blocking_socket", smtp_receiver="independent", reserved_journal=True)
        original_save(path, report)

    with patch.object(bench, "Receiver", epyc_split.Independent), \
            patch.object(asyncio, "start_server", epyc_split.proxy), \
            patch.object(bench, "measure", framed), patch.object(bench, "inputs", inputs), \
            patch.object(bench.compare, "save", save):
        bench.uvloop.run(bench.run(o))
