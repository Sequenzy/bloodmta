"""Loopback transport regression tests for epyc_framed.py, with a scripted socket."""
from collections import deque
import unittest
from unittest.mock import Mock

from epyc_framed import Framed


class Wire:
    def __init__(self, fragments):
        self.fragments = deque(fragments)
        self.sendall = Mock()
        self.settimeout = Mock()
        self.close = Mock()

    def recv(self, size):
        if not self.fragments:
            return b""
        chunk = self.fragments.popleft()
        if len(chunk) > size:
            self.fragments.appendleft(chunk[size:])
        return chunk[:size]


HEADER = b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\n"


def client(chunks, count=1):
    session = Framed({})
    session.sock = Wire(chunks)
    session.endpoint = "http://127.0.0.1:1234/v1/submissions"
    session.frames = [(str(i).encode(), {"Idempotency-Key": f"send-{i}"}, b"frame") for i in range(count)]
    return session


def submit(session, i=0):
    data, headers, _ = session.frames[i]
    return session.post(session.endpoint, data=data, headers=headers, allow_redirects=False)


class TransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_header_cache_never_caches_a_receipt_or_hides_a_status_change(self):
        chunks = [HEADER+b"12", HEADER+b"34", HEADER.replace(b"201", b"202")+b"56",
                  HEADER.replace(b": 2", b": 3")+b"789"]
        async with client(chunks, 4) as session:
            for i, expected in enumerate([(201, b"12"), (201, b"34"), (202, b"56"), (201, b"789")]):
                async with submit(session, i) as response:
                    self.assertEqual((response.status, await response.read()), expected)
                    self.assertEqual(response.headers["Content-Length"], str(len(expected[1])))
        self.assertEqual(session.sock.sendall.call_count, 4)
        session.sock.close.assert_called_once()

    async def test_fragmented_header_and_body_after_cache_hit(self):
        chunks = [HEADER+b"12"] + [bytes([v]) for v in HEADER+b"34"]
        async with client(chunks, 2) as session:
            for i in range(2):
                async with submit(session, i) as response:
                    self.assertEqual(await response.read(), (b"12", b"34")[i])

    async def test_reject_ambiguous_truncated_or_unsupported_replies(self):
        bad = [b"", HEADER+b"1", HEADER+b"123", HEADER[:18], HEADER.replace(b": 2", b": -2"),
               HEADER.replace(b": 2", b": 1048577"), HEADER.replace(b"1.1", b"1.0")]
        for extra in (b"Content-Length: 2", b"Transfer-Encoding: chunked", b"Content-Encoding: gzip",
                      b"Connection: keep-alive, close", b" Content-Length: 2"):
            bad.append(HEADER[:-2]+extra+b"\r\n\r\n12")
        for wire in bad:
            with self.subTest(wire=wire), self.assertRaises(RuntimeError):
                async with client([wire]) as session:
                    async with submit(session):
                        self.fail("unexpected response")

    async def test_serial_order_and_key_binding(self):
        async with client([HEADER+b"12"], 2) as session:
            with self.assertRaises(RuntimeError):
                submit(session, 1)
            async with submit(session):
                with self.assertRaises(RuntimeError):
                    submit(session, 1)
            session.sock.sendall.assert_called_once()


if __name__ == "__main__":
    unittest.main()
