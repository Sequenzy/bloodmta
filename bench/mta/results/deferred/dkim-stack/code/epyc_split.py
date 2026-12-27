"""Measure the same SMTP receiver either shared with the HTTP client or in its own process."""
import asyncio
import multiprocessing
import os
from pathlib import Path
from unittest.mock import patch

import uvloop
import sys
import argparse
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"http-bundle"))
import reserved_http as bench


def sink(n, pipe):
    async def serve():
        inbox = bench.Receiver(n)
        async with await asyncio.start_server(inbox.accept, bench.HOST, 0, limit=1 << 20) as server:
            pipe.send(server.sockets[0].getsockname())
            await inbox.done.wait()
            pipe.send((getattr(inbox, "finished", None), inbox.errors))
            # Continue detecting duplicates during lookup and through server shutdown.
            await asyncio.to_thread(pipe.recv)
            pipe.send((inbox.mail, inbox.errors))
    uvloop.run(serve())


class Independent:
    def __init__(self, count):
        self.done = self
        self.sockets = [self]
        ctx = multiprocessing.get_context("spawn")
        self.pipe, end = ctx.Pipe()
        self.process = ctx.Process(target=sink, args=(count, end))
        self.process.start()
        end.close()

    async def accept(self, *_):
        raise AssertionError("all SMTP connections belong to the child")

    async def __aenter__(self):
        self.address = await asyncio.wait_for(asyncio.to_thread(self.pipe.recv), 15)
        return self

    def getsockname(self):
        return self.address

    async def wait(self):
        self.finished, self.errors = await asyncio.to_thread(self.pipe.recv)

    async def __aexit__(self, kind, value, tb):
        try:
            if kind is None:
                self.pipe.send("stopped")
                self.mail, self.errors = await asyncio.wait_for(asyncio.to_thread(self.pipe.recv), 20)
                bench.require(not self.errors, self.errors)
                self.process.join(5)
                bench.require(self.process.exitcode == 0, "receiver failed")
        finally:
            if self.process.is_alive():
                self.process.kill()
                self.process.join()
            self.pipe.close()


async def proxy(accept, *args, **kwargs):
    return accept.__self__


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("bloodmta", "kumod", "root", "output"):
        parser.add_argument("--"+name, required=True, type=Path)
    o = parser.parse_args()
    o.mode, o.smoke, o.timeout = 201, False, 180
    os.umask(0o077)
    bench.LABELS = ["text", "html"]
    original = bench.inputs
    def inputs(programs):
        return original(programs | {"split_receiver": Path(__file__)})
    with patch.object(bench, "Receiver", Independent), patch.object(asyncio, "start_server", proxy), patch.object(bench, "inputs", inputs):
        bench.uvloop.run(bench.run(o))
