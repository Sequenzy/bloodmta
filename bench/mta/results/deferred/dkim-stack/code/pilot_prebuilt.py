#!/usr/bin/env python3
"""Repeat the retained 201 test with the archived prebuilt client on both MTAs.

Use --single for one key. The regular receipt/event verifier still runs, and
the receiver lives until after shutdown. The child shares the CPU allowance.
"""
import asyncio
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import patch

import pilot_bench
import pilot_single

# The older transport helpers import the v7 configuration variant by name.
# Here they use only the shared HTTP and SMTP code. Use the same
# fingerprinted serial_http.py as the retained trials, also in spawned children.
bench = pilot_bench.harness()
sys.modules["reserved_http"] = bench
import epyc_framed
import epyc_split


def run(pilot):
    base = pilot.measure
    contract = pilot.contract
    inputs = bench.inputs

    def metadata(reserved):
        pilot.require(reserved, "v9 only")
        data = contract(reserved)
        return dict(data, series=data["series"] + "-prebuilt", http_transport="preframed_blocking_socket",
                    smtp_receiver="independent")

    def fingerprints(files):
        here = Path(__file__)
        return inputs(files | {"prebuilt": here, "split_receiver": here.with_name("epyc_split.py"),
                               "transport": here.with_name("epyc_framed.py"),
                               "base_client": here.with_name("epyc_client.py")})

    async def separate(accept, *args, **kwargs):
        # The retained driver wraps receiver.accept to track its local tasks.
        # All sockets here belong to the child, which stays up through shutdown.
        return active[0]

    active = []

    def receiver(n):
        active[:] = [epyc_split.Independent(n)]
        return active[0]

    async def measure(harness, row, pid, port, requests, token, sink, cpus, hz):
        async def original(role, pid, port, requests, token, sink, options):
            return await base(harness, row, pid, port, requests, token, sink, cpus, hz)

        with patch.object(epyc_framed, "measure", original):
            return await epyc_framed.framed(row["role"], pid, port, requests, token, sink,
                                            SimpleNamespace(mode=201, respond_async=False))

    with patch.object(bench, "Receiver", receiver), patch.object(asyncio, "start_server", separate), \
            patch.object(bench, "inputs", fingerprints), patch.object(pilot, "contract", metadata), \
            patch.object(pilot, "measure", measure):
        pilot.main()


if __name__ == "__main__":
    if "--single" in sys.argv:
        sys.argv.remove("--single")
        run(pilot_single)
    else:
        run(pilot_bench)
