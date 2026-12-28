#!/usr/bin/env python3
"""Compare durable native HTTP to SMTP delivery in a private Linux network namespace."""
import argparse
import asyncio
from contextlib import AsyncExitStack
from functools import partial
import hashlib
from itertools import product
import json
import os
from pathlib import Path
import platform
import re
import socket
from statistics import median
import subprocess
import time
from unittest.mock import patch

import http_groups as groups

require = groups.require
MODES = ("sparse", "mixed", "saturated")
WIDTH = 8


class TimedMail(dict):
    """The pilot receiver inserts a complete SMTP DATA body just before its 250 reply."""

    def __init__(self, recipients):
        super().__init__()
        self.arrived = {}
        self.ready = {to: asyncio.Event() for to in recipients}

    def __setitem__(self, to, body):
        require(to in self.ready and to not in self, "unexpected or duplicate SMTP recipient")
        self.arrived[to] = time.perf_counter()
        super().__setitem__(to, body)
        self.ready[to].set()


def pinned_cpus(pid):
    """Snapshot singleton thread masks. The order here cannot identify worker roles."""
    pinned = []
    for task in Path(f"/proc/{pid}/task").iterdir():
        try:
            mask = os.sched_getaffinity(int(task.name))
        except ProcessLookupError:
            continue
        if len(mask) == 1:
            pinned.extend(mask)
    return sorted(pinned)


def latencies(starts, responses, arrivals, indices):
    result = {"count": len(indices)}
    for label, ends in (("http", responses), ("smtp", arrivals),
                        ("confirmed", [max(a, b) for a, b in zip(responses, arrivals, strict=True)])):
        samples = sorted(1e6 * (ends[i] - starts[i]) for i in indices)
        require(samples[0] >= 0, "completion before submission")
        result[label + "_p50_us"] = median(samples)
        result[label + "_p99_us"] = samples[(99 * len(samples) - 1) // 100]
    return result


async def drive(mode, n, submit):
    """A sparse send and a complete mixed burst drain before the next phase."""
    if mode == "saturated":
        async def lane(j):
            for i in range(j, n, WIDTH):
                await submit(j, i, False)

        async with asyncio.TaskGroup() as group:
            for j in range(WIDTH):
                group.create_task(lane(j))
        return

    if mode == "sparse":
        for i in range(n):
            await submit(0, i, True)
        return

    require(mode == "mixed", "unknown load mode")
    for start in range(0, n, WIDTH * 2):
        for i in range(start, min(start + WIDTH, n)):
            await submit(0, i, True)
        async with asyncio.TaskGroup() as group:
            for i in range(start + WIDTH, min(start + WIDTH * 2, n)):
                group.create_task(submit(i - start - WIDTH, i, True))


def split_counts(data, count):
    values = {}
    for key in ("pairs", "backoffs"):
        name = f"blodmta_parallel_dkim_{key}".encode()
        # Count malformed duplicates too. Ignore TYPE comments and unrelated gauges.
        matches = [line for line in data.splitlines() if re.match(rb"\s*" + name + rb"\b", line)]
        require(len(matches) == 1, "missing or duplicate parallel DKIM gauge")
        sample = re.fullmatch(name + rb" (0|[1-9][0-9]{0,19})", matches[0])
        require(sample is not None, "invalid parallel DKIM gauge")
        values["parallel_" + key] = int(sample[1])
    require(values["parallel_backoffs"] <= values["parallel_pairs"] <= count, "invalid split counts")
    return values


async def measure(bench, pid, port, bodies, token, receiver, clients, route, *, mode, parallel=False):
    require(route == "native", "expected native receipts")
    url = f"http://{bench.HOST}:{port}{groups.ROUTES[route]}"
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    recipients = [json.loads(body)["recipients"][0]["email"] for body in bodies]
    hashes = [hashlib.sha256(body).hexdigest() for body in bodies]
    n = len(bodies)
    require(len(set(recipients)) == len(set(hashes)) == n, "non-unique workload")
    receiver.mail = mail = TimedMail(recipients)
    seen = set()
    receipts = [None] * n
    starts = [None] * n
    responses = [None] * n
    pinned = pinned_cpus(pid)

    async def submit(lane, i, wait):
        starts[i] = time.perf_counter()
        async with sessions[lane].post(url, data=bodies[i], headers={"Idempotency-Key": f"send-{i}"},
                                       allow_redirects=False) as response:
            raw = await response.read()
            responses[i] = time.perf_counter()
            receipts[i] = groups.evidence.check_response(response.status, raw, False, hashes[i], seen)
        if wait:
            await mail.ready[recipients[i]].wait()

    async def watch_receiver():
        # A rejected SMTP transaction sets done without delivering its recipient's body.
        await receiver.done.wait()
        require(not receiver.errors, "SMTP receiver error")

    async with AsyncExitStack() as stack:
        sessions = [await stack.enter_async_context(bench.Session(headers)) for _ in range(clients)]
        try:
            async with asyncio.TaskGroup() as group:
                group.create_task(watch_receiver())
                before, initial_bytes = bench.counters(pid)
                begin = time.perf_counter()
                await drive(mode, n, submit)
        except ExceptionGroup as errors:
            # Keep the original receipt or sink diagnostic in the saved report.
            if len(errors.exceptions) == 1:
                raise errors.exceptions[0] from None
            raise
        cpu, written = bench.counters(pid)
    require(not receiver.errors and len(mail) == len(seen) == n, "incomplete delivery")
    accepted = max(responses)
    elapsed = max(accepted, receiver.finished) - begin
    arrivals = [mail.arrived[to] for to in recipients]
    result = dict(confirmed=n / elapsed, accept=n / (accepted - begin), seconds=elapsed,
                  cpu_us=(cpu - before) / 1000 / n, cpu_cores=(cpu - before) / 1e9 / elapsed,
                  write_bytes=(written - initial_bytes) / n, rss=bench.load.memory_bytes(pid, "VmHWM") / 2**20,
                  pinned_cpus=pinned)
    if parallel:
        async with bench.Session(headers) as client:
            async with client.get(f"http://{bench.HOST}:{port}/v1/metrics", allow_redirects=False) as response:
                require(response.status == 200, "parallel DKIM metrics unavailable")
                result.update(split_counts(await response.read(), n))
    result.update(latencies(starts, responses, arrivals, range(n)))
    if mode == "mixed":
        result["phases"] = {
            label: latencies(starts, responses, arrivals, [i for i in range(n) if i // WIDTH % 2 == phase])
            for phase, label in enumerate(("sparse", "burst"))
        }
    return result, receipts


def configure(original, cpus, parallel, work, *args):
    command = original(work, *args)
    config = work / "config.toml"
    contents = config.read_text()
    marker = "sign_on_delivery = true\n"
    require(contents.count(marker) == 1 and "delivery_cpus" not in contents and "parallel_dkim" not in contents,
            "unexpected signing template")
    extra = f"delivery_cpus = {json.dumps(cpus)}\n" if cpus else ""
    if parallel:
        extra += "parallel_dkim = true\n"
    if extra:
        config.write_text(contents.replace(marker, marker + extra))
    return command


async def compare(bench, args):
    root = args.root.resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    programs = {role: getattr(args, role).resolve(strict=True) for role in ("baseline", "candidate")}
    inputs = dict(programs, driver=Path(__file__), groups=groups.HERE, evidence=Path(groups.evidence.__file__),
                  fixtures=Path(bench.__file__), load=Path(bench.load.__file__), compare=Path(bench.compare.__file__))
    hashes = bench.inputs(inputs)
    require(args.parallel_dkim or hashes["baseline"] != hashes["candidate"], "expected different binaries")
    cpus = sorted(os.sched_getaffinity(0))
    require(set(args.delivery_cpus).issubset(cpus), "requested CPU outside inherited mask")
    report = dict(complete=False, started=bench.compare.now(), route="native", messages=args.messages,
                  modes=args.mode, rounds=args.rounds, cases=args.case, sha256=hashes, cpus=cpus,
                  delivery_cpus=args.delivery_cpus, candidate_parallel_dkim=args.parallel_dkim,
                  architecture=platform.machine(), kernel=platform.release(), python=platform.python_version(),
                  filesystem=subprocess.check_output(["stat", "-f", "-c", "%T", root], text=True).strip(), trials=[])
    with args.output.open("x"):
        pass
    save = bench.compare.save
    save(args.output, report)
    try:
        keys = [bench.load.signing_key(), bench.load.signing_key()]
        schedule = groups.schedule(product(args.mode, args.case), args.rounds)
        for pair, ((mode, case), number, order) in enumerate(schedule):
            clients = 1 if mode == "sparse" else WIDTH
            profile, signatures = case.split(":")
            expected = [bench.message(profile, pair * args.messages + i) for i in range(args.messages)]
            for role in order:
                parallel = role == "candidate" and args.parallel_dkim
                row = dict(mode=mode, case=case, round=number, bin=role, clients=clients,
                           parallel_dkim=parallel, ok=False)
                report["trials"].append(row)
                save(args.output, report)
                require(sorted(os.sched_getaffinity(0)) == cpus, "changed CPU mask")
                # Trials run serially. Scope both hooks to this one disposable relay.
                config = partial(configure, bench.configure, args.delivery_cpus, parallel)
                with patch.object(bench, "configure", config), patch.object(groups, "measure", partial(measure, mode=mode, parallel=parallel)):
                    row.update(await groups.trial(bench, programs[role], root, expected, keys[:int(signatures)],
                                                  clients, "native"))
                require(set(args.delivery_cpus).issubset(row["pinned_cpus"]), "requested CPU missing from worker masks")
                row["ok"] = True
                save(args.output, report)
                print(mode, case, number, role, round(row["confirmed"], 1), flush=True)
        require(hashes == bench.inputs(inputs), "inputs changed")
        report.update(complete=True, finished=bench.compare.now())
    except BaseException as exc:
        report["error"] = groups.evidence.diagnostic(exc)
        raise
    finally:
        save(args.output, report)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("baseline", "candidate", "root", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--messages", type=int, default=256)
    parser.add_argument("--case", action="append", choices=groups.CASES, help="repeatable, default text:2")
    parser.add_argument("--mode", action="append", choices=MODES, help="repeatable, default all modes")
    parser.add_argument("--parallel-dkim", action="store_true", help="enable api.parallel_dkim on the candidate only")
    parser.add_argument("--delivery-cpus", help="ordered loop and signer CPUs for both builds, comma-separated IDs 0–1023")
    args = parser.parse_args(argv)
    args.mode = args.mode or list(MODES)
    args.case = args.case or ["text:2"]
    if len(set(args.case)) != len(args.case) or len(set(args.mode)) != len(args.mode):
        parser.error("duplicate case or mode")
    minimum = max({"sparse": 1, "mixed": 2 * WIDTH, "saturated": WIDTH}[mode] for mode in args.mode)
    if not (minimum <= args.messages <= 1024 and args.rounds >= 1):
        parser.error(f"use {minimum}–1024 messages and positive rounds")
    cpus = []
    if args.delivery_cpus is not None:
        fields = [field.strip() for field in args.delivery_cpus.split(",")]
        if not all(re.fullmatch(r"[0-9]{1,4}", field) for field in fields):
            parser.error("expected a comma-separated list of CPU IDs from 0 to 1023")
        cpus = list(map(int, fields))
        if not (2 <= len(cpus) <= 17 and len(set(cpus)) == len(cpus) and max(cpus) <= 1023):
            parser.error("specify one loop and 1–16 distinct signer CPUs from 0 to 1023")
    args.delivery_cpus = cpus
    return args


def main():
    args = parse_args()
    if "BLOOD_THREADS" in os.environ or [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise SystemExit("unset BLOOD_THREADS and run with only loopback in a private Linux network namespace")
    os.umask(0o077)
    bench = groups.evidence.harness()
    bench.uvloop.run(compare(bench, args))


if __name__ == "__main__":
    main()
