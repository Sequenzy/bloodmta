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
API_CONNECTIONS = 16
SUSTAINED_JOURNAL = 384 << 20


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


async def drive(mode, n, submit, clients=WIDTH, *, wait_delivery=False):
    """A sparse send and a complete mixed burst drain before the next phase."""
    if mode in ("saturated", "sustained"):
        async def lane(j):
            for i in range(j, n, clients):
                await submit(j, i, wait_delivery)

        async with asyncio.TaskGroup() as group:
            for j in range(clients):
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


def sustained_window(starts, responses, arrivals, warmup, begin, elapsed):
    """Measure completed pairs, independent of HTTP or SMTP arrival order."""
    n = len(starts)
    require(0 < warmup < n - warmup and len(responses) == len(arrivals) == n, "invalid sample window")
    completed = [max(h, s) for h, s in zip(responses, arrivals, strict=True)]
    order = sorted(range(n), key=completed.__getitem__)
    accept = max(responses) - begin
    start = completed[order[warmup - 1]]
    keep = order[warmup:n - warmup]
    end = completed[keep[-1]]
    require(begin < start < end and 0 < accept <= elapsed, "invalid sample clock")
    samples = []
    left, at = 0, start
    windows = min(8, len(keep))
    for k in range(1, windows + 1):
        right = len(keep) * k // windows
        stop = completed[keep[right - 1]]
        require(stop > at, "invalid sample clock")
        samples.append(dict(count=right - left, seconds=stop - at, confirmed=(right - left) / (stop - at)))
        left, at = right, stop
    return dict(steady_confirmed=len(keep) / (end - start), steady_seconds=end - start,
                warmup_seconds=start - begin, submit_seconds=accept, drain_seconds=elapsed - accept,
                steady_post_overlap=max(0, min(max(responses), end) - start),
                steady_latency=latencies(starts, responses, arrivals, keep), samples=samples)


async def measure(bench, pid, port, bodies, token, receiver, clients, route, *, mode, parallel=False, warmup=0,
                  wait_delivery=False):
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
                await drive(mode, n, submit, clients, wait_delivery=wait_delivery)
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
    if mode == "sustained":
        result.update(sustained_window(starts, responses, arrivals, warmup, begin, elapsed))
    if mode == "mixed":
        result["phases"] = {
            label: latencies(starts, responses, arrivals, [i for i in range(n) if i // WIDTH % 2 == phase])
            for phase, label in enumerate(("sparse", "burst"))
        }
    return result, receipts


def configure(original, cpus, parallel, work, *args, rate=None):
    command = original(work, *args)
    config = work / "config.toml"
    contents = config.read_text()
    marker = "sign_on_delivery = true\n"
    require(contents.count(marker) == 1 and "delivery_cpus" not in contents and "parallel_dkim" not in contents,
            "unexpected signing template")
    extra = f"delivery_cpus = {json.dumps(cpus)}\n" if cpus else ""
    if parallel:
        extra += "parallel_dkim = true\n"
    if rate is not None:
        require("message_rate" not in contents, "unexpected rate template")
        extra += f'message_rate = "{rate}/s"\n'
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
    sustained = args.mode == ["sustained"]
    placements = {role: getattr(args, role + "_delivery_cpus") or args.delivery_cpus for role in programs}
    options = dict(baseline=args.baseline_parallel_dkim, candidate=args.parallel_dkim)
    require(options["baseline"] != options["candidate"] or placements["baseline"] != placements["candidate"]
            or hashes["baseline"] != hashes["candidate"], "expected different binaries or settings")
    cpus = sorted(os.sched_getaffinity(0))
    require(all(set(ids).issubset(cpus) for ids in placements.values()), "requested CPU outside inherited mask")
    report = dict(complete=False, started=bench.compare.now(), route="native", messages=args.messages,
                  modes=args.mode, rounds=args.rounds, cases=args.case, sha256=hashes, cpus=cpus,
                  delivery_cpus=args.delivery_cpus, candidate_parallel_dkim=args.parallel_dkim,
                  architecture=platform.machine(), kernel=platform.release(), python=platform.python_version(),
                  filesystem=subprocess.check_output(["stat", "-f", "-c", "%T", root], text=True).strip(), trials=[])
    if sustained:
        report.update(clients=args.clients, warmup=args.warmup, sign_on_submit=args.sign_on_submit,
                      wait_delivery=args.wait_delivery,
                      event_journal_bytes=0 if args.sign_on_submit else SUSTAINED_JOURNAL,
                      delivery_cpus_by_role=placements, baseline_parallel_dkim=args.baseline_parallel_dkim)
    if args.rate_per_second is not None:
        report["rate_per_second"] = args.rate_per_second
    with args.output.open("x"):
        pass
    save = bench.compare.save
    save(args.output, report)
    try:
        keys = [bench.load.signing_key(), bench.load.signing_key()]
        cases = ((mode, case, width) for mode, case in product(args.mode, args.case)
                 for width in (args.clients if sustained else [1 if mode == "sparse" else WIDTH]))
        schedule = groups.schedule(cases, args.rounds)
        for pair, ((mode, case, clients), number, order) in enumerate(schedule):
            profile, signatures = case.split(":")
            expected = [bench.message(profile, pair * args.messages + i) for i in range(args.messages)]
            for role in order:
                parallel = options[role]
                row = dict(mode=mode, case=case, round=number, bin=role, clients=clients,
                           parallel_dkim=parallel, ok=False)
                report["trials"].append(row)
                save(args.output, report)
                require(sorted(os.sched_getaffinity(0)) == cpus, "changed CPU mask")
                # Trials run serially. Scope both hooks to this one disposable relay.
                config = partial(configure, bench.configure, placements[role], parallel, rate=args.rate_per_second)
                timer = partial(measure, mode=mode, parallel=parallel, warmup=args.warmup,
                                wait_delivery=args.wait_delivery)
                limits = {}
                if sustained:
                    limits = {"sign_on_submit": True} if args.sign_on_submit else {"journal_bytes": SUSTAINED_JOURNAL}
                with patch.object(bench, "configure", config), patch.object(groups, "measure", timer):
                    row.update(await groups.trial(bench, programs[role], root, expected, keys[:int(signatures)],
                                                  clients, "native", **limits))
                require(set(placements[role]).issubset(row["pinned_cpus"]), "requested CPU missing from worker masks")
                row["ok"] = True
                save(args.output, report)
                status = [mode, case, number, role, round(row["confirmed"], 1)]
                if sustained:
                    status.extend(["clients", clients, "steady", round(row["steady_confirmed"], 1)])
                print(*status, flush=True)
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
    parser.add_argument("--mode", action="append", choices=(*MODES, "sustained"), help="sustained runs separately, default sparse/mixed/saturated")
    parser.add_argument("--clients", type=int, action="append", help="sustained concurrent clients, 1–16, repeatable")
    parser.add_argument("--warmup", type=int, help="sustained completions to omit at each end of the steady window")
    parser.add_argument("--rate-per-second", type=int, help="configure the same API message rate on both relays")
    parser.add_argument("--sign-on-submit", action="store_true", help="sustained only, use v5 and sign before 201 on both sides")
    parser.add_argument("--wait-delivery", action="store_true", help="sustained only, wait for each lane's HTTP reply and SMTP body")
    parser.add_argument("--baseline-parallel-dkim", action="store_true", help="sustained only")
    parser.add_argument("--baseline-delivery-cpus", help="sustained only, replaces --delivery-cpus on baseline")
    parser.add_argument("--candidate-delivery-cpus", help="sustained only, replaces --delivery-cpus on candidate")
    parser.add_argument("--parallel-dkim", action="store_true", help="enable api.parallel_dkim on the candidate only")
    parser.add_argument("--delivery-cpus", help="ordered loop and signer CPUs for both builds, comma-separated IDs 0–1023")
    args = parser.parse_args(argv)
    args.mode = args.mode or list(MODES)
    args.case = args.case or ["text:2"]
    if len(set(args.case)) != len(args.case) or len(set(args.mode)) != len(args.mode):
        parser.error("duplicate case or mode")
    if args.rate_per_second is not None and not 1 <= args.rate_per_second <= 1_000_000_000:
        parser.error("message rate must be 1–1000000000 per second")
    if "sustained" in args.mode:
        if args.mode != ["sustained"] or args.case != ["text:2"]:
            parser.error("sustained runs separately with text:2")
        if args.sign_on_submit and (args.parallel_dkim or args.baseline_parallel_dkim or args.delivery_cpus is not None
                                    or args.baseline_delivery_cpus is not None or args.candidate_delivery_cpus is not None):
            parser.error("signing on submit excludes parallel DKIM and delivery CPU overrides")
        args.clients = args.clients or [WIDTH]
        if len(set(args.clients)) != len(args.clients) or not all(1 <= n <= API_CONNECTIONS for n in args.clients):
            parser.error("choose distinct client counts between 1 and 16")
        width = max(args.clients)
        if args.warmup is None:
            args.warmup = max(width, args.messages // 8)
        if not (width <= args.warmup and 2 * args.warmup + width <= args.messages <= 32768 and args.rounds >= 1):
            parser.error("require at least one wave per warmup, steady and tail, at most 32768 messages and positive rounds")
    else:
        if args.sign_on_submit or args.wait_delivery:
            parser.error("--sign-on-submit and --wait-delivery require --mode sustained")
        if (args.clients is not None or args.warmup is not None or args.baseline_parallel_dkim or
                args.baseline_delivery_cpus is not None or args.candidate_delivery_cpus is not None):
            parser.error("client widths, warmup and per-side overrides require --mode sustained")
        minimum = max({"sparse": 1, "mixed": 2 * WIDTH, "saturated": WIDTH}[mode] for mode in args.mode)
        if not (minimum <= args.messages <= 1024 and args.rounds >= 1):
            parser.error(f"use {minimum}–1024 messages and positive rounds")
        args.warmup = 0
    for name in ("delivery_cpus", "baseline_delivery_cpus", "candidate_delivery_cpus"):
        raw = getattr(args, name)
        cpus = []
        if raw is not None:
            fields = [field.strip() for field in raw.split(",")]
            if not all(re.fullmatch(r"[0-9]{1,4}", field) for field in fields):
                parser.error("expected a comma-separated list of CPU IDs from 0 to 1023")
            cpus = list(map(int, fields))
            if not (2 <= len(cpus) <= 17 and len(set(cpus)) == len(cpus) and max(cpus) <= 1023):
                parser.error("specify one loop and 1–16 distinct signer CPUs from 0 to 1023")
        setattr(args, name, cpus)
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
