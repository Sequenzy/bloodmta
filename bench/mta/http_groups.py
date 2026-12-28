#!/usr/bin/env python3
"""Compare durable HTTP delivery on two BloodMTA builds. Use a private Linux network namespace."""
import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import socket
from statistics import median
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

HERE = Path(__file__).resolve()
# Reuse the published MIME fixtures, exact receipt checks and event verifier.
sys.path.insert(0, str(HERE.parent / "results/deferred/dkim-stack/code"))
try:
    import pilot_bench as evidence
finally:
    del sys.path[0]

require = evidence.require
CASES = [f"{profile}:{n}" for n in (1, 2) for profile in ("text", "html", "attachment")]
ROUTES = {"static": "/api/inject/v1", "native": "/v1/submissions"}


def schedule(cases, rounds):
    for index, case in enumerate(cases):
        for r in range(rounds):
            order = ["baseline", "candidate"]
            yield case, r + 1, order if (index + r) % 2 == 0 else order[::-1]


def verify_lookup(raw, keys, digests, seen):
    data = evidence.decode(raw)
    require(isinstance(data, dict) and list(data) == ["receipts"], "invalid batch response")
    items = data["receipts"]
    require(isinstance(items, list) and len(items) == len(keys), "incomplete batch")
    receipts = []
    for entry, key, digest in zip(items, keys, digests, strict=True):
        require(isinstance(entry, dict) and set(entry) == {"key", "receipt"} and entry["key"] == key,
                "unexpected lookup key")
        mid = evidence.receipt_id(entry["receipt"], digest)
        require(mid not in seen, "duplicate message ID")
        seen.add(mid)
        receipts.append(entry["receipt"])
    return receipts


async def measure(bench, pid, port, bodies, token, receiver, clients, route):
    root = f"http://{bench.HOST}:{port}"
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    hashes = [hashlib.sha256(body).hexdigest() for body in bodies]
    n = len(bodies)
    require(len(set(hashes)) == n, "non-unique workload")
    keys = [f"send-{i}" for i in range(n)]
    latencies, seen = [], set()
    receipts = [None] * n
    static = route == "static"

    async def send(lane):
        async with bench.Session(headers) as session:
            for i in range(lane, n, clients):
                start = time.perf_counter()
                async with session.post(root + ROUTES[route], data=bodies[i], allow_redirects=False,
                                        headers={"Idempotency-Key": keys[i]}) as response:
                    latencies.append(1e6 * (time.perf_counter() - start))
                    # Static uses deferred_generation=true, so expects zero counters.
                    receipts[i] = evidence.check_response(response.status, await response.read(),
                                                          static, hashes[i], seen)

    before, initial_bytes = bench.counters(pid)
    begin = time.perf_counter()
    async with asyncio.TaskGroup() as group:
        for i in range(clients):
            group.create_task(send(i))
    accepted = time.perf_counter()
    await receiver.done.wait()
    cpu, written = bench.counters(pid)
    require(not receiver.errors and len(latencies) == n, "incomplete delivery")
    elapsed = max(accepted, receiver.finished) - begin
    latencies.sort()
    result = dict(confirmed=n / elapsed, accept=n / (accepted - begin), cpu_us=(cpu - before) / 1000 / n,
                  write_bytes=(written - initial_bytes) / n, rss=bench.load.memory_bytes(pid, "VmHWM") / 2**20,
                  p50_us=median(latencies), p99_us=latencies[(99 * n - 1) // 100])
    # Static has counters on the wire. Resolve the original IDs after the timed window.
    if static:
        receipts = []
        async with bench.Session(headers) as session:
            for offset in range(0, n, 128):
                batch = keys[offset:offset + 128]
                async with session.post(root + "/v1/receipts/lookup", json=batch, allow_redirects=False) as response:
                    require(response.status == 200, "receipt lookup failed")
                    receipts.extend(verify_lookup(await response.read(), batch, hashes[offset:offset + 128], seen))
    require(len(seen) == n, "missing receipts")
    return result, receipts


def journal_config(text, key_count, journal_bytes, sign_on_submit):
    marker = "sign_on_delivery = true\n"
    require(text.count(marker) == 1 and text.count("[[dkim]]") == key_count
            and text.count("journal_receipts = true\n") == 1, "unexpected template")
    if sign_on_submit:
        # v5 stores permanent receipts, but cannot export event history.
        return text.replace(marker, "sign_on_delivery = false\nkumo_static = true\n")
    extra = ("reserved_journal = true\nprefill_journal = true\n"
             f"event_journal_bytes = {journal_bytes}\nkumo_static = true\n")
    return text.replace(marker, marker + extra)


def verify_stdout(fixture, raw, expected, receipts):
    require(raw.endswith(b"\n"), "empty or truncated event log")
    evidence.verify_recovery(fixture, expected, receipts, map(evidence.decode, raw.splitlines()))
    return dict(stdout_sha256=hashlib.sha256(raw).hexdigest(),
                observed_accepted=len(expected), observed_delivered=len(expected))


def check_recovered_queue(raw, count):
    for name, value in ((b"blodmta_queued_messages", 0), (b"blodmta_receipts", count)):
        rows = [line for line in raw.splitlines() if re.match(rb"\s*" + name + rb"\b", line)]
        require(rows == [name + b" " + str(value).encode()], "unexpected recovered queue or receipt count")


async def check_receipts(bench, port, token, receipts):
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    root = f"http://{bench.HOST}:{port}/v1"
    seen = set()
    async with bench.Session(headers) as session:
        # A damaged journal can still serve known keys. Check readiness and
        # queue depth before a fast shutdown could hide undelivered mail.
        async with session.get(root + "/health", allow_redirects=False) as response:
            require(response.status == 200 and await response.read() == b'{"live":true,"ready":true}',
                    "relay unready after recovery")
        async with session.get(root + "/metrics", allow_redirects=False) as response:
            require(response.status == 200, "recovery metrics unavailable")
            check_recovered_queue(await response.read(), len(receipts))
        url = root + "/receipts/lookup"
        for offset in range(0, len(receipts), 128):
            batch = receipts[offset:offset + 128]
            keys = [f"send-{offset + i}" for i in range(len(batch))]
            async with session.post(url, json=keys, allow_redirects=False) as response:
                require(response.status == 200, "receipt recovery failed")
                found = verify_lookup(await response.read(), keys, [r["request_sha256"] for r in batch], seen)
                require(found == batch, "changed receipt after restart")


async def recover_submit(bench, cmd, work, env, port, token, receipts):
    require((work / "spool/LOCK/v5").is_file(), "missing v5 receipt journal")
    with tempfile.TemporaryFile(dir=work) as log:
        process = subprocess.Popen(cmd, cwd=work, env=env, stdout=log, stderr=subprocess.DEVNULL)
        try:
            bench.load.wait_for(port, process)
            async with asyncio.timeout(60):
                await check_receipts(bench, port, token, receipts)
            process.terminate()
            require(await asyncio.to_thread(process.wait, 30) == 0, "restart shutdown failed")
        finally:
            if process.poll() is None:
                bench.load.stop(process)
        require(log.tell() == 0, "unexpected event after restart")


async def trial(bench, binary, root, expected, keys, clients, route, *, journal_bytes=64 << 20, sign_on_submit=False):
    n = len(expected)
    token = "bm1_" + secrets.token_hex(32)
    receiver = bench.Receiver(n)
    # export_events recomputes digests from original MIME. Select the same wire format there.
    fixture = SimpleNamespace(FROM=bench.FROM, payload=lambda _, to, mail: bench.payload(route == "static", to, mail))
    bodies = [fixture.payload(False, *item) for item in expected]
    active = set()

    async def receive(reader, writer):
        active.add(asyncio.current_task())
        try:
            await receiver.accept(reader, writer)
        finally:
            active.discard(asyncio.current_task())

    with tempfile.TemporaryDirectory(dir=root) as directory:
        work = Path(directory)
        require(not re.search(r'["\\\x00-\x1f]', directory), "unsupported spool path")
        server = await asyncio.start_server(receive, bench.HOST, 0, limit=1 << 20)
        async with server:
            with socket.socket() as a, socket.socket() as b:
                a.bind((bench.HOST, 0))
                b.bind((bench.HOST, 0))
                port = a.getsockname()[1]
                cmd, env = bench.configure(work, {"bloodmta": binary}, "bloodmta", port, b.getsockname()[1],
                                           server.sockets[0].getsockname()[1],
                                           SimpleNamespace(messages=n, respond_async=False), keys, token)
            conf = work / "config.toml"
            conf.write_text(journal_config(conf.read_text(), len(keys), journal_bytes, sign_on_submit))
            with tempfile.TemporaryFile(dir=work) as log:
                process = subprocess.Popen(cmd, cwd=work, env=env, stdout=log,
                                           stderr=subprocess.DEVNULL if sign_on_submit else log)
                try:
                    bench.load.wait_for(port, process)
                    await asyncio.sleep(.6)
                    async with asyncio.timeout(180):
                        row, receipts = await measure(bench, process.pid, port, bodies, token, receiver, clients, route)
                    await asyncio.sleep(.15)
                    process.terminate()
                    require(await asyncio.to_thread(process.wait, 30) == 0, "shutdown failed")
                finally:
                    if process.poll() is None:
                        bench.load.stop(process)
                if sign_on_submit:
                    log.seek(0)
                    row.update(verify_stdout(fixture, log.read(), expected, receipts))
                    await recover_submit(bench, cmd, work, env, port, token, receipts)
                    row.update(recovered_receipts=n)
        if active:
            await asyncio.wait_for(asyncio.gather(*active), 5)
        require(not receiver.errors, "SMTP receiver error")
        bench.validate(receiver.mail, expected, bench.public_keys(keys, False))
        if not sign_on_submit:
            proof = dict(receipts=receipts)
            evidence.export_events(fixture, binary, work, expected, proof)
            row.update(export_sha256=proof["export_sha256"], recovered_accepted=proof["recovered_accepted"],
                       recovered_delivered=proof["recovered_delivered"])
        row.update(verified_deliveries=n, verified_signatures=n * len(keys))
        return row


async def compare(bench, args):
    root = args.root.resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    programs = {role: getattr(args, role).resolve(strict=True) for role in ("baseline", "candidate")}
    inputs = dict(programs, driver=HERE, evidence=Path(evidence.__file__))
    hashes = bench.inputs(inputs)
    require(hashes["baseline"] != hashes["candidate"], "expected different binaries")
    cases = args.case or CASES
    cpus = sorted(os.sched_getaffinity(0))
    report = dict(complete=False, started=bench.compare.now(), route=args.route, messages=args.messages,
                  clients=args.clients, rounds=args.rounds, cases=cases, sha256=hashes, cpus=cpus,
                  architecture=platform.machine(), kernel=platform.release(), python=platform.python_version(),
                  filesystem=subprocess.check_output(["stat", "-f", "-c", "%T", root], text=True).strip(), trials=[])
    with args.output.open("x"):
        pass
    save = bench.compare.save
    save(args.output, report)
    try:
        keys = [bench.load.signing_key(), bench.load.signing_key()]
        for case, number, order in schedule(cases, args.rounds):
            profile, signatures = case.split(":")
            start = (number - 1) * args.messages
            expected = [bench.message(profile, i) for i in range(start, start + args.messages)]
            for role in order:
                row = dict(case=case, round=number, bin=role, ok=False)
                report["trials"].append(row)
                save(args.output, report)
                require(sorted(os.sched_getaffinity(0)) == cpus, "changed CPU mask")
                row.update(await trial(bench, programs[role], root, expected, keys[:int(signatures)],
                                       args.clients, args.route))
                row["ok"] = True
                save(args.output, report)
                print(case, number, role, round(row["confirmed"], 1), flush=True)
        require(hashes == bench.inputs(inputs), "inputs changed")
        report.update(complete=True, finished=bench.compare.now())
    except BaseException as exc:
        report["error"] = evidence.diagnostic(exc)
        raise
    finally:
        save(args.output, report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("baseline", "candidate", "root", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--clients", type=int, default=8)
    parser.add_argument("--messages", type=int, default=1024)
    parser.add_argument("--case", action="append", choices=CASES)
    parser.add_argument("--route", choices=ROUTES, default="static")
    args = parser.parse_args()
    if not (1 <= args.clients <= min(args.messages, 16) and args.messages <= 1024 and args.rounds >= 1):
        parser.error("use 1–16 clients, at least one message per client, at most 1024 messages and positive rounds")
    if args.case and len(set(args.case)) != len(args.case):
        parser.error("duplicate case")
    if "BLOOD_THREADS" in os.environ or [name for _, name in socket.if_nameindex()] != ["lo"]:
        parser.error("unset BLOOD_THREADS and run with only loopback in a private Linux network namespace")
    os.umask(0o077)
    bench = evidence.harness()
    bench.uvloop.run(compare(bench, args))


if __name__ == "__main__":
    main()
