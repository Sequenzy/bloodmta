#!/usr/bin/env python3
"""Separate Linux v8/v9 durable-201 pilot. Use trusted local ELF binaries and a local disk.

Run with external networking disabled and BLOOD_THREADS unset. The saved stream
harness needs Python 3.11+, uvloop, multidict, dkimpy and OpenSSL on PATH.
--validate rechecks the saved measurements and receipt/event evidence offline.
It cannot repeat DKIM verification without the ephemeral messages and keys.
"""
import argparse
import asyncio
from contextlib import contextmanager
import hashlib
import importlib.metadata
import json
import math
import os
from pathlib import Path
import platform
import re
import secrets
import signal
import socket
from statistics import median
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve()
BUNDLE = HERE.parents[1] / "http-bundle"
HELPERS = HERE.parents[4]
POLICY = "234c34ccf03c6bf38dfc1280d2ecd6cc8f91a68c42a90461067228ff12724005"
ROLES = ["bloodmta", "kumod"]
CASES = ["text:1", "html:1", "attachment:1"]
N, ROUNDS = 1024, 3
JOURNAL_BYTES = 67108864
METRICS = ("confirmed_per_s", "confirmed_seconds", "cpu_s", "cpu_us", "cpu_cores",
           "cpu_pct", "idle_rss_mib", "final_rss_mib", "peak_mib")
CONTRACT = dict(series="linux-v8-single-201", roles=ROLES, cases=CASES, rounds=ROUNDS,
                messages=N, clients=1, outstanding=1, messages_per_post=1,
                mode=201, http_transport="stream", keep_alive=True, journal_receipts=True,
                sign_on_delivery=True, event_journal_bytes=JOURNAL_BYTES, reserved_journal=False, prefill_journal=False,
                respond_async=False, async_pipeline=False, kumo_defer_generation=True,
                deferred_spool=False, local_disk_flush="default", policy="synthetic",
                delivery_cpus=[4, 7], resource_window="confirmed", cpu_clock="proc_pid_stat",
                cpu_pct_basis="100 * cpu_s / confirmed_seconds / len(cpus)",
                ratio_basis="bloodmta / kumod")


def contract(reserved):
    return dict(CONTRACT, series="linux-v9-single-201", reserved_journal=True, prefill_journal=True) if reserved else CONTRACT


class Invalid(ValueError):
    """Only fixed, non-sensitive diagnostics may enter the public report."""


def require(condition, reason):
    if not condition:
        raise Invalid(reason)


def harness():
    sys.path[:0] = [str(BUNDLE), str(HELPERS)]
    try:
        import serial_http as bench
    finally:
        del sys.path[:2]
    for module, path in [(bench, BUNDLE / "serial_http.py"), (bench.load, HELPERS / "load.py"),
                         (bench.compare, HELPERS / "compare.py")]:
        require(Path(module.__file__).resolve() == path, "unexpected benchmark helper")
    require(bench.HOST == "127.0.0.1" and bench.FROM == "notify@example.org", "unexpected fixture")
    return bench


def schedule():
    for i, case in enumerate(CASES):
        for r in range(ROUNDS):
            yield case, r + 1, (ROLES if (i + r) % 2 == 0 else ROLES[::-1])


def messages(bench, case, number):
    # Both MTAs get byte-identical MIME in a pair. IDs also differ between pairs.
    start = (CASES.index(case) * ROUNDS + number - 1) * N
    expected = [bench.message(case.split(":")[0], i) for i in range(start, start + N)]
    require(len({to for to, _ in expected}) == len({mail for _, mail in expected}) == N,
            "non-unique workload")
    return expected


def decode(raw):
    def unique(fields):
        obj = dict(fields)
        require(len(obj) == len(fields), "duplicate JSON field")
        return obj

    return json.loads(raw, object_pairs_hook=unique)


def receipt_id(receipt, digest):
    ids = receipt.get("message_ids") if isinstance(receipt, dict) else None
    require(isinstance(ids, list) and len(ids) == 1 and isinstance(ids[0], str)
            and re.fullmatch(r"[1-9][0-9]{0,19}", ids[0]) and int(ids[0]) < 2**64
            and receipt == dict(state="queued", request_sha256=digest, message_ids=ids),
            "invalid native receipt or request digest")
    return ids[0]


def check_response(status, raw, kumo, digest, seen):
    require(status == (200 if kumo else 201), f"unexpected HTTP status {status}")
    data = decode(raw)
    if kumo:
        # Deferred generation hands off to the generator queue before expansion.
        require(isinstance(data, dict) and all(type(data.get(k)) is int and data[k] == 0
                for k in ("success_count", "fail_count")) and data.get("errors") == []
                and data.get("failed_recipients") == [], "Kumo injection failed")
    else:
        mid = receipt_id(data, digest)
        require(mid not in seen, "duplicate native receipt ID")
        seen.add(mid)
        return data


def verify_recovery(bench, expected, receipts, events):
    """Rebuild the exact ID-to-envelope mapping from the original POSTs and 201s."""
    require(len(expected) == len(receipts) and len(expected) > 0, "missing native receipts")
    by_id = {}
    for (to, mail), receipt in zip(expected, receipts, strict=True):
        digest = hashlib.sha256(bench.payload(False, to, mail)).hexdigest()
        mid = receipt_id(receipt, digest)
        require(mid not in by_id, "duplicate native receipt ID")
        by_id[mid] = to
    require(len(set(by_id.values())) == len(expected), "duplicate envelope")
    seen = {"accepted": set(), "delivered": set()}
    evidence = []
    for event in events:
        require(isinstance(event, dict), "invalid event")
        kind, mid = event.get("event"), event.get("id")
        require(isinstance(kind, str) and kind in seen and isinstance(mid, str)
                and mid in by_id and mid not in seen[kind], "unexpected event or ID")
        require(event.get("to") == by_id[mid] and event.get("from", bench.FROM) == bench.FROM,
                "event envelope mismatch")
        if kind == "accepted":
            require(event.get("from") == bench.FROM, "missing acceptance sender")
        else:
            require(mid in seen["accepted"], "delivery before acceptance")
        seen[kind].add(mid)
        # Exclude logs, paths and free-form SMTP replies from the retained evidence.
        evidence.append({k: event[k] for k in ("event", "id", "from", "to") if k in event})
    require(seen["accepted"] == seen["delivered"] == by_id.keys(), "incomplete event recovery")
    return evidence


def export_events(bench, binary, work, expected, row):
    result = subprocess.run([binary, "export-events", work / "config.toml"], cwd=work,
                            capture_output=True, timeout=60, check=True)
    raw = result.stdout
    require(raw.endswith(b"\n"), "empty or truncated event export")
    row["export_sha256"] = hashlib.sha256(raw).hexdigest()
    row["events"] = verify_recovery(bench, expected, row["receipts"], map(decode, raw.splitlines()))
    row.update(recovered_accepted=len(expected), recovered_delivered=len(expected))


def resources(ticks, hz, seconds, cpus):
    require(type(ticks) is int and ticks > 0 and type(seconds) in (float, int)
            and math.isfinite(seconds) and seconds > 0,
            "invalid CPU or wall interval")
    cpu = ticks / hz
    return dict(cpu_ticks=ticks, cpu_s=cpu, cpu_us=cpu * 1e6 / N, cpu_cores=cpu / seconds,
                cpu_pct=100 * cpu / seconds / len(cpus), seconds=seconds,
                confirmed_seconds=seconds, confirmed_per_s=N / seconds)


async def measure(bench, row, pid, port, requests, token, receiver, cpus, hz):
    kumo = row["role"] == "kumod"
    path = "/api/inject/v1" if kumo else "/v1/submissions"
    url = f"http://{bench.HOST}:{port}{path}"
    headers = {"Content-Type": "application/json"}
    if not kumo:
        headers["Authorization"] = "Bearer " + token
    hashes = [None if kumo else hashlib.sha256(body).hexdigest() for body in requests]
    require(len(set(requests)) == len(requests) == N, "expected unique POST bodies")
    seen = set()
    row.update(posts=0, responses=0, verified_ids=0, pending_responses=0, receipt_requests=0,
               request_bytes=sum(map(len, requests)))
    async with bench.Session(headers) as session:
        row["idle_rss_mib"] = bench.load.memory_bytes(pid, "VmRSS") / 2**20
        initial = bench.load.cpu_ticks(pid)
        begin = time.perf_counter()
        for i, body in enumerate(requests):
            extra = {} if kumo else {"Idempotency-Key": f"send-{i}"}
            row["posts"] += 1
            async with session.post(url, data=body, headers=extra, allow_redirects=False) as response:
                if response.status == 202:
                    row["pending_responses"] += 1
                receipt = check_response(response.status, await response.read(), kumo, hashes[i], seen)
                if not kumo:
                    row["receipts"].append(receipt)
                    row["verified_ids"] += 1
                row["responses"] += 1
        accepted = time.perf_counter()
        await receiver.done.wait()
        ticks = bench.load.cpu_ticks(pid) - initial
        require(not receiver.errors, "SMTP receiver error")
        elapsed = max(accepted, receiver.finished) - begin
        row.update(accepted_seconds=accepted - begin, confirmed_seconds=elapsed, cpu_ticks=ticks)
        row.update(final_rss_mib=bench.load.memory_bytes(pid, "VmRSS") / 2**20,
                   peak_mib=bench.load.memory_bytes(pid, "VmHWM") / 2**20)
        row.update(resources(ticks, hz, elapsed, cpus))


def configure(bench, work, programs, role, http, smtp, dest, keys, token, reserved=False):
    require(len(keys) == 1, "expected one key")
    options = argparse.Namespace(messages=N, respond_async=False)
    # The archived template interpolates paths into TOML basic strings.
    require(not re.search(r'["\\\x00-\x1f]', str(work)), "unsupported spool path")
    cmd, env = bench.configure(work, programs, role, http, smtp, dest, options, keys, token)
    if role == "bloodmta":
        path = work / "config.toml"
        config = path.read_text()
        marker = "sign_on_delivery = true\n"
        require(config.count(marker) == 1 and config.count("[[dkim]]") == 1
                and "\nreserved_journal" not in config and "\nasync_submissions" not in config,
                "unexpected BloodMTA template")
        extra = "reserved_journal = true\nprefill_journal = true\n" if reserved else ""
        path.write_text(config.replace(marker, marker + f"delivery_cpus = [4, 7]\nevent_journal_bytes = {JOURNAL_BYTES}\n" + extra))
    return cmd, env


def diagnostic(exc):
    if isinstance(exc, Invalid):
        return str(exc)
    if isinstance(exc, subprocess.CalledProcessError):
        return f"exit status {exc.returncode}"
    if isinstance(exc, OSError) and exc.errno:
        return f"{type(exc).__name__} (errno {exc.errno})"
    if isinstance(exc, RuntimeError):
        for reason in ("changed MIME body", "wrong recipient set", "DKIM signature count",
                       "invalid DKIM signature", "unexpected signing identity", "unsupported response framing"):
            if str(exc).startswith(reason):
                return reason
        if str(exc).startswith("changed ") and " header for " in str(exc):
            return "changed message header"
    return type(exc).__name__


@contextmanager
def record(row, stage):
    try:
        yield
    except Exception as exc:
        row["errors"].append(dict(stage=stage, reason=diagnostic(exc)))


async def trial(bench, root, programs, row, expected, keys, cpus, hz, reserved=False):
    role = row["role"]
    kumo = role == "kumod"
    token = "bm1_" + secrets.token_hex(32)
    requests = [bench.payload(kumo, *item) for item in expected]
    receiver = bench.Receiver(N)
    connections = set()

    async def accept(reader, writer):
        connections.add(asyncio.current_task())
        try:
            await receiver.accept(reader, writer)
        finally:
            connections.discard(asyncio.current_task())

    with tempfile.TemporaryDirectory(dir=root, prefix="pilot-") as directory:
        work = Path(directory)
        server = await asyncio.start_server(accept, bench.HOST, 0, limit=1 << 20)
        async with server:
            with socket.socket() as a, socket.socket() as b:
                a.bind((bench.HOST, 0))
                b.bind((bench.HOST, 0))
                http, smtp = a.getsockname()[1], b.getsockname()[1]
                cmd, env = configure(bench, work, programs, role, http, smtp,
                                     server.sockets[0].getsockname()[1], keys, token, reserved)
            # Keep raw daemon output private. It may contain local paths or credentials.
            with tempfile.TemporaryFile(dir=work) as log:
                process = subprocess.Popen(cmd, cwd=work, env=env, stdout=log, stderr=log)
                try:
                    with record(row, "startup"):
                        bench.load.wait_for(http, process)
                        await asyncio.sleep(.6)
                        require(process.poll() is None, "MTA exited during startup")
                    if not row["errors"]:
                        with record(row, "submission and delivery"):
                            async with asyncio.timeout(180):
                                await measure(bench, row, process.pid, http, requests, token, receiver, cpus, hz)
                            await asyncio.sleep(.15)
                    with record(row, "shutdown"):
                        require(process.poll() is None, "MTA exited before shutdown")
                        process.terminate()
                        code = await asyncio.to_thread(process.wait, 30)
                        require(code == 0 or (kumo and code == -signal.SIGTERM), "MTA shutdown failed")
                finally:
                    if process.poll() is None:
                        bench.load.stop(process)
                    row["exit_code"] = process.returncode
        if not kumo:
            with record(row, "export-events"):
                export_events(bench, programs[role], work, expected, row)
        with record(row, "SMTP and DKIM verification"):
            if connections:
                await asyncio.wait_for(asyncio.gather(*connections), timeout=5)
            require(not receiver.errors, "SMTP receiver error")
            bench.validate(receiver.mail, expected, bench.public_keys(keys, kumo))
            row.update(verified_deliveries=len(receiver.mail), verified_signatures=len(receiver.mail))


def validate_trial(bench, row, expected, cpus, hz):
    kumo = row["role"] == "kumod"
    require(row["exit_code"] in ([0, -signal.SIGTERM] if kumo else [0])
            and row["pending_responses"] == row["receipt_requests"] == 0
            and row["posts"] == row["responses"] == row["verified_deliveries"] == N
            and row["signatures"] == 1 and row["verified_signatures"] == N
            and row["verified_ids"] == len(row["receipts"]) == (0 if kumo else N)
            and row["request_bytes"] == sum(len(bench.payload(kumo, *item)) for item in expected),
            "wrong submission or verification counts")
    if not kumo:
        require(row["recovered_accepted"] == row["recovered_delivered"] == N
                and re.fullmatch("[0-9a-f]{64}", row["export_sha256"])
                and verify_recovery(bench, expected, row["receipts"], row["events"]) == row["events"],
                "missing or inconsistent recovery")
    metrics = resources(row["cpu_ticks"], hz, row["confirmed_seconds"], cpus)
    require(0 < row["accepted_seconds"] <= row["confirmed_seconds"]
            and all(type(row[k]) in (int, float) and math.isfinite(row[k]) and row[k] > 0 for k in METRICS)
            and row["peak_mib"] >= max(row["idle_rss_mib"], row["final_rss_mib"])
            and all(row[k] == value for k, value in metrics.items()), "inconsistent measurements")


def pair(case, number, rows):
    result = dict(case=case, round=number, ratios=None)
    if all(row["ok"] for row in rows):
        by_role = {row["role"]: row for row in rows}
        blood, kumo = by_role["bloodmta"], by_role["kumod"]
        result["ratios"] = {field: blood[field] / kumo[field] for field in METRICS}
    return result


def validate(bench, report):
    require(report.get("complete") is True and "error" not in report
            and all(report.get(k) for k in ("started", "finished", "architecture", "kernel", "filesystem")),
            "incomplete pilot")
    require(all(report.get(k) == v and type(report[k]) is type(v) for k, v in contract(report.get("reserved_journal")).items()),
            "wrong benchmark contract")
    cpus, hz = report["cpus"], report["clock_ticks_per_s"]
    require(cpus and all(type(c) is int and c >= 0 for c in cpus) and cpus == sorted(set(cpus))
            and type(hz) is int and hz > 0, "invalid CPU metadata")
    files = report["sha256"]
    require(files["policy"] == POLICY and files["bloodmta"] != files["kumod"]
            and all(re.fullmatch("[0-9a-f]{64}", files[k]) for k in
                    (*ROLES, "policy", "pilot", "load", "compare", "runner")), "invalid inputs")
    trials = report["trials"]
    require(len(trials) == 2 * len(CASES) * ROUNDS, "incomplete matrix")
    pairs = []
    for i, (case, number, order) in enumerate(schedule()):
        expected = messages(bench, case, number)
        rows = trials[2*i:2*i+2]
        for row, role in zip(rows, order, strict=True):
            require((row["case"], row["round"], row["role"]) == (case, number, role)
                    and row["ok"] is True and row["errors"] == [], "failed or out-of-order trial")
            validate_trial(bench, row, expected, cpus, hz)
        pairs.append(pair(case, number, rows))
    require(pairs == report["pairs"], "inconsistent paired ratios")
    return median(p["ratios"]["confirmed_per_s"] for p in pairs)


async def collect(bench, root, output, programs, keys, report):
    cpus, hz = report["cpus"], report["clock_ticks_per_s"]
    save = bench.compare.save
    for case, number, order in schedule():
        expected = messages(bench, case, number)
        for role in order:
            row = dict(case=case, round=number, role=role, signatures=1, receipts=[], ok=False, errors=[])
            report["trials"].append(row)
            save(output, report)
            with record(row, "trial"):
                require(sorted(os.sched_getaffinity(0)) == cpus, "CPU affinity changed")
                await trial(bench, root, programs, row, expected, keys, cpus, hz, report.get("reserved_journal", False))
                if not row["errors"]:
                    validate_trial(bench, row, expected, cpus, hz)
            row["ok"] = not row["errors"]
            save(output, report)
            print(case, number, role, "ok" if row["ok"] else row["errors"], flush=True)
        report["pairs"].append(pair(case, number, report["trials"][-2:]))
        save(output, report)


async def run(bench, args):
    root = args.root.resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    programs = {role: getattr(args, role).resolve(strict=True) for role in ROLES}
    for path in programs.values():
        require(path.is_file() and os.access(path, os.X_OK), "expected executable MTA")
        with path.open("rb") as stream:
            require(stream.read(4) == b"\x7fELF", "expected native ELF binary")
    require("BLOOD_THREADS" not in os.environ, "unset BLOOD_THREADS")
    files = programs | {"pilot": HERE}
    hashes = bench.inputs(files)
    require(hashes["bloodmta"] != hashes["kumod"] and hashes["policy"] == POLICY,
            "duplicate executable or modified loopback policy")
    cpus = sorted(os.sched_getaffinity(0))
    require(cpus == [4, 5, 6, 7], "single-key placement expects CPUs 4 through 7")
    hz = os.sysconf("SC_CLK_TCK")
    fs = subprocess.check_output(["stat", "-f", "-c", "%T", root], text=True, stderr=subprocess.PIPE).strip()
    report = dict(contract(args.reserved), started=bench.compare.now(), complete=False, cpus=cpus, clock_ticks_per_s=hz,
                  architecture=platform.machine(), kernel=platform.release(), filesystem=fs,
                  python=platform.python_version(), sha256=hashes, trials=[], pairs=[],
                  packages={p: importlib.metadata.version(p) for p in ("dkimpy", "multidict", "uvloop")})
    with args.output.open("x"):
        pass
    save = bench.compare.save
    save(args.output, report)
    try:
        keys = [bench.load.signing_key()]
        await collect(bench, root, args.output, programs, keys, report)
        require(hashes == bench.inputs(files), "inputs changed during pilot")
        require(all(row["ok"] for row in report["trials"]), "failed trials retained")
        report.update(complete=True, finished=bench.compare.now())
        return validate(bench, report)
    except BaseException as exc:
        report.update(complete=False, error=diagnostic(exc))
        raise
    finally:
        save(args.output, report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--validate", type=Path, help="audit an existing report offline")
    parser.add_argument("--reserved", action="store_true", help="use v9 with background segment preparation")
    names = (*ROLES, "root", "output")
    for option in names:
        parser.add_argument("--" + option, type=Path)
    args = parser.parse_args()
    supplied = [getattr(args, name) is not None for name in names]
    if (args.validate and (args.reserved or any(supplied))) or (not args.validate and not all(supplied)):
        parser.error("use --validate REPORT or --bloodmta BIN --kumod BIN --root DIR --output NEW_JSON")
    os.umask(0o077)
    try:
        bench = harness()
        if args.validate:
            ratio = validate(bench, decode(args.validate.read_bytes()))
        else:
            ratio = bench.uvloop.run(run(bench, args))
    except ModuleNotFoundError as exc:
        sys.exit(f"missing Python dependency {exc.name}")
    except Exception as exc:
        sys.exit(f"pilot failed ({diagnostic(exc)})")
    print(f"9 verified pairs, median BloodMTA / KumoMTA confirmed/s {ratio:.4f}x")


if __name__ == "__main__":
    main()
