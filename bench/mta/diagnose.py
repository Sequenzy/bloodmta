#!/usr/bin/env python3
"""Separate SMTP submission, receiver throughput and preloaded drain from normal end-to-end flow."""
import argparse
import contextlib
import multiprocessing
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time

import compare
import load


PHASES = ("flow", "sink", "split")


def counters(path):
    fields = {}
    for line in path.read_text().splitlines():
        key, _, value = line.partition(":")
        n = value.strip().split(maxsplit=1)
        if n and n[0].isdigit():
            fields[key] = int(n[0])
    return fields


def switches(pid):
    # /proc/PID/status alone describes the main thread. Include KumoMTA's workers.
    tasks = {}
    for task in Path(f"/proc/{pid}/task").iterdir():
        try:
            values = counters(task / "status")
            tasks[int(task.name)] = (values["voluntary_ctxt_switches"], values["nonvoluntary_ctxt_switches"])
        except (FileNotFoundError, ProcessLookupError, KeyError):
            continue  # transient task already exited
    return tasks


def process(pid):
    path = Path(f"/proc/{pid}")
    stat = (path / "stat").read_text().rsplit(")", 1)[1].split()
    try:
        io = counters(path / "io")
    except PermissionError:
        io = None
    status = counters(path / "status")
    return dict(user=int(stat[11]), system=int(stat[12]), io=io, rss=status["VmRSS"] * 1024,
                peak=status["VmHWM"] * 1024, threads=status["Threads"])


def host_ticks(lines, cpus):
    """Linux already includes guest ticks in user and nice. Exclude idle/iowait from busy."""
    parts = [0] * 8
    for line in lines:
        if not line.startswith("cpu"):
            break
        name, *values = line.split()
        if name != "cpu" and int(name[3:]) in cpus:
            for i, n in enumerate(values[:8]):
                parts[i] += int(n)
    return sum(parts), sum(parts) - parts[3] - parts[4], parts[4], parts[7]


def sample(pids, before):
    # Walk threads outside the interval. This keeps the cost of enumerating a
    # large thread pool out of both throughput and process CPU measurements.
    if before:
        tasks = {role: switches(pid) for role, pid in pids.items()}
    at = time.monotonic()
    with open("/proc/stat") as f:
        host = host_ticks(f, os.sched_getaffinity(0))
    procs = {role: process(pid) for role, pid in pids.items()}
    if not before:
        tasks = {role: switches(pid) for role, pid in pids.items()}
    return at, host, procs, tasks


def usage(start, end):
    at, host, procs, tasks = start
    until, host_end, procs_end, tasks_end = end
    elapsed = until - at
    roles, accounted = {}, 0
    for role, a in procs.items():
        b = procs_end[role]
        user, system = b["user"] - a["user"], b["system"] - a["system"]
        accounted += user + system
        first, last = tasks[role], tasks_end[role]
        vol, invol = (sum(max(0, pair[i] - first.get(tid, (0, 0))[i]) for tid, pair in last.items()) for i in (0, 1))
        io = None
        if a["io"] is not None and b["io"] is not None:
            io = {k: b["io"][k] - n for k, n in a["io"].items() if k in b["io"]}
        roles[role] = dict(user_cpu_s=user / load.CLOCK_TICKS, system_cpu_s=system / load.CLOCK_TICKS,
                           cpu_s=(user + system) / load.CLOCK_TICKS, avg_cores=(user + system) / load.CLOCK_TICKS / elapsed,
                           voluntary_switches=vol, involuntary_switches=invol, threads_start=a["threads"],
                           threads_end=b["threads"], vanished_threads=len(first.keys() - last.keys()), io=io,
                           rss_start_bytes=a["rss"], rss_end_bytes=b["rss"], lifetime_peak_bytes=b["peak"])
    total, busy, wait, steal = (b - a for a, b in zip(host, host_end))
    residual = (busy - accounted) / load.CLOCK_TICKS
    host = dict(sample_s=elapsed, busy_fraction=busy / total if total > 0 else None, busy_cpu_s=busy / load.CLOCK_TICKS,
                iowait_s=wait / load.CLOCK_TICKS, steal_s=steal / load.CLOCK_TICKS,
                unaccounted_cpu_s=residual, external_busy_cores_estimate=max(0, residual) / elapsed)
    return dict(host=host, processes=roles)


def pause(sink):
    """Confirm the child is stopped before an MTA can send any messages."""
    sink.send_signal(signal.SIGSTOP)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and sink.poll() is None:
        state = os.waitid(os.P_PID, sink.pid, os.WSTOPPED | os.WNOHANG)
        if state and state.si_status == signal.SIGSTOP:
            return
        time.sleep(0.005)
    raise RuntimeError("could not pause the receiving process")


def check_quiet(sink, delay):
    if sink.poll() is not None or select.select([sink.stdout], [], [], delay)[0]:
        raise RuntimeError("unexpected sink output outside delivery interval or sink stopped")


def rate(o, seconds):
    return dict(seconds=seconds, messages_per_s=o.messages / seconds,
                input_mib_per_s=o.payload_bytes * o.messages / (2**20 * seconds))


class Timeline:
    """Sample cumulative sink counts at the first observation past each second."""
    def __init__(self, total, spool=None):
        self.total = total
        self.spool = spool
        self.due = 1
        self.rows = []

    def __call__(self, elapsed, count):
        if elapsed < self.due and count != self.total:
            return
        self.due = int(elapsed) + 1
        row = dict(seconds=elapsed, delivered=count)
        if self.spool is not None:
            lengths = []
            for path in self.spool.rglob("seg-*.log"):
                try:
                    lengths.append(path.stat().st_size)
                except FileNotFoundError:
                    pass  # reclaimed between listing and stat
            row.update(segments=len(lengths), segment_bytes=sum(lengths))
        self.rows.append(row)


def submit(server, sink, port, split, o, progress=None):
    with load.workers(port, o) as (pool, launch):
        pids = {"sink": sink.pid, "driver": os.getpid()}
        if server:
            pids["server"] = server.pid
        pids.update({f"loader_{i}": p.pid for i, p in enumerate(pool._pool)})
        start = sample(pids, True)
        begin = time.monotonic()
        pending = launch()
        if not split:
            delivered = load.receive(server or sink, sink, pending, begin, o, progress)
        try:
            accepted = max(pending.get(timeout=max(0, begin + o.timeout - time.monotonic())))
        except multiprocessing.TimeoutError as exc:
            raise TimeoutError("timed out waiting for SMTP acceptance") from exc
        if accepted - begin > o.timeout:
            raise TimeoutError("SMTP acceptance exceeded timeout")
        end = sample(pids, False)
        result = dict(accepted_count=o.messages, accepted_s=accepted - begin, accepted_per_s=o.messages / (accepted - begin),
                      resources=usage(start, end))
        if split:
            check_quiet(sink, 0)
            result.update(rate(o, accepted - begin), delivered_count=0)
        else:
            result.update(rate(o, delivered - begin), delivered_count=o.messages)
        return result


class Preloaded:
    # No outstanding submissions. load.receive uses the drain's own deadline.
    @staticmethod
    def ready():
        return False


def drain(server, sink, o):
    pids = {"server": server.pid, "sink": sink.pid, "driver": os.getpid()}
    start = sample(pids, True)
    check_quiet(sink, 0)
    begin = time.monotonic()
    sink.send_signal(signal.SIGCONT)
    delivered = load.receive(server, sink, Preloaded(), begin, o)
    end = sample(pids, False)
    return dict(delivered_count=o.messages, resources=usage(start, end), **rate(o, delivered - begin))


def trial(phase, name, program, o, key):
    """Same policy, spool filesystem, workers, receiver and warmup as load.run."""
    cache = Path.home() / ".cache"
    cache.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="bloodmta-diagnose.", dir=cache) as tmp, contextlib.ExitStack() as stack:
        work = Path(tmp)
        if o.dkim and phase != "sink":
            (work / "key").touch(mode=0o600)
            (work / "key").write_bytes(key)
        incoming = stack.enter_context(socket.socket())
        outgoing = stack.enter_context(socket.socket())
        incoming.bind(("127.0.0.1", 0))
        outgoing.bind(("127.0.0.1", 0))
        port_in, port_out = incoming.getsockname()[1], outgoing.getsockname()[1]
        log = stack.enter_context((work / "server.log").open("w+b"))
        try:
            outgoing.close()
            sink = subprocess.Popen([o.sink, "sink", f"127.0.0.1:{port_out}"], stdout=subprocess.PIPE, stderr=log)
            stack.callback(load.stop, sink)
            load.wait_for(port_out, sink)
            if phase == "split":
                pause(sink)
            incoming.close()
            server = None
            if phase != "sink":
                mode = "blodmta" if name == "baseline" else name
                server = load.start_server(mode, program, work, port_in, port_out, o, log)
                stack.callback(load.stop, server)
                load.wait_for(port_in, server)
            time.sleep(1)
            if name == "blodmta" and o.blodmta_cpus is not None:
                actual = sorted(os.sched_getaffinity(server.pid))
                if actual != o.blodmta_cpus:
                    raise RuntimeError(f"BloodMTA CPU affinity {actual} differs from requested {o.blodmta_cpus}")
            progress = None
            if o.timeline and phase == "flow":
                progress = Timeline(o.messages, work / "spool" if name == "blodmta" else None)
            row = submit(server, sink, port_in if server else port_out, phase == "split", o, progress)
            if progress is not None:
                row["timeline"] = progress.rows
            result = {"ingest": row, "drain": drain(server, sink, o)} if phase == "split" else {phase: row}
            # The sink batches its counter every 20 ms. Inspect five extra periods
            # outside the clock to detect late increments above the target.
            check_quiet(sink, 0.1)
            if server and server.poll() is not None:
                raise RuntimeError("server stopped during the trial")
            return result
        except BaseException:
            tail = os.pread(log.fileno(), 3000, max(0, os.fstat(log.fileno()).st_size - 3000))
            sys.stderr.write(tail.decode(errors="replace"))
            raise


def snapshot(o):
    meta = compare.metadata(o)
    meta["files"]["diagnose.py"] = compare.fingerprint(Path(__file__))
    meta.update(phases=o.phases, payload_bytes=o.payload_bytes, include_sync=o.sync, timeline=o.timeline)
    return meta


def summary(rows):
    if not all("flow" in rows.get(name, {}) for name in ("blodmta", "kumod")):
        return None
    reference = rows["kumod"]["flow"]["messages_per_s"]
    target = reference * 4
    comparison = {}
    for name in ("blodmta", "baseline"):
        if name in rows:
            comparison[name] = dict(flow_speedup=rows[name]["flow"]["messages_per_s"] / reference,
                                    fraction_of_target={k: v["messages_per_s"] / target for k, v in rows[name].items()})
    return dict(target_4x_per_s=target, target_10x_per_s=10 * reference, comparisons=comparison,
                direct_sink_fraction_of_target=rows["direct"]["sink"]["messages_per_s"] / target if "direct" in rows else None)


def run(o, report):
    report["metadata"] = snapshot(o)
    compare.save(o.output, report)
    key = load.signing_key() if o.dkim else None
    programs = {"blodmta": o.blodmta.resolve(), "kumod": o.kumod.resolve()}
    if o.baseline:
        programs["baseline"] = o.baseline.resolve()
    if o.sync:
        programs["kumod-sync"] = o.kumod.resolve()
    for n in range(o.rounds):
        rows = {}
        entry = dict(round=n + 1, results=rows)
        report["rounds"].append(entry)
        for phase in o.phases:
            names = ["direct"] if phase == "sink" else list(programs)
            if n % 2:
                names.reverse()
            for name in names:
                stats = trial(phase, name, programs.get(name), o, key)
                rows.setdefault(name, {}).update(stats)
                for label, row in stats.items():
                    resources = row["resources"]
                    proc = resources["processes"].get("server", resources["processes"]["sink"])
                    print(f"{n + 1}/{o.rounds} {load.display_name(name):12} {label:7} {row['messages_per_s']:8.0f}/s "
                          f"user={proc['user_cpu_s']:.2f}s sys={proc['system_cpu_s']:.2f}s "
                          f"external~{resources['host']['external_busy_cores_estimate']:.2f} cores", flush=True)
                compare.save(o.output, report)
        entry["summary"] = summary(rows)
        if entry["summary"]:
            data = entry["summary"]
            print(f"  4x default KumoMTA = {data['target_4x_per_s']:.0f}/s, "
                  f"10x = {data['target_10x_per_s']:.0f}/s, flow speedup {data['comparisons']['blodmta']['flow_speedup']:.3f}x", flush=True)
    if report["metadata"]["files"] != snapshot(o)["files"]:
        raise RuntimeError("benchmark inputs changed during diagnosis")
    report["complete"] = True


def options():
    p = argparse.ArgumentParser(description=__doc__)
    load.common_args(p)
    p.add_argument("--bloodmta", "--blodmta", dest="blodmta", metavar="PATH", type=Path, required=True)
    p.add_argument("--kumod", type=Path, required=True)
    p.add_argument("--baseline", type=Path)
    p.add_argument("--sink", type=Path, help="fixed receiver for every trial (default: --bloodmta)")
    p.add_argument("--size", type=load.body_size, default=50000)
    p.add_argument("--dkim", action="store_true")
    p.add_argument("--sync", action="store_true", help="also measure kumod-sync")
    p.add_argument("--timeline", action="store_true", help="sample delivery counts and candidate spool size during flow")
    p.add_argument("--rounds", type=load.positive, default=1)
    p.add_argument("--phase", choices=PHASES, action="append", dest="phases", help="repeat to select phases")
    p.add_argument("--output", type=Path, required=True)
    o = p.parse_args()
    o.sink = (o.sink or o.blodmta).resolve()
    o.phases = o.phases or list(PHASES)
    if len(set(o.phases)) != len(o.phases):
        p.error("duplicate phase")
    o.hold = False  # keep KumoMTA's normal max_ready, including while paused
    o.cases = [(o.size, o.dkim)]
    o.payload_bytes = len(load.message(o.size, 0)) - len(b".\r\n")
    inputs = [o.blodmta, o.kumod, o.baseline, o.sink, *load.HERE.glob("*.py"), load.HERE / "kumomta.lua"]
    if any(path and path.resolve() == o.output.resolve() for path in inputs):
        p.error("output cannot overwrite a benchmark input")
    if o.output.exists() and not o.output.is_file():
        p.error("output must be a regular file")
    return o


def main():
    o = options()
    report = dict(started=compare.now(), complete=False, rounds=[])
    try:
        run(o, report)
    except (Exception, KeyboardInterrupt) as exc:
        report["error"] = f"{type(exc).__name__}: {exc}"
        print(report["error"], file=sys.stderr)
    report["finished"] = compare.now()
    try:
        compare.save(o.output, report)
    except OSError as exc:
        print(f"cannot save report: {exc}", file=sys.stderr)
        return 2
    return 0 if report["complete"] else 2


if __name__ == "__main__":
    sys.exit(main())
