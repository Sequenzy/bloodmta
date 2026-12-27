#!/usr/bin/env python3
"""Push mail through a mail server on this machine and measure it.

    load.py [options] NAME=PROGRAM...

NAME is `bloodmta`, `kumod` (KumoMTA as it comes: a crash of the machine can lose accepted mail) or
`kumod-sync` (KumoMTA told to have each message on disk before its `250`, as BloodMTA always does).

    load.py bloodmta=.blood/bloodmta kumod=/opt/kumomta/sbin/kumod

Every server gets the same load, the same receiver (`bloodmta sink`) and the same clock: from just
before the first connection to the last message at the receiver. Servers take turns, `--rounds` times.

With `--hold` nothing listens at the receiving end, so all mail stays queued. That measures memory.
"""
import argparse
import base64
import contextlib
import copy
import multiprocessing
import os
import queue
import random
import select
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
LOADERS = 4
DOMAINS = 50
SERVERS = ("blodmta", "kumod", "kumod-sync")
CLOCK_TICKS = os.sysconf("SC_CLK_TCK")


def share(total, k, parts):
    return total // parts + (k < total % parts)


def instance_count(name, o):
    option = "blodmta_instances" if name in ("blodmta", "baseline") else "kumod_instances"
    count = getattr(o, option, 1)  # diagnose.py runs one process per server
    if count > 1 and min(LOADERS, o.messages, o.connections, o.out) < count:
        raise ValueError(f"{name} needs at least {count} messages, incoming and outgoing connections")
    return count


def cpu_list(value):
    fields = value.split(",")
    if not all(field.isascii() and field.isdecimal() for field in fields):
        raise argparse.ArgumentTypeError("expected a comma-separated list of CPU numbers")
    cpus = sorted(int(field) for field in fields)
    if len(cpus) != len(set(cpus)) or not set(cpus) <= os.sched_getaffinity(0):
        raise argparse.ArgumentTypeError("CPUs must be distinct and within the runner's affinity")
    return cpus


def worker_count(o):
    count = getattr(o, "blodmta_workers", 1)
    if count == 1:
        return count
    if getattr(o, "blodmta_instances", 1) != 1 or getattr(o, "baseline", None):
        raise ValueError("--blodmta-workers requires one BloodMTA instance and no --baseline")
    if o.out < count:
        raise ValueError("--out must be at least --blodmta-workers")
    return count


class LoaderTask(NamedTuple):
    port: int
    messages: int
    connections: int
    size: int
    seed: int


def loader_tasks(ports, o):
    # Keep each loader's seed, recipients and share of the total identical across deployments.
    parts = min(LOADERS, o.messages, o.connections)
    return [LoaderTask(ports[k % len(ports)], share(o.messages, k, parts), share(o.connections, k, parts), o.size, k)
            for k in range(parts)]


def message(size, seed):
    # One deterministic attachment-like body per loader, reused for all its messages.
    return encode_message(random.Random(seed).randbytes(size * 3 // 4))


def encode_message(attachment):
    raw = base64.b64encode(attachment)
    lines = b"\r\n".join(raw[i:i + 76] for i in range(0, len(raw), 76))
    return b"From: a@example.org\r\nTo: b@example.net\r\nSubject: x\r\n\r\n" + lines + b"\r\n.\r\n"


def unique_messages(size, count, seed):
    """Same wire length as message(). The final bytes uniquely tag each loader and index."""
    n = size * 3 // 4
    width = min(n, 8)
    if (count - 1) * LOADERS + seed >= 1 << (8 * width):
        raise ValueError("body too small for distinct attachments at this message count")
    rng = random.Random(seed)
    return [encode_message(rng.randbytes(n - width) + (i * LOADERS + seed).to_bytes(width, "big"))
            for i in range(count)]


def expect(f, code):
    while True:
        reply = f.readline(4096)
        if reply[:3] != code or not reply.endswith(b"\r\n") or (len(reply) > 5 and reply[3:4] not in (b" ", b"-")):
            raise RuntimeError(f"expected SMTP {code!r}, received {reply[:200]!r}")
        if reply[3:4] != b"-":
            return


def load(args, bodies=None):
    port, count, connections, size, seed = args
    body = message(size, seed) if bodies is None else None
    with contextlib.ExitStack() as stack:
        clients = []
        for _ in range(connections):
            s = stack.enter_context(socket.create_connection(("127.0.0.1", port)))
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            f = stack.enter_context(s.makefile("rb"))
            expect(f, b"220")
            s.sendall(b"EHLO load\r\n")
            expect(f, b"250")
            clients.append((s, f))
        done = 0
        while done < count:
            batch = clients[:count - done]
            for i, (s, _) in enumerate(batch):
                s.sendall(b"MAIL FROM:<a@example.org>\r\nRCPT TO:<u@d%d.test>\r\nDATA\r\n" % ((done + i) % DOMAINS))
            for i, (s, f) in enumerate(batch):
                for code in (b"250", b"250", b"354"):
                    expect(f, code)
                s.sendall(body if bodies is None else bodies[done + i])
            for _, f in batch:
                expect(f, b"250")
            done += len(batch)
        return time.monotonic()


def init_preload(ready, go):
    global _ready, _go
    _ready, _go = ready, go


def preloaded_load(args):
    # Keep the encoded messages resident in this worker until the pool exits.
    # The parent receives only a readiness signal and the final timestamp.
    global _bodies
    _, count, _, size, seed = args
    try:
        _bodies = unique_messages(size, count, seed)
    except Exception as exc:
        _ready.put((seed, str(exc)))
        raise
    _ready.put((seed, None))
    _go.wait()
    return load(args, _bodies)


@contextlib.contextmanager
def workers(ports, o):
    """Prepare before CPU and wall clocks start. Every waiting task owns one worker."""
    tasks = loader_tasks([ports] if isinstance(ports, int) else ports, o)
    parts = len(tasks)
    ctx = multiprocessing.get_context("fork")
    if not o.unique_bodies:
        with ctx.Pool(parts) as pool:
            yield pool, lambda: pool.map_async(load, tasks)
        return
    ready, go = ctx.Queue(), ctx.Event()
    try:
        with ctx.Pool(parts, initializer=init_preload, initargs=(ready, go)) as pool:
            pending = pool.map_async(preloaded_load, tasks, chunksize=1)
            deadline = time.monotonic() + o.timeout
            for _ in tasks:
                try:
                    seed, error = ready.get(timeout=max(0, deadline - time.monotonic()))
                except queue.Empty as exc:
                    raise TimeoutError("timed out preparing unique bodies") from exc
                if error is not None:
                    raise RuntimeError(f"loader {seed} could not prepare unique bodies: {error}")

            def launch():
                go.set()
                return pending

            yield pool, launch
    finally:
        ready.close()
        ready.join_thread()


def wait_for(port, process):
    for _ in range(300):
        if process.poll() is not None:
            raise RuntimeError(f"process exited at startup with status {process.returncode}")
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=1).close()
        except ConnectionRefusedError:
            time.sleep(0.05)
    raise RuntimeError("the server does not listen")


def memory_bytes(pid, field):
    with open(f"/proc/{pid}/status") as f:
        return next(int(l.split()[1]) * 1024 for l in f if l.startswith(field + ":"))


def cpu_ticks(pid):
    with open(f"/proc/{pid}/stat") as f:
        t = f.read().rsplit(")", 1)[1].split()
    return int(t[11]) + int(t[12])


def signing_key(primes=2):
    return subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                           "-pkeyopt", f"rsa_keygen_primes:{primes}"],
                          check=True, capture_output=True, timeout=60).stdout


def start_server(name, program, work, port_in, port_out, o, log):
    if name == "blodmta":
        count = worker_count(o)
        worker_line = f"workers = {count}\n" if count != 1 else ""
        sign = f'[[dkim]]\ndomain = "example.org"\nselector = "s"\nkey_file = "{work}/key"\n' if o.dkim else ""
        config = work / "config.toml"
        config.write_text(f'hostname = "mx.test"\nlisten = ["127.0.0.1:{port_in}"]\nrelay_from = ["127.0.0.1"]\n'
                          f'spool = "{work}/spool"\nsmart_host = "127.0.0.1"\nremote_port = {port_out}\n'
                          f'{worker_line}[limits]\nconnections = {o.out}\n{sign}')
        command = [program, "serve", config]
        if getattr(o, "blodmta_cpus", None) is not None:
            command = ["taskset", "--cpu-list", ",".join(map(str, o.blodmta_cpus)), *command]
        return subprocess.Popen(command, stdout=log, stderr=log)
    env = dict(os.environ, BENCH_DIR=str(work), BENCH_IN=str(port_in), BENCH_OUT=str(port_out), BENCH_CONNECTIONS=str(o.out),
               BENCH_SYNC=str(int(name == "kumod-sync")), BENCH_DKIM=str(int(o.dkim)), BENCH_HOLD=str(int(o.hold)))
    return subprocess.Popen([program, "--policy", HERE / "kumomta.lua"], stdout=log, stderr=log, env=env, cwd=work)


def receive(server, sink, pending, begin, o, progress=None):
    """Read counters while submissions run. No reader thread crosses a fork."""
    servers = server if isinstance(server, (list, tuple)) else [server]
    deadline = begin + o.timeout
    accepted = None
    seen = 0
    buf = b""
    while seen < o.messages:
        if any(s.poll() is not None for s in servers) or sink.poll() is not None:
            raise RuntimeError(f"server or sink stopped after {seen} deliveries")
        if accepted is None and pending.ready():
            accepted = max(pending.get())
            deadline = accepted + o.timeout
        if time.monotonic() >= deadline:
            raise TimeoutError(f"only {seen} of {o.messages} arrived")
        if not select.select([sink.stdout], [], [], 0.05)[0]:
            continue
        chunk = os.read(sink.stdout.fileno(), 4096)
        observed = time.monotonic()
        if not chunk:
            raise RuntimeError("sink closed the counter stream")
        *lines, buf = (buf + chunk).split(b"\n")
        if len(buf) > 30:
            raise RuntimeError("invalid sink output")
        for line in lines:
            n = int(line)
            if not seen < n <= o.messages:
                raise RuntimeError(f"unexpected sink count {n} after {seen}, expected at most {o.messages}")
            seen = n
        if progress is not None:
            progress(observed - begin, seen)
    return observed


def measure(servers, sink, ports, o):
    tasks = loader_tasks(ports, o)
    details = []
    for i, port in enumerate(ports):
        own = [task for task in tasks if task.port == port]
        details.append(dict(seeds=[t.seed for t in own], messages=sum(t.messages for t in own),
                            connections=sum(t.connections for t in own), out=share(o.out, i, len(servers))))
    with workers(ports, o) as (_, launch):
        for server, info in zip(servers, details):
            info["idle_bytes"] = memory_bytes(server.pid, "VmRSS")
        idle = sum(info["idle_bytes"] for info in details)
        cpu = [cpu_ticks(s.pid) for s in servers]
        begin = time.monotonic()
        pending = launch()
        if sink:
            delivered = receive(servers, sink, pending, begin, o)
        try:
            accepted = max(pending.get(timeout=max(0, begin + o.timeout - time.monotonic())))
        except multiprocessing.TimeoutError as exc:
            raise TimeoutError("timed out waiting for SMTP acceptance") from exc
        if accepted - begin > o.timeout:
            raise TimeoutError("SMTP acceptance exceeded timeout")
        result = dict(size=o.size, dkim=o.dkim, unique_bodies=o.unique_bodies, messages=o.messages, idle_bytes=idle,
                      instances=len(servers), per_instance=details,
                      accepted_s=accepted - begin, accepted_per_s=o.messages / (accepted - begin))
        if sink:
            for server, info, start in zip(servers, details, cpu):
                info["cpu_ticks"] = cpu_ticks(server.pid) - start
            ticks = sum(info["cpu_ticks"] for info in details)
            result.update(delivered_s=delivered - begin, delivered_per_s=o.messages / (delivered - begin),
                          cpu_ticks=ticks, cpu_s=ticks / CLOCK_TICKS, cpu_s_per_message=ticks / CLOCK_TICKS / o.messages,
                          sink_cpu_s=cpu_ticks(sink.pid) / CLOCK_TICKS)
        else:
            time.sleep(5)
            for server, info in zip(servers, details):
                info["holding_bytes"] = memory_bytes(server.pid, "VmRSS")
            now = sum(info["holding_bytes"] for info in details)
            result.update(holding_bytes=now, bytes_per_message=(now - idle) / o.messages)
        for server, info in zip(servers, details):
            info["peak_bytes"] = memory_bytes(server.pid, "VmHWM")
        result["peak_bytes"] = sum(info["peak_bytes"] for info in details)
        if any(s.poll() is not None for s in servers) or (sink and sink.poll() is not None):
            raise RuntimeError("server or sink stopped during measurement")
        return result


def stop(process):
    process.kill()
    process.wait()
    if process.stdout:
        process.stdout.close()


def run(name, program, o, key=None):
    if name not in SERVERS or (o.dkim and not key):
        raise ValueError("invalid server or missing signing key")
    count = instance_count(name, o)
    cache = Path.home() / ".cache"
    cache.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="bloodmta-load.", dir=cache) as tmp, contextlib.ExitStack() as stack:
        work = Path(tmp)
        # Reserve all ports up front. Keep the outbound port reserved during --hold.
        incoming = [stack.enter_context(socket.socket()) for _ in range(count)]
        outgoing = stack.enter_context(socket.socket())
        for sock in [*incoming, outgoing]:
            sock.bind(("127.0.0.1", 0))
        ports = [sock.getsockname()[1] for sock in incoming]
        port_out = outgoing.getsockname()[1]
        log = stack.enter_context((work / "server.log").open("w+b"))
        sink = None
        try:
            if not o.hold:
                outgoing.close()
                sink = subprocess.Popen([o.sink, "sink", f"127.0.0.1:{port_out}"], stdout=subprocess.PIPE, stderr=log)
                stack.callback(stop, sink)
                wait_for(port_out, sink)
            servers = []
            for i, sock in enumerate(incoming):
                own = work / str(i)
                own.mkdir()
                if o.dkim:
                    key_path = own / "key"
                    key_path.touch(mode=0o600)
                    key_path.write_bytes(key)
                options = copy.copy(o)
                options.out = share(o.out, i, count)
                sock.close()
                server = start_server(name, program, own, ports[i], port_out, options, log)
                stack.callback(stop, server)
                servers.append(server)
                wait_for(ports[i], server)
            time.sleep(1)
            affinity = getattr(o, "blodmta_cpus", None) if name == "blodmta" else None
            if affinity is not None:
                for server in servers:
                    actual = sorted(os.sched_getaffinity(server.pid))
                    if actual != affinity:
                        raise RuntimeError(f"BloodMTA CPU affinity {actual} differs from requested {affinity}")
            row = measure(servers, sink, ports, o)
            if affinity is not None:
                row["cpus"] = affinity
            if name == "blodmta":
                row["workers"] = worker_count(o)
            return row
        except BaseException:
            tail = os.pread(log.fileno(), 3000, max(0, os.fstat(log.fileno()).st_size - 3000))
            sys.stderr.write(tail.decode(errors="replace"))
            raise


def display_name(name):
    """Keep archived report keys stable while displaying the current product name."""
    return "BloodMTA" if name == "blodmta" else name


def display(name, row):
    mb = 1024 * 1024
    unique = "unique=1 " if row.get("unique_bodies") else ""
    worker_label = f"workers={row['workers']} " if "workers" in row else ""
    cpu_label = f"cpus={','.join(map(str, row['cpus']))} " if "cpus" in row else ""
    line = (f"{display_name(name):12} instances={row['instances']} {worker_label}{cpu_label}size={row['size']} dkim={int(row['dkim'])} "
            f"{unique}accepted/s={row['accepted_per_s']:6.0f} ")
    if "holding_bytes" in row:
        line += (f"idle_mb={row['idle_bytes']/mb:.0f} holding_mb={row['holding_bytes']/mb:.0f} "
                 f"bytes/message={row['bytes_per_message']:.0f}")
    else:
        line += (f"delivered/s={row['delivered_per_s']:6.0f} cpu_s={row['cpu_s']:5.1f} "
                 f"sink_cpu_s={row['sink_cpu_s']:4.1f} idle_mb={row['idle_bytes']/mb:.0f}")
    print(line, f"peak_mb={row['peak_bytes']/mb:.0f}", flush=True)


def positive(value):
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("must be positive")
    return n


def body_size(value):
    n = int(value)
    if n < 0:
        raise argparse.ArgumentTypeError("must be nonnegative")
    return n


def common_args(p):
    p.add_argument("--key-primes", type=int, choices=(2, 3), default=2, help="primes in the RSA-2048 key every server signs with")
    p.add_argument("--messages", type=positive, default=20_000)
    p.add_argument("--connections", type=positive, default=200, help="incoming")
    p.add_argument("--out", type=positive, default=50, help="most outgoing connections")
    p.add_argument("--timeout", type=positive, default=300, help="seconds allowed for submission and again for delivery")
    p.add_argument("--unique-bodies", action="store_true", help="pre-generate a distinct deterministic body for each message")
    p.add_argument("--bloodmta-cpus", "--blodmta-cpus", dest="blodmta_cpus", type=cpu_list, metavar="LIST",
                   help="restrict only BloodMTA to these CPU numbers via taskset, e.g. 2,3,4,5,6,7")
    p.add_argument("--bloodmta-workers", "--blodmta-workers", dest="blodmta_workers", type=int, default=1, choices=range(1, 9),
                   help="workers on one BloodMTA listener (default: 1, applies to signed and unsigned cases)")


def instance_args(p):
    for name in ("blodmta", "kumod"):
        flags = ("--bloodmta-instances", "--blodmta-instances") if name == "blodmta" else ("--kumod-instances",)
        p.add_argument(*flags, dest=f"{name}_instances", type=int, default=1, choices=(1, 2, 4),
                       help=f"independent {display_name(name)} processes sharing the total workload and receiver (default: 1)")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    common_args(p)
    instance_args(p)
    p.add_argument("servers", nargs="+", metavar="NAME=PROGRAM")
    p.add_argument("--size", type=body_size, default=5_000)
    p.add_argument("--rounds", type=positive, default=1)
    p.add_argument("--dkim", action="store_true", help="sign with RSA-2048")
    p.add_argument("--hold", action="store_true", help="keep all mail queued and measure memory")
    p.add_argument("--sink", default=HERE / "../../.blood/bloodmta", help="the BloodMTA to receive with")
    o = p.parse_args()
    servers = [s.split("=", 1) for s in o.servers]
    for entry in servers:
        if entry[0] == "bloodmta":
            entry[0] = "blodmta"
    if not all(len(s) == 2 and s[0] in SERVERS and s[1] for s in servers):
        p.error("servers are NAME=PROGRAM, with NAME one of " + ", ".join(SERVERS))
    try:
        worker_count(o)
        for name, _ in servers:
            instance_count(name, o)
    except ValueError as exc:
        p.error(str(exc))
    key = signing_key(o.key_primes) if o.dkim else None
    for _ in range(o.rounds):
        for name, program in servers:
            display(name, run(name, os.path.abspath(program), o, key))


if __name__ == "__main__":
    main()
