#!/usr/bin/env python3
"""Synthetic serial submission through exact SMTP delivery and durable receipt checks."""
import argparse
import asyncio
import base64
import ctypes
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import random
import re
import secrets
import socket
import statistics
import subprocess
import tempfile
import time

from contextlib import asynccontextmanager
from urllib.parse import urlsplit
from multidict import CIMultiDict
import dkim
import uvloop

import compare
import load

HERE = Path(__file__).resolve().parent
HOST = "127.0.0.1"
FROM = "notify@example.org"
LABELS = ["text", "html", "attachment", "text:2", "html:2", "attachment:2"]


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def message(profile, i):
    """IDs in the subject, envelope, body and Message-ID differ for every send."""
    tag = f"order-{i:08d}"
    to = f"{tag}@d{i % 50}.test"
    headers = (f"From: Shop <{FROM}>\r\nTo: <{to}>\r\nSubject: Receipt for {tag}\r\n"
               f"Message-ID: <{tag}@example.org>\r\nDate: Fri, 25 Dec 2026 10:00:00 +0000\r\n"
               "Reply-To: <support@example.org>\r\nFeedback-ID: shop:orders:example\r\nMIME-Version: 1.0\r\n")
    if profile == "text":
        content = (f"Content-Type: text/plain;\r\n\tcharset=\"us-ascii\"\r\n\r\nThank you for {tag}.\r\n"
                   + "Your order is on its way. You can check its progress on our website.\r\n" * 11)
    elif profile == "html":
        content = (f"Content-Type: text/html;\r\n\tcharset=\"us-ascii\"\r\n\r\n<html><body><h1>{tag}</h1><table>\r\n"
                   + "".join(f"<tr><td>{tag}</td><td>Item {n:02d}</td><td>Quantity 1</td></tr>\r\n" for n in range(68))
                   + "</table></body></html>\r\n")
    elif profile == "attachment":
        attachment = base64.encodebytes(random.Random(i).randbytes(37500)).decode().replace("\n", "\r\n")
        content = ('Content-Type: multipart/mixed;\r\n\tboundary="items"\r\n\r\n'
                   f'--items\r\nContent-Type: text/plain;\r\n\tcharset="us-ascii"\r\n\r\nYour receipt for {tag} is attached.\r\n'
                   '--items\r\nContent-Disposition: attachment;\r\n\tfilename="receipt.bin"\r\n'
                   'Content-Type: application/octet-stream;\r\n\tname="receipt.bin"\r\n'
                   'Content-Transfer-Encoding: base64\r\n\r\n' + attachment + '--items--\r\n')
    else:
        raise ValueError(profile)
    return to, headers + content


def payload(is_kumo, to, mail):
    data = {"envelope_sender": FROM, "content": mail, "recipients": [{"email": to}]}
    if is_kumo:
        data.update(template_dialect="Static", deferred_generation=True, deferred_spool=False)
    return json.dumps(data, separators=(",", ":")).encode()


def configure(work, programs, role, http, smtp, dest, o, keys, token):
    for i, key in enumerate(keys):
        (work / f"key{i}").write_bytes(key)
    if role == "kumod":
        env = dict(os.environ, TRIAL_DIR=str(work), TRIAL_KEYS=str(len(keys)),
                   TRIAL_HTTP=str(http), TRIAL_SMTP=str(dest))
        return [programs[role], "--policy", HERE / "synthetic.lua"], env
    digest = hashlib.sha256(token.encode()).hexdigest()
    config = (f'hostname = "mx.test"\nlisten = ["127.0.0.1:{smtp}"]\nrelay_from = []\n'
              f'spool = "{work}/spool"\nsmart_host = "127.0.0.1"\nremote_port = {dest}\n'
              f'outbound_tls = "off"\n[limits]\nconnections = 50\n[api]\nport = {http}\n'
              f'username = "shop"\ntoken_sha256 = "{digest}"\nsender_domains = ["example.org"]\n'
              f'max_receipts = {o.messages + 1}\n')
    config += "journal_receipts = true\nkeep_alive = true\nsign_on_delivery = true\n"
    if o.respond_async:
        config += "async_submissions = true\nasync_group = 64\nasync_delay_ms = 10\n"
    for i in range(len(keys)):
        config += f'[[dkim]]\ndomain = "example.org"\nselector = "{"sp"[i]}"\nkey_file = "{work}/key{i}"\n'
    (work / "config.toml").write_text(config)
    return [programs[role], "serve", work / "config.toml"], os.environ.copy()


def json_bytes(value):
    return json.dumps(value).encode()


class Response:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers
        self.body = body

    async def read(self):
        return self.body

    async def json(self):
        require(self.headers["Content-Type"].split(";")[0] == "application/json", "not JSON")
        return json.loads(self.body)


class Session:
    """One loopback connection, no redirects, retries, pipelining or compression."""
    def __init__(self, headers):
        self.headers = headers
        self.transport = None
        self.active = False
        self.timeout = 90

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        if self.transport:
            self.writer.close()
            await self.writer.wait_closed()

    @asynccontextmanager
    async def request(self, method, url, *, headers=None, data=None, json=None, allow_redirects):
        target = urlsplit(url)
        require(not self.active and not allow_redirects and target.scheme == 'http'
                      and target.hostname == HOST and target.port, "only serial loopback HTTP")
        self.active = True
        async with asyncio.timeout(self.timeout):
            if self.transport is None:
                self.reader, self.writer = await asyncio.open_connection(HOST, target.port)
                self.transport = target.netloc
            require(target.netloc == self.transport, "address changed")
            fields = {"Host": self.transport, **self.headers, **(headers or {})}
            if method == 'POST':
                data = json_bytes(json) if json is not None else data
                fields["Content-Length"] = str(len(data))
            lines = [f"{method} {target.path} HTTP/1.1", *(f"{k}: {v}" for k, v in fields.items())]
            head_bytes = ("\r\n".join(lines)+"\r\n\r\n").encode("ascii")
            if data:
                self.writer.writelines([head_bytes, data])
            else:
                self.writer.write(head_bytes)
            await self.writer.drain()
            head = (await self.reader.readuntil(b"\r\n\r\n"))[:-4].decode("ascii").split("\r\n")
            proto, status, _ = head[0].split(" ", 2)
            result = CIMultiDict()
            for field in head[1:]:
                name, value = field.split(":", 1)
                result.add(name, value.strip())
            require(proto == "HTTP/1.1" and "Transfer-Encoding" not in result
                          and "Content-Encoding" not in result and result.get("Connection", "").lower() != "close"
                          and len(result.getall("Content-Length", [])) == 1, "unsupported response framing")
            size = int(result["Content-Length"])
            require(0 <= size <= 1 << 20, "bad length")
            response = Response(int(status), result, await self.reader.readexactly(size))
        try:
            yield response
        finally:
            self.active = False

    def post(self, url, **kwargs):
        return self.request("POST", url, **kwargs)

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)


class Receiver:
    """Hold delivered messages until after timing for exact validation and signature verification."""
    def __init__(self, count):
        self.mail = {}
        self.count = count
        self.done = asyncio.Event()
        self.errors = []

    async def accept(self, reader, writer):
        try:
            writer.write(b"220 sink.test\r\n")
            to = sender = None
            while line := await reader.readline():
                command = line.split(b" ", 1)[0].strip().upper()
                if command == b"EHLO":
                    response = b"250-sink.test\r\n250-8BITMIME\r\n250 PIPELINING\r\n"
                elif command == b"MAIL":
                    sender = line.split(b"<", 1)[1].split(b">", 1)[0].decode()
                    to = None
                    response = b"250 ok\r\n"
                elif command == b"RCPT":
                    require(to is None, "unexpected recipient grouping")
                    to = line.split(b"<", 1)[1].split(b">", 1)[0].decode()
                    response = b"250 ok\r\n"
                elif command == b"DATA":
                    require(sender == FROM and to and to not in self.mail, f"invalid envelope or duplicate {to}")
                    writer.write(b"354 go\r\n")
                    raw = await reader.readuntil(b"\r\n.\r\n")
                    require(to not in self.mail, "duplicate delivery")
                    self.mail[to] = raw[:-3].replace(b"\r\n..", b"\r\n.")
                    sender = to = None
                    response = b"250 queued\r\n"
                elif command in (b"RSET", b"NOOP"):
                    response = b"250 ok\r\n"
                elif command == b"QUIT":
                    writer.write(b"221 bye\r\n")
                    break
                else:
                    raise RuntimeError(f"unexpected SMTP command {command!r}")
                writer.write(response)
                await writer.drain()
                if len(self.mail) == self.count and not self.done.is_set():
                    self.finished = time.perf_counter()
                    self.done.set()
        except (ConnectionResetError, BrokenPipeError):
            pass
        except Exception as exc:
            self.errors.append(str(exc))
            self.done.set()
        finally:
            writer.close()


def validate(mail, expected, public):
    require(len(mail) == len(expected) and set(mail) == {to for to, _ in expected}, "wrong recipient set")
    for to, original in expected:
        raw = mail[to]
        head, _, body = raw.partition(b"\r\n\r\n")
        source, _, content = original.encode().partition(b"\r\n\r\n")
        require(body == content, f"changed MIME body for {to}")
        lines = re.split(rb"\r\n(?![ \t])", head)
        for field in re.split(rb"\r\n(?![ \t])", source):
            prefix = field.split(b":", 1)[0].lower() + b":"
            require([line for line in lines if line.lower().startswith(prefix)] == [field],
                    f"changed {prefix!r} header for {to}")
        fields = re.findall(rb"^dkim-signature:", head, re.I | re.M)
        require(len(fields) == len(public), f"DKIM signature count for {to} was {len(fields)}")
        names = set()

        def lookup(name, timeout=0):
            names.add(name)
            return public.get(name)

        verifier = dkim.DKIM(raw)
        for i in range(len(fields)):
            require(verifier.verify(idx=i, dnsfunc=lookup), f"invalid DKIM signature for {to}")
        require(names == set(public), "unexpected signing identity")


def public_keys(keys, is_kumo):
    records = {}
    for i, pem in enumerate(keys):
        der = subprocess.run(["openssl", "pkey", "-pubout", "-outform", "DER"], input=pem,
                             capture_output=True, check=True).stdout
        name = b"s._domainkey.example.org." if not i else (
            b"p._domainkey.platform.test." if is_kumo else b"p._domainkey.example.org.")
        records[name] = b"v=DKIM1; k=rsa; p=" + base64.b64encode(der)
    return records


def counters(pid):
    # Linux process CPU clock sums all MTA threads at scheduler resolution.
    # /proc/stat ticks are too coarse for short single-client comparisons.
    clock = ctypes.c_int()
    error = _clock_id(pid, ctypes.byref(clock))
    if error:
        raise OSError(error, os.strerror(error))
    cpu_ns = time.clock_gettime_ns(clock.value)
    io = dict(line.split(": ") for line in Path(f"/proc/{pid}/io").read_text().splitlines())
    return cpu_ns, int(io["write_bytes"])


_clock_id = ctypes.CDLL(None).clock_getcpuclockid
_clock_id.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_int)]
_clock_id.restype = ctypes.c_int


def memory(pid):
    """Snapshot outside the timer. PSS apportions shared pages across processes."""
    data = {"rss_mib": load.memory_bytes(pid, "VmRSS") / 2**20}
    try:
        lines = Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines()[1:]
        sizes = {k: int(v.split()[0]) / 1024 for k, v in (line.split(":", 1) for line in lines)}
        data.update(pss_mib=sizes["Pss"], private_mib=sizes["Private_Clean"] + sizes["Private_Dirty"])
    except (FileNotFoundError, PermissionError):
        pass
    return data


def system_sample():
    # Aggregate CPU time excluding idle and I/O wait. Linux counts guest
    # ticks inside user and nice already. PSI is optional on older kernels.
    with open("/proc/stat") as stream:
        fields = [int(x) for x in stream.readline().split()[1:9]]
    busy = sum(fields) - fields[3] - fields[4]
    try:
        with open("/proc/pressure/cpu") as stream:
            pressure = int(stream.readline().split("total=")[1])
    except FileNotFoundError:
        pressure = None
    return busy, pressure


def unpack_receipts(data, keys):
    rows = data.get("receipts") if isinstance(data, dict) else None
    require(isinstance(rows, list) and len(rows) == len(keys), "incomplete receipt list")
    for row, key in zip(rows, keys, strict=True):
        require(isinstance(row, dict) and row.get("key") == key and isinstance(row.get("receipt"), dict),
                "missing or reordered durable receipt")
        yield row["receipt"]


async def measure(role, pid, port, requests, token, receiver, o):
    kumo = role == "kumod"
    path = "/api/inject/v1" if kumo else "/v1/submissions"
    headers = {"Content-Type": "application/json"}
    if not kumo:
        headers["Authorization"] = "Bearer " + token
    asynchronous = role == "bloodmta" and o.respond_async
    batch = 128
    pending = []
    lookups = 0
    latency, ids = [], set()
    indices = iter(range(len(requests)))

    def confirmed(result, i):
        values = result.get("message_ids") if isinstance(result, dict) else None
        require(isinstance(values, list) and len(values) == 1 and isinstance(values[0], str)
                and re.fullmatch(r"[1-9][0-9]{0,19}", values[0]) and int(values[0]) < 2**64
                and result.get("state") == "queued" and result.get("request_sha256") == hashes[i], "bad receipt")
        require(values[0] not in ids, "repeated receipt ID")
        ids.add(values[0])

    async def lookup(i):
        nonlocal lookups
        lookups += 1
        async with session.get(f"http://{HOST}:{port}{path}/send-{i}", allow_redirects=False) as response:
            require(response.status == 200, "missing durable receipt")
            confirmed(await response.json(), i)

    async def client():
        for i in indices:
            start = time.perf_counter()
            more = {} if kumo else {"Idempotency-Key": f"send-{i}"}
            if asynchronous:
                more["Prefer"] = "respond-async"
            async with session.post(f"http://{HOST}:{port}{path}", data=requests[i], headers=more,
                                    allow_redirects=False) as response:
                raw = await response.read()
                buffered = asynchronous and response.status == 202
                require(buffered or response.status == (200 if kumo else 201), f"HTTP {response.status} {raw[:300]!r}")
                result = json.loads(raw)
                if kumo:
                    # Kumo returns zero generated recipients when the generator queue owns the request.
                    # Either mode must deliver the exact signed message before the timer stops.
                    require(result["success_count"] == 0 and not result["fail_count"]
                            and not result["errors"] and not result["failed_recipients"], "injection failure")
                elif buffered:
                    require(response.headers.get("Preference-Applied") == "respond-async" and
                            result == {"state": "pending", "request_sha256": hashes[i]}, "bad pending response")
                    pending.append(i)
                else:
                    confirmed(result, i)
            latency.append(time.perf_counter() - start)

    hashes = [hashlib.sha256(data).hexdigest() for data in requests] if not kumo else []
    async with Session(headers) as session:
        idle = memory(pid)
        busy0, pressure0 = system_sample()
        initial_cpu, initial_bytes = counters(pid)
        driver = time.process_time()
        begin = time.perf_counter()
        await client()
        # Include a read barrier for the last provisional request. The
        # receiver also has to confirm every SMTP transaction before timing ends.
        if pending:
            await lookup(pending[-1])
        accepted = time.perf_counter()
        await receiver.done.wait()
        require(not receiver.errors, receiver.errors)
        end = max(receiver.finished, accepted)
        # Measure a second, more conservative endpoint as well. Include
        # fetching every outstanding durable receipt on this same client.
        for start in range(0, len(pending)-1, batch):
            group = pending[start:min(start+batch, len(pending)-1)]
            keys = [f"send-{i}" for i in group]
            lookups += 1
            async with session.post(f"http://{HOST}:{port}/v1/receipts/lookup", json=keys,
                                    allow_redirects=False) as response:
                require(response.status == 200, "receipt group lookup failed")
                for i, receipt in zip(group, unpack_receipts(await response.json(), keys), strict=True):
                    confirmed(receipt, i)
        confirmed_end = time.perf_counter() if len(pending) > 1 else end
        # Cover the same work as confirmed_per_s, including every receipt.
        driver = time.process_time() - driver
        cpu, written = counters(pid)
        busy, pressure = system_sample()
        final = memory(pid)
        peak = load.memory_bytes(pid, "VmHWM") / 2**20
    n = len(requests)
    require(len(latency) == n and (kumo or len(ids) == n), "missing or repeated ID")
    latency.sort()
    elapsed = confirmed_end - begin
    cpu_s = (cpu - initial_cpu) / 1e9
    other = ((busy - busy0) / load.CLOCK_TICKS - cpu_s - driver) / elapsed
    stalled = None if pressure is None or pressure0 is None else (pressure - pressure0) / 1e6 / elapsed
    return dict(pending_responses=len(pending), receipt_requests=lookups, verified_ids=len(ids), other_cores_estimate=other, cpu_pressure_fraction=stalled,
                confirmed_per_s=n/(confirmed_end-begin), confirmed_seconds=confirmed_end-begin,
                delivered_per_s=n/(end-begin), accepted_per_s=n/(accepted-begin),
                request_bytes=sum(map(len, requests)),
                seconds=end-begin, driver_cores=driver/elapsed, accepted_seconds=accepted-begin,
                p50_ms=statistics.median(latency)*1000, p99_ms=latency[(99*n-1)//100]*1000,
                cpu_us=1e6*cpu_s/n, cpu_cores=cpu_s/elapsed, cpu_ns=cpu-initial_cpu,
                peak_mib=peak, write_bytes_per_message=(written-initial_bytes)/n,
                **{f"idle_{k}": v for k, v in idle.items()}, **{f"final_{k}": v for k, v in final.items()})


async def trial(o, programs, role, expected, keys):
    receiver = Receiver(o.messages)
    server = await asyncio.start_server(receiver.accept, HOST, 0, limit=1 << 20)
    kumo = role == "kumod"
    token = "bm1_" + secrets.token_hex(32)
    requests = [payload(kumo, to, mail) for to, mail in expected]
    async with server:
        with tempfile.TemporaryDirectory(dir=o.root, prefix="loopback-") as folder, tempfile.TemporaryFile(dir=folder) as logs:
            work = Path(folder)
            with socket.socket() as a, socket.socket() as b:
                a.bind((HOST, 0))
                b.bind((HOST, 0))
                http, smtp = a.getsockname()[1], b.getsockname()[1]
                cmd, env = configure(work, programs, role, http, smtp, server.sockets[0].getsockname()[1], o, keys, token)
            process = subprocess.Popen(cmd, cwd=work, stdout=logs, stderr=logs, env=env)
            try:
                load.wait_for(http, process)
                await asyncio.sleep(.6)
                async with asyncio.timeout(o.timeout):
                    row = await measure(role, process.pid, http, requests, token, receiver, o)
                await asyncio.sleep(.15)
                require(process.poll() is None and not receiver.errors, f"MTA stopped or {receiver.errors}")
            except BaseException:
                logs.seek(max(0, os.fstat(logs.fileno()).st_size - 2400))
                print(logs.read().decode(errors="replace").replace(token, "[redacted]"), flush=True)
                raise
            finally:
                load.stop(process)
    validate(receiver.mail, expected, public_keys(keys, kumo))
    require(not receiver.errors, receiver.errors)
    require((row["pending_responses"] > 0) == (not kumo and o.respond_async), "wrong receipt mode")
    row["verified_deliveries"] = len(receiver.mail)
    row["verified_signatures"] = len(receiver.mail) * len(keys)
    return row


def inputs(programs):
    files = dict(programs, runner=Path(__file__), policy=HERE / "synthetic.lua",
                 load=Path(load.__file__), compare=Path(compare.__file__))
    return {name: compare.fingerprint(file)["sha256"] for name, file in files.items()}


async def run(o):
    require("BLOOD_THREADS" not in os.environ, "unset BLOOD_THREADS")
    programs = {"bloodmta": o.bloodmta.resolve(), "kumod": o.kumod.resolve()}
    require(len(set(programs.values())) == 2, "duplicate executable")
    o.root = o.root.resolve()
    o.root.mkdir(mode=0o700, parents=True, exist_ok=True)
    o.messages, rounds = (32, 1) if o.smoke else (1024, 3)
    cases = ["text", "attachment:2"] if o.smoke else LABELS
    o.respond_async = o.mode == 202
    report = dict(complete=False, started=compare.now(), messages=o.messages, clients=1,
                  cases=cases, rounds=rounds, smoke=o.smoke, roles=list(programs),
                  sha256=inputs(programs), cpus=sorted(os.sched_getaffinity(0)),
                  architecture=platform.machine(), kernel=platform.release(), python=platform.python_version(),
                  packages={p: importlib.metadata.version(p) for p in ("dkimpy", "multidict", "uvloop")},
                  http_transport="stream", keep_alive=True, journal_receipts=True, sign_on_delivery=True,
                  resource_window="confirmed", cpu_clock="process_cputime",
                  kumo_defer_generation=True, deferred_spool=False, local_disk_flush="default",
                  policy="synthetic", respond_async=o.respond_async, async_pipeline=False,
                  async_group=64 if o.respond_async else None, async_delay_ms=10 if o.respond_async else None,
                  receipt_batch=128 if o.respond_async else None, trials=[])
    with o.output.open("x"):
        pass
    compare.save(o.output, report)
    keys = [load.signing_key(), load.signing_key()]
    for i, case in enumerate(cases):
        profile, _, n = case.partition(":")
        signing = keys[:int(n or 1)]
        expected = [message(profile, j) for j in range(o.messages)]
        for r in range(rounds):
            order = list(programs)
            if (i + r) % 2:
                order.reverse()
            for role in order:
                row = await trial(o, programs, role, expected, signing)
                row.update(role=role, case=case, round=r+1, signatures=len(signing))
                report["trials"].append(row)
                compare.save(o.output, report)
                print(o.mode, case, r+1, role, round(row["confirmed_per_s"]), "confirmed/s",
                      round(row["cpu_us"], 1), "CPU us", round(row["peak_mib"], 2), "peak MiB", flush=True)
    require(report["sha256"] == inputs(programs), "inputs changed")
    report.update(complete=True, finished=compare.now())
    compare.save(o.output, report)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bloodmta", required=True, type=Path)
    parser.add_argument("--kumod", required=True, type=Path)
    parser.add_argument("--root", required=True, type=Path, help="directory on local test disk")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--mode", required=True, type=int, choices=(201, 202))
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--smoke", action="store_true", help="32 messages, one round of text and double-signed attachment")
    os.umask(0o077)
    uvloop.run(run(parser.parse_args()))
