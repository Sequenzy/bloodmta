#!/usr/bin/env python3
"""Live loopback integration test for zero-downtime hot configuration reload.

Proves against synthetic loopback SMTP sinks and independent OpenSSL DKIM checks:
1. Adding a new DKIM signing domain/key via external `dkim_files` and
   `POST /api/admin/reload/v1` signs subsequent mail with the new key without restart.
2. Rotating a DKIM private key in place under concurrent parallel signing causes
   zero dropped messages, verifies every message against either old or new key
   during transition, and signs all post-reload mail strictly with the new key.
3. Adding/reweighting an egress source IP pool and updating source EHLO takes
   effect live while in-flight SMTP connections drain cleanly without interruption.
4. Reloading static SMTP/HTTP recipient suppression lists and `shaping_files`
   takes effect live on both `POST /api/admin/reload/v1` and `SIGHUP`.
5. Strict rollback guarantee: invalid TOML, corrupt PEM, unsafe key permissions
   (0644/0660), and restart-only field edits (`listen`, `spool`, `workers`,
   `api.port`, `hostname`) all return HTTP 422, emit `config_reload_failed`,
   increment `bloodmta_config_reload_errors_total`, and keep active mail flowing.
6. Multi-worker mode (`workers = 2`) reloads DKIM keys and egress pools on `SIGHUP`.
7. Compiled external `policy.Policy` binary receives `on_reload` notifications on
   both `POST /api/admin/reload/v1` and `SIGHUP`, including policy-initiated rollback.
"""

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import signal
import smtplib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e2e


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(predicate, timeout=15.0, msg="condition timed out"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError(msg)


def make_rsa_pair(priv_path: Path, pub_path: Path) -> None:
    tmp_priv = priv_path.with_suffix(".tmp.pem")
    subprocess.run(
        ["openssl", "genpkey", "-quiet", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(tmp_priv)],
        check=True,
    )
    os.chmod(tmp_priv, 0o600)
    subprocess.run(
        ["openssl", "pkey", "-in", str(tmp_priv), "-pubout", "-out", str(pub_path)],
        check=True,
    )
    os.replace(tmp_priv, priv_path)


def make_self_signed_tls(cert_path: Path, key_path: Path) -> None:
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key_path), "-out", str(cert_path),
            "-days", "1", "-subj", "/CN=mx.example.org",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    os.chmod(key_path, 0o600)


def dkim_verify_selector(body: bytes, selector: bytes, public_key: Path) -> bool:
    """Independently verifies the DKIM-Signature header with s=<selector> using OpenSSL."""
    head, _, content = body.partition(b"\r\n\r\n")
    fields = re.split(rb"\r\n(?![ \t])", head)
    own = None
    for f in fields:
        if not f.lower().startswith(b"dkim-signature:"):
            continue
        tags = {k.strip(): re.sub(rb"\s", b"", v) for k, v in (t.split(b"=", 1) for t in f.split(b":", 1)[1].split(b";") if t.strip())}
        if tags.get(b"s") == selector:
            own = f
            break
    if own is None:
        return False
    tags = {k.strip(): re.sub(rb"\s", b"", v) for k, v in (t.split(b"=", 1) for t in own.split(b":", 1)[1].split(b";") if t.strip())}
    lines = [re.sub(rb"[ \t]+", b" ", l).rstrip(b" ") for l in content.split(b"\r\n")]
    while lines and not lines[-1]:
        lines.pop()
    canonical = b"".join(l + b"\r\n" for l in lines)
    if base64.b64encode(hashlib.sha256(canonical).digest()) != tags[b"bh"]:
        return False

    def relaxed(field: bytes) -> bytes:
        name, value = field.split(b":", 1)
        return name.strip().lower() + b":" + re.sub(rb"[ \t]+", b" ", value.replace(b"\r\n", b"")).strip()

    signed = b""
    left = [f for f in fields if f is not own]
    for name in tags[b"h"].split(b":"):
        for f in reversed(left):
            if f.split(b":", 1)[0].strip().lower() == name.lower():
                signed += relaxed(f) + b"\r\n"
                left = [x for x in left if x is not f]
                break
    signed += relaxed(re.sub(rb"([;\s]b=)[^;]*", rb"\1", own))
    with tempfile.NamedTemporaryFile() as s:
        s.write(base64.b64decode(tags[b"b"]))
        s.flush()
        return subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(public_key), "-signature", s.name],
            input=signed,
            capture_output=True,
        ).returncode == 0


def atomic_write(path: Path, text: str) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text)
    os.replace(tmp, path)


class RecordingSink:
    """Loopback SMTP sink capturing raw bytes, peer IP, EHLO, sender, rcpts, and optional deferrals/pauses."""

    def __init__(self, port: int):
        self.port = port
        self.lock = threading.Lock()
        self.messages = []
        self.deferred = []
        self.hold_rcpt = None
        self.defer_all = False
        self.defer_rcpt_prefix = None
        self.in_data_event = threading.Event()
        self.release_data_event = threading.Event()
        self.stop_flag = False
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(64)
        self.sock.settimeout(0.2)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop_flag:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        conn.settimeout(10.0)
        try:
            peer_ip = conn.getpeername()[0]
            conn.sendall(b"220 sink.example.test ESMTP\r\n")
            f = conn.makefile("rwb", buffering=0)
            helo = ""
            sender = ""
            rcpts = []
            while True:
                line = f.readline()
                if not line:
                    break
                upper = line.upper()
                if upper.startswith(b"EHLO ") or upper.startswith(b"HELO "):
                    helo = line.decode("utf-8", "replace").strip().split(" ", 1)[1]
                    conn.sendall(b"250-sink.example.test\r\n250 PIPELINING\r\n")
                elif upper.startswith(b"MAIL FROM:"):
                    sender = line.decode("utf-8", "replace").strip()
                    rcpts = []
                    conn.sendall(b"250 2.1.0 OK\r\n")
                elif upper.startswith(b"RCPT TO:"):
                    rcpts.append(line.decode("utf-8", "replace").strip())
                    conn.sendall(b"250 2.1.5 OK\r\n")
                elif upper.startswith(b"DATA"):
                    conn.sendall(b"354 End data\r\n")
                    data = bytearray()
                    while True:
                        dline = f.readline()
                        if not dline or dline == b".\r\n":
                            break
                        if dline.startswith(b".."):
                            dline = dline[1:]
                        data.extend(dline)
                    rcpt_joined = " ".join(rcpts)
                    if self.hold_rcpt and self.hold_rcpt in rcpt_joined:
                        self.in_data_event.set()
                        self.release_data_event.wait(timeout=10.0)
                    if self.defer_all or (self.defer_rcpt_prefix and self.defer_rcpt_prefix in rcpt_joined):
                        with self.lock:
                            self.deferred.append({"peer_ip": peer_ip, "helo": helo, "rcpts": list(rcpts)})
                        conn.sendall(b"451 4.7.0 Deferred by sink\r\n")
                        continue
                    with self.lock:
                        self.messages.append({
                            "peer_ip": peer_ip,
                            "helo": helo,
                            "sender": sender,
                            "rcpts": list(rcpts),
                            "raw": bytes(data),
                        })
                    conn.sendall(b"250 2.0.0 Delivered\r\n")
                elif upper.startswith(b"QUIT"):
                    conn.sendall(b"221 Bye\r\n")
                    break
                elif upper.startswith(b"RSET") or upper.startswith(b"NOOP"):
                    conn.sendall(b"250 OK\r\n")
                else:
                    conn.sendall(b"500 Unknown\r\n")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def find_for(self, substr: str):
        with self.lock:
            return [m for m in self.messages if any(substr in r for r in m["rcpts"])]

    def close(self):
        self.stop_flag = True
        self.release_data_event.set()
        try:
            self.sock.close()
        except OSError:
            pass


def http_req(port: int, method: str, path: str, token: str, key: str = "", body: str = ""):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"Authorization": f"Bearer {token}"}
    if key:
        headers["Idempotency-Key"] = key
    if body or method == "POST":
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=body.encode("utf-8"), headers=headers)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8", "replace")
    conn.close()
    return resp.status, raw


def start_proc(cmd, env=None):
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    events = []
    ev_lock = threading.Lock()
    stderr_lines = []
    ready = threading.Event()

    def read_out():
        for raw in proc.stdout:
            line = raw.decode("utf-8", "replace").strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
                with ev_lock:
                    events.append(ev)
            except json.JSONDecodeError:
                pass

    def read_err():
        for raw in proc.stderr:
            line = raw.decode("utf-8", "replace").strip()
            stderr_lines.append(line)
            if "listening on" in line or line == "READY":
                ready.set()

    t1 = threading.Thread(target=read_out, daemon=True)
    t2 = threading.Thread(target=read_err, daemon=True)
    t1.start()
    t2.start()
    if not ready.wait(timeout=15.0):
        proc.kill()
        raise AssertionError("Process did not become ready:\n" + "\n".join(stderr_lines))
    return proc, events, ev_lock, stderr_lines, (t1, t2)


def stop_proc(proc, threads):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    for t in threads:
        t.join(timeout=2)


def send_smtp(port: int, sender: str, rcpt: str, subject: str):
    msg = f"From: Sender <{sender}>\r\nTo: <{rcpt}>\r\nSubject: {subject}\r\n\r\nhello {subject}\r\n"
    with smtplib.SMTP("127.0.0.1", port, timeout=10) as c:
        c.ehlo("client.example.org")
        c.sendmail(sender, [rcpt], msg)


def test_single_loop_live_reload(binary: str, work: Path):
    sink_port = free_port()
    smtp_port = free_port()
    api_port = free_port()
    api_token = "bm1_" + "a" * 64
    admin_token = "bm1_" + "b" * 64
    api_sha = hashlib.sha256(api_token.encode()).hexdigest()
    admin_sha = hashlib.sha256(admin_token.encode()).hexdigest()

    alpha_priv = work / "alpha.pem"
    alpha_pub_v1 = work / "alpha_v1.pub"
    alpha_pub_v2 = work / "alpha_v2.pub"
    beta_priv = work / "beta.pem"
    beta_pub = work / "beta.pub"
    make_rsa_pair(alpha_priv, alpha_pub_v1)
    make_rsa_pair(beta_priv, beta_pub)

    ext_dkim = work / "dkim-extra.toml"
    ext_dkim.write_text("# initially empty external DKIM identity file\n")

    shaping_file = work / "shaping.toml"
    shaping_file.write_text("""
["smart-host"]
connection_limit = 4
max_deliveries_per_connection = 50
[["smart-host".automation]]
name = "rule-v1"
regex = '421 4\\.7\\.0 v1-limit'
action = { SetConfig = { name = "connection_limit", value = 1 } }
duration = "2s"
""")

    spool_dir = work / "spool-main"
    conf_path = work / "bloodmta.toml"

    def render_config(
        sources_toml: str,
        pools_toml: str,
        smtp_supp: str = "",
        api_supp: str = "",
        api_domains: str = '["alpha.example.org", "beta.example.org"]',
        extra_top: str = "",
        listen_port: int = smtp_port,
        api_port_val: int = api_port,
        hostname: str = "mx.example.org",
        spool_val: str = str(spool_dir),
        workers_line: str = "",
    ) -> str:
        return f"""
{workers_line}
hostname = "{hostname}"
listen = ["127.0.0.1:{listen_port}"]
relay_from = ["127.0.0.1"]
smart_host = "127.0.0.1"
remote_port = {sink_port}
outbound_tls = "off"
spool = "{spool_val}"
dkim_files = ["{ext_dkim}"]
shaping_files = ["{shaping_file}"]
{smtp_supp}
{extra_top}

[retry]
first_seconds = 1
longest_seconds = 2
give_up_seconds = 60

[[dkim]]
domain = "alpha.example.org"
selector = "alpha1"
key_file = "{alpha_priv}"

{sources_toml}
{pools_toml}

[api]
port = {api_port_val}
username = "api-user"
token_sha256 = "{api_sha}"
admin_token_sha256 = "{admin_sha}"
sender_domains = {api_domains}
max_receipts = 500
journal_receipts = true
{api_supp}
"""

    src_a = """
[[source]]
name = "src-a"
ipv4 = "127.0.0.1"
ehlo = "a.out.example.org"
"""
    pool_a = """
[[pool]]
name = "primary"
sources = { src-a = 1 }
"""
    conf_path.write_text(render_config(src_a, pool_a))

    sink = RecordingSink(sink_port)
    proc, events, ev_lock, stderr_lines, threads = start_proc([binary, "serve", str(conf_path)])
    try:
        # 1. Baseline: alpha signs with v1 key and uses src-a EHLO; beta is unsigned.
        send_smtp(smtp_port, "u@alpha.example.org", "base-a@recipient.test", "base-a")
        send_smtp(smtp_port, "u@beta.example.org", "base-b@recipient.test", "base-b")
        wait_for(lambda: len(sink.find_for("base-a@")) == 1 and len(sink.find_for("base-b@")) == 1)
        m_a = sink.find_for("base-a@")[0]
        m_b = sink.find_for("base-b@")[0]
        assert m_a["helo"] == "a.out.example.org"
        assert e2e.dkim_is_valid(m_a["raw"], alpha_pub_v1), "alpha v1 signature should verify"
        assert b"DKIM-Signature:" not in m_b["raw"], "beta should be unsigned before reload"

        # 2. Add beta.example.org via external dkim_files + reload via POST /api/admin/reload/v1!
        atomic_write(ext_dkim, f"""
[[dkim]]
domain = "beta.example.org"
selector = "beta1"
key_file = "{beta_priv}"
""")
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
        assert st == 200, f"expected 200 on reload, got {st} {body}"
        res = json.loads(body)
        assert res["status"] == "reloaded" and res["epoch"] == 1 and res["dkim_identities"] == 2
        assert res["shaping_reloaded"] is True and res["shaping_rules"] == 1

        send_smtp(smtp_port, "u@beta.example.org", "live-b@recipient.test", "live-b")
        wait_for(lambda: len(sink.find_for("live-b@")) == 1)
        m_b2 = sink.find_for("live-b@")[0]
        assert e2e.dkim_is_valid(m_b2["raw"], beta_pub), "new beta DKIM domain should sign live!"
        assert b"s=beta1;" in m_b2["raw"] and b"d=beta.example.org;" in m_b2["raw"]
        print("ok   add_dkim_domain_via_external_file_live")

        # 3. Rotate alpha's private key in place under concurrent parallel signing!
        # Pre-generate the replacement key so the atomic swap happens right in the middle
        # of the concurrent signing burst (proving both v1 and v2 sign cleanly in parallel).
        alpha_priv_v2_staged = work / "alpha_v2_staged.pem"
        make_rsa_pair(alpha_priv_v2_staged, alpha_pub_v2)

        stop_load = threading.Event()
        reload_done = threading.Event()
        load_errors = []
        sent_tags = []
        sent_lock = threading.Lock()

        def sender_worker(wid: int):
            idx = 0
            post_reload = 0
            while not stop_load.is_set() and idx < 200:
                tag = f"rot-w{wid}-{idx}"
                try:
                    send_smtp(smtp_port, "u@alpha.example.org", f"{tag}@recipient.test", tag)
                    with sent_lock:
                        sent_tags.append(tag)
                except Exception as exc:
                    load_errors.append(exc)
                    return
                idx += 1
                if reload_done.is_set():
                    post_reload += 1
                    if post_reload >= 10:
                        return

        with ThreadPoolExecutor(max_workers=4) as ex:
            futs = [ex.submit(sender_worker, w) for w in range(4)]
            wait_for(lambda: len(sent_tags) >= 8, timeout=10.0, msg="workers did not start sending")
            # Atomically replace alpha.pem with the brand-new RSA-2048 key and reload mid-flight!
            os.replace(alpha_priv_v2_staged, alpha_priv)
            st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
            assert st == 200 and json.loads(body)["epoch"] == 2, f"rotation reload failed: {st} {body}"
            reload_done.set()
            for f in futs:
                f.result()
        assert not load_errors, f"concurrent sender errors during key rotation: {load_errors}"
        wait_for(lambda: all(len(sink.find_for(f"{t}@")) == 1 for t in sent_tags), timeout=20.0,
                 msg="not all concurrent rotation messages delivered")
        v1_hits = 0
        v2_hits = 0
        for t in sent_tags:
            raw = sink.find_for(f"{t}@")[0]["raw"]
            ok1 = e2e.dkim_is_valid(raw, alpha_pub_v1)
            ok2 = e2e.dkim_is_valid(raw, alpha_pub_v2)
            assert ok1 or ok2, f"message {t} failed both v1 and v2 DKIM verification"
            if ok1:
                v1_hits += 1
            if ok2:
                v2_hits += 1
        assert v1_hits > 0 and v2_hits > 0, f"expected both v1 and v2 hits during concurrent rotation, got v1={v1_hits} v2={v2_hits}"
        # Verify post-reload mail uses strictly the rotated v2 key (and NOT v1).
        send_smtp(smtp_port, "u@alpha.example.org", "post-rot@recipient.test", "post-rot")
        wait_for(lambda: len(sink.find_for("post-rot@")) == 1)
        m_post = sink.find_for("post-rot@")[0]["raw"]
        assert e2e.dkim_is_valid(m_post, alpha_pub_v2) and not e2e.dkim_is_valid(m_post, alpha_pub_v1)
        print(f"ok   concurrent_dkim_key_rotation (total={len(sent_tags)}, v1={v1_hits}, v2={v2_hits})")

        # 4. Egress source/pool add + reweight + distinct loopback IP (127.0.0.2) + queued source removal!
        # Defer a queued message on src-a (127.0.0.1) AND hold an in-flight connection on src-a!
        sink.defer_rcpt_prefix = "reroute-queued@"
        send_smtp(smtp_port, "u@alpha.example.org", "reroute-queued@recipient.test", "reroute-queued")
        wait_for(lambda: any("reroute-queued@" in " ".join(d["rcpts"]) for d in sink.deferred),
                 timeout=10.0, msg="reroute-queued was not deferred on src-a")
        assert sink.deferred[-1]["peer_ip"] == "127.0.0.1" and sink.deferred[-1]["helo"] == "a.out.example.org"

        sink.hold_rcpt = "inflight-drain@"
        send_smtp(smtp_port, "u@alpha.example.org", "inflight-drain@recipient.test", "inflight")
        assert sink.in_data_event.wait(timeout=10.0), "in-flight delivery did not reach sink DATA"

        # Remove src-a completely and replace primary pool with src-b bound to 127.0.0.2!
        src_b_only = """
[[source]]
name = "src-b"
ipv4 = "127.0.0.2"
ehlo = "b.out.example.org"
"""
        pool_b = """
[[pool]]
name = "primary"
sources = { src-b = 1 }
"""
        atomic_write(conf_path, render_config(src_b_only, pool_b))
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
        assert st == 200, f"pool reload failed: {st} {body}"
        rel = json.loads(body)
        assert rel["epoch"] == 3 and rel["sources"] == 1 and rel["pools"] == 1

        # Release the in-flight connection -> return 451 while held on removed src-a so it MUST
        # also reroute its retry cleanly to src-b (127.0.0.2) without stranding on removed src-a!
        sink.defer_rcpt_prefix = "inflight-drain@"
        sink.release_data_event.set()
        wait_for(lambda: any("inflight-drain@" in " ".join(d["rcpts"]) for d in sink.deferred),
                 timeout=10.0, msg="held in-flight delivery on src-a was not deferred")
        assert sink.deferred[-1]["helo"] == "a.out.example.org" and sink.deferred[-1]["peer_ip"] == "127.0.0.1"
        sink.hold_rcpt = None
        sink.defer_rcpt_prefix = None

        # Both the previously-queued deferral AND the deferred in-flight delivery MUST reroute to src-b (127.0.0.2)!
        wait_for(lambda: len(sink.find_for("reroute-queued@")) == 1 and len(sink.find_for("inflight-drain@")) == 1,
                 timeout=15.0, msg="queued/inflight messages from removed src-a did not reroute to src-b")
        m_rq = sink.find_for("reroute-queued@")[0]
        m_if = sink.find_for("inflight-drain@")[0]
        assert m_rq["helo"] == "b.out.example.org" and m_rq["peer_ip"] == "127.0.0.2", f"unexpected reroute: {m_rq}"
        assert m_if["helo"] == "b.out.example.org" and m_if["peer_ip"] == "127.0.0.2", f"unexpected inflight reroute: {m_if}"

        # New message also immediately uses src-b (127.0.0.2)!
        send_smtp(smtp_port, "u@alpha.example.org", "after-pool@recipient.test", "after-pool")
        wait_for(lambda: len(sink.find_for("after-pool@")) == 1)
        assert sink.find_for("after-pool@")[0]["helo"] == "b.out.example.org"
        assert sink.find_for("after-pool@")[0]["peer_ip"] == "127.0.0.2"

        # Update src-b EHLO in place -> existing connection drains and next uses b2.out.example.org!
        src_ab2 = src_b_only.replace("b.out.example.org", "b2.out.example.org")
        atomic_write(conf_path, render_config(src_ab2, pool_b))
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
        assert st == 200 and json.loads(body)["epoch"] == 4
        send_smtp(smtp_port, "u@alpha.example.org", "after-ehlo@recipient.test", "after-ehlo")
        wait_for(lambda: len(sink.find_for("after-ehlo@")) == 1)
        assert sink.find_for("after-ehlo@")[0]["helo"] == "b2.out.example.org"
        assert sink.find_for("after-ehlo@")[0]["peer_ip"] == "127.0.0.2"
        print("ok   egress_pool_reweight_source_ip_and_queued_reroute_live")

        # 5. Live reload of static SMTP & HTTP suppression lists + shaping_files + SIGHUP!
        atomic_write(shaping_file, """
["smart-host"]
connection_limit = 4
max_deliveries_per_connection = 50
[["smart-host".automation]]
name = "rule-v1"
regex = '421 4\\.7\\.0 v1-limit'
action = { SetConfig = { name = "connection_limit", value = 1 } }
duration = "2s"
[["smart-host".automation]]
name = "rule-v2"
regex = '421 4\\.7\\.0 v2-limit'
action = { SetConfig = { name = "connection_limit", value = 1 } }
duration = "2s"
""")
        atomic_write(conf_path, render_config(
            src_ab2, pool_b,
            smtp_supp='smtp_suppressed_recipients = ["blocked@recipient.test"]',
            api_supp='suppressed_recipients = ["blocked@recipient.test"]',
        ))
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
        assert st == 200, f"suppression reload failed: {st} {body}"
        rel = json.loads(body)
        assert rel["epoch"] == 5 and rel["shaping_rules"] == 2

        with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
            c.ehlo("client.example.org")
            c.mail("u@alpha.example.org")
            code, msg = c.rcpt("blocked@recipient.test")
            assert code == 550 and b"suppressed" in msg.lower(), f"expected 550 suppressed, got {code} {msg}"
        st_sub, body_sub = http_req(api_port, "POST", "/v1/submissions", api_token, key="k-supp-1", body=json.dumps({
            "envelope_sender": "u@alpha.example.org",
            "recipients": [{"email": "blocked@recipient.test"}],
            "content": "From: u@alpha.example.org\r\nSubject: s\r\n\r\nhi\r\n",
        }))
        assert st_sub == 403 and "recipient_suppressed" in body_sub, f"expected 403 suppressed, got {st_sub} {body_sub}"

        # Clear suppression lists and trigger reload via SIGHUP!
        atomic_write(conf_path, render_config(src_ab2, pool_b))
        proc.send_signal(signal.SIGHUP)
        wait_for(lambda: any(e.get("event") == "config_reloaded" and e.get("trigger") == "sighup" and e.get("epoch") == 6 for e in events),
                 timeout=10.0, msg="expected SIGHUP config_reloaded epoch 6")
        send_smtp(smtp_port, "u@alpha.example.org", "blocked@recipient.test", "unblocked")
        wait_for(lambda: len(sink.find_for("blocked@")) == 1)
        print("ok   suppression_tables_shaping_and_sighup_live")

        # 6. Strict rollback tests: invalid TOML, corrupt PEM, bad permissions (0644), restart-only fields!
        good_conf = conf_path.read_text()
        good_ext = ext_dkim.read_text()
        expected_errors = 0

        # 6a. Invalid TOML syntax
        atomic_write(conf_path, "this = = not valid toml\n")
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
        assert st == 422, f"expected 422 on bad TOML, got {st} {body}"
        expected_errors += 1

        # 6b. Corrupt PEM key file
        bad_pem = work / "bad.pem"
        bad_pem.write_text("NOT A VALID PEM KEY\n")
        os.chmod(bad_pem, 0o600)
        atomic_write(conf_path, good_conf)
        atomic_write(ext_dkim, f'[[dkim]]\ndomain = "bad.example.org"\nselector = "s1"\nkey_file = "{bad_pem}"\n')
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
        assert st == 422 and json.loads(body)["code"] == "dkim_key", f"expected 422 dkim_key, got {st} {body}"
        expected_errors += 1

        # 6c. Unsafe key permissions (0644 world-readable and 0660 group-writable)
        os.chmod(beta_priv, 0o644)
        atomic_write(ext_dkim, good_ext)
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
        assert st == 422 and json.loads(body)["code"] == "dkim_permissions", f"expected 422 dkim_permissions for 0644, got {st} {body}"
        expected_errors += 1

        os.chmod(beta_priv, 0o660)
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
        assert st == 422 and json.loads(body)["code"] == "dkim_permissions", f"expected 422 dkim_permissions for 0660, got {st} {body}"
        expected_errors += 1
        os.chmod(beta_priv, 0o600)

        # 6d. Restart-only field changes rejected clearly (never silently ignored!)
        for field_name, mutated in [
            ("listen", render_config(src_ab2, pool_b, listen_port=free_port())),
            ("spool", render_config(src_ab2, pool_b, spool_val=str(work / "other-spool"))),
            ("workers", render_config(src_ab2, pool_b, workers_line="workers = 2")),
            ("api.port", render_config(src_ab2, pool_b, api_port_val=free_port())),
            ("hostname", render_config(src_ab2, pool_b, hostname="other.example.org")),
        ]:
            atomic_write(conf_path, mutated)
            st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
            parsed = json.loads(body)
            assert st == 422 and parsed["code"] == "restart_required" and parsed["field"] == field_name, (
                f"expected 422 restart_required on {field_name}, got {st} {body}"
            )
            expected_errors += 1

        # 6e. Invalid shaping file fails through shaping.Handle (preserving shaping failure telemetry too!)
        good_shaping = shaping_file.read_text()
        atomic_write(conf_path, good_conf)
        atomic_write(shaping_file, '["smart-host"]\nnot_a_shaping_setting = 99\n')
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
        assert st == 422 and json.loads(body)["code"] == "shaping_reload_failed", f"expected 422 shaping_reload_failed, got {st} {body}"
        expected_errors += 1
        atomic_write(shaping_file, good_shaping)

        # Restore valid config; verify mail STILL flows with previous snapshot completely intact!
        atomic_write(conf_path, good_conf)
        send_smtp(smtp_port, "u@beta.example.org", "after-rollbacks@recipient.test", "after-rollbacks")
        wait_for(lambda: len(sink.find_for("after-rollbacks@")) == 1)
        m_rb = sink.find_for("after-rollbacks@")[0]
        assert m_rb["helo"] == "b2.out.example.org"
        assert e2e.dkim_is_valid(m_rb["raw"], beta_pub)

        # Verify Prometheus metrics and JSONL failure events!
        st, prom = http_req(api_port, "GET", "/metrics", admin_token)
        assert st == 200
        assert "bloodmta_config_reload_epoch 6\n" in prom, prom
        assert "bloodmta_config_reloads_total 6\n" in prom, prom
        assert f"bloodmta_config_reload_errors_total {expected_errors}\n" in prom, prom
        assert "bloodmta_shaping_reload_errors_total 1\n" in prom, prom
        with ev_lock:
            failed_evs = [e for e in events if e.get("event") == "config_reload_failed"]
            ok_evs = [e for e in events if e.get("event") == "config_reloaded"]
        assert len(ok_evs) == 6 and len(failed_evs) == expected_errors
        print(f"ok   strict_rollback_and_metrics (reloads=6, rollbacks={expected_errors})")
    finally:
        stop_proc(proc, threads)
        sink.close()


def test_sign_on_delivery_parallel_and_crash_recovery(binary: str, work: Path):
    """Tests sign_on_delivery + parallel_dkim live rotation, dkim_in_use protection,
    mixed-generation crash/restart recovery, and same-generation split signatures."""
    sink_port = free_port()
    smtp_port = free_port()
    api_port = free_port()
    api_token = "bm1_" + "e" * 64
    admin_token = "bm1_" + "f" * 64
    api_sha = hashlib.sha256(api_token.encode()).hexdigest()
    admin_sha = hashlib.sha256(admin_token.encode()).hexdigest()

    s1_priv = work / "sod_s1.pem"
    s2_priv = work / "sod_s2.pem"
    s1_pub_v1, s1_pub_v2, s1_pub_v3 = work / "sod_s1_v1.pub", work / "sod_s1_v2.pub", work / "sod_s1_v3.pub"
    s2_pub_v1, s2_pub_v2, s2_pub_v3 = work / "sod_s2_v1.pub", work / "sod_s2_v2.pub", work / "sod_s2_v3.pub"
    b_priv, b_pub = work / "sod_beta.pem", work / "sod_beta.pub"
    make_rsa_pair(s1_priv, s1_pub_v1)
    make_rsa_pair(s2_priv, s2_pub_v1)
    make_rsa_pair(b_priv, b_pub)

    spool_dir = work / "spool-sod"
    conf_path = work / "sod.toml"

    def write_sod(include_alpha: bool = True, include_s2: bool = True, include_beta: bool = False):
        domains = []
        dkim_blocks = []
        if include_alpha:
            domains.append('"alpha.example.org"')
            dkim_blocks.append(f'[[dkim]]\ndomain = "alpha.example.org"\nselector = "s1"\nkey_file = "{s1_priv}"\n')
            if include_s2:
                dkim_blocks.append(f'[[dkim]]\ndomain = "alpha.example.org"\nselector = "s2"\nkey_file = "{s2_priv}"\n')
        if include_beta:
            domains.append('"beta.example.org"')
            dkim_blocks.append(f'[[dkim]]\ndomain = "beta.example.org"\nselector = "b1"\nkey_file = "{b_priv}"\n')
        atomic_write(conf_path, f"""
hostname = "sod.example.org"
listen = ["127.0.0.1:{smtp_port}"]
relay_from = []
smart_host = "127.0.0.1"
remote_port = {sink_port}
outbound_tls = "off"
spool = "{spool_dir}"

[retry]
first_seconds = 1
longest_seconds = 2
give_up_seconds = 60

{"".join(dkim_blocks)}

[api]
port = {api_port}
username = "api-sod"
token_sha256 = "{api_sha}"
admin_token_sha256 = "{admin_sha}"
sender_domains = [{", ".join(domains)}]
max_receipts = 500
journal_receipts = true
sign_on_delivery = true
parallel_dkim = true
""")

    def submit_sod(key: str, sender: str, rcpt: str):
        st, body = http_req(api_port, "POST", "/v1/submissions", api_token, key=key, body=json.dumps({
            "envelope_sender": sender,
            "recipients": [{"email": rcpt}],
            "content": f"From: {sender}\r\nSubject: {key}\r\n\r\nhello {key}\r\n",
        }))
        assert st == 201, f"HTTP submission {key} failed: {st} {body}"

    write_sod(include_alpha=True, include_s2=True, include_beta=False)
    sod_env = {**os.environ, "BLOOD_THREADS": "4"}
    sink = RecordingSink(sink_port)
    sink.defer_all = True
    proc, events, _, _, threads = start_proc([binary, "serve", str(conf_path)], env=sod_env)
    try:
        # 1. Accept M1 under policy A (v1 keys) and confirm it is deferred in spool.
        submit_sod("sod-m1", "u@alpha.example.org", "sod-m1@recipient.test")
        wait_for(lambda: any("sod-m1@" in " ".join(d["rcpts"]) for d in sink.deferred),
                 timeout=10.0, msg="sod-m1 was not deferred")

        # 2. Removing alpha.example.org OR changing it incompatibly to a profiled identity
        #    while M1 is queued under sign_on_delivery MUST be rejected (422 dkim_in_use)!
        write_sod(include_alpha=False, include_s2=False, include_beta=True)
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
        assert st == 422 and json.loads(body)["code"] == "dkim_in_use", f"expected 422 dkim_in_use, got {st} {body}"

        atomic_write(conf_path, f"""
hostname = "sod.example.org"
listen = ["127.0.0.1:{smtp_port}"]
relay_from = []
smart_host = "127.0.0.1"
remote_port = {sink_port}
outbound_tls = "off"
spool = "{spool_dir}"

[retry]
first_seconds = 1
longest_seconds = 2
give_up_seconds = 60

[[dkim]]
domain = "alpha.example.org"
selector = "s1"
key_file = "{s1_priv}"
profile = "customer"
from_domain = "other.example.org"

[api]
port = {api_port}
username = "api-sod"
token_sha256 = "{api_sha}"
admin_token_sha256 = "{admin_sha}"
sender_domains = ["alpha.example.org"]
max_receipts = 500
journal_receipts = true
sign_on_delivery = true
parallel_dkim = true
""")
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
        assert st == 422 and json.loads(body)["code"] == "dkim_in_use", f"expected 422 dkim_in_use on incompatible profile change, got {st} {body}"

        # 3. Rotate s1 + s2 to v2 and add beta.example.org -> policy B!
        make_rsa_pair(s1_priv, s1_pub_v2)
        make_rsa_pair(s2_priv, s2_pub_v2)
        write_sod(include_alpha=True, include_s2=True, include_beta=True)
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
        assert st == 200 and json.loads(body)["epoch"] == 1, f"policy B reload failed: {st} {body}"

        # Accept M2 under policy B (also deferred in spool -> mixed-generation queue on disk!).
        submit_sod("sod-m2", "u@beta.example.org", "sod-m2@recipient.test")
        wait_for(lambda: any("sod-m2@" in " ".join(d["rcpts"]) for d in sink.deferred),
                 timeout=10.0, msg="sod-m2 was not deferred")

        # Abrupt crash (SIGKILL, NOT graceful SIGTERM!) to verify true crash recovery on mixed-generation spool!
        proc.kill()
        proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            stop_proc(proc, threads)
        else:
            for t in threads:
                t.join(timeout=5)

    # 4a. Unrelated/incompatible config C (without alpha.example.org) MUST be refused on startup
    #     even though signing-policies-v1 exists on disk!
    bad_conf_c = work / "sod_bad_c.toml"
    atomic_write(bad_conf_c, f"""
hostname = "sod.example.org"
listen = ["127.0.0.1:{smtp_port}"]
relay_from = []
smart_host = "127.0.0.1"
remote_port = {sink_port}
outbound_tls = "off"
spool = "{spool_dir}"

[[dkim]]
domain = "beta.example.org"
selector = "b1"
key_file = "{b_priv}"

[api]
port = {api_port}
username = "api-sod"
token_sha256 = "{api_sha}"
admin_token_sha256 = "{admin_sha}"
sender_domains = ["beta.example.org"]
max_receipts = 500
journal_receipts = true
sign_on_delivery = true
parallel_dkim = true
""")
    bad_run = subprocess.run([binary, "serve", str(bad_conf_c)], capture_output=True, text=True, timeout=10, env=sod_env)
    assert bad_run.returncode != 0, f"expected unrelated config C to fail startup on mixed spool, got rc=0"

    # 4b. Restart BloodMTA with validated successor policy B on the crashed mixed-generation spool and release sink!
    sink.defer_all = False
    proc, events, _, _, threads = start_proc([binary, "serve", str(conf_path)], env=sod_env)
    try:
        wait_for(lambda: len(sink.find_for("sod-m1@")) == 1 and len(sink.find_for("sod-m2@")) == 1,
                 timeout=15.0, msg="mixed-generation messages did not reopen and deliver after SIGKILL crash")
        m1_raw = sink.find_for("sod-m1@")[0]["raw"]
        m2_raw = sink.find_for("sod-m2@")[0]["raw"]
        assert dkim_verify_selector(m1_raw, b"s1", s1_pub_v2) and dkim_verify_selector(m1_raw, b"s2", s2_pub_v2)
        assert dkim_verify_selector(m2_raw, b"b1", b_pub)

        # 5. Concurrent parallel_dkim burst while rotating BOTH s1 and s2 from v2 -> v3!
        # Send lone deliveries (spaced slightly so parallel_dkim split triggers!) AND verify
        # blodmta_parallel_dkim_pairs advances AND zero messages have mixed-generation signatures!
        st_m0, prom0 = http_req(api_port, "GET", "/metrics", admin_token)
        assert st_m0 == 200
        pairs_before = 0
        for line in prom0.splitlines():
            if line.startswith("blodmta_parallel_dkim_pairs "):
                pairs_before = int(line.split()[1])

        # First confirm lone-delivery parallel split fires before rotation, then run concurrent rotation!
        for j in range(3):
            k = f"par-pre-{j}"
            submit_sod(k, "u@alpha.example.org", f"{k}@recipient.test")
            wait_for(lambda k=k: len(sink.find_for(f"{k}@")) == 1, timeout=10.0)

        s1_v3_staged = work / "sod_s1_v3.tmp.pem"
        s2_v3_staged = work / "sod_s2_v3.tmp.pem"
        make_rsa_pair(s1_v3_staged, s1_pub_v3)
        make_rsa_pair(s2_v3_staged, s2_pub_v3)

        burst_keys = []
        burst_lock = threading.Lock()
        burst_errs = []
        rot_done = threading.Event()

        def sub_worker(wid: int):
            idx = 0
            after = 0
            while idx < 80:
                k = f"par-w{wid}-{idx}"
                try:
                    submit_sod(k, "u@alpha.example.org", f"{k}@recipient.test")
                    with burst_lock:
                        burst_keys.append(k)
                except Exception as exc:
                    burst_errs.append(exc)
                    return
                idx += 1
                if rot_done.is_set():
                    after += 1
                    if after >= 6:
                        return

        with ThreadPoolExecutor(max_workers=2) as ex:
            futs = [ex.submit(sub_worker, w) for w in range(2)]
            wait_for(lambda: len(burst_keys) >= 6, timeout=10.0)
            os.replace(s1_v3_staged, s1_priv)
            os.replace(s2_v3_staged, s2_priv)
            st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
            assert st == 200 and json.loads(body)["epoch"] == 1, f"parallel v3 rotation failed: {st} {body}"
            rot_done.set()
            for f in futs:
                f.result()
        assert not burst_errs, f"parallel_dkim burst errors: {burst_errs}"
        wait_for(lambda: all(len(sink.find_for(f"{k}@")) == 1 for k in burst_keys), timeout=20.0,
                 msg="not all parallel_dkim burst messages delivered")
        # Send lone post-rotation deliveries too so parallel split exercises rotated v3 keys!
        for j in range(3):
            k = f"par-post-{j}"
            submit_sod(k, "u@alpha.example.org", f"{k}@recipient.test")
            wait_for(lambda k=k: len(sink.find_for(f"{k}@")) == 1, timeout=10.0)
            burst_keys.append(k)

        st_m1, prom1 = http_req(api_port, "GET", "/metrics", admin_token)
        assert st_m1 == 200
        pairs_after = 0
        for line in prom1.splitlines():
            if line.startswith("blodmta_parallel_dkim_pairs "):
                pairs_after = int(line.split()[1])
        assert pairs_after > pairs_before, f"expected blodmta_parallel_dkim_pairs to advance, got before={pairs_before} after={pairs_after}"

        v2_pairs, v3_pairs = 0, 0
        for k in burst_keys:
            raw = sink.find_for(f"{k}@")[0]["raw"]
            s1_v2 = dkim_verify_selector(raw, b"s1", s1_pub_v2)
            s2_v2 = dkim_verify_selector(raw, b"s2", s2_pub_v2)
            s1_v3 = dkim_verify_selector(raw, b"s1", s1_pub_v3)
            s2_v3 = dkim_verify_selector(raw, b"s2", s2_pub_v3)
            both_v2 = s1_v2 and s2_v2
            both_v3 = s1_v3 and s2_v3
            assert both_v2 or both_v3, (
                f"message {k} had mixed or invalid split-signature generation! "
                f"s1_v2={s1_v2} s2_v2={s2_v2} s1_v3={s1_v3} s2_v3={s2_v3}"
            )
            if both_v2:
                v2_pairs += 1
            if both_v3:
                v3_pairs += 1
        assert v3_pairs > 0, f"expected v3 pairs after rotation, got v2={v2_pairs} v3={v3_pairs}"

        # 6. Remove selector s2 live (keeping s1) -> subsequent mail signs cleanly with only s1!
        write_sod(include_alpha=True, include_s2=False, include_beta=True)
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
        assert st == 200 and json.loads(body)["epoch"] == 2, f"selector removal reload failed: {st} {body}"
        submit_sod("sod-s1-only", "u@alpha.example.org", "sod-s1-only@recipient.test")
        wait_for(lambda: len(sink.find_for("sod-s1-only@")) == 1, timeout=10.0)
        raw_s1 = sink.find_for("sod-s1-only@")[0]["raw"]
        assert dkim_verify_selector(raw_s1, b"s1", s1_pub_v3) and b"s=s2;" not in raw_s1
        print(f"ok   sign_on_delivery_parallel_and_sigkill_crash_recovery (v2_pairs={v2_pairs}, v3_pairs={v3_pairs}, parallel_splits={pairs_after - pairs_before})")
    finally:
        stop_proc(proc, threads)
        sink.close()


def test_report_receiver_pinning_and_tls_drain(binary: str, work: Path):
    """Tests that held SMTP transactions pin report-vs-relay classification at RCPT TO
    across live report_receiver reloads, and that outbound_tls upgrade drains plaintext sockets."""
    sink_port = free_port()
    smtp_port = free_port()
    api_port = free_port()
    api_token = "bm1_" + "1" * 64
    admin_token = "bm1_" + "2" * 64
    api_sha = hashlib.sha256(api_token.encode()).hexdigest()
    admin_sha = hashlib.sha256(admin_token.encode()).hexdigest()

    spool_dir = work / "spool-rep"
    conf_path = work / "rep.toml"

    def write_rep(relay_from: str, report_domains: str, outbound_tls: str = "off"):
        atomic_write(conf_path, f"""
hostname = "rep.example.org"
listen = ["127.0.0.1:{smtp_port}"]
relay_from = [{relay_from}]
smart_host = "127.0.0.1"
remote_port = {sink_port}
outbound_tls = "{outbound_tls}"
spool = "{spool_dir}"

[retry]
first_seconds = 1
longest_seconds = 2
give_up_seconds = 60

[[report_receiver]]
listen = "127.0.0.1:{smtp_port}"
domains = [{report_domains}]
on_unparseable = "log_only"

[api]
port = {api_port}
username = "api-rep"
token_sha256 = "{api_sha}"
admin_token_sha256 = "{admin_sha}"
sender_domains = ["example.org"]
max_receipts = 200
journal_receipts = true
""")

    write_rep(relay_from='"127.0.0.2"', report_domains='"reports.example.org"')
    sink = RecordingSink(sink_port)
    proc, events, ev_lock, _, threads = start_proc([binary, "serve", str(conf_path)])
    try:
        # Direction A: unauthorized client (127.0.0.1) starts a report transaction to reports.example.org,
        # holds before DATA while reload removes reports.example.org -> MUST still process as report and NEVER relay!
        c1 = smtplib.SMTP("127.0.0.1", smtp_port, timeout=10)
        c1.ehlo("remote.example.test")
        code, _ = c1.mail("mailer@remote.example.test")
        assert code == 250
        code, _ = c1.rcpt("dmarc@reports.example.org")
        assert code == 250, f"expected report rcpt 250, got {code}"

        write_rep(relay_from='"127.0.0.1"', report_domains='"other-reports.example.org"')
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
        assert st == 200 and json.loads(body)["epoch"] == 1

        code, _ = c1.data(b"From: mailer@remote.example.test\r\nSubject: report\r\n\r\nnot a full dsn\r\n")
        assert code == 250
        c1.quit()
        wait_for(lambda: any(e.get("event") == "report_unparseable" and e.get("to") == "dmarc@reports.example.org" for e in events),
                 timeout=10.0, msg="held report transaction was not processed as report after reload")
        time.sleep(0.3)
        assert len(sink.find_for("dmarc@reports.example.org")) == 0, "report mail leaked into outbound relay!"

        # Direction B: authorized relay client starts a relay transaction to flip.example.org,
        # holds before DATA while reload adds flip.example.org to report_receiver -> MUST still relay outbound!
        c2 = smtplib.SMTP("127.0.0.1", smtp_port, timeout=10)
        c2.ehlo("client.example.org")
        assert c2.mail("u@example.org")[0] == 250
        assert c2.rcpt("user@flip.example.org")[0] == 250

        write_rep(relay_from='"127.0.0.1"', report_domains='"other-reports.example.org", "flip.example.org"')
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
        assert st == 200 and json.loads(body)["epoch"] == 2

        assert c2.data(b"From: u@example.org\r\nSubject: relay-pinned\r\n\r\nkeep relaying\r\n")[0] == 250
        c2.quit()
        wait_for(lambda: len(sink.find_for("user@flip.example.org")) == 1,
                 timeout=10.0, msg="held relay transaction was swallowed as report after reload")

        # Direction C: Outbound TLS upgrade (off -> required) drains plaintext connection (never reuses plaintext)!
        sink.hold_rcpt = "tls-hold@"
        send_smtp(smtp_port, "u@example.org", "tls-hold@recipient.test", "tls-hold")
        assert sink.in_data_event.wait(timeout=10.0)
        write_rep(relay_from='"127.0.0.1"', report_domains='"other-reports.example.org"', outbound_tls="required")
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
        assert st == 200 and json.loads(body)["epoch"] == 3
        sink.release_data_event.set()
        wait_for(lambda: len(sink.find_for("tls-hold@")) == 1)
        sink.hold_rcpt = None
        # Next message MUST NOT reuse the old plaintext socket; plaintext sink has no STARTTLS so delivery defers!
        send_smtp(smtp_port, "u@example.org", "after-tls-req@recipient.test", "after-tls-req")
        wait_for(lambda: any(e.get("event") == "deferred" and e.get("to") == "after-tls-req@recipient.test" for e in events),
                 timeout=10.0, msg="expected outbound_tls=required to defer against plaintext sink instead of reusing plaintext socket")
        assert len(sink.find_for("after-tls-req@")) == 0
        print("ok   report_receiver_pinning_and_tls_drain")
    finally:
        stop_proc(proc, threads)
        sink.close()


def test_multi_worker_sighup(binary: str, work: Path):
    sink_port = free_port()
    smtp_port = free_port()
    k_priv = work / "mw.pem"
    k_pub_v1 = work / "mw_v1.pub"
    k_pub_v2 = work / "mw_v2.pub"
    make_rsa_pair(k_priv, k_pub_v1)

    tls_cert = work / "mw_cert.pem"
    tls_key = work / "mw_key.pem"
    make_self_signed_tls(tls_cert, tls_key)

    auth_token = "bm1_" + "7" * 64
    auth_sha = hashlib.sha256(auth_token.encode()).hexdigest()

    spool_dir = work / "spool-mw"
    conf = work / "mw.toml"

    def write_mw(ehlo: str, rate_line: str = ""):
        atomic_write(conf, f"""
workers = 2
hostname = "mw.example.org"
listen = ["127.0.0.1:{smtp_port}"]
relay_from = ["127.0.0.1"]
smart_host = "127.0.0.1"
remote_port = {sink_port}
outbound_tls = "off"
spool = "{spool_dir}"

[tls]
cert_file = "{tls_cert}"
key_file = "{tls_key}"

[[auth]]
username = "mwuser"
token_sha256 = "{auth_sha}"
sender_domains = ["mw.example.org"]
{rate_line}

[[dkim]]
domain = "mw.example.org"
selector = "mw1"
key_file = "{k_priv}"

[[source]]
name = "mw-src"
ipv4 = "127.0.0.1"
ehlo = "{ehlo}"

[[pool]]
name = "default"
sources = {{ mw-src = 1 }}
""")

    def send_auth_smtp(rcpt: str, subj: str) -> int:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
            c.ehlo("client.example.org")
            c.starttls(context=ctx)
            c.ehlo("client.example.org")
            c.login("mwuser", auth_token)
            try:
                c.sendmail("u@mw.example.org", [rcpt], f"From: u@mw.example.org\r\nSubject: {subj}\r\n\r\nbody {subj}\r\n")
                return 250
            except smtplib.SMTPDataError as err:
                return err.smtp_code

    write_mw("mw-v1.example.org")
    sink = RecordingSink(sink_port)
    proc, events, _, _, threads = start_proc([binary, "serve", str(conf)])
    try:
        send_smtp(smtp_port, "u@mw.example.org", "mw-before@recipient.test", "mw-before")
        wait_for(lambda: len(sink.find_for("mw-before@")) == 1)
        m1 = sink.find_for("mw-before@")[0]
        assert m1["helo"] == "mw-v1.example.org" and e2e.dkim_is_valid(m1["raw"], k_pub_v1)

        # Rotate key, update source EHLO, and enable message_rate = "2/min" live on SIGHUP!
        make_rsa_pair(k_priv, k_pub_v2)
        write_mw("mw-v2.example.org", rate_line='message_rate = "2/min"')
        proc.send_signal(signal.SIGHUP)
        wait_for(lambda: any(e.get("event") == "config_reloaded" and e.get("epoch") == 1 for e in events),
                 timeout=10.0, msg="expected multi-worker SIGHUP config_reloaded")

        # Send multiple relay messages so both workers exercise the reloaded snapshot.
        for i in range(6):
            send_smtp(smtp_port, "u@mw.example.org", f"mw-after-{i}@recipient.test", f"mw-after-{i}")
        wait_for(lambda: all(len(sink.find_for(f"mw-after-{i}@")) == 1 for i in range(6)), timeout=15.0)
        for i in range(6):
            m = sink.find_for(f"mw-after-{i}@")[0]
            assert m["helo"] == "mw-v2.example.org", f"expected mw-v2 EHLO, got {m['helo']}"
            assert e2e.dkim_is_valid(m["raw"], k_pub_v2), f"expected v2 key on mw-after-{i}"

        # Verify process-wide shared LoginBudget enforces 2/min across BOTH workers even though startup had no quotas!
        codes = [send_auth_smtp(f"mw-q-{i}@recipient.test", f"mw-q-{i}") for i in range(4)]
        assert codes.count(250) == 2 and all(c in (451, 452) for c in codes if c != 250), (
            f"expected exactly 2 accepted and 2 rate-limited across 2 workers, got {codes}"
        )

        # Modifying TLS cert content in place at the same path MUST fail reload with restart_required!
        make_self_signed_tls(tls_cert, tls_key)
        proc.send_signal(signal.SIGHUP)
        wait_for(lambda: any(
            e.get("event") == "config_reload_failed" and e.get("code") == "restart_required" and e.get("field") == "tls"
            for e in events
        ), timeout=10.0, msg="expected SIGHUP restart_required failure on in-place TLS cert replacement")
        print("ok   multi_worker_sighup_live_reload_quota_and_tls_baseline")
    finally:
        stop_proc(proc, threads)
        sink.close()


def test_external_policy_on_reload(repo_root: str, work: Path):
    import external_policy as ext

    custom_bin = ext.build_outside_consumer(repo_root, str(work / "ext-build"))
    sink_port = free_port()
    smtp_port = free_port()
    api_port = free_port()
    api_token = "bm1_" + "c" * 64
    admin_token = "bm1_" + "d" * 64
    policy_file = work / "custom-policy-state.txt"
    policy_file.write_text("epoch-initial\n")

    sink = RecordingSink(sink_port)
    env = {
        **os.environ,
        "CUSTOM_SPOOL": str(work / "spool-ext"),
        "CUSTOM_SMTP_PORT": str(smtp_port),
        "CUSTOM_API_PORT": str(api_port),
        "CUSTOM_SINK_PORT": str(sink_port),
        "CUSTOM_API_TOKEN": api_token,
        "CUSTOM_ADMIN_TOKEN": admin_token,
        "CUSTOM_POLICY_FILE": str(policy_file),
    }
    proc, events, _, _, threads = start_proc([custom_bin], env=env)
    try:
        # Initial value before reload is default "example".
        send_smtp(smtp_port, "a@example.org", "ext-0@recipient.test", "ext-0")
        wait_for(lambda: len(sink.find_for("ext-0@")) == 1)
        assert b"X-Policy-Applied: example\r\n" in sink.find_for("ext-0@")[0]["raw"]

        # Update policy file and trigger POST /api/admin/reload/v1 -> on_reload accepts!
        atomic_write(policy_file, "epoch-v2\n")
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
        assert st == 200, f"expected 200 on external policy reload, got {st} {body}"
        rel = json.loads(body)
        assert rel["policy_notified"] is True and rel["epoch"] == 1

        send_smtp(smtp_port, "a@example.org", "ext-1@recipient.test", "ext-1")
        wait_for(lambda: len(sink.find_for("ext-1@")) == 1)
        assert b"X-Policy-Applied: epoch-v2\r\n" in sink.find_for("ext-1@")[0]["raw"]

        # Invalid policy file -> on_reload rejects -> HTTP 422 + rollback!
        atomic_write(policy_file, "INVALID-broken\n")
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
        assert st == 422 and json.loads(body)["code"] == "policy_rejected", f"expected 422 policy_rejected, got {st} {body}"

        send_smtp(smtp_port, "a@example.org", "ext-2@recipient.test", "ext-2")
        wait_for(lambda: len(sink.find_for("ext-2@")) == 1)
        assert b"X-Policy-Applied: epoch-v2\r\n" in sink.find_for("ext-2@")[0]["raw"]

        # Trigger via SIGHUP -> on_reload swaps to epoch-sighup!
        atomic_write(policy_file, "epoch-sighup\n")
        proc.send_signal(signal.SIGHUP)
        wait_for(lambda: any(e.get("event") == "config_reloaded" and e.get("trigger") == "sighup" and e.get("epoch") == 2 for e in events),
                 timeout=10.0, msg="expected SIGHUP config_reloaded on external policy binary")
        send_smtp(smtp_port, "a@example.org", "ext-3@recipient.test", "ext-3")
        wait_for(lambda: len(sink.find_for("ext-3@")) == 1)
        assert b"X-Policy-Applied: epoch-sighup\r\n" in sink.find_for("ext-3@")[0]["raw"]
        print("ok   external_compiled_policy_on_reload_accept_rollback_and_sighup")
    finally:
        stop_proc(proc, threads)
        sink.close()


def main() -> int:
    if len(sys.argv) < 2:
        sys.exit("usage: live_reload.py PATH_TO_BLOODMTA")
    binary = os.path.abspath(sys.argv[1])
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    work = Path(tempfile.mkdtemp(prefix="bloodmta-live-reload-"))
    try:
        test_single_loop_live_reload(binary, work)
        test_sign_on_delivery_parallel_and_crash_recovery(binary, work)
        test_report_receiver_pinning_and_tls_drain(binary, work)
        test_multi_worker_sighup(binary, work)
        test_external_policy_on_reload(repo_root, work)
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
