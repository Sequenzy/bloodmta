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

from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import smtplib
import socket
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


def atomic_write(path: Path, text: str) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text)
    os.replace(tmp, path)


class RecordingSink:
    """Loopback SMTP sink capturing raw bytes, EHLO, sender, rcpts, and optional slow DATA pause."""

    def __init__(self, port: int):
        self.port = port
        self.lock = threading.Lock()
        self.messages = []
        self.hold_rcpt = None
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
                    with self.lock:
                        self.messages.append({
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

        # 4. Egress source/pool add + reweight + EHLO update while in-flight SMTP delivery drains cleanly!
        sink.hold_rcpt = "inflight-drain@"
        send_smtp(smtp_port, "u@alpha.example.org", "inflight-drain@recipient.test", "inflight")
        assert sink.in_data_event.wait(timeout=10.0), "in-flight delivery did not reach sink DATA"

        src_ab = src_a + """
[[source]]
name = "src-b"
ipv4 = "127.0.0.1"
ehlo = "b.out.example.org"
"""
        pool_b = """
[[pool]]
name = "primary"
sources = { src-a = 0, src-b = 1 }
"""
        atomic_write(conf_path, render_config(src_ab, pool_b))
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
        assert st == 200, f"pool reload failed: {st} {body}"
        rel = json.loads(body)
        assert rel["epoch"] == 3 and rel["sources"] == 2 and rel["pools"] == 1

        # Release the in-flight connection -> must finish cleanly on its original src-a connection!
        sink.release_data_event.set()
        wait_for(lambda: len(sink.find_for("inflight-drain@")) == 1)
        assert sink.find_for("inflight-drain@")[0]["helo"] == "a.out.example.org"
        sink.hold_rcpt = None

        # New message must immediately use reweighted src-b!
        send_smtp(smtp_port, "u@alpha.example.org", "after-pool@recipient.test", "after-pool")
        wait_for(lambda: len(sink.find_for("after-pool@")) == 1)
        assert sink.find_for("after-pool@")[0]["helo"] == "b.out.example.org"

        # Update src-b EHLO in place -> existing connection drains and next uses b2.out.example.org!
        src_ab2 = src_ab.replace("b.out.example.org", "b2.out.example.org")
        atomic_write(conf_path, render_config(src_ab2, pool_b))
        st, body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
        assert st == 200 and json.loads(body)["epoch"] == 4
        send_smtp(smtp_port, "u@alpha.example.org", "after-ehlo@recipient.test", "after-ehlo")
        wait_for(lambda: len(sink.find_for("after-ehlo@")) == 1)
        assert sink.find_for("after-ehlo@")[0]["helo"] == "b2.out.example.org"
        print("ok   egress_pool_reweight_and_source_ehlo_live_without_disrupting_inflight")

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
        with ev_lock:
            failed_evs = [e for e in events if e.get("event") == "config_reload_failed"]
            ok_evs = [e for e in events if e.get("event") == "config_reloaded"]
        assert len(ok_evs) == 6 and len(failed_evs) == expected_errors
        print(f"ok   strict_rollback_and_metrics (reloads=6, rollbacks={expected_errors})")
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

    spool_dir = work / "spool-mw"
    conf = work / "mw.toml"

    def write_mw(ehlo: str):
        atomic_write(conf, f"""
workers = 2
hostname = "mw.example.org"
listen = ["127.0.0.1:{smtp_port}"]
relay_from = ["127.0.0.1"]
smart_host = "127.0.0.1"
remote_port = {sink_port}
outbound_tls = "off"
spool = "{spool_dir}"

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

    write_mw("mw-v1.example.org")
    sink = RecordingSink(sink_port)
    proc, events, _, _, threads = start_proc([binary, "serve", str(conf)])
    try:
        send_smtp(smtp_port, "u@mw.example.org", "mw-before@recipient.test", "mw-before")
        wait_for(lambda: len(sink.find_for("mw-before@")) == 1)
        m1 = sink.find_for("mw-before@")[0]
        assert m1["helo"] == "mw-v1.example.org" and e2e.dkim_is_valid(m1["raw"], k_pub_v1)

        # Rotate key and update source EHLO, then send SIGHUP!
        make_rsa_pair(k_priv, k_pub_v2)
        write_mw("mw-v2.example.org")
        proc.send_signal(signal.SIGHUP)
        wait_for(lambda: any(e.get("event") == "config_reloaded" and e.get("epoch") == 1 for e in events),
                 timeout=10.0, msg="expected multi-worker SIGHUP config_reloaded")

        # Send multiple messages so both workers exercise the reloaded snapshot.
        for i in range(6):
            send_smtp(smtp_port, "u@mw.example.org", f"mw-after-{i}@recipient.test", f"mw-after-{i}")
        wait_for(lambda: all(len(sink.find_for(f"mw-after-{i}@")) == 1 for i in range(6)), timeout=15.0)
        for i in range(6):
            m = sink.find_for(f"mw-after-{i}@")[0]
            assert m["helo"] == "mw-v2.example.org", f"expected mw-v2 EHLO, got {m['helo']}"
            assert e2e.dkim_is_valid(m["raw"], k_pub_v2), f"expected v2 key on mw-after-{i}"
        print("ok   multi_worker_sighup_live_reload")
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
        test_multi_worker_sighup(binary, work)
        test_external_policy_on_reload(repo_root, work)
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
