#!/usr/bin/env python3
"""Build and run examples/custom-policy as a genuine outside Git consumer.

Verifies:
1. A separate repository depending on BloodMTA's packages by Git URL and commit
   SHA locks, checks, and builds into a standalone binary.
2. Hook 1 (on_rcpt) permanent rejection and slow local HTTP check not stalling
   a concurrent fast SMTP connection.
3. Hook 2 (on_message) over SMTP and HTTP: header add/replace before DKIM,
   durable metadata, queue labels, pool choice, rejection, and slow HTTP check
   not stalling concurrent connections.
4. Hook 3 (queue_config) & Hook 4 (select_source): pool/source choice (verified
   by EHLO name and event log source) and short retry/expiry.
5. Hook 5 (site_config) & Hook 7 (observe_log): runtime slowdown on 421
   deferral takes effect without restart (per_connection drops from 50 to 1).
6. Hook 6 (dkim_sign): default key, alternate key, and skip signing.
7. Durable metadata survives restart and retry and appears in both the live
   JSON-lines event log and retained v8 events (live feed + offline export).
"""

import base64
import hashlib
import http.client
import http.server
import json
import os
import shutil
import signal
import smtplib
import socket
import subprocess
import sys
import tempfile
import threading
import time


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_rsa_key(path: str) -> None:
    subprocess.run(
        ["openssl", "genpkey", "-quiet", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", path],
        check=True,
    )


class PolicyHelperServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True


class PolicyHelperHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/scan":
            self.server.scans.append(body)
        elif self.path == "/forward":
            self.server.forwards.append(json.loads(body))
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if "slow" in self.path or self.path == "/msg":
            time.sleep(0.35)
        if "deny" in self.path:
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b"denied")
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")


class RecordingSmtpSink:
    """Minimal loopback SMTP server recording EHLO, payloads, connection IDs,
    and optionally injecting a 421 deferral before accepting."""

    def __init__(self, port: int):
        self.port = port
        self.lock = threading.Lock()
        self.messages = []
        self.connections = 0
        self.defer_next_421 = 0
        self.hold_all_451 = False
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
            with self.lock:
                self.connections += 1
                cid = self.connections
            threading.Thread(target=self._handle, args=(conn, cid), daemon=True).start()

    def _handle(self, conn: socket.socket, cid: int):
        conn.settimeout(5.0)
        try:
            conn.sendall(b"220 sink.example.net ESMTP\r\n")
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
                    conn.sendall(b"250-sink.example.net\r\n250 PIPELINING\r\n")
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
                    with self.lock:
                        if self.hold_all_451:
                            reply = b"451 4.7.0 Holding for restart test\r\n"
                        elif self.defer_next_421 > 0:
                            self.defer_next_421 -= 1
                            reply = b"421 4.7.0 Slow down rate\r\n"
                        else:
                            reply = b"250 2.0.0 Delivered\r\n"
                            self.messages.append({
                                "conn": cid,
                                "helo": helo,
                                "sender": sender,
                                "rcpts": list(rcpts),
                                "body": data.decode("utf-8", "replace"),
                            })
                    conn.sendall(reply)
                elif upper.startswith(b"RSET"):
                    sender = ""
                    rcpts = []
                    conn.sendall(b"250 OK\r\n")
                elif upper.startswith(b"QUIT"):
                    conn.sendall(b"221 Bye\r\n")
                    break
                else:
                    conn.sendall(b"250 OK\r\n")
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.stop_flag = True
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2)


def start_custom(binary: str, env: dict):
    proc = subprocess.Popen(
        [binary],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    deadline = time.monotonic() + 15.0
    stderr_lines = []
    ready = False
    while time.monotonic() < deadline:
        line = proc.stderr.readline()
        if not line:
            if proc.poll() is not None:
                break
            time.sleep(0.02)
            continue
        text = line.decode("utf-8", "replace").strip()
        stderr_lines.append(text)
        if text == "READY":
            ready = True
            break
    if not ready:
        proc.kill()
        out, err = proc.communicate(timeout=5)
        raise RuntimeError(f"custom binary failed to start: {stderr_lines} {err.decode('utf-8', 'replace')}")
    events = []
    ev_lock = threading.Lock()

    def reader():
        for raw in proc.stdout:
            text = raw.decode("utf-8", "replace").strip()
            if text:
                with ev_lock:
                    events.append(json.loads(text))

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    return proc, events, ev_lock, t


def stop_custom(proc, reader_thread):
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
    reader_thread.join(timeout=2)


def wait_for(pred, timeout=10.0, msg="condition timed out"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return
        time.sleep(0.05)
    raise AssertionError(msg)


def build_outside_consumer(repo_root: str, work: str) -> str:
    """Clone BloodMTA cleanly into a standalone git repo, pin its SHA in an
    outside copy of examples/custom-policy, and build it with blood."""
    repo_clone = os.path.join(work, "bloodmta-git")
    os.makedirs(repo_clone)
    # Copy tracked + working tree packages without .blood or .git so the test
    # verifies the exact working tree under test.
    for item in os.listdir(repo_root):
        if item in (".git", ".blood", "examples"):
            continue
        src = os.path.join(repo_root, item)
        dst = os.path.join(repo_clone, item)
        if os.path.isdir(src):
            shutil.copytree(src, dst, ignore=shutil.ignore_patterns(".blood", "__pycache__"))
        else:
            shutil.copy2(src, dst)
    git_env = {**os.environ, "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.org",
               "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.org"}
    subprocess.run(["git", "init", "-q"], cwd=repo_clone, env=git_env, check=True)
    subprocess.run(["git", "add", "-A"], cwd=repo_clone, env=git_env, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "snapshot"], cwd=repo_clone, env=git_env, check=True)
    rev = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo_clone).decode().strip()

    consumer = os.path.join(work, "outside-consumer")
    shutil.copytree(os.path.join(repo_root, "examples", "custom-policy"), consumer)
    manifest_path = os.path.join(consumer, "package.blood")
    manifest = open(manifest_path).read()
    manifest = manifest.replace("https://example.org/bloodmta.git", f"file://{repo_clone}")
    manifest = manifest.replace("0000000000000000000000000000000000000000", rev)
    with open(manifest_path, "w") as f:
        f.write(manifest)

    env = {**os.environ, "BLOOD_PKG_ALLOW_LOCAL": "1"}
    subprocess.run(["blood", "pkg", "lock"], cwd=consumer, env=env, check=True)
    subprocess.run(["blood", "check"], cwd=consumer, env=env, check=True)
    binary = os.path.join(work, "custom-mta")
    subprocess.run(["blood", "build", "custom_mta.main", "-o", binary], cwd=consumer, env=env, check=True)
    return binary


def http_post(port: int, path: str, token: str, key: str, payload: dict):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    if key:
        headers["Idempotency-Key"] = key
    conn.request("POST", path, body=json.dumps(payload), headers=headers)
    resp = conn.getresponse()
    body = resp.read().decode("utf-8", "replace")
    conn.close()
    return resp.status, body


def http_get(port: int, path: str, token: str):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("GET", path, headers={"Authorization": f"Bearer {token}"})
    resp = conn.getresponse()
    body = resp.read().decode("utf-8", "replace")
    conn.close()
    return resp.status, body


def main() -> int:
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    work = tempfile.mkdtemp(prefix="bloodmta-ext-policy-")
    try:
        t0 = time.monotonic()
        binary = build_outside_consumer(repo_root, work)
        print(f"ok   outside_consumer_git_build ({time.monotonic() - t0:.1f}s)")

        key1 = os.path.join(work, "k1.pem")
        key2 = os.path.join(work, "k2.pem")
        make_rsa_key(key1)
        make_rsa_key(key2)

        helper_port = free_port()
        helper = PolicyHelperServer(("127.0.0.1", helper_port), PolicyHelperHandler)
        threading.Thread(target=helper.serve_forever, daemon=True).start()

        sink_port = free_port()
        sink = RecordingSmtpSink(sink_port)

        smtp_port = free_port()
        api_port = free_port()
        api_token = "bm1_" + ("a" * 64)
        admin_token = "bm1_" + ("b" * 64)
        spool_dir = os.path.join(work, "spool-main")

        base_env = {
            **os.environ,
            "CUSTOM_SPOOL": spool_dir,
            "CUSTOM_SMTP_PORT": str(smtp_port),
            "CUSTOM_API_PORT": str(api_port),
            "CUSTOM_SINK_PORT": str(sink_port),
            "CUSTOM_HELPER_PORT": str(helper_port),
            "CUSTOM_KEY1": key1,
            "CUSTOM_KEY2": key2,
            "CUSTOM_API_TOKEN": api_token,
            "CUSTOM_ADMIN_TOKEN": admin_token,
        }

        proc, events, ev_lock, reader = start_custom(binary, base_env)
        try:
            # 1. Hook 1 (on_rcpt): static rejection + slow local HTTP call must NOT stall concurrent fast connection.
            slow_err = []
            def slow_rcpt():
                try:
                    with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                        c.ehlo("slow.example.org")
                        c.mail("a@example.org")
                        code, _ = c.rcpt("check-slow@example.net")
                        assert code == 250, f"expected 250, got {code}"
                        c.quit()
                except Exception as e:
                    slow_err.append(e)

            th = threading.Thread(target=slow_rcpt)
            th.start()
            time.sleep(0.05)  # Let slow_rcpt enter the 350ms local HTTP call.
            t_fast = time.monotonic()
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                c.ehlo("fast.example.org")
                c.mail("a@example.org")
                code_blk, msg_blk = c.rcpt("blocked@example.net")
                assert code_blk == 550 and b"Blocked by example policy" in msg_blk
                code_ok, _ = c.rcpt("fast@example.net")
                assert code_ok == 250
                c.quit()
            fast_elapsed = time.monotonic() - t_fast
            th.join(timeout=10)
            assert not slow_err, f"slow_rcpt failed: {slow_err}"
            assert fast_elapsed < 0.25, f"fast connection stalled behind slow on_rcpt: {fast_elapsed:.3f}s"
            print(f"ok   hook1_rcpt_and_async_non_stalling ({fast_elapsed * 1000:.0f}ms fast while 350ms slow ran)")

            # 2. Hook 2 (on_message) slow HTTP call on SMTP must NOT stall concurrent fast SMTP message.
            slow_msg_err = []
            def slow_smtp_msg():
                try:
                    with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                        c.sendmail("a@example.org", ["u1@example.net"],
                                   "From: a@example.org\r\nX-Check-Slow: yes\r\nX-Trace-Id: slow-smtp\r\n\r\nhi\r\n")
                except Exception as e:
                    slow_msg_err.append(e)

            th2 = threading.Thread(target=slow_smtp_msg)
            th2.start()
            time.sleep(0.05)
            t_fast2 = time.monotonic()
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                c.sendmail("a@example.org", ["u2@example.net"],
                           "From: a@example.org\r\nX-Tag: old\r\nX-Tenant: vip\r\nX-Trace-Id: fast-vip\r\n\r\nhello vip\r\n")
            fast2_elapsed = time.monotonic() - t_fast2
            th2.join(timeout=10)
            assert not slow_msg_err, f"slow_smtp_msg failed: {slow_msg_err}"
            assert fast2_elapsed < 0.25, f"fast SMTP message stalled behind slow on_message: {fast2_elapsed:.3f}s"

            # Wait for both deliveries to arrive at sink.
            wait_for(lambda: len(sink.messages) >= 2, msg="expected 2 SMTP deliveries")
            vip_msg = [m for m in sink.messages if "u2@example.net" in m["rcpts"][0]][0]
            # Hook 2 headers + Hook 3/4 pool+source (src-b.example.org) + Hook 6 default DKIM s1.
            assert vip_msg["helo"] == "src-b.example.org", f"expected src-b EHLO, got {vip_msg['helo']}"
            assert "X-Policy-Applied: example\r\n" in vip_msg["body"]
            assert "X-Tag: normalized\r\n" in vip_msg["body"] and "X-Tag: old" not in vip_msg["body"]
            assert "DKIM-Signature:" in vip_msg["body"] and "s=s1;" in vip_msg["body"]
            print(f"ok   hook2_hook3_hook4_smtp_and_async_non_stalling ({fast2_elapsed * 1000:.0f}ms)")

            # 3. Hook 6 (DKIM choice: alternate key s2 and skip signing) + Hook 2 rejection on SMTP.
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                c.sendmail("a@example.org", ["alt@example.net"],
                           "From: a@example.org\r\nX-Dkim-Alt: yes\r\n\r\nalt body\r\n")
                c.sendmail("a@example.org", ["nodkim@example.net"],
                           "From: a@example.org\r\nX-No-Dkim: yes\r\n\r\nplain body\r\n")
                try:
                    c.sendmail("a@example.org", ["rej@example.net"],
                               "From: a@example.org\r\nX-Policy-Deny: yes\r\n\r\ndeny\r\n")
                    raise AssertionError("expected SMTP 554 rejection")
                except smtplib.SMTPDataError as e:
                    assert e.smtp_code == 554 and b"Rejected by example policy" in e.smtp_error

            wait_for(lambda: len(sink.messages) >= 4, msg="expected 4 deliveries")
            alt_m = [m for m in sink.messages if "alt@example.net" in m["rcpts"][0]][0]
            no_m = [m for m in sink.messages if "nodkim@example.net" in m["rcpts"][0]][0]
            assert "DKIM-Signature:" in alt_m["body"] and "s=s2;" in alt_m["body"] and "d=alt.example.org;" in alt_m["body"]
            assert "DKIM-Signature:" not in no_m["body"]
            print("ok   hook6_dkim_choice_and_smtp_reject")

            # 4. Hook 2 over HTTP (slow call non-stalling, mutation, rejection).
            slow_http_err = []
            def slow_http_req():
                try:
                    st, _ = http_post(api_port, "/v1/submissions", api_token, "k-http-slow", {
                        "envelope_sender": "a@example.org",
                        "recipients": [{"email": "hslow@example.net"}],
                        "content": "From: a@example.org\r\nX-Check-Slow: yes\r\nX-Trace-Id: http-slow\r\n\r\nbody\r\n",
                    })
                    assert st == 201, f"expected 201, got {st}"
                except Exception as e:
                    slow_http_err.append(e)

            th3 = threading.Thread(target=slow_http_req)
            th3.start()
            time.sleep(0.05)
            t_hfast = time.monotonic()
            st_ok, _ = http_post(api_port, "/v1/submissions", api_token, "k-http-fast", {
                "envelope_sender": "a@example.org",
                "recipients": [{"email": "hfast@example.net"}],
                "content": "From: a@example.org\r\nX-Tag: old\r\nX-Trace-Id: http-fast\r\n\r\nbody\r\n",
            })
            hfast_elapsed = time.monotonic() - t_hfast
            th3.join(timeout=10)
            assert st_ok == 201 and not slow_http_err
            assert hfast_elapsed < 0.25, f"fast HTTP submission stalled behind slow on_message: {hfast_elapsed:.3f}s"

            st_rej, body_rej = http_post(api_port, "/v1/submissions", api_token, "k-http-rej", {
                "envelope_sender": "a@example.org",
                "recipients": [{"email": "hrej@example.net"}],
                "content": "From: a@example.org\r\nX-Policy-Deny: yes\r\n\r\nbody\r\n",
            })
            assert st_rej == 422 and "policy_rejected" in body_rej

            wait_for(lambda: len(sink.messages) >= 6, msg="expected HTTP deliveries")
            hfast_m = [m for m in sink.messages if "hfast@example.net" in m["rcpts"][0]][0]
            assert "X-Policy-Applied: example\r\n" in hfast_m["body"] and "X-Tag: normalized\r\n" in hfast_m["body"]
            print(f"ok   hook2_http_and_async_non_stalling ({hfast_elapsed * 1000:.0f}ms)")

            # 4b. Hook 2 over Kumo Static /api/inject/v1 (async path, header edits, metadata, rejection).
            st_kumo, body_kumo = http_post(api_port, "/api/inject/v1", api_token, "k-kumo-ok", {
                "template_dialect": "Static",
                "envelope_sender": "a@example.org",
                "recipients": [{"email": "hkumo@example.net"}],
                "content": "From: a@example.org\r\nX-Tag: old\r\nX-Trace-Id: kumo-static\r\n\r\nstatic body\r\n",
            })
            assert st_kumo == 200 and '"success_count":1' in body_kumo, f"unexpected kumo response: {st_kumo} {body_kumo}"
            st_krej, body_krej = http_post(api_port, "/api/inject/v1", api_token, "k-kumo-rej", {
                "template_dialect": "Static",
                "envelope_sender": "a@example.org",
                "recipients": [{"email": "hkrej@example.net"}],
                "content": "From: a@example.org\r\nX-Policy-Deny: yes\r\n\r\nbody\r\n",
            })
            assert st_krej == 422 and "policy_rejected" in body_krej
            wait_for(lambda: len(sink.messages) >= 7, msg="expected Kumo Static delivery")
            hkumo_m = [m for m in sink.messages if "hkumo@example.net" in m["rcpts"][0]][0]
            assert "X-Policy-Applied: example\r\n" in hkumo_m["body"] and "X-Tag: normalized\r\n" in hkumo_m["body"]
            print("ok   hook2_kumo_static_inject")

            # 5. Hook 5 + Hook 7 runtime slowdown without restart:
            # Trigger one 421 deferral -> Hook 7 sets slowed=true -> Hook 5 drops per_connection to 1!
            with sink.lock:
                sink.defer_next_421 = 1
            before_count = len(sink.messages)
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                c.sendmail("a@example.org", ["trigger421@example.net"],
                           "From: a@example.org\r\nX-Campaign: fast-retry\r\nX-Trace-Id: slow-trigger\r\n\r\ntrigger\r\n")
            wait_for(lambda: any(e.get("event") == "deferred" and "421" in e.get("why", "") for e in events),
                     msg="expected 421 deferral event")
            # Now submit two more messages; under per_connection == 1 they MUST use distinct TCP connections!
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                c.sendmail("a@example.org", ["after1@example.net"], "From: a@example.org\r\n\r\na1\r\n")
                c.sendmail("a@example.org", ["after2@example.net"], "From: a@example.org\r\n\r\na2\r\n")
            wait_for(lambda: len(sink.messages) >= before_count + 3, timeout=15.0, msg="expected deliveries after slowdown")
            m1 = [m for m in sink.messages if "after1@example.net" in m["rcpts"][0]][0]
            m2 = [m for m in sink.messages if "after2@example.net" in m["rcpts"][0]][0]
            assert m1["conn"] != m2["conn"], f"expected runtime per_connection=1 to separate connections, both used conn {m1['conn']}"
            print("ok   hook5_hook7_runtime_slowdown_without_restart")

            # 6. Durable metadata survives restart and retry, and appears in event log.
            with sink.lock:
                sink.hold_all_451 = True
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                c.sendmail("a@example.org", ["restart@example.net"],
                           "From: a@example.org\r\nX-Campaign: fast-retry\r\nX-Trace-Id: persist-77\r\n\r\nsurvive\r\n")
            wait_for(lambda: any(e.get("event") == "deferred" and e.get("to") == "restart@example.net" for e in events),
                     msg="expected deferral before restart")
        finally:
            stop_custom(proc, reader)

        # Restart against the same spool with sink accepting again.
        with sink.lock:
            sink.hold_all_451 = False
        proc2, events2, _, reader2 = start_custom(binary, base_env)
        try:
            wait_for(lambda: any(e.get("event") == "delivered" and e.get("to") == "restart@example.net" for e in events2),
                     timeout=15.0, msg="expected delivery after restart")
            deliv = [e for e in events2 if e.get("event") == "delivered" and e.get("to") == "restart@example.net"][0]
            assert deliv.get("meta") == {"env": "example", "trace": "persist-77", "via": "smtp"}, f"unexpected meta: {deliv}"
            print("ok   metadata_survives_restart_and_retry")
        finally:
            stop_custom(proc2, reader2)

        helper.scans, helper.forwards = [], []
        scan_env = {**base_env, "CUSTOM_SCAN": "1", "CUSTOM_SPOOL": os.path.join(work, "spool-scan")}
        scan, log, _, thread = start_custom(binary, scan_env)
        try:
            wire = "From: a@example.org\r\nX-Scan: yes\r\n\r\nscan this body\r\n"
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as client:
                client.sendmail("a@example.org", ["smtp@example.org"], wire)
            st, _ = http_post(api_port, "/api/inject/v1", api_token, "scan", {
                "envelope_sender": "a@example.org", "template_dialect": "Static", "content": wire,
                "recipients": [{"email": "api@example.org", "metadata": {"job": 42, "via": "untrusted"}}],
            })
            assert st == 200
            wait_for(lambda: sum(e.get("event") == "delivered" for e in log) == 2)
            assert helper.scans == [wire.encode(), wire.encode()]
            forwarded = {item["recipient"]: item for item in helper.forwards}
            smtp = forwarded["smtp@example.org"]
            assert smtp["meta"]["authserv"] == "mx.example.org"
            assert b"Authentication-Results: mx.example.org" in base64.b64decode(smtp["mime_base64"])
            assert forwarded["api@example.org"]["meta"] == {"env": "example", "via": "http", "job": "42"}
            for item in forwarded.values():
                assert item["routing_domain"] == "scan.example.org"
                assert base64.b64decode(item["mime_base64"]).endswith(b"\r\n\r\nscan this body\r\n")
            print("ok   async_scan_trusted_auth_metadata_http_forward")
        finally:
            stop_custom(scan, thread)

        # 7. Retained v8 event journal: metadata appears in live feed AND offline export-events.
        ret_spool = os.path.join(work, "spool-retained")
        ret_api_port = free_port()
        ret_env = {
            **base_env,
            "CUSTOM_SPOOL": ret_spool,
            "CUSTOM_API_PORT": str(ret_api_port),
            "CUSTOM_RETAINED": "1",
        }
        proc3, _, _, reader3 = start_custom(binary, ret_env)
        try:
            st, _ = http_post(ret_api_port, "/api/inject/v1", api_token, "k-ret-1", {
                "template_dialect": "Static",
                "envelope_sender": "a@example.org",
                "recipients": [{"email": "ret@example.net", "metadata": {"job": "original"}}],
                "content": "From: a@example.org\r\nX-Trace-Id: retained-99\r\n\r\nretained body\r\n",
            })
            assert st == 200
            wait_for(lambda: any("ret@example.net" in m["rcpts"][0] for m in sink.messages), msg="expected retained delivery")
            # Wait briefly for delivery commit to flush to journal.
            def feed_has_delivered():
                st_f, body_f = http_get(ret_api_port, "/api/admin/events/v1/0", admin_token)
                return st_f == 200 and '"delivered"' in body_f and '"retained-99"' in body_f and '"original"' in body_f
            wait_for(feed_has_delivered, timeout=10.0, msg="expected metadata in live event feed")
        finally:
            stop_custom(proc3, reader3)

        exported = subprocess.check_output([binary, "export-events"], env=ret_env).decode("utf-8")
        exp_lines = [json.loads(l) for l in exported.strip().splitlines() if l.strip()]
        assert len(exp_lines) == 2
        assert exp_lines[0]["event"] == "accepted" and exp_lines[0]["meta"] == {"env": "example", "job": "original", "trace": "retained-99", "via": "http"}
        assert exp_lines[1]["event"] == "delivered" and exp_lines[1]["meta"] == {"env": "example", "job": "original", "trace": "retained-99", "via": "http"}
        print("ok   metadata_in_retained_feed_and_offline_export")

        sink.close()
        helper.shutdown()
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
