#!/usr/bin/env python3
"""Live loopback integration test for KumoMTA-compatible automatic traffic shaping.

Proves against a synthetic loopback SMTP sink returning 421/451/452/550 replies:
1. Automatic rate/connection slowdown via SetConfig on 421 deferrals, verified
   via connection separation and admin inspection + Prometheus metrics.
2. Automatic site suspension via Threshold trigger on 451/452 replies, followed
   by automatic recovery after TTL expiry with no restart.
3. Scoped tenant and campaign suspensions (SuspendTenant / SuspendCampaign) on
   550 replies isolating only the affected tenant/campaign while unaffected
   tenants/campaigns continue delivering.
4. Live configuration reload via POST /api/admin/shaping/reload/v1 and SIGHUP,
   including invalid config rollback (HTTP 422 keeping previous rules active).
5. Structured JSON-lines shaping activation, expiry, and reload events.
6. Composition of TOML shaping.Layer with a compiled external policy.Policy
   binary built from examples/custom-policy.
"""

import hashlib
import http.client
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


def wait_for(predicate, timeout=15.0, msg="condition timed out"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError(msg)


class ScriptedSmtpSink:
    """Loopback synthetic SMTP receiver returning scripted 421/451/452/550/250 replies."""

    def __init__(self, port: int):
        self.port = port
        self.lock = threading.Lock()
        self.messages = []
        self.connections = 0
        self.rcpt_replies = {}  # rcpt_prefix -> list of reply bytes (popped FIFO)
        self.stop_flag = False
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(64)
        self.sock.settimeout(0.2)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def queue_reply(self, rcpt_substr: str, *replies: bytes):
        with self.lock:
            self.rcpt_replies.setdefault(rcpt_substr, []).extend(replies)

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
                    reply = b"250 2.0.0 Delivered\r\n"
                    with self.lock:
                        for sub, q in self.rcpt_replies.items():
                            if sub in rcpt_joined and q:
                                reply = q.pop(0)
                                break
                        if reply.startswith(b"250"):
                            self.messages.append({
                                "conn": cid,
                                "at": time.monotonic(),
                                "helo": helo,
                                "sender": sender,
                                "rcpts": list(rcpts),
                                "body": data.decode("utf-8", "replace"),
                            })
                    conn.sendall(reply)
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

    def close(self):
        self.stop_flag = True
        try:
            self.sock.close()
        except OSError:
            pass


def http_req(port: int, method: str, path: str, token: str, key: str = "", body: str = ""):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"Authorization": f"Bearer {token}"}
    if key:
        headers["Idempotency-Key"] = key
    if body:
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=body.encode("utf-8") if body else b"", headers=headers)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8", "replace")
    conn.close()
    return resp.status, raw


def start_mta(cmd, env=None):
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    events = []
    stderr_lines = []
    ready = threading.Event()

    def read_stdout():
        for raw in proc.stdout:
            line = raw.decode("utf-8", "replace").strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                pass

    def read_stderr():
        for raw in proc.stderr:
            line = raw.decode("utf-8", "replace").strip()
            stderr_lines.append(line)
            if "listening on" in line or line == "READY":
                ready.set()

    t1 = threading.Thread(target=read_stdout, daemon=True)
    t2 = threading.Thread(target=read_stderr, daemon=True)
    t1.start()
    t2.start()
    if not ready.wait(timeout=15.0):
        proc.kill()
        raise AssertionError("MTA did not become ready:\n" + "\n".join(stderr_lines))
    return proc, events, stderr_lines, (t1, t2)


def stop_mta(proc, threads):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    for t in threads:
        t.join(timeout=2)


def submit_http(api_port: int, api_token: str, key: str, rcpt: str, tenant: str = "", campaign: str = ""):
    payload = {
        "envelope_sender": "sender@example.org",
        "recipients": [{"email": rcpt}],
        "content": f"From: sender@example.org\r\nSubject: {key}\r\n\r\nhello {key}\r\n",
    }
    if tenant:
        payload["queue_tenant"] = tenant
    if campaign:
        payload["queue_campaign"] = campaign
    st, body = http_req(api_port, "POST", "/v1/submissions", api_token, key=key, body=json.dumps(payload))
    assert st == 201, f"submit {key} failed: {st} {body}"


def test_stock_bloodmta_shaping(binary: str, work: str):
    sink_port = free_port()
    smtp_port = free_port()
    api_port = free_port()
    api_token = "bm1_" + "a" * 64
    admin_token = "bm1_" + "b" * 64
    api_sha = hashlib.sha256(api_token.encode()).hexdigest()
    admin_sha = hashlib.sha256(admin_token.encode()).hexdigest()

    base_shaping = os.path.join(work, "shaping-base.toml")
    local_shaping = os.path.join(work, "shaping-local.toml")
    mta_conf = os.path.join(work, "bloodmta.toml")
    spool_dir = os.path.join(work, "spool-stock")

    with open(base_shaping, "w") as f:
        f.write("""
["default"]
connection_limit = 4
max_deliveries_per_connection = 50
enable_tls = "Disabled"
idle_timeout = "5s"

["smart-host"]
connection_limit = 4
max_deliveries_per_connection = 50

[["smart-host".automation]]
name = "slowdown-421"
regex = '421 4\\.7\\.0 slow down'
trigger = "Immediate"
action = [
  { SetConfig = { name = "connection_limit", value = 1 } },
  { SetConfig = { name = "max_deliveries_per_connection", value = 1 } },
  { SetConfig = { name = "max_message_rate", value = "4/s" } }
]
duration = "2s"

[["smart-host".automation]]
name = "suspend-threshold-451-452"
regex = ['451 4\\.7\\.0 busy', '452 4\\.3\\.1 overloaded']
trigger = { Threshold = [2, "10s"] }
action = "Suspend"
duration = "2s"
""")

    with open(local_shaping, "w") as f:
        f.write("""
["tenant-test.example"]
[["tenant-test.example".automation]]
name = "tenant-block-550"
regex = '550 5\\.7\\.1 tenant blocked'
action = "SuspendTenant"
duration = "2s"

[["tenant-test.example".automation]]
name = "campaign-block-550"
regex = '550 5\\.7\\.1 campaign blocked'
action = "SuspendCampaign"
duration = "2s"
""")

    with open(mta_conf, "w") as f:
        f.write(f"""
hostname = "mx.example.org"
listen = ["127.0.0.1:{smtp_port}"]
relay_from = ["127.0.0.1"]
smart_host = "127.0.0.1"
remote_port = {sink_port}
outbound_tls = "off"
spool = "{spool_dir}"
shaping_files = ["{base_shaping}", "{local_shaping}"]

[retry]
first_seconds = 1
longest_seconds = 2
give_up_seconds = 60

[api]
port = {api_port}
username = "api-user"
token_sha256 = "{api_sha}"
admin_token_sha256 = "{admin_sha}"
sender_domains = ["example.org"]
max_receipts = 200
journal_receipts = true
queue_labels = true
""")

    # Config check command validates shaping_files cleanly.
    chk = subprocess.run([binary, "check", mta_conf], capture_output=True, text=True)
    assert chk.returncode == 0, f"bloodmta check failed: {chk.stderr}"

    sink = ScriptedSmtpSink(sink_port)
    proc, events, stderr_lines, threads = start_mta([binary, "serve", mta_conf])
    try:
        # 1. Verify initial admin inspection & Prometheus metrics.
        st, body = http_req(api_port, "GET", "/api/admin/shaping/v1", admin_token)
        assert st == 200, f"inspect failed: {st} {body}"
        info = json.loads(body)
        assert info["enabled"] is True and info["loaded_rules"] == 4
        assert info["active_overrides"] == [] and info["active_suspensions"] == []

        # 2. Automatic slowdown via 421 SetConfig -> per_connection drops to 1!
        sink.queue_reply("slow-trigger@", b"421 4.7.0 slow down rate\r\n")
        submit_http(api_port, api_token, "k-slow-trig", "slow-trigger@example.net")
        wait_for(lambda: any(e.get("event") == "shaping_activated" and e.get("setting") == "max_deliveries_per_connection" for e in events),
                 msg="expected shaping_activated for 421 SetConfig")

        st, body = http_req(api_port, "GET", "/api/admin/shaping/v1", admin_token)
        snap = json.loads(body)
        assert len(snap["active_overrides"]) == 3, f"expected 3 overrides, got {snap}"

        # Deliver two messages while max_deliveries_per_connection == 1 -> distinct connections!
        submit_http(api_port, api_token, "k-slow-a", "slow-a@example.net")
        submit_http(api_port, api_token, "k-slow-b", "slow-b@example.net")
        wait_for(lambda: len([m for m in sink.messages if "slow-a@" in m["rcpts"][0] or "slow-b@" in m["rcpts"][0]]) == 2,
                 msg="expected slow-a and slow-b deliveries")
        ma = [m for m in sink.messages if "slow-a@" in m["rcpts"][0]][0]
        mb = [m for m in sink.messages if "slow-b@" in m["rcpts"][0]][0]
        assert ma["conn"] != mb["conn"], f"expected separate connections under per_connection=1, both used {ma['conn']}"

        # Wait for 2s TTL expiry -> shaping_expired event emitted and active_overrides clears!
        wait_for(lambda: any(e.get("event") == "shaping_expired" and e.get("setting") == "connection_limit" for e in events),
                 timeout=10.0, msg="expected shaping_expired for 421 slowdown")
        st, body = http_req(api_port, "GET", "/api/admin/shaping/v1", admin_token)
        assert json.loads(body)["active_overrides"] == []
        print("ok   stock_421_slowdown_and_ttl_recovery")

        # 3. Threshold trigger [2, 10s] on 451 + 452 -> Suspend site, then automatic recovery after 2s!
        sink.queue_reply("thresh1@", b"451 4.7.0 busy right now\r\n")
        sink.queue_reply("thresh2@", b"452 4.3.1 overloaded\r\n")
        submit_http(api_port, api_token, "k-th1", "thresh1@example.net")
        wait_for(lambda: any(e.get("event") == "deferred" and "451" in e.get("why", "") for e in events),
                 msg="expected 451 deferral")
        # Only 1 hit of 2 -> NOT suspended yet.
        st, body = http_req(api_port, "GET", "/api/admin/shaping/v1", admin_token)
        assert json.loads(body)["active_suspensions"] == []

        submit_http(api_port, api_token, "k-th2", "thresh2@example.net")
        wait_for(lambda: any(e.get("event") == "shaping_activated" and e.get("action") == "suspend" for e in events),
                 msg="expected Suspend activation on 2nd threshold hit (452)")

        # Submit a message while suspended; verify it is held briefly and delivers automatically once TTL expires!
        t_susp = time.monotonic()
        submit_http(api_port, api_token, "k-held", "held-during-suspend@example.net")
        st, body = http_req(api_port, "GET", "/api/admin/shaping/v1", admin_token)
        assert any(s["action"] == "suspend" for s in json.loads(body)["active_suspensions"])

        wait_for(lambda: any("held-during-suspend@" in m["rcpts"][0] for m in sink.messages),
                 timeout=12.0, msg="expected automatic recovery delivery after Suspend TTL")
        m_held = [m for m in sink.messages if "held-during-suspend@" in m["rcpts"][0]][0]
        assert m_held["at"] - t_susp >= 1.2, f"expected delivery delayed during suspension, took {m_held['at'] - t_susp:.2f}s"
        wait_for(lambda: any(e.get("event") == "shaping_expired" and e.get("action") == "suspend" for e in events),
                 timeout=10.0, msg="expected shaping_expired for Suspend")
        print("ok   stock_451_452_threshold_suspend_and_recovery")

        # 4. Scoped SuspendTenant & SuspendCampaign on 550 replies!
        sink.queue_reply("tbad-trigger@", b"550 5.7.1 tenant blocked for spam\r\n")
        submit_http(api_port, api_token, "k-tb-trig", "tbad-trigger@tenant-test.example", tenant="tbad", campaign="c1")
        wait_for(lambda: any(e.get("event") == "shaping_activated" and e.get("action") == "suspend_tenant" for e in events),
                 msg="expected SuspendTenant activation on 550")

        # Submit mail for suspended tenant `tbad` AND unaffected tenant `tgood` at the same time.
        t_ten = time.monotonic()
        submit_http(api_port, api_token, "k-tbad-wait", "tbad-wait@tenant-test.example", tenant="tbad", campaign="c2")
        submit_http(api_port, api_token, "k-tgood-fast", "tgood-fast@tenant-test.example", tenant="tgood", campaign="c1")
        wait_for(lambda: any("tgood-fast@" in m["rcpts"][0] for m in sink.messages),
                 timeout=5.0, msg="expected unaffected tenant tgood to deliver immediately")
        m_good = [m for m in sink.messages if "tgood-fast@" in m["rcpts"][0]][0]
        assert m_good["at"] - t_ten < 1.0, f"unaffected tenant was delayed: {m_good['at'] - t_ten:.2f}s"
        # Meanwhile tbad recovers automatically after 2s TTL.
        wait_for(lambda: any("tbad-wait@" in m["rcpts"][0] for m in sink.messages),
                 timeout=10.0, msg="expected suspended tenant tbad to recover after TTL")
        m_bad = [m for m in sink.messages if "tbad-wait@" in m["rcpts"][0]][0]
        assert m_bad["at"] - t_ten >= 1.2, f"suspended tenant delivered too early: {m_bad['at'] - t_ten:.2f}s"

        # SuspendCampaign isolates only (tcamp, badcamp) while (tcamp, okcamp) delivers immediately!
        sink.queue_reply("camp-trigger@", b"550 5.7.1 campaign blocked\r\n")
        submit_http(api_port, api_token, "k-cb-trig", "camp-trigger@tenant-test.example", tenant="tcamp", campaign="badcamp")
        wait_for(lambda: any(e.get("event") == "shaping_activated" and e.get("action") == "suspend_campaign" for e in events),
                 msg="expected SuspendCampaign activation on 550")
        t_camp = time.monotonic()
        submit_http(api_port, api_token, "k-camp-wait", "camp-wait@tenant-test.example", tenant="tcamp", campaign="badcamp")
        submit_http(api_port, api_token, "k-camp-ok", "camp-ok@tenant-test.example", tenant="tcamp", campaign="okcamp")
        wait_for(lambda: any("camp-ok@" in m["rcpts"][0] for m in sink.messages),
                 timeout=5.0, msg="expected unaffected campaign to deliver immediately")
        m_cok = [m for m in sink.messages if "camp-ok@" in m["rcpts"][0]][0]
        assert m_cok["at"] - t_camp < 1.0
        wait_for(lambda: any("camp-wait@" in m["rcpts"][0] for m in sink.messages),
                 timeout=10.0, msg="expected suspended campaign to recover after TTL")
        m_cwait = [m for m in sink.messages if "camp-wait@" in m["rcpts"][0]][0]
        assert m_cwait["at"] - t_camp >= 1.2
        print("ok   stock_550_suspend_tenant_and_campaign_scoping")

        # 5. Live reload: invalid config returns 422 and keeps previous rules; valid reload swaps; SIGHUP also reloads!
        orig_local = open(local_shaping).read()
        with open(local_shaping, "w") as f:
            f.write('["tenant-test.example"]\ninvalid_shaping_setting = 123\n')
        st, body = http_req(api_port, "POST", "/api/admin/shaping/reload/v1", admin_token, body="{}")
        assert st == 422 and "shaping_reload_failed" in body, f"expected 422 on invalid reload, got {st} {body}"

        # Write valid updated config with a brand-new 421 trigger pattern ("reload-marker").
        with open(local_shaping, "w") as f:
            f.write(orig_local + """
["smart-host"]
[["smart-host".automation]]
name = "reloaded-rule"
regex = '421 4\\.7\\.0 reload-marker'
action = { SetConfig = { name = "connection_limit", value = 1 } }
duration = "2s"
""")
        st, body = http_req(api_port, "POST", "/api/admin/shaping/reload/v1", admin_token, body="{}")
        assert st == 200, f"expected 200 on valid reload, got {st} {body}"
        rel = json.loads(body)
        assert rel["status"] == "reloaded" and rel["loaded_rules"] == 5 and rel["reloads_total"] == 1

        # Trigger the newly loaded rule to prove it is live!
        sink.queue_reply("after-reload@", b"421 4.7.0 reload-marker active\r\n")
        submit_http(api_port, api_token, "k-after-reload", "after-reload@example.net")
        wait_for(lambda: any(e.get("event") == "shaping_activated" and e.get("reason") == "reloaded-rule" for e in events),
                 msg="expected newly reloaded rule to trigger")

        # Also test SIGHUP reload!
        proc.send_signal(signal.SIGHUP)
        wait_for(lambda: any(e.get("event") == "config_reloaded" and e.get("trigger") == "sighup" and e.get("shaping_reloaded") is True for e in events),
                 timeout=5.0, msg="expected SIGHUP config_reloaded event")

        # Check Prometheus metrics on /metrics!
        st, prom = http_req(api_port, "GET", "/metrics", admin_token)
        assert st == 200
        assert "bloodmta_shaping_loaded_rules 5\n" in prom
        assert "bloodmta_shaping_reloads_total 2\n" in prom
        assert "bloodmta_shaping_reload_errors_total 1\n" in prom
        assert "bloodmta_shaping_rule_hits_total " in prom
        assert "bloodmta_config_reloads_total 1\n" in prom
        print("ok   stock_live_reload_rollback_sighup_and_metrics")
    finally:
        stop_mta(proc, threads)
        sink.close()


def test_external_policy_composition(repo_root: str, work: str):
    """Build examples/custom-policy as an external consumer and compose it with TOML shaping."""
    import external_policy as ext

    custom_bin = ext.build_outside_consumer(repo_root, work)
    sink_port = free_port()
    smtp_port = free_port()
    api_port = free_port()
    api_token = "bm1_" + "c" * 64
    admin_token = "bm1_" + "d" * 64
    shaping_path = os.path.join(work, "custom-shaping.toml")
    with open(shaping_path, "w") as f:
        f.write("""
["smart-host"]
connection_limit = 4
max_deliveries_per_connection = 50
[["smart-host".automation]]
name = "toml-suspend-451"
regex = '451 4\\.7\\.0 toml-halt'
action = "Suspend"
duration = "2s"
""")

    sink = ScriptedSmtpSink(sink_port)
    env = {
        **os.environ,
        "CUSTOM_SPOOL": os.path.join(work, "spool-custom"),
        "CUSTOM_SMTP_PORT": str(smtp_port),
        "CUSTOM_API_PORT": str(api_port),
        "CUSTOM_SINK_PORT": str(sink_port),
        "CUSTOM_API_TOKEN": api_token,
        "CUSTOM_ADMIN_TOKEN": admin_token,
        "CUSTOM_SHAPING": shaping_path,
    }
    proc, events, _, threads = start_mta([custom_bin], env=env)
    try:
        # 1. Compiled ExamplePolicy Hook 1 (on_rcpt) and Hook 2 (on_message header mutation) still work!
        with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
            c.ehlo("test.example.org")
            c.mail("a@example.org")
            code, _ = c.rcpt("blocked@example.net")
            assert code == 550, f"expected ExamplePolicy on_rcpt 550, got {code}"
            c.rset()
            c.sendmail("a@example.org", ["composed@example.net"],
                       "From: a@example.org\r\nX-Tag: orig\r\n\r\ncomposed\r\n")
        wait_for(lambda: any("composed@" in m["rcpts"][0] for m in sink.messages),
                 msg="expected composed delivery")
        m_comp = [m for m in sink.messages if "composed@" in m["rcpts"][0]][0]
        assert "X-Policy-Applied: example\r\n" in m_comp["body"]
        assert "X-Tag: normalized\r\n" in m_comp["body"]

        # 2. TOML shaping.Layer wrapped on top reacts to 451 with Suspend and exposes admin state!
        sink.queue_reply("halt-comp@", b"451 4.7.0 toml-halt\r\n")
        with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
            c.sendmail("a@example.org", ["halt-comp@example.net"], "From: a@example.org\r\n\r\nhalt\r\n")
        wait_for(lambda: any(e.get("event") == "shaping_activated" and e.get("reason") == "toml-suspend-451" for e in events),
                 msg="expected TOML shaping Suspend in composed external binary")
        st, body = http_req(api_port, "GET", "/api/admin/shaping/v1", admin_token)
        assert st == 200 and json.loads(body)["enabled"] is True
        print("ok   composed_external_policy_plus_toml_shaping")
    finally:
        stop_mta(proc, threads)
        sink.close()


def main() -> int:
    if len(sys.argv) < 2:
        sys.exit("usage: traffic_shaping.py PATH_TO_BLOODMTA")
    binary = os.path.abspath(sys.argv[1])
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    work = tempfile.mkdtemp(prefix="bloodmta-shaping-test-")
    try:
        test_stock_bloodmta_shaping(binary, work)
        test_external_policy_composition(repo_root, work)
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
