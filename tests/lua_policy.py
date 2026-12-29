#!/usr/bin/env python3
"""Live loopback integration suite for optional sandboxed Lua 5.4 policy scripting.

Verifies against the real `bloodmta` binary and synthetic loopback SMTP/HTTP sinks:
1. `bloodmta check` validates good Lua scripts and rejects broken Lua syntax.
2. Hook 1 (`smtp_server_get_dynamic_parameters`, `smtp_server_rcpt_to`): allow,
   custom SMTP rejection (`550 5.7.25`), and metadata/pool carry-over.
3. Hook 2 (`smtp_server_message_received`, `http_message_generated`): SMTP + HTTP
   header edits before DKIM, durable `msg:set_meta`, `msg:set_scheduling_header`,
   `tenant`/`campaign`/`pool`/`routing_domain`, and 4xx/5xx `kumo.reject`.
4. Hook 3 (`get_queue_config`), Hook 4 (`get_egress_source`), Hook 5
   (`get_egress_path_config`): custom source, custom wire `EHLO`, `http_delivery`
   routing, and runtime per-site slowdown (`max_deliveries_per_connection = 1`)
   triggered by Hook 7 without restart.
5. Hook 6 (`dkim_sign`): default key `s1`, alternate key `s2` (verified via OpenSSL),
   and skip signing (`false`).
6. Hook 7 (`should_enqueue_log_record`): JSONL enrichment (`msg:set_meta`) and
   suppression (`kumo.reject` / `return false`).
7. Live reload (`POST /api/admin/reload/v1` and `SIGHUP`) with strict rollback on
   Lua syntax error and `on_reload` policy rejection.
8. Sandbox & runaway isolation: instruction-limit loop (even under `pcall`) and
   memory bomb abort cleanly with 451/503 without stalling concurrent mail or
   corrupting subsequent deliveries.
"""

import base64
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import re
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


def wait_for(pred, timeout=15.0, msg="condition timed out"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return
        time.sleep(0.05)
    raise AssertionError(msg)


def make_rsa_pair(priv_path: Path, pub_path: Path) -> None:
    subprocess.run(
        ["openssl", "genpkey", "-quiet", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(priv_path)],
        check=True,
    )
    os.chmod(priv_path, 0o600)
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv_path), "-pubout", "-out", str(pub_path)],
        check=True,
    )


def dkim_verify_selector(body: bytes, selector: bytes, public_key: Path) -> bool:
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
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


class RecordingSmtpSink:
    def __init__(self, port: int):
        self.port = port
        self.lock = threading.Lock()
        self.messages = []
        self.connections = 0
        self.defer_next_421 = 0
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
        conn.settimeout(10.0)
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
                        if self.defer_next_421 > 0:
                            self.defer_next_421 -= 1
                            reply = b"421 4.7.0 Slow down rate\r\n"
                        else:
                            reply = b"250 2.0.0 Delivered\r\n"
                            self.messages.append({
                                "conn": cid,
                                "helo": helo,
                                "sender": sender,
                                "rcpts": list(rcpts),
                                "raw": bytes(data),
                                "body": data.decode("utf-8", "replace"),
                            })
                    conn.sendall(reply)
                elif upper.startswith(b"RSET") or upper.startswith(b"NOOP"):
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

    def find_for(self, rcpt_substr: str):
        with self.lock:
            return [m for m in self.messages if any(rcpt_substr in r for r in m["rcpts"])]

    def close(self):
        self.stop_flag = True
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2)


class HttpDeliverySink(http.server.ThreadingHTTPServer):
    allow_reuse_address = True


class HttpDeliveryHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        with self.server.lock:
            self.server.received.append(json.loads(body))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()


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


def start_mta(binary: str, config_path: Path):
    proc = subprocess.Popen(
        [binary, "serve", str(config_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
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
            except json.JSONDecodeError as e:
                raise AssertionError(f"Non-JSON line leaked to stdout: {line!r}") from e

    def read_err():
        for raw in proc.stderr:
            line = raw.decode("utf-8", "replace").strip()
            stderr_lines.append(line)
            if "listening on" in line:
                ready.set()

    t1 = threading.Thread(target=read_out, daemon=True)
    t2 = threading.Thread(target=read_err, daemon=True)
    t1.start()
    t2.start()
    if not ready.wait(timeout=15.0):
        proc.kill()
        raise AssertionError("bloodmta did not become ready:\n" + "\n".join(stderr_lines))
    return proc, events, ev_lock, stderr_lines, (t1, t2)


def stop_mta(proc, threads):
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
    for t in threads:
        t.join(timeout=2)


def make_lua_policy(ver_tag: str) -> str:
    return f"""local kumo = require 'kumo'

-- Verify sandboxed stdlib defaults
assert(os.execute == nil, 'os.execute must be disabled')
assert(io == nil, 'io must be disabled')
assert(debug == nil, 'debug must be disabled')
assert(loadfile == nil, 'loadfile must be disabled')

local slowed = false

kumo.on('smtp_server_get_dynamic_parameters', function(conn_meta)
  conn_meta:set_meta('dyn_seen', 'yes')
end)

kumo.on('smtp_server_rcpt_to', function(rcpt, conn_meta)
  if rcpt == 'blocked@example.net' then
    kumo.reject(550, '5.7.25 Blocked by Lua rcpt')
  end
  if rcpt == 'spin-rcpt@example.net' then
    while true do pcall(function() while true do end end) end
  end
  if rcpt == 'vip-rcpt@example.net' then
    conn_meta:set_meta('rcpt_tag', 'from-rcpt')
    conn_meta:set_meta('pool', 'vip')
  end
end)

kumo.on('smtp_server_message_received', function(msg, conn_meta)
  print('lua smtp received', tostring(msg:sender()))
  if msg:get_header('X-Loop-Bomb') == 'yes' then
    while true do end
  end
  if msg:get_header('X-Oom-Bomb') == 'yes' then
    local t = {{}}
    for i = 1, 80000 do
      t[i] = string.rep('M', 2048)
    end
  end
  if msg:get_header('X-Lua-Deny') == 'yes' then
    kumo.reject(554, '5.7.1 Denied by Lua message policy')
  end
  if msg:get_header('X-Lua-Temp') == 'yes' then
    kumo.reject(451, '4.7.0 Temp fail by Lua message policy')
  end
  msg:prepend_header('X-Policy-Ver', '{ver_tag}')
  msg:set_header('X-Tag', 'lua-normalized')
  msg:remove_header('X-Remove-Me')
  msg:set_meta('via_lua', 'smtp')
  msg:set_meta('ver', '{ver_tag}')
  msg:set_scheduling_header('X-Sched')
  if msg:get_header('X-Http-Route') == 'yes' then
    msg:set_campaign('http-fwd')
  end
end)

kumo.on('http_message_generated', function(msg)
  if msg:get_header('X-Loop-Bomb') == 'yes' then
    while true do end
  end
  if msg:get_header('X-Lua-Deny') == 'yes' then
    kumo.reject(554, '5.7.1 Denied HTTP by Lua')
  end
  if msg:get_header('X-Lua-Temp') == 'yes' then
    kumo.reject(451, '4.7.0 Temp HTTP by Lua')
  end
  msg:prepend_header('X-Policy-Ver', '{ver_tag}')
  msg:set_header('X-Tag', 'lua-http')
  msg:set_meta('via_lua', 'http')
  msg:set_meta('ver', '{ver_tag}')
end)

kumo.on('get_queue_config', function(domain, tenant, campaign, routing_domain, ctx)
  if campaign == 'http-fwd' then
    return kumo.make_queue_config {{
      protocol = {{ http_delivery = {{ routing_domain = 'hook.example.org' }} }},
      retry_interval = '1s',
      max_retry_interval = '2s',
      max_age = '60s',
    }}
  end
  if campaign == 'fast-retry' then
    return kumo.make_queue_config {{
      retry_interval = '1s',
      max_retry_interval = '2s',
      max_age = '60s',
    }}
  end
  return nil
end)

kumo.on('get_egress_source', function(pool, ctx)
  if pool == 'vip' then
    return 'src-b'
  end
  return nil
end)

kumo.on('get_egress_path_config', function(routing_domain, source, site, ctx)
  local cfg = {{
    ehlo_domain = (source == 'src-b') and 'ehlo-vip.example.org' or 'ehlo-default.example.org',
  }}
  if slowed then
    cfg.connection_limit = 1
    cfg.max_deliveries_per_connection = 1
  end
  return kumo.make_egress_path(cfg)
end)

kumo.on('dkim_sign', function(msg, available, defaults)
  if msg:get_header('X-No-Dkim') == 'yes' then
    return false
  end
  if msg:get_header('X-Dkim-Alt') == 'yes' then
    return {{ domain = 'alt.example.org', selector = 's2' }}
  end
  return nil
end)

kumo.on('should_enqueue_log_record', function(msg, hook_name)
  local rec = msg:log_record()
  if rec.type == 'TransientFailure' and rec.reply_code == 421 then
    slowed = true
  end
  if rec.recipient == 'silent-log@example.net' then
    kumo.reject(550, 'suppress noisy log')
  end
  msg:set_meta('log_enriched', '{ver_tag}')
  return true
end)

kumo.on('on_reload', function(ctx)
  kumo.log_info('reloaded epoch', ctx.epoch, ctx.trigger)
  return true
end)
"""


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: tests/lua_policy.py /path/to/bloodmta", file=sys.stderr)
        return 2
    binary = sys.argv[1]
    work = Path(tempfile.mkdtemp(prefix="bloodmta-lua-policy-"))
    try:
        key1 = work / "s1.pem"
        pub1 = work / "s1.pub"
        key2 = work / "s2.pem"
        pub2 = work / "s2.pub"
        make_rsa_pair(key1, pub1)
        make_rsa_pair(key2, pub2)

        sink_port = free_port()
        sink = RecordingSmtpSink(sink_port)

        http_deliv_port = free_port()
        http_sink = HttpDeliverySink(("127.0.0.1", http_deliv_port), HttpDeliveryHandler)
        http_sink.lock = threading.Lock()
        http_sink.received = []
        threading.Thread(target=http_sink.serve_forever, daemon=True).start()

        smtp_port = free_port()
        api_port = free_port()
        api_token = "bm1_" + ("c" * 64)
        admin_token = "bm1_" + ("d" * 64)
        api_sha = hashlib.sha256(api_token.encode()).hexdigest()
        admin_sha = hashlib.sha256(admin_token.encode()).hexdigest()

        lua_path = work / "policy.lua"
        atomic_write(lua_path, make_lua_policy("v1"))

        cfg_path = work / "bloodmta.toml"
        spool_dir = work / "spool"
        cfg_text = f"""hostname = "mx.example.org"
listen = ["127.0.0.1:{smtp_port}"]
relay_from = ["127.0.0.1"]
spool = "{spool_dir}"
smart_host = "127.0.0.1"
remote_port = {sink_port}
outbound_tls = "off"

[limits]
connections = 4
messages_per_connection = 50

[retry]
first_seconds = 1
longest_seconds = 2
give_up_seconds = 60

[[dkim]]
domain = "example.org"
selector = "s1"
key_file = "{key1}"

[[dkim]]
domain = "alt.example.org"
selector = "s2"
key_file = "{key2}"

[[source]]
name = "src-a"
ipv4 = "127.0.0.1"
ehlo = "src-a.example.org"

[[source]]
name = "src-b"
ipv4 = "127.0.0.1"
ehlo = "src-b.example.org"

[[pool]]
name = "default"
sources = {{ src-a = 1 }}

[[pool]]
name = "vip"
default = false
sources = {{ src-a = 10, src-b = 1 }}

[[http_delivery]]
domain = "hook.example.org"
url = "http://127.0.0.1:{http_deliv_port}/deliver"
allow_loopback = true

[api]
port = {api_port}
username = "api-user"
token_sha256 = "{api_sha}"
admin_token_sha256 = "{admin_sha}"
sender_domains = ["example.org"]
kumo_static = true
journal_receipts = true

[lua]
script = "{lua_path}"
max_instructions = 200000
max_memory_bytes = 2097152
timeout_ms = 250
pool_size = 2
async_inbound = true
"""
        atomic_write(cfg_path, cfg_text)

        # 1. `bloodmta check` accepts valid script and rejects syntax error.
        r_ok = subprocess.run([binary, "check", str(cfg_path)], capture_output=True, text=True)
        assert r_ok.returncode == 0, f"expected check ok, got: {r_ok.stderr}"
        bad_lua = work / "bad.lua"
        atomic_write(bad_lua, "kumo.on('smtp_server_rcpt_to', function(")
        bad_cfg = work / "bad.toml"
        atomic_write(bad_cfg, cfg_text.replace(str(lua_path), str(bad_lua)))
        r_bad = subprocess.run([binary, "check", str(bad_cfg)], capture_output=True, text=True)
        assert r_bad.returncode != 0 and "lua" in r_bad.stderr.lower()
        print("ok   check_valid_and_invalid_lua")

        proc, events, ev_lock, stderr_lines, threads = start_mta(binary, cfg_path)
        try:
            # 2. Hook 1 (on_rcpt reject + carry-over) + Hook 2/4/5/6 (SMTP)
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                c.ehlo("client.example.org")
                c.mail("sender@example.org")
                code_blk, msg_blk = c.rcpt("blocked@example.net")
                assert code_blk == 550 and b"5.7.25" in msg_blk and b"Blocked by Lua rcpt" in msg_blk
                c.rset()
                c.sendmail(
                    "sender@example.org",
                    ["vip-rcpt@example.net"],
                    "From: sender@example.org\r\n"
                    "Subject: Lua VIP Test\r\n"
                    "X-Tag: old\r\n"
                    "X-Remove-Me: drop\r\n"
                    'X-Sched: {"tenant":"vip-t","campaign":"launch"}\r\n'
                    "\r\nhello lua\r\n",
                )

            wait_for(lambda: len(sink.find_for("vip-rcpt@example.net")) == 1, msg="expected vip delivery")
            vip_m = sink.find_for("vip-rcpt@example.net")[0]
            assert vip_m["helo"] == "ehlo-vip.example.org", f"expected EHLO override ehlo-vip.example.org, got {vip_m['helo']}"
            assert "X-Policy-Ver: v1\r\n" in vip_m["body"]
            assert "X-Tag: lua-normalized\r\n" in vip_m["body"] and "X-Tag: old" not in vip_m["body"]
            assert "X-Remove-Me:" not in vip_m["body"]
            assert dkim_verify_selector(vip_m["raw"], b"s1", pub1), "DKIM s1 failed OpenSSL verify after Lua header edits"

            # Verify JSONL event has durable meta + Hook 1 carry-over + Hook 7 enrichment
            wait_for(
                lambda: any(e.get("event") == "delivered" and e.get("to") == "vip-rcpt@example.net" for e in events),
                msg="expected delivered JSONL event",
            )
            with ev_lock:
                deliv_ev = [e for e in events if e.get("event") == "delivered" and e.get("to") == "vip-rcpt@example.net"][0]
            meta = deliv_ev.get("meta", {})
            assert meta.get("via_lua") == "smtp"
            assert meta.get("rcpt_tag") == "from-rcpt"
            assert meta.get("dyn_seen") == "yes"
            assert meta.get("log_enriched") == "v1"
            assert deliv_ev.get("source") == "src-b"
            print("ok   hook1_hook2_hook4_hook5_ehlo_and_hook7_enrich")

            # 3. Hook 6 (DKIM alt s2 & skip signing) + Hook 2 rejections (554 / 451)
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                c.sendmail("sender@example.org", ["alt@example.net"],
                           "From: sender@example.org\r\nSubject: Alt\r\nX-Dkim-Alt: yes\r\n\r\nalt\r\n")
                c.sendmail("sender@example.org", ["nodkim@example.net"],
                           "From: sender@example.org\r\nSubject: Plain\r\nX-No-Dkim: yes\r\n\r\nplain\r\n")
                try:
                    c.sendmail("sender@example.org", ["deny@example.net"],
                               "From: sender@example.org\r\nX-Lua-Deny: yes\r\n\r\nno\r\n")
                    raise AssertionError("expected 554")
                except smtplib.SMTPDataError as e:
                    assert e.smtp_code == 554 and b"Denied by Lua message policy" in e.smtp_error
                try:
                    c.sendmail("sender@example.org", ["temp@example.net"],
                               "From: sender@example.org\r\nX-Lua-Temp: yes\r\n\r\ntmp\r\n")
                    raise AssertionError("expected 451")
                except smtplib.SMTPDataError as e:
                    assert e.smtp_code == 451 and b"Temp fail by Lua message policy" in e.smtp_error

            wait_for(lambda: len(sink.find_for("alt@example.net")) == 1 and len(sink.find_for("nodkim@example.net")) == 1)
            alt_m = sink.find_for("alt@example.net")[0]
            no_m = sink.find_for("nodkim@example.net")[0]
            assert alt_m["helo"] == "ehlo-default.example.org"
            assert dkim_verify_selector(alt_m["raw"], b"s2", pub2), "DKIM s2 failed OpenSSL verify"
            assert "DKIM-Signature:" not in no_m["body"]
            print("ok   hook6_dkim_alt_skip_and_smtp_rejects")

            # 4. Hook 2 over HTTP (/v1/submissions + /api/inject/v1) + HTTP rejections
            st, body = http_req(api_port, "POST", "/v1/submissions", api_token, "lua-http-1", json.dumps({
                "envelope_sender": "sender@example.org",
                "recipients": [{"email": "http1@example.net"}],
                "content": "From: sender@example.org\r\nSubject: HTTP\r\nX-Tag: old\r\n\r\nhttp body\r\n",
            }))
            assert st == 201, f"expected 201, got {st} {body}"

            st_k, body_k = http_req(api_port, "POST", "/api/inject/v1", api_token, "lua-kumo-1", json.dumps({
                "template_dialect": "Static",
                "envelope_sender": "sender@example.org",
                "recipients": [{"email": "kumo1@example.net"}],
                "content": "From: sender@example.org\r\nSubject: Kumo\r\nX-Tag: old\r\n\r\nstatic body\r\n",
            }))
            assert st_k == 200 and '"success_count":1' in body_k, f"got {st_k} {body_k}"

            st_422, b_422 = http_req(api_port, "POST", "/v1/submissions", api_token, "lua-http-422", json.dumps({
                "envelope_sender": "sender@example.org",
                "recipients": [{"email": "hdeny@example.net"}],
                "content": "From: sender@example.org\r\nX-Lua-Deny: yes\r\n\r\nno\r\n",
            }))
            assert st_422 == 422 and "policy_rejected" in b_422

            st_503, b_503 = http_req(api_port, "POST", "/v1/submissions", api_token, "lua-http-503", json.dumps({
                "envelope_sender": "sender@example.org",
                "recipients": [{"email": "htemp@example.net"}],
                "content": "From: sender@example.org\r\nX-Lua-Temp: yes\r\n\r\ntmp\r\n",
            }))
            assert st_503 == 503 and "policy_rejected" in b_503

            wait_for(lambda: len(sink.find_for("http1@example.net")) == 1 and len(sink.find_for("kumo1@example.net")) == 1)
            h1_m = sink.find_for("http1@example.net")[0]
            assert "X-Policy-Ver: v1\r\n" in h1_m["body"] and "X-Tag: lua-http\r\n" in h1_m["body"]
            print("ok   hook2_http_submissions_and_kumo_static")

            # 5. Hook 3 (get_queue_config -> http_delivery routing)
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                c.sendmail("sender@example.org", ["fwd@example.net"],
                           "From: sender@example.org\r\nSubject: Fwd\r\nX-Http-Route: yes\r\n\r\nforward me\r\n")
            wait_for(lambda: len(http_sink.received) == 1, msg="expected http_delivery forwarding via get_queue_config")
            assert http_sink.received[0]["recipient"] == "fwd@example.net"
            assert http_sink.received[0]["routing_domain"] == "hook.example.org"
            print("ok   hook3_queue_config_http_delivery")

            # 6. Hook 7 log suppression: silent-log@example.net delivers to sink, but emits ZERO JSONL events!
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                c.sendmail("sender@example.org", ["silent-log@example.net"],
                           "From: sender@example.org\r\nSubject: Quiet\r\n\r\nquiet\r\n")
            wait_for(lambda: len(sink.find_for("silent-log@example.net")) == 1, msg="expected quiet delivery")
            time.sleep(0.3)
            with ev_lock:
                silent_evs = [e for e in events if e.get("to") == "silent-log@example.net"]
            assert len(silent_evs) == 0, f"expected suppressed JSONL events, got: {silent_evs}"
            print("ok   hook7_should_enqueue_log_record_suppression")

            # 7. Hook 5 + Hook 7 runtime slowdown without restart (421 -> per_connection = 1)
            with sink.lock:
                sink.defer_next_421 = 1
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                c.sendmail("sender@example.org", ["trig421@example.net"],
                           'From: sender@example.org\r\nX-Sched: {"campaign":"fast-retry"}\r\n\r\ntrig\r\n')
            wait_for(lambda: any(e.get("event") == "deferred" and e.get("to") == "trig421@example.net" for e in events))
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                c.sendmail("sender@example.org", ["slow1@example.net"], "From: sender@example.org\r\n\r\ns1\r\n")
                c.sendmail("sender@example.org", ["slow2@example.net"], "From: sender@example.org\r\n\r\ns2\r\n")
            wait_for(lambda: len(sink.find_for("slow1@example.net")) == 1 and len(sink.find_for("slow2@example.net")) == 1)
            m1 = sink.find_for("slow1@example.net")[0]
            m2 = sink.find_for("slow2@example.net")[0]
            assert m1["conn"] != m2["conn"], f"expected per_connection=1 after 421, both used conn {m1['conn']}"
            print("ok   hook5_hook7_runtime_slowdown")

            # 8. Live reload (POST /api/admin/reload/v1), syntax rollback, on_reload reject rollback, and SIGHUP
            atomic_write(lua_path, make_lua_policy("v2"))
            st_rel, body_rel = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token)
            assert st_rel == 200 and '"status":"reloaded"' in body_rel, f"reload failed: {st_rel} {body_rel}"

            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                c.sendmail("sender@example.org", ["relv2@example.net"], "From: sender@example.org\r\n\r\nv2\r\n")
            wait_for(lambda: len(sink.find_for("relv2@example.net")) == 1)
            assert "X-Policy-Ver: v2\r\n" in sink.find_for("relv2@example.net")[0]["body"]

            # Syntax error rollback
            atomic_write(lua_path, "kumo.on('smtp_server_message_received', function(msg")
            st_bad, body_bad = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token)
            assert st_bad == 422 and "lua_reload_failed" in body_bad, f"expected 422 lua_reload_failed, got {st_bad} {body_bad}"

            # on_reload policy reject rollback
            atomic_write(lua_path, "kumo.on('on_reload', function() kumo.reject(550, 'bad rollout') end)\n")
            st_prej, body_prej = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token)
            assert st_prej == 422 and "policy_rejected" in body_prej and "bad rollout" in body_prej, f"got {st_prej} {body_prej}"

            # Previous v2 must still be active!
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                c.sendmail("sender@example.org", ["stillv2@example.net"], "From: sender@example.org\r\n\r\nstill\r\n")
            wait_for(lambda: len(sink.find_for("stillv2@example.net")) == 1)
            assert "X-Policy-Ver: v2\r\n" in sink.find_for("stillv2@example.net")[0]["body"]

            # SIGHUP reload to v3
            atomic_write(lua_path, make_lua_policy("v3"))
            proc.send_signal(signal.SIGHUP)
            wait_for(lambda: any(e.get("event") == "config_reloaded" and e.get("trigger") == "sighup" for e in events))
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                c.sendmail("sender@example.org", ["relv3@example.net"], "From: sender@example.org\r\n\r\nv3\r\n")
            wait_for(lambda: len(sink.find_for("relv3@example.net")) == 1)
            assert "X-Policy-Ver: v3\r\n" in sink.find_for("relv3@example.net")[0]["body"]
            print("ok   live_reload_rollback_and_sighup")

            # 9. Runaway instruction-limit & OOM isolation (must not stall concurrent mail or crash VM pool)
            bomb_res = []
            def run_bomb():
                try:
                    with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                        c.sendmail("sender@example.org", ["bomb@example.net"],
                                   "From: sender@example.org\r\nX-Loop-Bomb: yes\r\n\r\nloop\r\n")
                    bomb_res.append("unexpected-ok")
                except smtplib.SMTPDataError as e:
                    bomb_res.append(e.smtp_code)

            t_bomb = threading.Thread(target=run_bomb)
            t_bomb.start()
            t0 = time.monotonic()
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                c.sendmail("sender@example.org", ["fast-alongside@example.net"],
                           "From: sender@example.org\r\n\r\nconcurrent ok\r\n")
            fast_dt = time.monotonic() - t0
            t_bomb.join(timeout=10)
            assert bomb_res == [451], f"expected 451 for runaway loop, got {bomb_res}"
            assert fast_dt < 1.0, f"concurrent mail stalled behind runaway Lua loop: {fast_dt:.3f}s"

            # HTTP runaway loop -> 503
            st_hloop, _ = http_req(api_port, "POST", "/v1/submissions", api_token, "lua-http-loop", json.dumps({
                "envelope_sender": "sender@example.org",
                "recipients": [{"email": "hloop@example.net"}],
                "content": "From: sender@example.org\r\nX-Loop-Bomb: yes\r\n\r\nloop\r\n",
            }))
            assert st_hloop == 503, f"expected 503 for HTTP runaway loop, got {st_hloop}"

            # OOM bomb -> 451, then normal delivery succeeds
            with smtplib.SMTP("127.0.0.1", smtp_port, timeout=10) as c:
                try:
                    c.sendmail("sender@example.org", ["oom@example.net"],
                               "From: sender@example.org\r\nX-Oom-Bomb: yes\r\n\r\noom\r\n")
                    raise AssertionError("expected 451 for OOM bomb")
                except smtplib.SMTPDataError as e:
                    assert e.smtp_code == 451
                c.sendmail("sender@example.org", ["after-oom@example.net"],
                           "From: sender@example.org\r\n\r\nrecovered\r\n")
            wait_for(lambda: len(sink.find_for("after-oom@example.net")) == 1)
            assert "X-Policy-Ver: v3\r\n" in sink.find_for("after-oom@example.net")[0]["body"]
            print(f"ok   runaway_loop_and_oom_isolation ({fast_dt * 1000:.0f}ms concurrent)")

        finally:
            stop_mta(proc, threads)
            sink.close()
            http_sink.shutdown()
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
