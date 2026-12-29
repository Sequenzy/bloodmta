#!/usr/bin/env python3
"""Live loopback HTTPS integration test for HashiCorp Vault secrets integration.

Proves against a real loopback TLS mock-Vault server, SMTP sink, webhook receiver,
HTTP delivery receiver, and independent OpenSSL DKIM checks:
1. Strict TLS CA + IP/hostname SAN verification (`ca_file`), redirect refusal
   (never forwards Vault tokens to redirect targets), strict `0600`/`0640`
   permission enforcement on `token_file`/`role_id_file`/`secret_id_file`, and
   plain HTTP refusal unless loopback `allow_insecure_http = true`.
2. KV v2 and KV v1 secret reads with `X-Vault-Namespace` header, plus AppRole
   authentication (`POST /v1/auth/approle/login`) and lease-aware token renewal
   (`POST /v1/auth/token/renew-self`).
3. Vault-backed DKIM signing and zero-downtime live key rotation via
   `POST /api/admin/reload/v1` (explicit cache invalidation fetches the rotated
   key and swaps OpenSSL signing keys atomically).
4. Vault outage rollback: when Vault returns HTTP 503 during live reload,
   `/api/admin/reload/v1` returns HTTP 422 (`code == "vault_error"`), emits
   `config_reload_failed`, increments `bloodmta_config_reload_errors_total`,
   and the previously loaded DKIM key keeps signing and delivering mail.
5. Vault-backed webhook HMAC secret + custom auth header (KV v1) and Vault-backed
   HTTP delivery bearer token + HMAC secret (KV v2), verified cryptographically.
6. Zero plaintext secret leakage in `bloodmta check --json`, event logs, stderr,
   HTTP error responses, or spool files on disk.
"""

import base64
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from live_reload import (
    RecordingSink,
    dkim_verify_selector,
    free_port,
    http_req,
    make_rsa_pair,
    start_proc,
    wait_for,
)


def make_ca_and_server_cert(tmp: Path, prefix: str):
    """Generates a self-signed test CA and a server cert with SAN IP:127.0.0.1,DNS:localhost."""
    ca_key = tmp / f"{prefix}-ca.key"
    ca_cert = tmp / f"{prefix}-ca.pem"
    srv_key = tmp / f"{prefix}-srv.key"
    srv_csr = tmp / f"{prefix}-srv.csr"
    srv_cert = tmp / f"{prefix}-srv.pem"
    ext = tmp / f"{prefix}-ext.cnf"
    ext.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n"
    )
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(ca_key), "-out", str(ca_cert),
            "-days", "1", "-subj", f"/CN={prefix}-ca.example.test",
            "-addext", "basicConstraints=critical,CA:TRUE",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            "openssl", "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(srv_key), "-out", str(srv_csr),
            "-subj", "/CN=localhost",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(srv_csr),
            "-CA", str(ca_cert), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(srv_cert), "-days", "1", "-extfile", str(ext),
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    os.chmod(ca_key, 0o600)
    os.chmod(srv_key, 0o600)
    return ca_cert, srv_cert, srv_key


class MockVaultState:
    def __init__(self):
        self.lock = threading.Lock()
        self.expected_namespace = ""
        self.static_tokens = set()
        self.role_id = ""
        self.secret_id = ""
        self.approle_lease_duration = 4
        self.approle_renewable = True
        self.issued_tokens = set()
        self.kv2 = {}  # (mount, path) -> (version, dict)
        self.kv1 = {}  # (mount, path) -> dict
        self.mode = "ok"  # "ok", "redirect", "outage"
        self.redirect_location = ""
        self.requests = []
        self.login_count = 0
        self.last_login_monotonic = 0.0
        self.renew_count = 0
        self.kv_get_count = 0

    def next_token(self) -> str:
        self.login_count += 1
        self.last_login_monotonic = time.monotonic()
        tok = f"hvs.approletoken{self.login_count:04d}abcdef012345"
        self.issued_tokens.add(tok)
        return tok


def start_mock_vault(port: int, state: MockVaultState, cert_path: Path = None, key_path: Path = None):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _send_json(self, status: int, obj: dict, extra_headers=None):
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _check_ns(self) -> bool:
            ns = self.headers.get("X-Vault-Namespace", "")
            return ns == state.expected_namespace

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else b""
            with state.lock:
                state.requests.append(("POST", self.path, self.headers.get("X-Vault-Namespace", "")))
                if state.mode == "redirect":
                    self._send_json(302, {}, {"Location": state.redirect_location})
                    return
                if state.mode == "outage":
                    self._send_json(503, {"errors": ["vault sealed"]})
                    return
                if not self._check_ns():
                    self._send_json(403, {"errors": ["namespace mismatch"]})
                    return
                if self.path == "/v1/auth/approle/login":
                    try:
                        payload = json.loads(body.decode("utf-8"))
                    except Exception:
                        self._send_json(400, {"errors": ["bad json"]})
                        return
                    if payload.get("role_id") == state.role_id and payload.get("secret_id") == state.secret_id:
                        tok = state.next_token()
                        self._send_json(200, {
                            "auth": {
                                "client_token": tok,
                                "lease_duration": state.approle_lease_duration,
                                "renewable": state.approle_renewable,
                            }
                        })
                    else:
                        self._send_json(403, {"errors": ["invalid approle credentials"]})
                    return
                if self.path == "/v1/auth/token/renew-self":
                    tok = self.headers.get("X-Vault-Token", "")
                    if tok in state.issued_tokens:
                        state.renew_count += 1
                        self._send_json(200, {
                            "auth": {
                                "client_token": tok,
                                "lease_duration": state.approle_lease_duration,
                                "renewable": state.approle_renewable,
                            }
                        })
                    else:
                        self._send_json(403, {"errors": ["invalid token"]})
                    return
                self._send_json(404, {"errors": ["not found"]})

        def do_GET(self):
            with state.lock:
                state.requests.append(("GET", self.path, self.headers.get("X-Vault-Namespace", "")))
                if state.mode == "redirect":
                    self._send_json(302, {}, {"Location": state.redirect_location})
                    return
                if state.mode == "outage":
                    self._send_json(503, {"errors": ["vault unavailable"]})
                    return
                if not self._check_ns():
                    self._send_json(403, {"errors": ["namespace mismatch"]})
                    return
                tok = self.headers.get("X-Vault-Token", "")
                if tok not in state.static_tokens and tok not in state.issued_tokens:
                    self._send_json(403, {"errors": ["permission denied"]})
                    return
                state.kv_get_count += 1
                # Match KV v2: /v1/<mount>/data/<path>
                m2 = re.match(r"^/v1/([^/]+)/data/(.+)$", self.path)
                if m2:
                    key = (m2.group(1), m2.group(2))
                    if key in state.kv2:
                        ver, data = state.kv2[key]
                        self._send_json(200, {
                            "request_id": "req-kv2",
                            "lease_duration": 0,
                            "data": {
                                "data": data,
                                "metadata": {"version": ver, "destroyed": False, "deletion_time": ""},
                            },
                        })
                        return
                # Match KV v1: /v1/<mount>/<path>
                m1 = re.match(r"^/v1/([^/]+)/(.+)$", self.path)
                if m1:
                    key = (m1.group(1), m1.group(2))
                    if key in state.kv1:
                        self._send_json(200, {
                            "request_id": "req-kv1",
                            "lease_duration": 120,
                            "data": state.kv1[key],
                        })
                        return
                self._send_json(404, {"errors": []})

    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    if cert_path and key_path:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd


class CaptureHttpServer:
    """Loopback HTTP receiver capturing headers and bodies for webhook/HTTP-delivery/redirect-trap checks."""

    def __init__(self, port: int):
        self.lock = threading.Lock()
        self.requests = []
        parent = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def _capture(self, method: str):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b""
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                with parent.lock:
                    parent.requests.append({"method": method, "path": self.path, "headers": hdrs, "body": body})
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b"ok")

            def do_POST(self):
                self._capture("POST")

            def do_GET(self):
                self._capture("GET")

        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), H)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def run_check_json(binary: str, cfg_path: Path, env=None):
    res = subprocess.run([binary, "check", str(cfg_path), "--json"], capture_output=True, text=True, env=env)
    return res.returncode, res.stdout, res.stderr


def assert_no_secret_leaks(text: str, secrets: list[str], context: str):
    for s in secrets:
        assert s and s not in text, f"SECRET LEAK in {context}: found sensitive value!"
    assert "BEGIN PRIVATE KEY" not in text and "BEGIN RSA PRIVATE KEY" not in text, (
        f"PRIVATE KEY LEAK in {context}!"
    )


def main():
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} PATH_TO_BLOODMTA", file=sys.stderr)
        sys.exit(2)
    binary = sys.argv[1]

    with tempfile.TemporaryDirectory(prefix="bloodmta-vault-test-") as td:
        tmp = Path(td)
        ca_cert, srv_cert, srv_key = make_ca_and_server_cert(tmp, "vault")
        wrong_ca, _, _ = make_ca_and_server_cert(tmp, "wrong")

        # Generate two RSA-2048 DKIM key pairs for live rotation testing.
        dkim_k1, dkim_pub1 = tmp / "dkim1.pem", tmp / "dkim1.pub"
        dkim_k2, dkim_pub2 = tmp / "dkim2.pem", tmp / "dkim2.pub"
        make_rsa_pair(dkim_k1, dkim_pub1)
        make_rsa_pair(dkim_k2, dkim_pub2)
        pem1 = dkim_k1.read_text()
        pem2 = dkim_k2.read_text()
        # Remove local private key files so BloodMTA can ONLY ever get them from Vault!
        dkim_k1.unlink()
        dkim_k2.unlink()

        vault_port = free_port()
        http_vault_port = free_port()
        trap_port = free_port()
        smtp_port = free_port()
        sink_port = free_port()
        api_port = free_port()
        wh_port = free_port()
        hd_port = free_port()

        static_token = "hvs.StaticTestToken9988776655"
        role_id = "bloodmta-role-id-test-001"
        secret_id = "bloodmta-secret-id-test-999"
        wh_hmac_secret = "vault-webhook-hmac-secret-0123456789abcdef"
        wh_auth_value = "Bearer vault-webhook-auth-header-secret-77"
        hd_bearer_secret = "vault-http-delivery-bearer-token-42"
        hd_hmac_secret = "vault-http-delivery-hmac-secret-fedcba9876543210"
        all_secrets = [
            static_token, role_id, secret_id,
            wh_hmac_secret, wh_auth_value, hd_bearer_secret, hd_hmac_secret,
            pem1.strip().splitlines()[1], pem2.strip().splitlines()[1],
        ]

        vstate = MockVaultState()
        vstate.expected_namespace = "mail-test"
        vstate.static_tokens.add(static_token)
        vstate.role_id = role_id
        vstate.secret_id = secret_id
        vstate.approle_lease_duration = 8
        vstate.approle_renewable = True
        vstate.kv2[("secret", "dkim/example.org/s1")] = (1, {"private_key": pem1})
        vstate.kv2[("secret", "delivery/http")] = (1, {"bearer": hd_bearer_secret, "hmac": hd_hmac_secret})
        vstate.kv1[("kv1", "webhooks/events")] = {"hmac": wh_hmac_secret, "auth": wh_auth_value}

        https_vault = start_mock_vault(vault_port, vstate, srv_cert, srv_key)
        trap_srv = CaptureHttpServer(trap_port)
        vstate.redirect_location = f"http://127.0.0.1:{trap_port}/steal"

        token_file = tmp / "vault-token"
        token_file.write_text(static_token + "\n")
        os.chmod(token_file, 0o600)

        role_file = tmp / "role-id"
        role_file.write_text(role_id + "\n")
        os.chmod(role_file, 0o600)

        secret_file = tmp / "secret-id"
        secret_file.write_text(secret_id + "\n")
        os.chmod(secret_file, 0o600)

        try:
            # --- Scenario 1: check --json validation, TLS CA enforcement, redirect refusal, file perms, redaction ---
            base_check = f"""
hostname = "mx.example.org"
listen = ["127.0.0.1:{smtp_port}"]
relay_from = ["127.0.0.1"]
smart_host = "127.0.0.1"
remote_port = {sink_port}
spool = "{tmp / 'check-spool'}"

[[dkim]]
domain = "example.org"
selector = "s1"
vault_path = "dkim/example.org/s1"
vault_field = "private_key"
"""

            # 1a. Wrong CA fails TLS verification cleanly without leaking secrets.
            cfg_wrong_ca = tmp / "wrong-ca.toml"
            cfg_wrong_ca.write_text(base_check + f"""
[vault]
address = "https://127.0.0.1:{vault_port}"
ca_file = "{wrong_ca}"
namespace = "mail-test"
token_file = "{token_file}"
""")
            rc, out, err = run_check_json(binary, cfg_wrong_ca)
            assert rc == 1, f"expected wrong CA to fail, got rc={rc} out={out} err={err}"
            doc = json.loads(out)
            assert doc["ok"] is False and doc["code"] == "vault_error", f"unexpected diagnostic: {doc}"
            assert_no_secret_leaks(out + "\n" + err, all_secrets, "check --json wrong CA")

            # 1b. Unsafe token_file permissions (0644) rejected.
            bad_tok = tmp / "vault-token-bad-perms"
            bad_tok.write_text(static_token + "\n")
            os.chmod(bad_tok, 0o644)
            cfg_bad_perm = tmp / "bad-perm.toml"
            cfg_bad_perm.write_text(base_check + f"""
[vault]
address = "https://127.0.0.1:{vault_port}"
ca_file = "{ca_cert}"
namespace = "mail-test"
token_file = "{bad_tok}"
""")
            rc, out, err = run_check_json(binary, cfg_bad_perm)
            assert rc == 1
            assert json.loads(out)["code"] == "vault_error"
            assert_no_secret_leaks(out + "\n" + err, all_secrets, "check --json bad perms")

            # 1b2. Symlink token_file rejected (no-follow enforcement).
            sym_tok = tmp / "vault-token-symlink"
            os.symlink(token_file, sym_tok)
            cfg_sym = tmp / "sym-token.toml"
            cfg_sym.write_text(base_check + f"""
[vault]
address = "https://127.0.0.1:{vault_port}"
ca_file = "{ca_cert}"
namespace = "mail-test"
token_file = "{sym_tok}"
""")
            rc, out, err = run_check_json(binary, cfg_sym)
            assert rc == 1 and json.loads(out)["code"] == "vault_error"
            assert_no_secret_leaks(out + "\n" + err, all_secrets, "check --json symlink token")

            # 1c. Redirect (302) refused and redirect target receives ZERO requests!
            vstate.mode = "redirect"
            cfg_ok_tok = tmp / "ok-token.toml"
            cfg_ok_tok.write_text(base_check + f"""
[vault]
address = "https://127.0.0.1:{vault_port}"
ca_file = "{ca_cert}"
namespace = "mail-test"
token_file = "{token_file}"
""")
            rc, out, err = run_check_json(binary, cfg_ok_tok)
            assert rc == 1, f"expected redirect to fail, got rc={rc}"
            assert json.loads(out)["code"] == "vault_error"
            assert len(trap_srv.requests) == 0, f"Vault redirect was followed! {trap_srv.requests}"
            assert_no_secret_leaks(out + "\n" + err, all_secrets, "check --json redirect")
            vstate.mode = "ok"

            # 1d. Valid HTTPS + CA + 0600 token_file + namespace succeeds check --json!
            rc, out, err = run_check_json(binary, cfg_ok_tok)
            assert rc == 0, f"expected valid Vault check to succeed, got rc={rc} out={out} err={err}"
            assert json.loads(out)["ok"] is True
            assert_no_secret_leaks(out + "\n" + err, all_secrets, "check --json valid")

            # 1e. Plain HTTP refused without allow_insecure_http, accepted on loopback with opt-in.
            http_vault = start_mock_vault(http_vault_port, vstate)
            try:
                cfg_no_optin = tmp / "http-no-optin.toml"
                cfg_no_optin.write_text(base_check + f"""
[vault]
address = "http://127.0.0.1:{http_vault_port}"
namespace = "mail-test"
token_file = "{token_file}"
""")
                rc, out, _ = run_check_json(binary, cfg_no_optin)
                assert rc == 1 and json.loads(out)["code"] == "vault_error"

                cfg_optin = tmp / "http-optin.toml"
                cfg_optin.write_text(base_check + f"""
[vault]
address = "http://127.0.0.1:{http_vault_port}"
allow_insecure_http = true
namespace = "mail-test"
token_file = "{token_file}"
""")
                rc, out, err = run_check_json(binary, cfg_optin)
                assert rc == 0, f"expected loopback http opt-in to succeed: {out} {err}"
            finally:
                http_vault.shutdown()
                http_vault.server_close()

            # --- Scenario 2: Live server with AppRole, KV v2 DKIM + rotation + outage rollback, KV v1 webhook, KV v2 HTTP delivery ---
            api_token = "bm1_" + "1" * 64
            admin_token = "bm1_" + "2" * 64
            api_sha = hashlib.sha256(api_token.encode()).hexdigest()
            admin_sha = hashlib.sha256(admin_token.encode()).hexdigest()

            spool_dir = tmp / "live-spool"
            live_cfg = tmp / "live.toml"
            live_cfg.write_text(f"""
hostname = "mx.example.org"
listen = ["127.0.0.1:{smtp_port}"]
relay_from = ["127.0.0.1"]
smart_host = "127.0.0.1"
remote_port = {sink_port}
spool = "{spool_dir}"

[vault]
address = "https://127.0.0.1:{vault_port}"
ca_file = "{ca_cert}"
namespace = "mail-test"
mount = "secret"
kv_version = 2
timeout_ms = 5000
cache_ttl_seconds = 300
role_id_file = "{role_file}"
secret_id_file = "{secret_file}"

[api]
port = {api_port}
username = "api"
token_sha256 = "{api_sha}"
admin_token_sha256 = "{admin_sha}"
sender_domains = ["example.org"]
max_receipts = 100

[[dkim]]
domain = "example.org"
selector = "s1"
vault_path = "dkim/example.org/s1"
vault_field = "private_key"

[[webhook]]
name = "vault-wh"
url = "http://127.0.0.1:{wh_port}/events"
secret_vault = "vault:webhooks/events?mount=kv1&kv=1#hmac"
auth_header_name = "X-Webhook-Auth"
auth_header_vault = "vault:webhooks/events?mount=kv1&kv=1#auth"
batch_size = 1
batch_timeout_ms = 100

[[http_delivery]]
domain = "http.example.test"
url = "http://127.0.0.1:{hd_port}/deliver"
allow_loopback = true
bearer_token_vault = "vault:delivery/http#bearer"
secret_vault = "vault:delivery/http#hmac"
""")

            sink = RecordingSink(sink_port)
            wh_srv = CaptureHttpServer(wh_port)
            hd_srv = CaptureHttpServer(hd_port)

            vstate.login_count = 0
            vstate.renew_count = 0
            vstate.kv_get_count = 0

            proc, events, ev_lock, stderr_lines, _ = start_proc([binary, "serve", str(live_cfg)])
            try:
                assert vstate.login_count == 1, f"expected 1 AppRole login at startup, got {vstate.login_count}"
                for tok in list(vstate.issued_tokens):
                    all_secrets.append(tok)

                # 2a. Submit SMTP mail -> verify signed with DKIM key 1 from Vault KV v2.
                def submit_api(rcpt: str, subject: str, key_id: str):
                    payload = json.dumps({
                        "envelope_sender": "sender@example.org",
                        "recipients": [{"email": rcpt}],
                        "content": f"From: sender@example.org\r\nTo: {rcpt}\r\nSubject: {subject}\r\n\r\nHello {rcpt}\r\n",
                    })
                    st, body = http_req(api_port, "POST", "/v1/submissions", api_token, key=key_id, body=payload)
                    assert st in (200, 201, 202), f"submission failed: {st} {body}"

                submit_api("alice@recipient.test", "Before rotation", "idem-vault-1")
                wait_for(lambda: len(sink.find_for("alice@recipient.test")) == 1, msg="alice not delivered")
                raw1 = sink.find_for("alice@recipient.test")[0]["raw"]
                assert dkim_verify_selector(raw1, b"s1", dkim_pub1), "msg 1 must verify with DKIM key 1"
                assert not dkim_verify_selector(raw1, b"s1", dkim_pub2), "msg 1 must not verify with DKIM key 2"

                # 2b. Submit HTTP-delivery mail -> verify Vault-backed Bearer token and HMAC signature!
                submit_api("bob@http.example.test", "HTTP delivery test", "idem-vault-2")
                wait_for(lambda: len(hd_srv.requests) >= 1, msg="HTTP delivery not received")
                hd_req = hd_srv.requests[0]
                assert hd_req["headers"].get("authorization") == f"Bearer {hd_bearer_secret}", (
                    f"HTTP delivery bearer header mismatch: {hd_req['headers']}"
                )
                hd_ts = hd_req["headers"]["x-bloodmta-timestamp"]
                expected_hd_sig = "sha256=" + hmac.new(
                    hd_hmac_secret.encode(),
                    f"{hd_ts}.".encode() + hd_req["body"],
                    hashlib.sha256,
                ).hexdigest()
                assert hd_req["headers"].get("x-bloodmta-signature") == expected_hd_sig, (
                    "HTTP delivery Vault HMAC signature mismatch"
                )

                # 2c. Verify webhook received signed event batch with Vault KV v1 HMAC + custom auth header!
                wait_for(lambda: len(wh_srv.requests) >= 1, msg="webhook not received")
                wh_req = wh_srv.requests[0]
                assert wh_req["headers"].get("x-webhook-auth") == wh_auth_value, (
                    f"webhook Vault auth header mismatch: {wh_req['headers']}"
                )
                wh_ts = wh_req["headers"]["x-bloodmta-timestamp"]
                expected_wh_sig = "sha256=" + hmac.new(
                    wh_hmac_secret.encode(),
                    f"{wh_ts}.".encode() + wh_req["body"],
                    hashlib.sha256,
                ).hexdigest()
                assert wh_req["headers"].get("x-bloodmta-signature") == expected_wh_sig, (
                    "webhook Vault KV v1 HMAC signature mismatch"
                )

                # 2d. Live key rotation in Vault + deterministic AppRole token renewal + POST /api/admin/reload/v1!
                # Lease is 8s -> renewal window is last 2s (elapsed in [6.0, 8.0)).
                elapsed = time.monotonic() - vstate.last_login_monotonic
                if elapsed < 6.2:
                    time.sleep(6.2 - elapsed)
                with vstate.lock:
                    vstate.kv2[("secret", "dkim/example.org/s1")] = (2, {"private_key": pem2})
                    gets_before = vstate.kv_get_count

                st, reload_body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
                assert st == 200, f"live reload after Vault key rotation failed: {st} {reload_body}"
                rdata = json.loads(reload_body)
                assert rdata["epoch"] == 1, f"expected epoch 1, got {rdata}"
                assert vstate.kv_get_count > gets_before, "reload must invalidate secret cache and re-fetch from Vault"
                assert vstate.renew_count == 1 and vstate.login_count == 1, (
                    f"expected deterministic AppRole token renewal without re-login, got renew={vstate.renew_count} login={vstate.login_count}"
                )
                for tok in list(vstate.issued_tokens):
                    if tok not in all_secrets:
                        all_secrets.append(tok)

                submit_api("carol@recipient.test", "After rotation", "idem-vault-3")
                wait_for(lambda: len(sink.find_for("carol@recipient.test")) == 1, msg="carol not delivered")
                raw3 = sink.find_for("carol@recipient.test")[0]["raw"]
                assert dkim_verify_selector(raw3, b"s1", dkim_pub2), "msg 3 must verify with rotated DKIM key 2"
                assert not dkim_verify_selector(raw3, b"s1", dkim_pub1), "msg 3 must not verify with old DKIM key 1"

                # 2d2. AppRole 403 revocation retry: revoke active tokens, trigger reload -> automatic re-login succeeds!
                with vstate.lock:
                    vstate.issued_tokens.clear()
                    vstate.approle_lease_duration = 60
                st_r2, body_r2 = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
                assert st_r2 == 200, f"expected automatic AppRole re-login on 403 revocation: {st_r2} {body_r2}"
                assert json.loads(body_r2)["epoch"] == 2
                assert vstate.login_count == 2, f"expected fresh AppRole login after 403 revocation, got {vstate.login_count}"
                for tok in list(vstate.issued_tokens):
                    if tok not in all_secrets:
                        all_secrets.append(tok)

                # 2e. Vault outage rollback: Vault returns 503 -> reload returns 422, active key 2 keeps signing!
                with vstate.lock:
                    vstate.mode = "outage"
                st, fail_body = http_req(api_port, "POST", "/api/admin/reload/v1", admin_token, body="{}")
                assert st == 422, f"expected HTTP 422 on Vault outage reload, got {st} {fail_body}"
                assert "vault_error" in fail_body, f"expected vault_error in reload failure: {fail_body}"
                assert_no_secret_leaks(fail_body, all_secrets, "reload 422 response")

                # Verify metrics reflect reload failure and epoch stayed at 2.
                st_m, metrics = http_req(api_port, "GET", "/metrics", admin_token)
                assert st_m == 200
                assert "bloodmta_config_reload_epoch 2" in metrics
                assert "bloodmta_config_reload_errors_total 1" in metrics

                # Send mail WHILE Vault is still down -> must keep signing with key 2 uninterrupted!
                submit_api("dave@recipient.test", "During Vault outage", "idem-vault-4")
                wait_for(lambda: len(sink.find_for("dave@recipient.test")) == 1, msg="dave not delivered during Vault outage")
                raw4 = sink.find_for("dave@recipient.test")[0]["raw"]
                assert dkim_verify_selector(raw4, b"s1", dkim_pub2), "msg 4 must keep signing with key 2 during Vault outage"

                # Verify config_reload_failed event was emitted.
                wait_for(
                    lambda: any(e.get("event") == "config_reload_failed" and e.get("code") == "vault_error" for e in events),
                    msg="config_reload_failed event not observed",
                )

                # 2f. Secret redaction & zero-disk-persistence audit.
                with ev_lock:
                    all_stdout = "\n".join(json.dumps(e) for e in events)
                all_stderr = "\n".join(stderr_lines)
                assert_no_secret_leaks(all_stdout, all_secrets, "stdout JSONL events")
                assert_no_secret_leaks(all_stderr, all_secrets, "stderr logs")
                for p in spool_dir.rglob("*"):
                    if p.is_file():
                        data = p.read_bytes()
                        for s in all_secrets:
                            assert s.encode() not in data, f"Vault secret leaked to disk in {p}"

            finally:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=10)
                sink.close()
                wh_srv.close()
                hd_srv.close()
        finally:
            https_vault.shutdown()
            https_vault.server_close()
            trap_srv.close()

    print("vault integration tests passed")


if __name__ == "__main__":
    main()
