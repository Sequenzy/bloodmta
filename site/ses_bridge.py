"""Loopback SES v2 SendEmail adapter for BloodMTA. Python 3.11+.

With Boto3 installed and BLOODMTA_TOKEN set, call client() and reuse the
returned SES v2 client. The private adapter stops when the client is collected.
Standalone mode also requires a separate SES_BRIDGE_TOKEN in the environment.
The latter is a local bearer credential sent as X-Amz-Security-Token. No IAM
or SigV4 verification. Never configure this client with real AWS credentials.
"""
import hashlib
import hmac
import http.client
import json
import os
import re
import sys
from email.message import EmailMessage
from email.policy import SMTP
from http.server import BaseHTTPRequestHandler, HTTPServer

LIMIT = 1024 * 1024
LOCAL = "127.0.0.1"
PORT = 8787


def fields(obj, *allowed):
    if not isinstance(obj, dict) or obj.keys() - set(allowed):
        raise ValueError
    return obj


def unique(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError
    return value


def text(part):
    fields(part, "Charset", "Data")
    if part.get("Charset", "UTF-8").lower() not in ("utf8", "utf-8"):
        raise ValueError
    if not isinstance(part["Data"], str) or "\0" in part["Data"]:
        raise ValueError
    return part["Data"]


def address(value):
    # Accept a single bare ASCII mailbox. BloodMTA applies sender policy.
    if not isinstance(value, str) or not re.fullmatch(
            r"[A-Za-z0-9._%+~-]+@[A-Za-z0-9.-]+", value):
        raise ValueError
    return value


def translate(data):
    req = fields(json.loads(data.decode(), object_pairs_hook=unique),
                 "FromEmailAddress", "Destination", "Content")
    sender = address(req["FromEmailAddress"])
    to = fields(req["Destination"], "ToAddresses")["ToAddresses"]
    if not isinstance(to, list) or len(to) != 1:
        raise ValueError
    recipient = address(to[0])
    simple = fields(req["Content"], "Simple")["Simple"]
    fields(simple, "Subject", "Body")
    body = fields(simple["Body"], "Text", "Html")
    if not body:
        raise ValueError
    msg = EmailMessage(policy=SMTP)
    msg["From"], msg["To"] = sender, recipient
    msg["Subject"] = text(simple["Subject"])
    for kind, subtype in (("Text", "plain"), ("Html", "html")):
        if kind in body:
            add = msg.add_alternative if msg.get_payload() is not None else msg.set_content
            add(text(body[kind]), subtype=subtype, charset="utf-8", cte="base64")
    if msg.is_multipart():
        # Deterministic bytes for receipt replay. Base64 parts cannot contain "--".
        msg.set_boundary("=_bloodmta_alternative")
    return json.dumps({"envelope_sender": sender, "recipients": [{"email": recipient}],
                       "content": msg.as_string()}, separators=(",", ":")).encode()


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(10)
        super().setup()

    def log_message(self, *_):
        pass  # Avoid logging headers, paths or message contents.

    def reply(self, status, message, key=None):
        data = {"MessageId": message} if status == 200 else {"message": message}
        output = json.dumps(data).encode()
        self.send_response(status)
        if key:
            self.send_header("x-amzn-requestid", key)
        if status != 200:
            self.send_header("x-amzn-errortype", {
                403: "AccessDeniedException", 429: "TooManyRequestsException",
                502: "InternalServiceErrorException",
            }.get(status, "BadRequestException"))
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(output)))
        self.end_headers()
        self.wfile.write(output)

    def do_POST(self):
        if self.path != "/v2/email/outbound-emails":
            return self.reply(404, "Only SES v2 SendEmail is available")
        token = self.headers.get("X-Amz-Security-Token", "")
        if (self.headers.get("Host") != f"{LOCAL}:{self.server.server_port}" or "Origin" in self.headers
                or not token.isascii() or not hmac.compare_digest(token, self.server.secret)):
            return self.reply(403, "Invalid local credentials or host")
        key = self.headers.get("Idempotency-Key", self.headers.get("amz-sdk-invocation-id", ""))
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,124}", key):
            return self.reply(400, "Provide Idempotency-Key or an SDK invocation ID")
        key = "ses-" + key
        lengths = self.headers.get_all("Content-Length", [])
        if ("Transfer-Encoding" in self.headers or len(lengths) != 1
                or not re.fullmatch(r"[0-9]{1,7}", lengths[0])
                or not 0 < int(lengths[0]) <= LIMIT
                or self.headers.get_content_type() != "application/json"):
            return self.reply(400, "Expected JSON with Content-Length up to 1 MiB")
        try:
            data = self.rfile.read(int(lengths[0]))
            if len(data) != int(lengths[0]):
                raise ValueError
            body = translate(data)
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            return self.reply(400, "Expected one recipient and Simple UTF-8 subject and Text or Html body")
        if len(body) > LIMIT:
            return self.reply(400, "Encoded submission exceeds 1 MiB")
        print(f"BloodMTA receipt key: {key}", flush=True)
        connection = http.client.HTTPConnection(LOCAL, 8000, timeout=15)
        try:
            connection.request("POST", "/v1/submissions", body, {
                "Authorization": "Bearer " + self.server.token,
                "Content-Type": "application/json", "Idempotency-Key": key})
            response = connection.getresponse()
            result = json.loads(response.read(65536))
            if response.status in (200, 201) and result.get("state") == "queued":
                ids = result["message_ids"]
                if (result["request_sha256"] == hashlib.sha256(body).hexdigest()
                        and isinstance(ids, list) and len(ids) == 1
                        and isinstance(ids[0], str) and ids[0].isdigit()):
                    return self.reply(200, ids[0], key)
            if response.status == 409 and result.get("code") == "idempotency_conflict":
                return self.reply(400, "Receipt key already used with different content", key)
            if response.status in (400, 401, 403, 413, 422, 429):
                return self.reply(429 if response.status == 429 else 400,
                                  "BloodMTA rejected the submission", key)
        except (OSError, http.client.HTTPException, ValueError, KeyError,
                TypeError, AttributeError, RecursionError):
            pass
        finally:
            connection.close()
        self.reply(502, f"Check BloodMTA receipt {key} before retrying", key)


def _stop(server):
    server.shutdown()
    server.server_close()


def client():
    """Create a Boto3 SES v2 client for BloodMTA's local API on port 8000."""
    import secrets
    import threading
    import weakref

    token = os.environ.get("BLOODMTA_TOKEN", "")
    if not re.fullmatch(r"bm1_[0-9a-f]{64}", token):
        raise ValueError("Set BLOODMTA_TOKEN for the local BloodMTA API")
    import boto3
    from botocore.config import Config

    # Bind before configuring the SDK. No fixed bridge port or shared secret.
    server = HTTPServer((LOCAL, 0), Handler)
    server.token = token
    server.secret = secrets.token_hex(32)
    try:
        ses = boto3.client(
            "sesv2", region_name="us-east-1",
            endpoint_url=f"http://{LOCAL}:{server.server_port}",
            aws_access_key_id="local", aws_secret_access_key="local",
            aws_session_token=server.secret,
            config=Config(proxies={}, retries={"total_max_attempts": 1}),
        )
        threading.Thread(target=server.serve_forever, args=(0.1,), daemon=True).start()
    except BaseException:
        server.server_close()
        raise
    weakref.finalize(ses, _stop, server)
    return ses


if __name__ == "__main__":
    token = os.environ.get("BLOODMTA_TOKEN", "")
    secret = os.environ.get("SES_BRIDGE_TOKEN", "")
    if not re.fullmatch(r"bm1_[0-9a-f]{64}", token) or not re.fullmatch(r"[0-9a-f]{64}", secret):
        sys.exit("Set BLOODMTA_TOKEN and an independent 64-character hex SES_BRIDGE_TOKEN")
    with HTTPServer((LOCAL, PORT), Handler) as server:
        server.token, server.secret = token, secret
        print(f"SES v2 SendEmail listening on http://{LOCAL}:{PORT}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
