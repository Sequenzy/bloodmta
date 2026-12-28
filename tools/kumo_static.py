#!/usr/bin/env python3
"""Translate a small, authenticated subset of KumoMTA static injection to BloodMTA on loopback."""
import argparse
import hashlib
import hmac
from http import HTTPStatus
import http.client
import json
import os
import re
import socketserver
import sys


HOST = "127.0.0.1"
LIMIT = 1 << 20
INJECT = "/api/inject/v1"
SUBMIT = "/v1/submissions"
HEADERS = {"host", "authorization", "idempotency-key", "content-type", "content-length",
           "accept", "accept-encoding", "connection", "user-agent"}


class Rejected(Exception):
    def __init__(self, status, code):
        self.status, self.code = status, code


def require(condition, status=422, code="unsupported_request"):
    if not condition:
        raise Rejected(status, code)


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def decode(raw):
    def unique(items):
        record = dict(items)
        require(len(record) == len(items))
        return record

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=lambda _: require(False))


def mailbox(address):
    require(isinstance(address, str) and address.isascii() and len(address) <= 254)
    local, _, domain = address.partition("@")
    require(len(local) <= 64 and all(re.fullmatch(r"[a-zA-Z0-9_+-]+", atom) for atom in local.split(".")))
    require("." in domain and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                  for label in domain.lower().split(".")))
    return local + "@" + domain.lower()


def translate(raw, *, simple_substitutions=False):
    """The native digest covers these exact bytes, independent of the response counter mode."""
    require(0 < len(raw) <= LIMIT, 413, "body_size")
    try:
        job = decode(raw)
        if simple_substitutions and isinstance(job, dict) and job.get("template_dialect") == "Jinja":
            try:
                if __package__:
                    from .kumo_substitutions import render
                else:
                    from kumo_substitutions import render
                job = render(job)
            except (ImportError, ValueError):
                raise Rejected(422, "unsupported_request") from None
        fields = {"envelope_sender", "recipients", "content"}
        require(isinstance(job, dict) and fields <= job.keys() <= fields | {
            "template_dialect", "deferred_generation", "deferred_spool"})
        deferred = job.get("deferred_generation", False)
        require(job.get("template_dialect") == "Static" and type(deferred) is bool
                and job.get("deferred_spool", False) is False)
        mailbox(job["envelope_sender"])
        rows = job["recipients"]
        require(isinstance(rows, list) and 1 <= len(rows) <= 100)
        if isinstance(job["content"], dict):
            require(len(rows) == 1)
            try:
                if __package__:
                    from . import kumo_builder
                else:
                    import kumo_builder
            except ImportError:
                raise Rejected(422, "unsupported_request") from None
            try:
                job["content"] = kumo_builder.build(job["content"], rows[0])
            except kumo_builder.BodyTooLarge:
                raise Rejected(413, "body_size") from None
            except ValueError:
                raise Rejected(422, "unsupported_request") from None
            job["recipients"] = rows = [{"email": rows[0]["email"]}]
        require(all(isinstance(row, dict) and row.keys() == {"email"} for row in rows))
        require(len({mailbox(row["email"]) for row in rows}) == len(rows))
        content = job["content"]
        require(isinstance(content, str) and "\x00" not in content)
        text = content.replace("\r\n", "\n")
        headers, blank, _ = text.partition("\n\n")
        require(blank and "\r" not in text and all(len(line.encode()) <= 998 for line in text.split("\n")))
        # The same raw headers go to every recipient. Refuse exposed blind copies.
        require(not re.search(r"^[ \t]*(?:resent-)?bcc[ \t]*:", headers, re.I | re.M))
        require(not re.search(r"[\x00-\x08\x0b-\x1f\x7f]", headers))
        require(not re.search(r"^[ \t]+from[ \t]*:", headers, re.I | re.M))
        origins = []
        for field in re.sub(r"\n[ \t]+", " ", headers).split("\n"):
            name, colon, value = field.partition(":")
            require(colon and re.fullmatch(r"[!-9;-~]+", name))
            if name.lower() == "from":
                origins.append(value.strip())
        require(len(origins) == 1 and origins[0])
        wire = encode({key: job[key] for key in fields})
        require(len(wire) <= LIMIT, 413, "body_size")
        return wire, len(rows), deferred
    except (ValueError, RecursionError):
        raise Rejected(400, "invalid_json") from None


def confirmation(status, data, wire, count):
    receipt = decode(data)
    if status == 403 and receipt == {"code": "recipient_suppressed", "field": "recipients",
                                     "retryable": False} and receipt["retryable"] is False:
        return 403
    if status == 409 and receipt == {"code": "idempotency_conflict", "field": "idempotency_key",
                                     "retryable": False} and receipt["retryable"] is False:
        return 409
    require(status in (200, 201) and isinstance(receipt, dict)
            and receipt.keys() == {"message_ids", "request_sha256", "state"}
            and receipt["state"] == "queued" and receipt["request_sha256"] == hashlib.sha256(wire).hexdigest())
    ids = receipt["message_ids"]
    require(isinstance(ids, list) and len(ids) == count
            and all(isinstance(i, str) and re.fullmatch("[1-9][0-9]{0,19}", i) and int(i) < 2**64 for i in ids)
            and len(set(ids)) == count)
    return 200


def submit(port, token, key, wire, count):
    # A single direct POST. No proxy, redirect, Prefer header or fallback.
    peer = http.client.HTTPConnection(HOST, port, timeout=15)
    try:
        peer.request("POST", SUBMIT, wire, {"Authorization": "Bearer " + token, "Idempotency-Key": key,
                                           "Connection": "close", "Content-Type": "application/json"})
        with peer.getresponse() as reply:
            headers = reply.headers
            require(not headers.defects and headers.get_all("Content-Type") == ["application/json"]
                    and not any(k in headers for k in ("Transfer-Encoding", "Content-Encoding", "Preference-Applied")))
            data = reply.read(8193)
            require(len(data) <= 8192 and headers.get_all("Content-Length") == [str(len(data))])
            status = confirmation(reply.status, data, wire, count)
    except (OSError, http.client.HTTPException, Rejected, ValueError, RecursionError):
        raise Rejected(503, "outcome_unknown") from None
    finally:
        peer.close()
    require(status != 403, 403, "recipient_suppressed")
    require(status != 409, 409, "idempotency_conflict")


class Injection(socketserver.StreamRequestHandler):
    timeout = 10

    def request_body(self):
        # One HTTP/1.1 request per connection. Bound total headers before allocating the body.
        remaining = 8192
        line = self.rfile.readline(remaining + 1)
        require(line == f"POST {INJECT} HTTP/1.1\r\n".encode(), 400, "unsupported_endpoint")
        headers = {}
        while True:
            remaining -= len(line)
            line = self.rfile.readline(remaining + 1)
            require(len(line) <= remaining and line.endswith(b"\r\n"), 400, "invalid_headers")
            if line == b"\r\n":
                break
            name, colon, value = line[:-2].partition(b":")
            name = name.decode("ascii").lower()
            require(colon and name in HEADERS and name not in headers and re.fullmatch(rb"[\t -~]*", value),
                    400, "invalid_headers")
            headers[name] = value.strip(b" \t").decode("ascii")
        require(headers.get("host") == f"{HOST}:{self.server.server_address[1]}", 400, "invalid_host")
        require(hmac.compare_digest(headers.get("authorization", ""), "Bearer " + self.server.client_token),
                401, "unauthorized")
        key = headers.get("idempotency-key", "")
        require(re.fullmatch("[A-Za-z0-9_-]{1,128}", key), 400, "invalid_key")
        require(re.fullmatch(r"application/json(?:; *charset=utf-8)?", headers.get("content-type", "").lower()),
                415, "expected_json")
        size = headers.get("content-length", "")
        require(re.fullmatch("[0-9]{1,10}", size), 400, "invalid_length")
        require(0 < int(size) <= LIMIT, 413, "body_size")
        raw = self.rfile.read(int(size))
        require(len(raw) == int(size), 400, "short_request")
        return key, raw

    def handle(self):
        try:
            key, raw = self.request_body()
            wire, count, deferred = translate(raw, simple_substitutions=self.server.simple_substitutions)
            submit(self.server.upstream, self.server.native_token, key, wire, count)
            status = 200
            body = encode(dict(success_count=0 if deferred else count, fail_count=0, failed_recipients=[], errors=[]))
        except Rejected as exc:
            status, body = exc.status, encode({"error": exc.code})
        except UnicodeError:
            status, body = 400, b'{"error":"invalid_headers"}'
        authenticate = "WWW-Authenticate: Bearer\r\n" if status == 401 else ""
        self.wfile.write((f"HTTP/1.1 {status} {HTTPStatus(status).phrase}\r\n"
                          f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
                          f"{authenticate}Cache-Control: no-store\r\nConnection: close\r\n\r\n").encode() + body)


class Server(socketserver.TCPServer):
    def __init__(self, port, upstream, client_token, native_token, *, simple_substitutions=False):
        require(0 <= port < 65536 and 0 < upstream < 65536 and port != upstream, 500, "invalid_ports")
        require(client_token != native_token and all(re.fullmatch("bm1_[0-9a-f]{64}", token or "")
                for token in (client_token, native_token)), 500, "invalid_tokens")
        self.upstream, self.client_token, self.native_token = upstream, client_token, native_token
        self.simple_substitutions = simple_substitutions
        super().__init__((HOST, port), Injection)

    def handle_error(self, request, client_address):
        # Never log client disconnects, request contents, credentials or tracebacks.
        pass


class Options(argparse.ArgumentParser):
    def error(self, message):
        # Unknown arguments can include a misplaced credential.
        self.exit(2, "invalid options, see --help\n")


def main():
    parser = Options(description=__doc__, allow_abbrev=False)
    parser.add_argument("--port", type=int, default=8001)
    parser.add_argument("--upstream", type=int, default=8000)
    parser.add_argument("--digest", action="store_true", help="print the translated SHA-256 from stdin and exit")
    parser.add_argument("--simple-substitutions", action="store_true",
                        help="allow simple Jinja fields in single-recipient builder requests")
    args = parser.parse_args()
    if args.digest:
        wire, _, _ = translate(sys.stdin.buffer.read(LIMIT + 1), simple_substitutions=args.simple_substitutions)
        print(hashlib.sha256(wire).hexdigest())
        return
    require(args.port != 0, 500, "invalid_ports")
    with Server(args.port, args.upstream, os.getenv("BLOODMTA_STATIC_TOKEN"), os.getenv("BLOODMTA_TOKEN"),
                simple_substitutions=args.simple_substitutions) as server:
        server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except Rejected as error:
        sys.exit(error.code)
    except OSError:
        sys.exit("input or listener unavailable")
    except KeyboardInterrupt:
        sys.exit(130)
