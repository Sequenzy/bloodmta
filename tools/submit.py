#!/usr/bin/env python3
"""Validate or enqueue one JSON submission through BloodMTA's loopback API."""
import argparse
import hashlib
import http.client
import json
import os
import re
import sys


REQUEST_LIMIT = 1 << 20
RESPONSE_LIMIT = 64 << 10
REJECTED, INVALID, UNAVAILABLE, UNKNOWN = 1, 2, 3, 4


class Failure(Exception):
    def __init__(self, status, code, field, retryable=False):
        self.status = status
        self.result = {"code": code, "field": field, "retryable": retryable}


class NotConnected(Failure):
    """No request bytes could have reached the server."""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default diagnostic can echo sensitive command-line arguments.
        raise Failure(INVALID, "invalid_arguments", "arguments")


def options():
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("command", nargs="?", choices=("validate", "submit", "status", "queue", "capabilities"),
                        default="validate", help="default: validate stdin without queuing")
    parser.add_argument("--key", help="required for submit, status and queue")
    parser.add_argument("--port", type=int, default=8000, help="127.0.0.1 port (default: 8000)")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        raise Failure(INVALID, "invalid_port", "port")
    if args.command in ("submit", "status", "queue"):
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", args.key or ""):
            raise Failure(INVALID, "invalid_key", "key")
    elif args.key is not None:
        raise Failure(INVALID, "unexpected_key", "key")
    return args


def invalid_response():
    raise Failure(UNAVAILABLE, "invalid_response", "api")


def unique_fields(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        invalid_response()
    return record


def valid_id(value):
    return isinstance(value, str) and re.fullmatch("[1-9][0-9]{0,19}", value) and int(value) < 2 ** 64


def queue_snapshot(result):
    digest, limited, messages = (result.get(k) for k in ("request_sha256", "lookup_limited", "messages"))
    if not (isinstance(digest, str) and re.fullmatch("[a-f0-9]{64}", digest)
            and isinstance(limited, bool) and isinstance(messages, list) and 1 <= len(messages) <= 100):
        invalid_response()
    fields = ("recipient_index", "message_id", "state", "attempts", "due_unix")
    seen, rows = set(), []
    for index, row in enumerate(messages):
        if not isinstance(row, dict) or not all(k in row for k in fields):
            invalid_response()
        pos, message_id, state, attempts, due = (row[k] for k in fields)
        if type(pos) is not int or pos != index or not valid_id(message_id) or message_id in seen:
            invalid_response()
        if state == "queued":
            if not (type(attempts) is int and 0 <= attempts <= 65535 and type(due) is int and 0 <= due < 2 ** 32):
                invalid_response()
        elif state != "no_longer_queued_or_unknown" or attempts is not None or due is not None:
            invalid_response()
        seen.add(message_id)
        rows.append({k: row[k] for k in fields})
    return {"request_sha256": digest, "lookup_limited": limited, "messages": rows}


def decode(command, status, data, token):
    try:
        result = json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields)
    except (ValueError, RecursionError):
        invalid_response()
    if not isinstance(result, dict):
        invalid_response()
    if 400 <= status < 600:
        code, field, retry = (result.get(k) for k in ("code", "field", "retryable"))
        if not (isinstance(code, str) and re.fullmatch("[a-z][a-z0-9_]{0,63}", code)
                and isinstance(field, str) and re.fullmatch("[a-zA-Z0-9_.-]{0,64}", field)
                and isinstance(retry, bool)) or token in (code, field):
            invalid_response()
        raise Failure(UNKNOWN if code == "outcome_unknown" else REJECTED, code, field, retry)
    if command == "validate" and status == 200 and result.get("state") == "valid":
        count = result.get("recipient_count")
        if type(count) is int and 1 <= count <= 100:
            return {"state": "valid", "recipient_count": count}
    if command == "queue" and status == 200:
        return queue_snapshot(result)
    if command in ("submit", "status") and result.get("state") == "queued":
        ids = result.get("message_ids")
        digest = result.get("request_sha256")
        if (status in ((200, 201) if command == "submit" else (200,))
                and isinstance(ids, list) and 1 <= len(ids) <= 100
                and all(valid_id(i) for i in ids) and len(set(ids)) == len(ids)
                and isinstance(digest, str) and re.fullmatch("[a-f0-9]{64}", digest)):
            return {"state": "queued", "message_ids": ids, "request_sha256": digest}
    if command == "capabilities" and status == 200:
        limits = ("max_request_bytes", "max_message_bytes", "max_recipients", "max_fanout_bytes")
        kinds = result.get("content")
        if (result.get("version") == "v1" and result.get("idempotency_key_required") is True
                and all(type(result.get(k)) is int and result[k] > 0 for k in limits)
                and isinstance(kinds, list) and kinds and all(k in ("raw", "text") for k in kinds)):
            return {k: result[k] for k in (*limits, "version", "idempotency_key_required", "content")}
    invalid_response()


def request(command, args, token, body=None):
    path = "/v1/" + command
    headers = {"Authorization": "Bearer " + token, "Connection": "close"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if command == "submit":
        path = "/v1/submissions"
        headers["Idempotency-Key"] = args.key
    elif command in ("status", "queue"):
        path = "/v1/submissions/" + args.key + ("/queue" if command == "queue" else "")

    # A direct socket to a literal address. No proxy settings or redirects.
    conn = http.client.HTTPConnection("127.0.0.1", args.port, timeout=15)
    try:
        try:
            conn.connect()
        except OSError:
            raise NotConnected(UNAVAILABLE, "unavailable", "api", True)
        conn.request("GET" if body is None else "POST", path, body=body, headers=headers)
        with conn.getresponse() as reply:
            data = reply.read(RESPONSE_LIMIT + 1)
            if len(data) > RESPONSE_LIMIT or reply.length:
                invalid_response()
            try:
                return decode(command, reply.status, data, token)
            except Failure as error:
                delay = reply.getheader("Retry-After", "")
                if (reply.status == 429 and error.result["retryable"]
                        and re.fullmatch(r"[1-9][0-9]{0,9}", delay)):
                    error.result["retry_after_seconds"] = int(delay)
                raise
    except (OSError, http.client.HTTPException):
        raise Failure(UNAVAILABLE, "unavailable", "api", True)
    finally:
        conn.close()


def run():
    args = options()
    token = os.environ.get("BLOODMTA_TOKEN", os.environ.get("BLODMTA_TOKEN", ""))
    if not re.fullmatch(r"bm1_[0-9a-f]{64}", token):
        raise Failure(INVALID, "invalid_token", "BLOODMTA_TOKEN")
    body = None
    if args.command in ("validate", "submit"):
        if sys.stdin is None:
            raise Failure(INVALID, "input_failed", "request")
        try:
            body = sys.stdin.buffer.read(REQUEST_LIMIT + 1)
        except (OSError, ValueError):
            raise Failure(INVALID, "input_failed", "request")
        if body is None:
            raise Failure(INVALID, "input_failed", "request")
        if len(body) > REQUEST_LIMIT:
            raise Failure(INVALID, "body_too_large", "request")
    try:
        result = request(args.command, args, token, body)
    except NotConnected:
        raise
    except Failure as error:
        if args.command != "submit" or error.status != UNAVAILABLE:
            raise
        # A negative lookup can race the original request. Never repeat the POST.
        try:
            result = request("status", args, token)
        except Failure:
            raise Failure(UNKNOWN, "outcome_unknown", "idempotency_key")
    # A previous use of this key could also have caused a lost conflict response.
    if args.command == "submit" and result["request_sha256"] != hashlib.sha256(body).hexdigest():
        raise Failure(REJECTED, "idempotency_conflict", "idempotency_key")
    return result


if __name__ == "__main__":
    try:
        status, result = 0, run()
    except Failure as e:
        status, result = e.status, e.result
    print(json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False))
    sys.exit(status)
