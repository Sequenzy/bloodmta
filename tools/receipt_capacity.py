#!/usr/bin/env python3
"""Check native HTTP receipt headroom on 127.0.0.1 using BLOODMTA_TOKEN."""
import argparse
from fractions import Fraction
import json
import math
import os
import re
import socket
import sys
import time


MAX_RECEIPTS = 10_000_000
MAX_RETENTION_SECONDS = 31_536_000
MAX_REPLY = 16 * 1024
TIMEOUT = 5


class Failure(Exception):
    """Only fixed local codes may reach the CLI."""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse diagnostics can contain credentials passed by mistake.
        raise Failure(2, "invalid_arguments")


def options(argv):
    # argparse's help action would exit successfully even alongside bad flags.
    help_only = len(argv) == 1 and argv[0] in ("-h", "--help")
    parser = Parser(description=__doc__, allow_abbrev=False, add_help=help_only)

    def number(flag, maximum, help_text):
        def parse(value):
            if not re.fullmatch(r"[1-9][0-9]{0,12}", value) or int(value) > maximum:
                parser.error("range")
            return int(value)

        parser.add_argument(flag, type=parse, action="append", metavar="N",
                            help=f"{help_text} (1–{maximum})")

    number("--port", 65535, "native port, default 8000")
    number("--budget", MAX_RECEIPTS, "additional distinct keys in a burst, default none")
    number("--reserve", MAX_RECEIPTS, "slots to keep free, default 1")
    number("--journal-reserve-bytes", 2**40, "require this much retained journal admission headroom")
    number("--rate-per-hour", 999_999_999_999, "project sustained new keys per hour")
    number("--sample-seconds", 3600, "estimate growth from two reads instead of a supplied rate")
    number("--min-seconds", 2**31 - 1, "cover this much sustained growth in addition to the burst")
    args = parser.parse_args(argv)
    for name, values in vars(args).items():
        if values:
            if len(values) != 1:
                parser.error("duplicate")
            setattr(args, name, values[0])
    args.port = args.port or 8000
    args.budget = args.budget or 0
    args.reserve = args.reserve or 1
    if args.rate_per_hour and args.sample_seconds:
        parser.error("choose one rate source")
    if args.min_seconds and not (args.rate_per_hour or args.sample_seconds):
        parser.error("rate required")
    return args


def native_gauges(lines):
    """Parse native gauge lines for the capacity monitor, admission and final audit."""
    values, declared, sampled = {}, set(), set()
    for line in lines:
        declaration = re.fullmatch(r"# TYPE blodmta_([a-z0-9_]+) gauge", line)
        if declaration:
            name = declaration[1]
            if name in declared or name in sampled:
                raise Failure(3, "invalid_metrics")
            declared.add(name)
            continue
        # Reject repeated gauges, labelled lookalikes and extra timestamp fields.
        sample = re.fullmatch(r'blodmta_([a-z0-9_]+|smtp_connections\{direction="(?:in|out)"\}) '
                              r'(0|[1-9][0-9]{0,19})', line)
        if not sample or sample[1] in values or sample[1] == "smtp_connections" or int(sample[2]) >= 2**64:
            raise Failure(3, "invalid_metrics")
        values[sample[1]] = int(sample[2])
        sampled.add(sample[1].partition("{")[0])
    if not declared <= sampled:
        raise Failure(3, "invalid_metrics")
    # Older layouts expose no gauges. In retained layouts the journal
    # can stop admission while almost every receipt slot is still free.
    charge = values.get("event_journal_charged_bytes")
    if "event_journal_full" in values or "event_journal_limit_bytes" in values or charge is not None:
        if (values.get("event_journal_full") not in (0, 1)
                or not 2**20 <= values.get("event_journal_limit_bytes", 0) <= 2**40
                or charge is not None and (charge >= values["event_journal_limit_bytes"]) != values["event_journal_full"]):
            raise Failure(3, "invalid_metrics")
    return values


def snapshot(body, *, expected_journal_bytes=None, journal_reserve_bytes=0):
    if not body.endswith(b"\n") or not body.isascii():
        raise Failure(3, "invalid_metrics")
    values = native_gauges(body[:-1].decode("ascii").split("\n"))
    if expected_journal_bytes is not None and values.get("event_journal_limit_bytes") != expected_journal_bytes:
        raise Failure(3, "journal_mismatch")
    used = values.get("receipts", -1)
    limit = values.get("receipt_limit", -1)
    failed = values.get("event_log_failed")
    if not (0 <= used <= limit and 1 <= limit <= MAX_RECEIPTS and failed in (0, 1)):
        raise Failure(3, "invalid_metrics")
    remaining = values.get("receipts_remaining")
    if remaining is not None and remaining != limit - used:
        raise Failure(3, "invalid_metrics")
    expired = values.get("receipts_expired")
    oldest = values.get("receipt_oldest_seconds")
    if oldest is not None and used == 0 and oldest != 0:
        raise Failure(3, "invalid_metrics")
    retention = values.get("receipt_retention_seconds")
    if retention is not None and retention > MAX_RETENTION_SECONDS:
        raise Failure(3, "invalid_metrics")
    if failed:
        raise Failure(1, "event_log_failed")
    if values.get("event_journal_full"):
        raise Failure(1, "event_journal_full")
    if journal_reserve_bytes:
        if "event_journal_charged_bytes" not in values:
            raise Failure(3, "journal_charge_unavailable")
        if values["event_journal_limit_bytes"] - values["event_journal_charged_bytes"] < journal_reserve_bytes:
            raise Failure(1, "insufficient_journal_capacity")
    return dict(used=used, limit=limit, expired=expired,
                oldest_receipt_seconds=oldest, retention_seconds=retention)


def gauges(body, *, expected_journal_bytes=None, journal_reserve_bytes=0):
    info = snapshot(body, expected_journal_bytes=expected_journal_bytes,
                    journal_reserve_bytes=journal_reserve_bytes)
    return info["used"], info["limit"]


def read_snapshot(port, token, *, journal_reserve_bytes=0):
    if type(port) is not int or not 1 <= port <= 65535:
        raise Failure(2, "invalid_arguments")
    if not re.fullmatch(r"bm1_[0-9a-f]{64}", token):
        raise Failure(2, "invalid_token")
    # One direct connection, no redirects, proxy discovery or connection reuse.
    # Bound total read time as well as bytes, including headers and trailing data.
    request = (f"GET /v1/metrics HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
               f"Authorization: Bearer {token}\r\nConnection: close\r\n\r\n").encode("ascii")
    reply = bytearray()
    deadline = time.monotonic() + TIMEOUT

    def time_left():
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        return left

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
        conn.settimeout(time_left())
        conn.connect(("127.0.0.1", port))
        conn.settimeout(time_left())
        conn.sendall(request)
        while True:
            conn.settimeout(time_left())
            chunk = conn.recv(MAX_REPLY + 1 - len(reply))
            if not chunk:
                break
            reply.extend(chunk)
            if len(reply) > MAX_REPLY:
                raise Failure(3, "invalid_response")
    if time.monotonic() > deadline:
        raise TimeoutError

    # Pin the small success response emitted by pkg/server/api.blood and
    # routes.blood. A truncated prefix, second response or ambiguous framing
    # cannot count as a valid sample.
    head, _, body = bytes(reply).partition(b"\r\n\r\n")
    if head.startswith(b"HTTP/1.1 401 "):
        raise Failure(3, "unauthorized")
    if head != (b"HTTP/1.1 200 OK\r\nConnection: close\r\nCache-Control: no-store\r\n"
                b"Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"
                b"Content-Length: " + str(len(body)).encode("ascii")):
        raise Failure(3, "invalid_response")
    return snapshot(body, journal_reserve_bytes=journal_reserve_bytes)


def read_metrics(port, token, *, journal_reserve_bytes=0):
    info = read_snapshot(port, token, journal_reserve_bytes=journal_reserve_bytes)
    return info["used"], info["limit"]


def _coerce_sample(value):
    if isinstance(value, dict):
        return value
    used, limit = value
    return dict(used=used, limit=limit, expired=None, oldest_receipt_seconds=None, retention_seconds=None)


def run(argv):
    args = options(argv)
    token = os.environ.get("BLOODMTA_TOKEN", os.environ.get("BLODMTA_TOKEN", ""))
    first = _coerce_sample(read_snapshot(args.port, token, journal_reserve_bytes=args.journal_reserve_bytes))
    used, limit = first["used"], first["limit"]
    latest = first
    rate = Fraction(args.rate_per_hour or 0, 3600)
    steady_by_expiry = False
    if args.sample_seconds and used < limit:
        before = used
        expired_before = first["expired"]
        start = time.monotonic_ns()
        time.sleep(args.sample_seconds)
        # Exclude both request latencies. This is a lower bound on the time
        # between counter observations, hence conservative for this interval.
        elapsed = time.monotonic_ns() - start
        latest = _coerce_sample(read_snapshot(args.port, token, journal_reserve_bytes=args.journal_reserve_bytes))
        used, new_limit = latest["used"], latest["limit"]
        expired_after = latest["expired"]
        if new_limit != limit or elapsed < args.sample_seconds * 1_000_000_000:
            raise Failure(3, "inconsistent_samples")
        if expired_before is not None and expired_after is not None:
            if expired_after < expired_before or (used + expired_after) < (before + expired_before):
                raise Failure(3, "inconsistent_samples")
            net_delta = used - before
            expired_delta = expired_after - expired_before
            if net_delta > 0:
                rate = Fraction(net_delta * 1_000_000_000, elapsed)
            elif expired_delta > 0:
                rate = Fraction(0)
                steady_by_expiry = True
            else:
                rate = Fraction(0)
        else:
            if used < before:
                raise Failure(3, "inconsistent_samples")
            rate = Fraction((used - before) * 1_000_000_000, elapsed)

    remaining = limit - used
    required = args.budget + args.reserve + math.ceil(rate * (args.min_seconds or 0))
    seconds = remaining // rate if rate else None
    result = dict(used=used, limit=limit, remaining=remaining, budget=args.budget, reserve=args.reserve,
                  rate_per_hour=(0 if steady_by_expiry else math.ceil(rate * 3600) if rate else None),
                  seconds_to_exhaustion=seconds if remaining else 0,
                  required=None if args.min_seconds and not rate and not steady_by_expiry else required)
    if latest["expired"] is not None:
        result["expired"] = latest["expired"]
    if latest["oldest_receipt_seconds"] is not None:
        result["oldest_receipt_seconds"] = latest["oldest_receipt_seconds"]
    if latest["retention_seconds"] is not None:
        result["retention_seconds"] = latest["retention_seconds"]
    if remaining < required:
        return 1, dict(result, code="insufficient_capacity")
    if args.sample_seconds and not rate and not steady_by_expiry:
        return 3, dict(result, code="no_observed_growth")
    return 0, dict(result, code="capacity_ok")


def main(argv):
    try:
        status, result = run(argv)
    except Failure as error:
        status, code = error.args
        result = {"code": code}
    except OSError:
        status, result = 3, {"code": "unavailable"}
    print(json.dumps(result, sort_keys=True))
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
