#!/usr/bin/env python3
"""Inspect loopback queues and manage temporary holds. See docs/queue-cli.md."""
import http.client
import json
import os
import re
import sys
from urllib.parse import urlencode

if __package__:
    from . import submit
else:
    import submit


RULE = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
LABEL = re.compile(r"[A-Za-z0-9_.|-]{1,255}")
USERNAME = re.compile(r"[A-Za-z0-9_.@+-]{1,255}")
LIMIT = 1 << 20
MAX_SCHEDULED_NAME = 255 + 1 + 255 + 1 + 253  # campaign:tenant@domain


def host(value):
    return (isinstance(value, str) and len(value) <= 253 and
            all(re.fullmatch(r"[a-z0-9_-]{1,63}", part) for part in value.split(".")))


def valid_recipient_arg(value):
    if not isinstance(value, str) or not 3 <= len(value.encode("utf-8")) <= 320:
        return False
    local, at, domain = value.rpartition("@")
    if not at or not 1 <= len(local.encode("utf-8")) <= 64 or not host(domain.lower()):
        return False
    if local.startswith('"'):
        if len(local) < 2 or not local.endswith('"'):
            return False
        i = 1
        end = len(local) - 1
        while i < end:
            c = local[i]
            if c == "\\":
                if i + 1 >= end or ord(local[i + 1]) < 32 or ord(local[i + 1]) == 127:
                    return False
                i += 2
                continue
            if c == '"' or ord(c) < 32 or ord(c) == 127:
                return False
            i += 1
        return True
    return all(ord(c) > 32 and ord(c) != 127 and c not in '@"\\' for c in local)


def queue_tenant(value):
    # A queue without an explicit tenant label uses the SMTP or API username.
    return LABEL.fullmatch(value) or USERNAME.fullmatch(value)


def queue_name(value, ready):
    if not isinstance(value, str) or not 1 <= len(value) <= (512 if ready else MAX_SCHEDULED_NAME):
        return False
    if ready:
        match = re.fullmatch(r"[A-Za-z0-9_-]{1,63}->(.+)@smtp_client", value)
        return match and all(host(name) for name in match[1].split(","))
    labels, at, domain = value.rpartition("@")
    campaign, colon, tenant = labels.partition(":")
    if not at:
        return host(domain)
    if not colon:
        return queue_tenant(labels) and host(domain)
    return LABEL.fullmatch(campaign) and (not tenant or queue_tenant(tenant)) and host(domain)


def options():
    parser = submit.Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--port", action="append", help="127.0.0.1 port, default 8000")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("inspect", "list", "hold", "resume"):
        command = commands.add_parser(name, allow_abbrev=False)
        command.add_argument("kind", choices=("scheduled", "ready"))
        if name != "list":
            command.add_argument("queue")
        if name == "hold":
            command.add_argument("seconds")
            command.add_argument("reason")
        if name == "resume":
            command.add_argument("id")
    cancel = commands.add_parser("cancel", allow_abbrev=False)
    cancel.add_argument("recipient")
    cancel.add_argument("reason")
    cancel.add_argument("--tenant", default="")
    cancel.add_argument("--campaign", default="")
    cancel.add_argument("--domain", default="")
    cancel.add_argument("--routing-domain", default="")
    cancel.add_argument("--suppress-logging", action="store_true")
    args = parser.parse_args()
    args.ready = getattr(args, "kind", "") == "ready"
    args.port = args.port or ["8000"]
    token = os.environ.get("BLOODMTA_ADMIN_TOKEN", "")
    if not re.fullmatch(r"bm1_[0-9a-f]{64}", token):
        raise submit.Failure(2, "invalid_token", "BLOODMTA_ADMIN_TOKEN")
    if args.command == "cancel":
        rcpt_ok = valid_recipient_arg(args.recipient)
        reason_ok = bool(re.fullmatch(r"[ -~]{1,512}", args.reason) and args.reason.strip())
        opt_ok = ((not args.tenant or LABEL.fullmatch(args.tenant))
                  and (not args.campaign or LABEL.fullmatch(args.campaign))
                  and (not args.domain or host(args.domain.lower()))
                  and (not args.routing_domain or host(args.routing_domain.lower())))
        secret_leak = any(token in val for val in (args.recipient, args.reason, args.tenant, args.campaign, args.domain, args.routing_domain))
        if (len(args.port) != 1 or not re.fullmatch(r"[1-9][0-9]{0,4}", args.port[0]) or int(args.port[0]) > 65535
                or not rcpt_ok or not reason_ok or not opt_ok or secret_leak):
            parser.error("invalid_arguments")
        args.port = int(args.port[0])
        return args, token
    if (len(args.port) != 1 or not re.fullmatch(r"[1-9][0-9]{0,4}", args.port[0]) or int(args.port[0]) > 65535
            or args.command != "list" and not queue_name(args.queue, args.ready)
            or args.command == "resume" and not RULE.fullmatch(args.id)
            or args.command == "hold" and (
                not re.fullmatch(r"[1-9][0-9]{0,4}", args.seconds) or int(args.seconds) > 86400
                or not re.fullmatch(r"[ -~]{1,512}", args.reason) or not args.reason.strip())
            or any(token in val for val in (getattr(args, "queue", ""), getattr(args, "reason", "")))):
        parser.error("invalid_arguments")
    args.port = int(args.port[0])
    return args, token


def check(ok):
    if not ok:
        raise ValueError()


def rules(result, ready):
    check(isinstance(result, list) and len(result) <= 128)
    rows, seen = [], set()
    for row in result:
        check(isinstance(row, dict))
        uid, duration = row["id"], row["duration"]
        check(RULE.fullmatch(uid) and uid not in seen and re.fullmatch(r"[1-9][0-9]{0,4}s", duration)
              and int(duration[:-1]) <= 86400 and isinstance(row["expires"], str) and row["expires"]
              and isinstance(row["reason"], str) and row["reason"].strip())
        seen.add(uid)
        selector = {k: v for k, v in row.items() if k not in ("id", "duration", "expires", "reason")}
        if ready:
            check(selector.keys() == {"name"} and queue_name(selector["name"], True))
        elif "queue_names" in selector:
            names = selector["queue_names"]
            check(len(selector) == 1 and isinstance(names, list) and 1 <= len(names) <= 64
                  and all(queue_name(name, False) for name in names) and len(set(names)) == len(names))
        else:
            check(selector and selector.keys() <= {"campaign", "tenant", "domain"})
            for key, value in selector.items():
                check(host(value) if key == "domain" else LABEL.fullmatch(value))
        rows.append(dict(id=uid, duration=duration, selector=selector))
    return rows


def decode(args, action, result):
    if action == "list":
        return rules(result, args.ready)
    check(isinstance(result, dict))
    if action == "hold":
        check(result.keys() == {"id"} and RULE.fullmatch(result["id"]))
        return result
    if action == "resume":
        check(result == {})
        return dict(removed=args.id)
    if action == "cancel":
        check(result.keys() == {"cancelled", "ids", "by_queue", "truncated"}
              and type(result["cancelled"]) is int and 0 <= result["cancelled"] <= 1024
              and isinstance(result["ids"], list) and len(result["ids"]) == result["cancelled"]
              and all(isinstance(i, str) and re.fullmatch(r"[1-9][0-9]{0,19}", i) for i in result["ids"])
              and isinstance(result["by_queue"], dict)
              and all(isinstance(k, str) and type(v) is int and v > 0 for k, v in result["by_queue"].items())
              and type(result["truncated"]) is bool)
        return result
    check(result["queue_name"] == args.queue and result["messages"] == [])
    counts = {key: result[key] for key in ("num_scheduled", "held", "delayed_metric")}
    total = counts["num_scheduled"]
    check(type(total) is int and 0 < total < 2**64 and all(type(n) is int and 0 <= n <= total for n in counts.values()))
    if args.ready:
        state = result["state"]
        check(type(state["ready_count"]) is int and state["ready_count"] == total
              and type(state["connection_count"]) is int and 0 <= state["connection_count"] < 2**64)
        counts["connection_count"] = state["connection_count"]
    return dict(queue_name=args.queue, **counts)


def request(args, token, action, payload=None):
    resource = "suspend-ready-q" if args.ready else "suspend"
    if action == "inspect":
        resource = "inspect-ready-q" if args.ready else "inspect-sched-q"
    elif action == "cancel":
        resource = "cancel"
    path = f"/api/admin/{resource}/v1"
    if action == "inspect":
        path += "?" + urlencode(dict(queue_name=args.queue, limit=0))
    method = {"hold": "POST", "cancel": "POST", "resume": "DELETE"}.get(action, "GET")
    headers = {"Authorization": "Bearer " + token, "Connection": "close"}
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode()
    conn = http.client.HTTPConnection("127.0.0.1", args.port, timeout=10)
    attempted = False
    try:
        conn.connect()
        attempted = method != "GET"
        conn.request(method, path, body=body, headers=headers)
        with conn.getresponse() as reply:
            check(reply.status in (200, 400, 401, 403, 404, 405, 413, 415, 422, 429))
            h = reply.headers
            sizes = h.get_all("Content-Length", [])
            check(not h.defects and "Transfer-Encoding" not in h
                  and "Content-Encoding" not in h and h.get_all("Content-Type") == ["application/json"]
                  and len(sizes) == 1 and re.fullmatch(r"[1-9][0-9]{0,6}", sizes[0]) and int(sizes[0]) <= LIMIT)
            raw = reply.read(int(sizes[0]))
            check(len(raw) == int(sizes[0]))
            result = json.loads(raw.decode("utf-8"), object_pairs_hook=submit.unique_fields,
                                parse_constant=lambda _: check(False))
            if reply.status != 200:
                # A partial or contradictory error cannot confirm a rejected mutation.
                check(isinstance(result, dict) and result.keys() == {"code", "field", "retryable"}
                      and re.fullmatch("[a-z][a-z0-9_]{0,63}", result["code"])
                      and result["code"] not in ("outcome_unknown", "queue_state_unknown")
                      and isinstance(result["field"], str) and type(result["retryable"]) is bool)
                raise submit.Failure(1, f"http_{reply.status}", "api")
            output = decode(args, action, result)
            check(token not in json.dumps(output))
            return output
    except submit.Failure as exc:
        if exc.status == 1:
            raise
    except (OSError, http.client.HTTPException, ValueError, TypeError, KeyError, RecursionError, OverflowError):
        pass
    finally:
        conn.close()
    if attempted:
        raise submit.Failure(4, "outcome_unknown", "api")
    raise submit.Failure(3, "unavailable_or_invalid_reply", "api")


def run():
    args, token = options()
    if args.command == "cancel":
        payload = {"recipient": args.recipient, "reason": args.reason}
        if args.tenant:
            payload["tenant"] = args.tenant
        if args.campaign:
            payload["campaign"] = args.campaign
        if args.domain:
            payload["domain"] = args.domain.lower()
        if args.routing_domain:
            payload["routing_domain"] = args.routing_domain.lower()
        if args.suppress_logging:
            payload["suppress_logging"] = True
        return request(args, token, "cancel", payload)
    if args.command in ("list", "inspect"):
        return request(args, token, args.command)
    selector = {"name": args.queue} if args.ready else {"queue_names": [args.queue]}
    if args.command == "hold":
        return request(args, token, "hold", dict(selector, duration=args.seconds + "s", reason=args.reason))
    # A UUID by itself could remove a domain-wide or multi-queue suspension.
    active = request(args, token, "list")
    if not any(row["id"] == args.id and row["selector"] == selector for row in active):
        raise submit.Failure(1, "no_exact_hold", "id")
    return request(args, token, "resume", {"id": args.id})


if __name__ == "__main__":
    try:
        print(json.dumps(run(), separators=(",", ":")))
    except submit.Failure as error:
        print(json.dumps(error.result), file=sys.stderr)
        sys.exit(error.status)
