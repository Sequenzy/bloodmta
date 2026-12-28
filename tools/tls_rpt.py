#!/usr/bin/env python3
"""Export a completed UTC day of BloodMTA JSONL as RFC 8460 reports."""
import argparse
from collections import Counter, defaultdict
from datetime import UTC, date, datetime, timedelta
import hashlib
import json
import sys


def reports(lines, day, organization, contact):
    start = datetime(day.year, day.month, day.day, tzinfo=UTC)
    first = int(start.timestamp()) * 1000
    sessions = Counter()
    for line in lines:
        if not line.startswith("{"):
            continue
        event = json.loads(line)
        if event.get("event") != "tls-rpt" or not first <= event["time_ms"] < first + 86400000:
            continue
        if not event["rua"]:
            continue
        policy = event["policy"]
        strings = tuple(sorted(event["tlsa"])) if policy == "tlsa" else tuple(event["sts"].splitlines())
        key = (event["domain"], event["rua"], policy, strings, event["mx"], event["result"])
        sessions[key] += 1

    groups = defaultdict(dict)
    for (domain, rua, kind, strings, mx, result), count in sorted(sessions.items()):
        group = groups[domain, rua]
        policy = {"policy-type": kind, "policy-domain": domain, "policy-string": list(strings)}
        if kind == "sts":
            policy["mx-host"] = [s[3:].strip() for s in strings if s.startswith("mx:")]
        entry = group.setdefault((kind, strings), {
            "policy": policy,
            "summary": {"total-successful-session-count": 0, "total-failure-session-count": 0},
            "failure-details": [],
        })
        if result == "success":
            entry["summary"]["total-successful-session-count"] += count
        else:
            entry["summary"]["total-failure-session-count"] += count
            detail = {"result-type": result, "failed-session-count": count}
            if mx:
                detail["receiving-mx-hostname"] = mx
            entry["failure-details"].append(detail)

    for (domain, rua), policies in groups.items():
        digest = hashlib.sha256(f"{contact} {day} {domain} {rua}".encode()).hexdigest()[:32]
        yield {"rua": rua.split(","), "report": {
            "organization-name": organization, "contact-info": contact,
            "report-id": f"{day}-{digest}",
            "date-range": {"start-datetime": f"{day}T00:00:00Z", "end-datetime": f"{day}T23:59:59Z"},
            "policies": list(policies.values()),
        }}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--date", type=date.fromisoformat, default=datetime.now(UTC).date() - timedelta(days=1))
    parser.add_argument("--organization", required=True)
    parser.add_argument("--contact", required=True)
    args = parser.parse_args()
    for item in reports(sys.stdin, args.date, args.organization, args.contact):
        print(json.dumps(item, separators=(",", ":")))


if __name__ == "__main__":
    main()
