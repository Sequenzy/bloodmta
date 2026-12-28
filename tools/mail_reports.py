#!/usr/bin/env python3
"""Summarize one synthetic multipart/report from stdin. All claims are unverified."""
import json
import re
import sys


MAX_BYTES = 1 << 20
MAX_LINES = 16_384
MAX_MACHINE = 65_536
MAX_BLOCK = 16_384
MAX_FIELDS = 128
MAX_RECIPIENTS = 100

TOKEN = r"[A-Za-z0-9!#$%&'+.^_`{|}~-]+"
ATOM = re.compile(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+")
LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
STATUS = re.compile(r"([245](?:\.(?:0|[1-9][0-9]{0,2})){2})(?:[ \t]*\([^()\\]*\))?")
CLASSES = {"failed": "45", "delayed": "4", "delivered": "2", "relayed": "2", "expanded": "2"}
FEEDBACK = {"abuse", "fraud", "virus", "other", "not-spam"}
DSN_GENERAL = {"reporting-mta", "original-envelope-id", "dsn-gateway", "received-from-mta", "arrival-date"}
DSN_RECIPIENT = {"original-recipient", "final-recipient", "action", "status", "remote-mta",
                 "diagnostic-code", "last-attempt-date", "final-log-id", "will-retry-until"}
ARF_ONLY = {"feedback-type", "original-rcpt-to", "incidents"}


class InvalidReport(ValueError):
    """Only fixed error codes may cross the command-line boundary."""


def require(ok, code):
    if not ok:
        raise InvalidReport(code)


def fields(block):
    """Read one bounded ASCII header block, retaining duplicates for explicit checks."""
    require(len(block) <= MAX_BLOCK, "block_too_large")
    require(re.fullmatch(rb"[\t\n -~]+", block), "invalid_fields")
    result = {}
    name = None
    count = 0
    for line in block.decode("ascii").split("\n"):
        if line.startswith((" ", "\t")):
            require(name and line.strip(), "invalid_fold")
            result[name][-1] += " " + line.strip()
        else:
            name, colon, value = line.partition(":")
            require(colon and re.fullmatch(r"[A-Za-z0-9-]{1,78}", name), "invalid_field")
            count += 1
            require(count <= MAX_FIELDS, "too_many_fields")
            name = name.lower()
            result.setdefault(name, []).append(value.strip())
        require(len(result[name][-1]) <= 4096, "field_too_large")
    return result


def one(headers, name, default=None):
    values = headers.get(name, [])
    if not values and default is not None:
        return default
    require(len(values) == 1 and values[0], "missing_or_duplicate_field")
    return values[0]


def entity(raw, default=""):
    """Parse only the immediate MIME headers, never a returned message tree."""
    if raw.startswith(b"\n"):
        headers, body = {}, raw[1:]
    else:
        head, sep, body = raw.partition(b"\n\n")
        require(sep, "invalid_mime")
        headers = fields(head)
    require(one(headers, "mime-version", "1.0") == "1.0", "unsupported_mime")
    encoding = one(headers, "content-transfer-encoding", "7bit").lower()
    require(encoding in ("7bit", "8bit"), "unsupported_encoding")
    media, *params = one(headers, "content-type", default).split(";")
    options = {}
    for item in params:
        name, sep, value = item.partition("=")
        name, value = name.strip().lower(), value.strip()
        require(sep and re.fullmatch(TOKEN, name) and name not in options, "invalid_parameter")
        if re.fullmatch(r'"[^"\\]+"', value):
            value = value[1:-1]
        else:
            require(re.fullmatch(TOKEN, value), "invalid_parameter")
        options[name] = value
    return media.strip().lower(), options, encoding, body


def parts(body, boundary):
    """Allow at most three immediate parts with an explicit closing delimiter."""
    require(re.fullmatch(r"[a-zA-Z0-9'()+_,./:=? -]{1,70}", boundary)
            and not boundary.endswith(" "), "invalid_boundary")
    marker = b"--" + boundary.encode("ascii")
    lines = body.split(b"\n")
    start = None
    result = []
    for i, line in enumerate(lines):
        if not line.startswith(marker):
            continue
        suffix = line[len(marker):].rstrip(b" \t")
        require(suffix in (b"", b"--"), "invalid_boundary")
        if start is not None:
            result.append(b"\n".join(lines[start:i]))
        if suffix == b"--":
            require(len(result) in (2, 3) and not any(s.strip() for s in lines[i+1:]), "invalid_parts")
            return result
        require(len(result) < 3, "invalid_parts")
        start = i + 1
    raise InvalidReport("missing_close")


def dns_name(value):
    return 0 < len(value) <= 253 and all(LABEL.fullmatch(s) for s in value.split("."))


def reporting_mta(value):
    kind, sep, host = value.partition(";")
    require(sep and kind.strip().lower() == "dns" and dns_name(host.strip().removesuffix(".")),
            "invalid_reporting_mta")


def recipient(numbers, value, *, path=False):
    if path:
        require(value.startswith("<") and value.endswith(">"), "invalid_path")
        address = value[1:-1]
    else:
        kind, sep, address = value.partition(";")
        require(sep and kind.strip().lower() == "rfc822", "unsupported_recipient_type")
        address = address.strip()
    local, sep, domain = address.partition("@")
    require(sep and len(address) <= 254 and len(local) <= 64 and dns_name(domain)
            and all(ATOM.fullmatch(atom) for atom in local.split(".")), "invalid_recipient")
    # Local parts can be case-sensitive. Never persist or emit the map.
    number = numbers.setdefault((local, domain.lower()), len(numbers) + 1)
    return {"type": "rfc822", "number": number}


def dsn(machine):
    blocks = machine.split(b"\n\n")
    require(2 <= len(blocks) <= MAX_RECIPIENTS + 1, "invalid_recipient_count")
    general = fields(blocks[0])
    require(DSN_RECIPIENT.isdisjoint(general) and ARF_ONLY.isdisjoint(general), "misplaced_field")
    for name in DSN_GENERAL & general.keys():
        one(general, name)
    reporting_mta(one(general, "reporting-mta"))
    numbers, recipients = {}, []
    for block in blocks[1:]:
        row = fields(block)
        require(DSN_GENERAL.isdisjoint(row) and ARF_ONLY.isdisjoint(row), "misplaced_field")
        for name in DSN_RECIPIENT & row.keys():
            one(row, name)
        action = one(row, "action").lower()
        require(action in CLASSES, "unsupported_action")
        match = STATUS.fullmatch(one(row, "status"))
        require(match and match[1][0] in CLASSES[action], "invalid_status")
        result = {"action": action, "status": match[1],
                  "final_recipient": recipient(numbers, one(row, "final-recipient"))}
        if "original-recipient" in row:
            result["original_recipient"] = recipient(numbers, one(row, "original-recipient"))
        recipients.append(result)
    return {"kind": "dsn", "trusted": False, "recipients": recipients}


def arf(machine):
    headers = fields(machine)
    require(DSN_RECIPIENT.isdisjoint(headers), "misplaced_field")
    require("received-date" not in headers or "arrival-date" not in headers, "duplicate_date")
    single = {"original-envelope-id", "original-mail-from", "arrival-date", "received-date",
              "source-ip", "reporting-mta"}
    for name in single & headers.keys():
        one(headers, name)
    if "reporting-mta" in headers:
        reporting_mta(one(headers, "reporting-mta"))
    require(one(headers, "version") == "1", "unsupported_version")
    products = one(headers, "user-agent").split()
    require(all(re.fullmatch(rf"{TOKEN}(?:/{TOKEN})?", product) for product in products), "invalid_agent")
    feedback = one(headers, "feedback-type").lower()
    require(feedback in FEEDBACK, "unsupported_feedback")
    incidents = one(headers, "incidents", "1")
    require(re.fullmatch(r"[1-9][0-9]{0,9}", incidents) and int(incidents) <= 0xffffffff, "invalid_incidents")
    addresses = headers.get("original-rcpt-to", [])
    require(len(addresses) <= MAX_RECIPIENTS, "invalid_recipient_count")
    numbers = {}
    return {"kind": "arf", "trusted": False, "feedback_type": feedback, "incidents": int(incidents),
            "original_rcpt_to": [recipient(numbers, value, path=True) for value in addresses]}


def parse_report(raw):
    """Return one redacted summary or reject the entire report."""
    require(isinstance(raw, bytes) and raw, "invalid_input")
    require(len(raw) <= MAX_BYTES, "input_too_large")
    require(raw.count(b"\n") < MAX_LINES, "too_many_lines")
    require(b"\x00" not in raw, "invalid_input")
    if b"\r" in raw:
        require(raw.count(b"\r") == raw.count(b"\n") == raw.count(b"\r\n"), "invalid_line_endings")
        raw = raw.replace(b"\r\n", b"\n")
    require(all(len(line) <= 998 for line in raw.split(b"\n")), "line_too_large")
    media, options, _, body = entity(raw)
    require(media == "multipart/report" and set(options) == {"boundary", "report-type"}, "invalid_report")
    kind = options["report-type"].lower()
    require(kind in ("delivery-status", "feedback-report"), "unsupported_report")
    human, structured, *returned = parts(body, options["boundary"])
    media, params, _, text = entity(human, "text/plain")
    require(media == "text/plain" and params.keys() <= {"charset"} and text.strip(), "invalid_description")
    media, params, encoding, machine = entity(structured)
    require(media == "message/" + kind and not params and encoding == "7bit", "invalid_machine_part")
    require(len(machine) <= MAX_MACHINE, "machine_too_large")
    if returned:
        media, params, _, original = entity(returned[0])
        require(media in ("message/rfc822", "text/rfc822-headers") and not params and original.strip(),
                "invalid_returned_part")
    else:
        require(kind == "delivery-status", "missing_returned_part")
    machine = machine.rstrip(b"\n")
    return dsn(machine) if kind == "delivery-status" else arf(machine)


def main():
    if sys.argv[1:] in (["-h"], ["--help"]):
        print(__doc__)
        return 0
    try:
        require(len(sys.argv) == 1, "invalid_arguments")
        report = parse_report(sys.stdin.buffer.read(MAX_BYTES + 1))
    except InvalidReport as error:
        print(json.dumps({"error": str(error)}), file=sys.stderr)
        return 2
    except OSError:
        print('{"error":"read_failed"}', file=sys.stderr)
        return 2
    print(json.dumps(report, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
