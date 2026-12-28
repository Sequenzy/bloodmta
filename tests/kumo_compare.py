#!/usr/bin/env python3
"""Check Static injection against local KumoMTA and BloodMTA, one at a time."""
import argparse
from contextlib import closing
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time

HELPERS = Path(__file__).resolve().parents[1] / "bench/mta"
sys.path.insert(0, str(HELPERS))
import load

POLICY = HELPERS / "results/deferred/dkim-stack/http-bundle/synthetic.lua"
HOST = "127.0.0.1"
SENDER = "sender@example.org"


def fixtures():
    """Serialize each request once, including the MIME boundary and UTF-8 bytes."""
    for deferred in (False, True):
        for count in (1, 2):
            key = f"static-{'deferred' if deferred else 'immediate'}-{count}"
            recipients = [{"email": f"{key}-{i}@recipient.test"} for i in range(count)]
            mail = EmailMessage(policy=policy.SMTP)
            mail["From"] = f"Sender <{SENDER}>"
            mail["To"] = "Readers <list@recipient.test>"
            mail["Subject"] = key + " {{ name }}"
            mail["Message-ID"] = f"<{key}@example.org>"
            mail["Date"] = "Fri, 25 Dec 2026 10:00:00 +0000"
            # Keep the MIME boundary's CRLF outside the decoded text when Kumo rebuilds multipart mail.
            mail.set_content("Привіт {{ name }}\n.\n.." + key + "\n", charset="utf-8",
                             cte="8bit" if count == 1 else "base64")
            if count == 2:
                mail.add_attachment(b"\x00\xff" + key.encode(), maintype="application", subtype="octet-stream",
                                    filename=f"{key}.bin")
            job = dict(template_dialect="Static", envelope_sender=SENDER, recipients=recipients,
                       content=mail.as_bytes().decode(), deferred_generation=deferred, deferred_spool=False)
            yield key, json.dumps(job, ensure_ascii=False).encode()


def request(port, path, headers, body=None):
    with closing(http.client.HTTPConnection(HOST, port, timeout=15)) as client:
        client.request("GET" if body is None else "POST", path, body, headers)
        with client.getresponse() as reply:
            data = reply.read()
            assert reply.status == 200, (path, reply.status, data[:500])
            assert reply.headers.get_content_type() == "application/json", path
            return json.loads(data)


def check_receipt(receipt, body, count, ids):
    assert receipt["state"] == "queued" and receipt["request_sha256"] == hashlib.sha256(body).hexdigest(), receipt
    values = receipt["message_ids"]
    assert isinstance(values, list) and len(values) == count, receipt
    for value in values:
        assert isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,19}", value) and int(value) < 2**64, receipt
        assert value not in ids, f"reused message ID {value}"
        ids.add(value)


def inject(port, cases, token):
    expected, ids = {}, set()
    auth = {"Authorization": "Bearer " + token} if token else {}
    for key, body in cases.items():
        job = json.loads(body)
        count = len(job["recipients"])
        headers = {"Content-Type": "application/json", **auth}
        if token:
            headers["Idempotency-Key"] = key
        result = request(port, "/api/inject/v1", headers, body)
        assert type(result["success_count"]) is int and type(result["fail_count"]) is int, result
        assert result == dict(success_count=0 if job["deferred_generation"] else count,
                              fail_count=0, failed_recipients=[], errors=[]), (key, result)
        if token:
            receipt = request(port, "/v1/submissions/" + key, auth)
            check_receipt(receipt, body, count, ids)
        for row in job["recipients"]:
            assert row["email"] not in expected, f"reused fixture address {row['email']}"
            expected[row["email"]] = job["content"].encode()
    return expected


def check_delivery(mail, expected):
    # SMTP may group RCPT commands or deliver recipients out of order.
    parser = BytesParser(policy=policy.default)
    remaining = expected.copy()
    for sender, recipients, raw in mail:
        assert sender == SENDER and recipients, (sender, recipients)
        actual = parser.parsebytes(raw)
        for to in recipients:
            assert to in remaining, f"unexpected or duplicate delivery to {to}"
            original = parser.parsebytes(remaining.pop(to))
            for name in ("From", "To", "Subject", "Message-ID", "Date", "MIME-Version"):
                assert actual.get_all(name) == original.get_all(name), (to, name, actual.get_all(name))
            for part, source in zip(actual.walk(), original.walk(), strict=True):
                assert part.get_content_type() == source.get_content_type(), to
                assert part.get_content_disposition() == source.get_content_disposition(), to
                assert part.get_filename() == source.get_filename(), to
                if not source.is_multipart():
                    assert part.get_content() == source.get_content(), f"changed MIME content for {to}"
                assert not part.defects, (to, part.defects)
    assert not remaining, f"missing deliveries to {list(remaining)}"


def configure(program, work, port, smtp, destination, token):
    if token is None:
        (work / "key0").write_bytes(load.signing_key())
        env = dict(os.environ, TRIAL_DIR=str(work), TRIAL_KEYS="1", TRIAL_HTTP=str(port), TRIAL_SMTP=str(destination))
        return [program, "--policy", POLICY], env
    config = work / "config.toml"
    config.write_text(f'''hostname = "mx.test"
listen = ["{HOST}:{smtp}"]
relay_from = []
spool = "./spool"
smart_host = "{HOST}"
remote_port = {destination}
outbound_tls = "off"
[api]
port = {port}
username = "demo"
token_sha256 = "{hashlib.sha256(token.encode()).hexdigest()}"
sender_domains = ["example.org"]
journal_receipts = true
kumo_static = true
''')
    return [program, "serve", config], None


def wait_for_delivery(process, sink, expected):
    deadline = time.monotonic() + 30
    while True:
        assert process.poll() is None, f"MTA exited during delivery with status {process.returncode}"
        if sink.error:
            raise sink.error
        with sink.lock:
            delivered = [to for _, recipients, _ in sink.mail for to in recipients]
        if len(delivered) >= len(expected):
            return
        if time.monotonic() >= deadline:
            raise TimeoutError(f"missing deliveries to {sorted(expected.keys() - set(delivered))}")
        time.sleep(0.02)


def run(program, work, sink, cases, token, submit):
    work.mkdir()
    with socket.socket() as http_socket, socket.socket() as smtp_socket:
        http_socket.bind((HOST, 0))
        smtp_socket.bind((HOST, 0))
        port = http_socket.getsockname()[1]
        command, env = configure(program, work, port, smtp_socket.getsockname()[1], sink.server_address[1], token)
    with (work / "log").open("w+b") as log:
        process = subprocess.Popen(command, cwd=work, env=env, stdout=log, stderr=log)
        try:
            load.wait_for(port, process)
            expected = submit(port, cases, token)
            wait_for_delivery(process, sink, expected)
            process.terminate()
            status = process.wait(timeout=15)
            assert status == 0, f"{work.name} exited with status {status}"
        except BaseException:
            if process.poll() is None:
                load.stop(process)
            log.seek(max(0, log.tell() - 3000))
            diagnostic = log.read().decode(errors="replace")
            print(diagnostic.replace(token, "[redacted]") if token else diagnostic, file=sys.stderr)
            raise
    return expected


def compare_servers(description, cases, submit, inspect):
    """Run each real server in isolation with its own sink, ports, spool and log."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--kumod", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--bloodmta", type=Path)
    mode.add_argument("--kumo-only", action="store_true", help="check the KumoMTA fixture alone")
    args = parser.parse_args()
    if not __debug__:
        parser.error("run without -O to enable all checks")
    programs = [("KumoMTA", args.kumod.resolve(strict=True), None)]
    if args.bloodmta:
        programs.append(("BloodMTA", args.bloodmta.resolve(strict=True), "bm1_" + secrets.token_hex(32)))
    os.umask(0o077)
    import e2e  # Creates the private work directory on import.

    class Sink(e2e.Receiver):
        daemon_threads = False  # Join SMTP handlers before checking for duplicate deliveries.
        error = None

        def get_request(self):
            peer, address = super().get_request()
            peer.settimeout(30)
            return peer, address

        def handle_error(self, request, client_address):
            self.error = sys.exception()

    try:
        for name, program, token in programs:
            with Sink(0) as sink:
                try:
                    expected = run(program, Path(e2e.WORK) / name, sink, cases, token, submit)
                finally:
                    sink.shutdown()
            if sink.error:
                raise sink.error
            details = inspect(sink.mail, expected)
            print(f"ok   {name}  {len(cases)} injections, {len(expected)} recipients"
                  + (f", {len(cases)} native receipts" if token else ""), flush=True)
            for detail in details or ():
                print("     " + detail, flush=True)
    finally:
        shutil.rmtree(e2e.WORK)


if __name__ == "__main__":
    compare_servers(__doc__, dict(fixtures()), inject, check_delivery)
