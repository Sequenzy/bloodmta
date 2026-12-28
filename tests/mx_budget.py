#!/usr/bin/env python3
"""Drain a stalled direct MX backlog on loopback. Usage: tests/mx_budget.py BINARY"""
from collections import Counter
import json
import shutil
import smtplib
import threading
import time

from e2e import FakeDns, Mta, Receiver, WORK, cleanup_servers, message


DOMAINS = [f"d{i}.test" for i in range(512)]
RECIPIENTS = [f"u@{domain}" for domain in DOMAINS]


class GatedDns(FakeDns):
    def __init__(self):
        self.started = threading.Event()
        self.release = threading.Event()
        zones = {(name, "MX"): [(10, "mx.test")] for name in DOMAINS}
        zones.update({("mx.test", "A"): ["127.0.0.1"], ("mx.test", "AAAA"): []})
        super().__init__(zones)

    def answer(self, query, tcp):
        self.started.set()
        self.release.wait()
        return super().answer(query, tcp)


def exercise(local):
    dns = GatedDns()
    with Receiver(0) as sink:
        m = Mta(f"mx-{local}", sink.server_address[1], dns=dns.port, local=str(local).lower(),
                top="max_outbound = 4\n")
        try:
            with smtplib.SMTP("127.0.0.1", m.port, timeout=10) as client:
                # More destinations than either DNS channel can hold. Acceptance
                # and shutdown must still work while the resolver is stalled.
                for i in range(0, len(RECIPIENTS), 64):
                    assert not client.sendmail("", RECIPIENTS[i:i + 64], message("lookup backlog"))
                assert dns.started.wait(2)
                assert client.noop()[0] == 250
                assert not sink.connections
            if local:
                m.stop()
                m.log.close()
                assert not sink.connections
                m.start()
            dns.release.set()
            # The null reverse path suppresses return mail for a rejected route.
            terminal = "delivered" if local else "dropped"
            deadline = time.monotonic() + 30
            while True:
                try:
                    if len(m.events(terminal)) >= len(RECIPIENTS):
                        break
                except json.JSONDecodeError:
                    pass  # The writer may still be appending the last line.
                assert time.monotonic() < deadline and m.process.poll() is None, m.text()[-1200:]
                time.sleep(.025)
            m.stop()
            assert Counter(e["to"] for e in m.events(terminal)) == Counter(RECIPIENTS)
            assert len(m.events("accepted")) == len(RECIPIENTS)
            assert not m.events("bounced") and not m.events("dropped" if local else "delivered")
            assert {name for name, kind, _ in dns.log if kind == "MX"} == set(DOMAINS)
            if local:
                assert Counter(rcpt for _, group, _ in sink.mail for rcpt in group) == Counter(RECIPIENTS)
                assert all(body.endswith(message("lookup backlog").encode()) for _, _, body in sink.mail)
            else:
                assert not sink.connections and not sink.mail
                assert all("have no address" in e["why"] for e in m.events("dropped"))
        finally:
            dns.release.set()
            cleanup_servers()
            m.log.close()
            sink.shutdown()
    print(f"ok   {len(RECIPIENTS)} stalled MX queues, {terminal}, {sink.connections} loopback connections")


if __name__ == "__main__":
    try:
        exercise(False)
        exercise(True)
    finally:
        cleanup_servers()
        shutil.rmtree(WORK)
