#!/usr/bin/env python3
"""Check Kumo monitoring wire shapes, scheduler counts and SMTP attempts on loopback."""
from datetime import datetime, timezone
import http.client
import json
import re
import shutil
import signal
import socket
import sys
import time

if not __debug__:
    sys.exit("run without -O to enable monitoring checks")

import queue_admin as lab
from e2e import message


MACHINE = "/api/machine-info"
READY = "smtp_client:" + lab.READY


def machine(start):
    info = lab.admin(MACHINE)
    assert info["process_kind"] == "bloodmta" and info["version"] == "BloodMTA experimental"
    stamp = datetime.fromisoformat(info["online_since"].replace("Z", "+00:00"))
    assert stamp.tzinfo == timezone.utc and start - 0.001 <= stamp.timestamp() <= time.time()
    for key in ("node_id", "hostname", "mac_address", "platform", "distribution", "os_version",
                "cpu_brand", "fingerprint"):
        assert info[key] == ""
    assert info["kernel_version"] is None and info["container_runtime"] is None
    for key in ("num_cores", "total_memory_bytes"):
        assert type(info[key]) is int and info[key] == 0
    return info


def kumo_get(path):
    """Reproduce the Rust client's JSON unit body with the required admin header."""
    conn = http.client.HTTPConnection("127.0.0.1", lab.PORT, timeout=5)
    try:
        conn.request("GET", path, b"null", {"Content-Type": "application/json",
                                           "Authorization": "Bearer " + lab.ADMIN})
        with conn.getresponse() as response:
            data = response.read()
            assert response.status == 200 and len(data) == int(response.getheader("Content-Length"))
            if path == MACHINE:
                assert response.getheader("Content-Type") == "application/json"
                return json.loads(data)
            assert response.getheader("Content-Type") == "text/plain; version=0.0.4; charset=utf-8"
            return data.decode()
    finally:
        conn.close()


def samples():
    # Kumo's streaming parser selects the last TYPE and reads complete LF-delimited
    # lines. Require one series per label value, matching the client's lookup keys.
    text = lab.admin("/metrics")
    assert text.endswith("\n") and "\r" not in text and len(text.encode()) <= 1 << 20
    for secret in ("ann@example.org", "alice@second.test", "soft@target.test", "hard@target.test",
                   "mx.bloodmta.test", "127.0.0.1", "451 try again", "550 denied"):
        assert secret not in text
    current = None
    result = {}
    for line in text.splitlines():
        if line.startswith("# TYPE "):
            _, _, current, kind = line.split()
            assert current not in result
            assert kind == ("counter" if current.startswith("total_messages_") else "gauge")
            result[current] = {}
            continue
        name, label, value, count = re.fullmatch(r'(\w+)(?:\{(\w+)="([^"]*)"\})? (\d+)', line).groups()
        assert name == current and value not in result[name]
        if name == "scheduled_count":
            assert label == "queue"
        elif name.endswith("_by_provider"):
            assert label == "provider"
        elif name.startswith("total_messages_") or name in ("ready_count", "connection_count"):
            assert label == "service"
        result[name][value] = int(count)
    return result


def shared_site():
    # Leave the sockets waiting for a greeting. Three queues share one
    # connection. A different provider uses a second one at the same MX.
    with socket.create_server(("127.0.0.1", 0)) as blocked:
        config = lab.CONFIG + """
[[provider]]
name = "group"
domains = ["target.test", "second.test"]
connections = 1
"""
        relay = lab.ApiMta("monitor-shared", blocked.getsockname()[1], extra=config)
        lab.submit("first")
        lab.submit("second", tenant="other")
        relay.send("ann@example.org", ["alice@second.test", "bob@unmatched.test"], message("fanout"))
        with socket.create_connection(("127.0.0.1", relay.port), 5) as inbound:
            with inbound.makefile("rb") as stream:
                assert stream.readline().startswith(b"220 ")
            lab.eventually(lambda: samples()["connection_count"] == {"esmtp_listener": 1, "smtp_client": 2, READY: 2})
            view = samples()
            assert view["connection_count"] == {"esmtp_listener": 1, "smtp_client": 2, READY: 2}
            assert view["connection_count_by_provider"] == {"group": 1, "smart-host": 1}
            assert view["ready_count"] == {"smtp_client": 4, READY: 4}
            assert view["scheduled_count_total"] == {None: 4}
            assert view["scheduled_count"] == {lab.QUEUE: 1, "pool:other@target.test": 1,
                                               "second.test": 1, "unmatched.test": 1}
            assert view["queued_count_by_provider"] == {"group": 3, "smart-host": 1}
            assert view["total_messages_received"] == {"http_listener": 2, "esmtp_listener": 2}
            assert view["total_messages_delivered"] == {"smtp_client": 0}
            native = lab.request("/v1/metrics")[1]
            assert b"blodmta_queued_messages 4\n" in native
            assert b"target.test" not in native and b"provider" not in native and b"total_messages_" not in native
        relay.stop(signal.SIGKILL)
        relay.log.close()


def outcomes():
    with lab.Receiver(0) as sink:
        start = time.time()
        relay = lab.ApiMta("monitor-outcomes", sink.server_address[1], extra=lab.CONFIG)
        for endpoint in (MACHINE, "/metrics"):
            assert lab.request(endpoint, token=None)[0] == 401
            lab.admin(endpoint, token=lab.TOKEN, status=401)
            assert lab.request(endpoint, key="unused", token=lab.ADMIN)[0] == 400
        info = machine(start)
        assert kumo_get(MACHINE) == info
        assert "scheduled_count_total 0\n" in kumo_get("/metrics")
        sink.rules["soft@target.test"] = ["451 try again"]
        sink.rules["hard@target.test"] = ["550 denied"]
        original = lab.submit("soft")
        assert lab.submit("soft", status=200) == original
        relay.send("ann@example.org", ["hard@target.test"], message("reject"))
        # The internally generated DSN is delivered but was never received on a listener.
        assert sorted(row[1] for row in sink.wait_for(2)) == [["ann@example.org"], ["soft@target.test"]]
        lab.eventually(lambda: samples()["total_messages_delivered"]["smtp_client"] == 2)
        view = samples()
        assert view["total_messages_received"] == {"http_listener": 1, "esmtp_listener": 1}
        assert view["total_messages_fail"] == view["total_messages_transfail"] == {"smtp_client": 1}
        assert view["scheduled_count_total"] == {None: 0}
        assert view["scheduled_count"] == view["queued_count_by_provider"] == {}
        assert machine(start) == info
        relay.stop()
        relay.log.close()
        start = time.time()
        relay.start()
        assert machine(start)["online_since"] != info["online_since"]
        assert lab.submit("soft", status=200) == original
        view = samples()
        assert view["total_messages_received"] == {"http_listener": 0, "esmtp_listener": 0}
        for family in ("total_messages_delivered", "total_messages_fail", "total_messages_transfail"):
            assert view[family] == {"smtp_client": 0}
        relay.stop()
        relay.log.close()


if __name__ == "__main__":
    try:
        shared_site()
        outcomes()
        print("Kumo-style queue, provider and SMTP metrics, credentials and redacted process information passed")
    finally:
        lab.cleanup_servers()
        shutil.rmtree(lab.WORK)
