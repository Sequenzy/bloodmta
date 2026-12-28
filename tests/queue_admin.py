#!/usr/bin/env python3
"""Exercise the private queue-admin API against a real spool and loopback sink."""
import hashlib
import http.client
import json
from pathlib import Path
import secrets
import shutil
import signal
import subprocess
import time
from urllib.parse import urlencode
from uuid import UUID

from api import ApiMta, DIGEST, PORT, POST, TOKEN, request
from e2e import BIN, WORK, Receiver, cleanup_servers

ADMIN = "bm1_" + secrets.token_hex(32)
ADMIN_HASH = hashlib.sha256(ADMIN.encode()).hexdigest()
CONFIG = f"""
[api]
port = {PORT}
username = "demo"
token_sha256 = "{DIGEST}"
sender_domains = ["example.org"]
journal_receipts = true
admin_token_sha256 = "{ADMIN_HASH}"
queue_labels = true
expire_campaign = "expire-fast"
"""
QUEUE = "pool:route@target.test"
SELECTOR = {"campaign": "pool", "tenant": "route", "domain": "target.test"}
# SuspendV1Request and BounceV1Request serialize all absent fields as null.
KUMO_EXACT = {"campaign": None, "tenant": None, "domain": None, "queue_names": [QUEUE]}
READY = "unspecified->smart-host@smtp_client"


def admin(action, data=None, *, delete=False, token=ADMIN, status=200, **query):
    path = action if action.startswith("/") else f"/api/admin/{action}/v1"
    if query:
        path += "?" + urlencode(query)
    headers = {"Content-Type": "application/json", "Authorization": "Bearer " + token}
    body = data if data is None or isinstance(data, bytes) else json.dumps(data).encode()
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=5)
    try:
        conn.request("DELETE" if delete else "POST" if body else "GET", path, body, headers)
        with conn.getresponse() as r:
            raw = r.read()
            assert r.status in (status if isinstance(status, tuple) else (status,)), (path, status, r.status, raw)
            assert all(secret.encode() not in raw for secret in (ADMIN, TOKEN))
            return raw.decode() if path == "/metrics" and status == 200 else json.loads(raw)
    finally:
        conn.close()


def submit(key, campaign="pool", tenant="route", status=201):
    payload = {"envelope_sender": "ann@example.org", "recipients": [{"email": f"{key}@target.test"}],
               "content": {"subject": f"job {key}", "text": key},
               "queue_campaign": campaign, "queue_tenant": tenant}
    got, body = request(POST, json.dumps(payload).encode(), key)
    assert got == status, (got, body)
    if got in (200, 201):
        return body["message_ids"][0]


def rule(kind, seconds="20s", **select):
    result = admin(kind, dict(select, reason="test", duration=seconds))
    uid = result["id"]
    assert str(UUID(uid)) == uid
    return uid


def resume(kind, uid):
    admin(kind, {"id": uid}, delete=True)


def eventually(test):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if test():
            return
        time.sleep(0.04)
    raise AssertionError("timed out")


def check_label_restore(mta, sink, old_image, old_marker):
    """A missing or stale override must never release the destination hold."""
    image = Path(mta.dir, "spool", "admin-labels-v1")
    marker = image.with_suffix(".required")
    before = len(sink.mail)

    def refused():
        proc = subprocess.run([BIN, "serve", mta.config], timeout=5, capture_output=True)
        assert proc.returncode != 0 and len(sink.mail) == before

    for path, old in ((image, old_image), (marker, old_marker)):
        assert path.stat().st_mode & 0o777 == 0o600
        saved = path.with_name(path.name + ".saved")
        path.rename(saved)
        refused()
        path.symlink_to(saved)
        refused()
        path.unlink()
        path.hardlink_to(saved)
        refused()
        path.unlink()
        saved.rename(path)
        path.chmod(0o644)
        refused()
        path.chmod(0o600)
        original = path.read_bytes()
        assert old != original
        path.write_bytes(original[:-1])
        refused()
        path.write_bytes(old)
        refused()
        path.write_bytes(original)


def other_body_limits():
    def padded(data, size):
        return json.dumps(data).encode().ljust(size)

    limit = 16 * 1024
    ready = {"name": READY, "reason": "test"}
    rebind = {"domain": "target.test", "data": {"campaign": "new"}, "reason": "test"}
    for kind, body in (("suspend-ready-q", ready), ("rebind", rebind)):
        admin(kind, padded(body, limit + 1), status=400)
    assert admin("suspend-ready-q") == []
    assert admin("rebind", padded(rebind, limit)) == {"rebound": 0}
    for kind in ("suspend-ready-q", "suspend", "bounce"):
        body = ready if kind == "suspend-ready-q" else {"domain": "target.test", "reason": "test"}
        uid = admin(kind, padded(body, limit))["id"]
        admin(kind, padded({"id": uid}, limit + 1), delete=True, status=400)
        assert [row["id"] for row in admin(kind)] == [uid]
        admin(kind, padded({"id": uid}, limit), delete=True)
        assert admin(kind) == []


def large_rules():
    domain = ".".join(["a" * 63] * 3 + ["b" * 61])
    names = [f"{'c' * 255}:{'t' * 253}{i:02d}@{domain}" for i in range(64)]
    assert all(len(q) == 765 for q in names)
    payload = dict(queue_names=names, reason="x" * 512, duration="10m")
    for kind in ("suspend", "bounce"):
        # Leave space for the bounce counters, even before the first cancellation.
        ids = []
        for _ in range(24):
            reply = admin(kind, payload, status=(200, 503))
            if "id" not in reply:
                assert reply["code"] == "rule_limit"
                break
            ids.append(reply["id"])
        else:
            raise AssertionError("no list budget enforced")
        assert len(ids) >= (10 if kind == "bounce" else 20)
        rows = admin(kind)
        assert [row["id"] for row in rows] == ids and all(row["queue_names"] == names for row in rows)
        resume(kind, ids.pop())
        ids.append(admin(kind, payload)["id"])
        for uid in ids:
            resume(kind, uid)
        assert admin(kind) == []


def exercise():
    with Receiver(0) as sink:
        m = ApiMta("admin", sink.server_address[1], extra=CONFIG)
        admin("/metrics", token=TOKEN, status=401)
        admin("ready-q-states", token=TOKEN, status=401)
        assert admin("ready-q-states") == {"states_by_ready_queue": {}}
        assert admin("ready-q-states", queues=READY) == {"states_by_ready_queue": {}}
        admin("ready-q-states", queues="", status=400)
        admin("ready-q-states", queues=f"{READY},{READY}", status=400)
        admin("suspend", {"reason": "x", **SELECTOR}, token=TOKEN, status=401)
        assert request("/v1/health", token=ADMIN)[0] == 401
        admin("inspect-message", status=400)
        admin("inspect-message", id="1", status=404)
        admin("inspect-sched-q", status=400)
        for malformed in ({"reason": "empty"}, {"reason": "broad", "domains": ["target.test"]},
                          {"domain": "", "reason": "empty"}, {"domain": "target.test", "reason": "x", "duration": "0s"},
                          {"domain": "target.test", "reason": "x", "queue_names": [QUEUE]},
                          {"domain": "target.test", "reason": "x", "queue_names": []},
                          {"tenant": None, "domain": "target.test", "reason": "x"},
                          {**KUMO_EXACT, "reason": "x", "queue_names": []},
                          {**KUMO_EXACT, "reason": "x", "queue_names": None},
                          {**KUMO_EXACT, "reason": "x", "campaign": "pool"},
                          {**KUMO_EXACT, "reason": "x", "duration": "1day 1ms"},
                          {**KUMO_EXACT, "reason": "x", "duration": 0.0001},
                          {**KUMO_EXACT, "reason": "x", "duration": 0},
                          {**KUMO_EXACT, "reason": "x", "suppress_logging": True},
                          {"campaign": None, "tenant": None, "domain": None, "reason": "all"},
                          {"tenant": None, "domain": None, "queue_names": [QUEUE], "reason": "x"},
                          b'{"domain":"x.test","domain":"y.test","reason":"x"}'):
            admin("bounce", malformed, status=400)
            admin("suspend", malformed, status=400)
        assert admin("bounce") == []
        assert admin("suspend") == []
        other_body_limits()
        large_rules()
        submit("forbidden", campaign="expire-fast", status=422)
        first = rule("suspend", 90.125, **SELECTOR)
        second = rule("suspend", "1m 30s", **KUMO_EXACT)
        assert admin("suspend")[1]["queue_names"] == [QUEUE]
        a = submit("held")
        # A null tenant or empty list must never widen an action to the entire domain.
        admin("rebind", {"domain": "target.test", "tenant": None, "data": {"campaign": "new"},
                         "reason": "invalid"}, status=400)
        admin("bounce", {"queue_names": [], "domain": "target.test", "reason": "invalid"}, status=400)
        assert admin("bounce") == []
        submit("other", tenant="sibling")
        assert sink.wait_for(1)[0][1] == ["other@target.test"]
        assert admin("inspect-message", id=a)["message"]["recipient"] == "held@target.test"
        summary = admin("inspect-sched-q", queue_name=QUEUE)
        assert summary["messages"][0]["id"] == a and summary["num_scheduled"] == summary["held"] == 1
        assert admin("inspect-sched-q", queue_name=QUEUE, limit=0)["messages"] == []
        assert f'scheduled_count{{queue="{QUEUE}"}} 1\n' in admin("/metrics")
        resume("suspend", first)
        assert len(admin("suspend")) == 1 and len(sink.mail) == 1
        bounce = rule("bounce", **SELECTOR, routing_domain=None, suppress_logging=False)
        eventually(lambda: admin("bounce")[0]["total_bounced"] == 1)
        admin("inspect-message", id=a, status=404)
        assert submit("held", status=200) == a
        submit("future")
        eventually(lambda: admin("bounce")[0]["total_bounced"] == 2)
        assert admin("bounce")[0]["bounced"] == {QUEUE: 2}
        resume("bounce", bounce)
        resume("suspend", second)
        assert len(m.events("admin_bounce")) == 2
        ready_id = rule("suspend-ready-q", "1m 30s 500ms", name=READY)
        submit("ready")
        eventually(lambda: f'ready_count{{service="smtp_client:{READY}"}} 1\n' in admin("/metrics"))
        ready = admin("inspect-ready-q", queue_name=READY)
        assert ready["messages"][0]["message"]["recipient"] == "ready@target.test"
        assert "scheduled_queue_names" not in ready
        assert ready["protocol"] == "smtp_client" and ready["egress_source"] == "unspecified"
        assert ready["state"]["ready_count"] == 1 and ready["state"]["suspended"]["id"] == ready_id
        assert admin("inspect-ready-q", queue_name=READY, include_scheduled_queues="true")["scheduled_queue_names"] == [QUEUE]
        admin("inspect-ready-q", queue_name=READY, include_scheduled_queues="1", status=400)
        admin("inspect-sched-q", queue_name=QUEUE, include_scheduled_queues="true", status=400)
        assert len(sink.mail) == 1
        resume("suspend-ready-q", ready_id)
        assert sink.wait_for(2)[-1][1] == ["ready@target.test"]
        rule("suspend", "1s", **SELECTOR)
        submit("ttl")
        assert sink.wait_for(3)[-1][1] == ["ttl@target.test"]
        assert admin("suspend") == []
        persisted = rule("suspend", domain="target.test")
        removed = submit("expire")
        expire = {"data": {"campaign": "expire-fast"}, "reason": "expire", "always_flush": True}
        admin("rebind", {**expire, "domain": "target.test"}, status=400)
        assert admin("rebind", {**expire, **SELECTOR}) == {"rebound": 1}
        admin("inspect-message", id=removed, status=404)
        assert len(m.events("expired")) == 1
        moved = submit("move")
        for flag in ("suppress_logging", "trigger_rebind_event"):
            admin("rebind", {**SELECTOR, "data": {"campaign": "other"},
                             "reason": "unsupported", flag: True}, status=400)
        assert admin("rebind", {**SELECTOR, "data": {"campaign": "staging"},
                                "reason": "temporary label", "routing_domain": None, "always_flush": False,
                                "trigger_rebind_event": False, "suppress_logging": False}) == {"rebound": 1}
        image = Path(m.dir, "spool", "admin-labels-v1")
        old_image = image.read_bytes()
        old_marker = image.with_suffix(".required").read_bytes()
        destination = rule("suspend", "2m", campaign="new")
        assert admin("rebind", {**SELECTOR, "campaign": "staging", "data": {"campaign": "new", "tenant": "next"},
                                "reason": "manual hold"}) == {"rebound": 1}
        assert admin("inspect-message", id=moved)["message"]["meta"] == {"campaign": "new", "tenant": "next"}
        assert admin("inspect-sched-q", queue_name="new:next@target.test")["messages"][0]["id"] == moved
        resume("suspend", persisted)
        assert len(sink.mail) == 3
        m.stop(signal.SIGKILL)
        m.log.close()
        check_label_restore(m, sink, old_image, old_marker)
        sink.rules["move@target.test"] = ["451 4.7.0 try later"] * 100
        m.start()
        assert submit("move", status=200) == moved
        assert submit("held", status=200) == a
        assert [item["id"] for item in admin("suspend")] == [destination]
        assert admin("inspect-sched-q", queue_name="new:next@target.test")["held"] == 1
        assert not m.events("deferred")
        resume("suspend", destination)
        eventually(lambda: len(m.events("deferred")) > 0)
        rule("suspend", campaign="new")
        assert admin("inspect-message", id=moved)["message"]["meta"]["campaign"] == "new"
        exact = {**KUMO_EXACT, "queue_names": ["new:next@target.test"], "routing_domain": None,
                 "suppress_logging": False, "reason": "test"}
        reply = admin("bounce", exact)
        bounce = reply["id"]
        assert str(UUID(bounce)) == bounce and reply["bounced"] == {} and reply["total_bounced"] == 0
        eventually(lambda: admin("bounce")[0]["total_bounced"] == 1)
        row, = admin("bounce")
        assert row["queue_names"] == exact["queue_names"] and row["bounced"] == {"new:next@target.test": 1}
        resume("bounce", bounce)
        m.stop()
        m.log.close()
        m.start()
        admin("inspect-message", id=moved, status=404)
        assert len(sink.mail) == 3
        assert len(m.events("admin_bounce")) == 3
        m.stop()
        m.log.close()
        assert TOKEN not in m.text() and ADMIN not in m.text()
        labels = Path(m.dir, "spool", "admin-labels-v1")
        labels.write_bytes(labels.read_bytes()[:-1])
        refused = subprocess.run([BIN, "serve", m.config], timeout=5, capture_output=True)
        assert refused.returncode != 0
    print("Queue controls, independent credentials, expiry, restart, delayed bounce and receipt replay passed")


if __name__ == "__main__":
    try:
        exercise()
    finally:
        cleanup_servers()
        shutil.rmtree(WORK)
