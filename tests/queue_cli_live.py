#!/usr/bin/env python3
"""Exercise the CLI against an isolated relay, spool and SMTP receiver."""
import json
from pathlib import Path
import shutil
import subprocess
import sys

if not __debug__:
    sys.exit("run without -O to enable delivery checks")

import queue_admin as lab


CLIENT = Path(__file__).resolve().parents[1] / "tools" / "queue_cli.py"
LONG_DOMAIN = ("a" * 63 + ".") * 3 + "b" * 56 + ".test"
LONG_RECIPIENT = f"restart@{LONG_DOMAIN}"


def cli(*args, expected=0):
    run = subprocess.run([sys.executable, "-B", CLIENT, "--port", str(lab.PORT), *args],
                         env={"BLOODMTA_ADMIN_TOKEN": lab.ADMIN}, capture_output=True, timeout=15)
    for secret in (lab.ADMIN, lab.TOKEN, "held@target.test", "ready@target.test", "fallback@target.test", LONG_RECIPIENT):
        assert secret.encode() not in run.stdout + run.stderr
    assert run.returncode == expected, run.returncode
    return json.loads(run.stderr if expected else run.stdout)


def maximum_queue(relay, sink):
    # Both labels expand under URL encoding. The domain begins after byte 512.
    campaign, tenant = "|" * 255, "t" + "|" * 254
    queue = f"{campaign}:{tenant}@{LONG_DOMAIN}"
    assert len(queue) == 765
    uid = cli("hold", "scheduled", queue, "300", "restart")["id"]
    payload = {"envelope_sender": "ann@example.org", "recipients": [{"email": LONG_RECIPIENT}],
               "content": {"subject": "job", "text": "restart"},
               "queue_campaign": campaign, "queue_tenant": tenant}
    assert lab.request(lab.POST, json.dumps(payload).encode(), "restart")[0] == 201
    counts = dict(queue_name=queue, num_scheduled=1, held=1, delayed_metric=0)
    assert cli("inspect", "scheduled", queue) == counts
    relay.stop()
    relay.log.close()
    relay.start()
    assert cli("inspect", "scheduled", queue) == counts
    sibling = queue.replace("b.test", "c.test")
    assert cli("resume", "scheduled", sibling, uid, expected=1)["code"] == "no_exact_hold"
    assert len(sink.mail) == 3
    assert cli("resume", "scheduled", queue, uid) == {"removed": uid}
    assert sink.wait_for(4)[3][1] == [LONG_RECIPIENT]


def exercise():
    with lab.Receiver(0) as sink:
        username = "Ops+US@example.org"
        config = lab.CONFIG.replace('username = "demo"', f'username = "{username}"')
        relay = lab.ApiMta("cli", sink.server_address[1], extra=config)
        # A username can appear in the visible queue name but isn't a tenant label.
        lab.admin("suspend", {"tenant": username, "reason": "review"}, status=400)
        queue = f"pool|1:{username}@target.test"
        fallback = cli("hold", "scheduled", queue, "60", "review")["id"]
        wide = lab.rule("suspend", "60s", domain="target.test")
        exact = cli("hold", "scheduled", lab.QUEUE, "60", "review")["id"]
        lab.submit("held")
        payload = {"envelope_sender": "ann@example.org", "recipients": [{"email": "fallback@target.test"}],
                   "content": {"subject": "job", "text": "fallback"}, "queue_campaign": "pool|1"}
        assert lab.request(lab.POST, json.dumps(payload).encode(), "fallback")[0] == 201
        assert cli("inspect", "scheduled", lab.QUEUE)["held"] == 1
        assert cli("resume", "scheduled", lab.QUEUE, wide, expected=1)["code"] == "no_exact_hold"
        assert cli("resume", "scheduled", lab.QUEUE, exact) == {"removed": exact}
        assert {r["id"]: r["selector"] for r in cli("list", "scheduled")} == {
            fallback: {"queue_names": [queue]}, wide: {"domain": "target.test"}}
        assert not sink.mail
        lab.resume("suspend", wide)
        assert sink.wait_for(1)[0][1] == ["held@target.test"]
        assert cli("inspect", "scheduled", queue)["held"] == 1
        assert cli("resume", "scheduled", queue, fallback) == {"removed": fallback}
        assert sink.wait_for(2)[1][1] == ["fallback@target.test"]
        ready = cli("hold", "ready", lab.READY, "60", "maintenance")["id"]
        lab.submit("ready")
        lab.eventually(lambda: f'ready_count{{service="smtp_client:{lab.READY}"}} 1\n' in lab.admin("/metrics"))
        assert cli("inspect", "ready", lab.READY)["held"] == 1
        assert cli("resume", "ready", lab.READY, ready) == {"removed": ready}
        assert sink.wait_for(3)[2][1] == ["ready@target.test"]
        maximum_queue(relay, sink)
        relay.stop()
        relay.log.close()
    print("Queue CLI verified scheduled and ready holds, restart, exact removal and four loopback deliveries")


if __name__ == "__main__":
    try:
        exercise()
    finally:
        lab.cleanup_servers()
        shutil.rmtree(lab.WORK)
