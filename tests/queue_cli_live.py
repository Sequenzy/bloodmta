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


def cli(*args, expected=0):
    run = subprocess.run([sys.executable, "-B", CLIENT, "--port", str(lab.PORT), *args],
                         env={"BLOODMTA_ADMIN_TOKEN": lab.ADMIN}, capture_output=True, timeout=15)
    for secret in (lab.ADMIN, lab.TOKEN, "held@target.test", "ready@target.test", "fallback@target.test"):
        assert secret.encode() not in run.stdout + run.stderr
    assert run.returncode == expected, run.returncode
    return json.loads(run.stderr if expected else run.stdout)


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
        relay.stop()
        relay.log.close()
    print("Queue CLI verified scheduled and ready holds, exact removal and three loopback deliveries")


if __name__ == "__main__":
    try:
        exercise()
    finally:
        lab.cleanup_servers()
        shutil.rmtree(lab.WORK)
