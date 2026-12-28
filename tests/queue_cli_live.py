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
    for secret in (lab.ADMIN, lab.TOKEN, "held@target.test", "ready@target.test"):
        assert secret.encode() not in run.stdout + run.stderr
    assert run.returncode == expected, run.returncode
    return json.loads(run.stderr if expected else run.stdout)


def exercise():
    with lab.Receiver(0) as sink:
        relay = lab.ApiMta("cli", sink.server_address[1], extra=lab.CONFIG)
        wide = lab.rule("suspend", "60s", domain="target.test")
        exact = cli("hold", "scheduled", lab.QUEUE, "60", "review")["id"]
        lab.submit("held")
        assert cli("inspect", "scheduled", lab.QUEUE)["held"] == 1
        assert cli("resume", "scheduled", lab.QUEUE, wide, expected=1)["code"] == "no_exact_hold"
        assert cli("resume", "scheduled", lab.QUEUE, exact) == {"removed": exact}
        assert [r["id"] for r in cli("list", "scheduled")] == [wide]
        assert not sink.mail
        lab.resume("suspend", wide)
        assert sink.wait_for(1)[0][1] == ["held@target.test"]
        ready = cli("hold", "ready", lab.READY, "60", "maintenance")["id"]
        lab.submit("ready")
        lab.eventually(lambda: f'ready_count{{service="smtp_client:{lab.READY}"}} 1\n' in lab.admin("/metrics"))
        assert cli("inspect", "ready", lab.READY)["held"] == 1
        assert cli("resume", "ready", lab.READY, ready) == {"removed": ready}
        assert sink.wait_for(2)[1][1] == ["ready@target.test"]
        relay.stop()
        relay.log.close()
    print("Queue CLI verified scheduled and ready holds, exact removal and two loopback deliveries")


if __name__ == "__main__":
    try:
        exercise()
    finally:
        lab.cleanup_servers()
        shutil.rmtree(lab.WORK)
