#!/usr/bin/env python3
"""Crash-replay temporary queue controls against a local test spool and sink."""
from pathlib import Path
import shutil
import signal
import subprocess

from api import ApiMta
from e2e import BIN, WORK, Receiver, cleanup_servers
from queue_admin import CONFIG, QUEUE, READY, SELECTOR, admin, eventually, resume, rule, submit


def kill(mta):
    mta.stop(signal.SIGKILL)
    mta.log.close()


def exercise():
    with Receiver(0) as sink:
        mta = ApiMta("admin-crash", sink.server_address[1], extra=CONFIG)
        spool = Path(mta.dir, "spool")
        snapshot = spool / "admin-rules-v1"
        marker = spool / "admin-rules-v1.required"
        # A stale snapshot used to silently revive this deleted bounce
        # and remove the hold protecting the later submission.
        deleted = rule("bounce", "2m", **SELECTOR)
        stale = {path: path.read_bytes() for path in (snapshot, marker)}
        resume("bounce", deleted)
        scheduled = rule("suspend", "2m", **SELECTOR)
        ready = rule("suspend-ready-q", "2m", name=READY)
        message = submit("held")
        before = admin("suspend")[0]
        kill(mta)
        assert before["id"] == scheduled
        for path in (snapshot, marker):
            assert path.stat().st_mode & 0o777 == 0o600
        # A missing snapshot, truncated bytes, loose permissions, mismatched
        # marker or symlink must never silently open an unrestricted spool.
        def refused():
            check = subprocess.run([BIN, "serve", mta.config], timeout=4, capture_output=True)
            assert check.returncode != 0 and not sink.mail

        for path in (snapshot, marker):
            saved = path.with_suffix(".backup") if path == snapshot else path.with_suffix(".other")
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
            assert stale[path] != original
            path.write_bytes(original[:-1])
            refused()
            path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
            refused()
            path.write_bytes(stale[path])
            refused()
            path.write_bytes(original)
        mta.start()
        assert admin("bounce") == []
        after = admin("suspend")[0]
        assert before["expires"] == after["expires"] and after["id"] == scheduled
        assert admin("inspect-sched-q", queue_name=QUEUE)["held"] == 1
        assert submit("held", status=200) == message
        resume("suspend", scheduled)
        kill(mta)
        mta.start()
        assert admin("suspend") == [] and admin("suspend-ready-q")[0]["id"] == ready
        eventually(lambda: admin("inspect-ready-q", queue_name=READY)["state"]["ready_count"] == 1)
        assert not sink.mail
        cancel = rule("bounce", "2m", **SELECTOR)
        eventually(lambda: admin("bounce")[0]["total_bounced"] == 1)
        kill(mta)
        mta.start()
        assert admin("bounce")[0]["id"] == cancel
        assert admin("bounce")[0]["bounced"] == {QUEUE: 1}
        assert submit("held", status=200) == message
        admin("inspect-message", id=message, status=404)
        submit("next")
        eventually(lambda: admin("bounce")[0]["total_bounced"] == 2)
        kill(mta)
        mta.start()
        assert admin("bounce")[0]["bounced"] == {QUEUE: 2}
        resume("bounce", cancel)
        resume("suspend-ready-q", ready)
        kill(mta)
        # An empty set after a successful deletion must still be witnessed.
        saved = marker.with_suffix(".backup")
        marker.rename(saved)
        refused()
        saved.rename(marker)
        empty = snapshot.read_bytes()
        snapshot.write_bytes(stale[snapshot])
        refused()
        snapshot.write_bytes(empty)
        mta.start()
        assert not admin("bounce") and not admin("suspend-ready-q")
        submit("released")
        assert [recipients for _, recipients, _ in sink.wait_for(1)] == [["released@target.test"]]
        mta.stop()
        mta.log.close()
    print("ok   5 SIGKILLs, 16 unsafe restores rejected, overlapping rules, cancellation totals, deletion and replay")


if __name__ == "__main__":
    try:
        exercise()
    finally:
        cleanup_servers()
        shutil.rmtree(WORK)
