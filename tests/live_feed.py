#!/usr/bin/env python3
"""Forward committed events over loopback across a relay crash and verify an independent export."""
from contextlib import ExitStack, closing, contextmanager
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import time

from api import BASE, PORT, TOKEN, WORK
from queue_admin import ADMIN, ADMIN_HASH, admin, eventually
from retained_crash import (HOST, PERMANENT, TEMPORARY, TOOLS, Peer, address, configure,
                            drained, history, replay, serve, submit, sync_export)

PATH = "/api/admin/events/v1/"


@contextmanager
def inbox(root):
    env = {"BLOODMTA_NOTIFY_SECRET": secrets.token_hex(32)}
    command = [sys.executable, "-B", TOOLS / "event_receiver.py", "--state", root / "inbox",
               "--init", "--port", "0"]
    with subprocess.Popen(command, stdout=subprocess.PIPE, env=env) as peer:
        try:
            assert select.select([peer.stdout], [], [], 5)[0]
            port = json.loads(peer.stdout.readline())["port"]
            yield port, dict(env, BLOODMTA_ADMIN_TOKEN=ADMIN)
        finally:
            peer.kill()


class QuickPeer(Peer):
    def get_request(self):
        conn, peer = super().get_request()
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return conn, peer


@contextmanager
def follow(client, env):
    """Keep the same sender alive when the MTA loses its in-memory cursor."""
    with subprocess.Popen(client, env=env, stdout=subprocess.PIPE, bufsize=0) as sender:
        def caught_up(count):
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if select.select([sender.stdout], [], [], 1)[0]:
                    row = json.loads(sender.stdout.readline())
                    assert row["sent"] <= count and not row["failed_posts"], row
                    if row["caught_up"] and row["sent"] == count:
                        assert row["pending"] == 0 and row["events"] == count
                        return row["cursor"]
            raise AssertionError("live sender stalled")
        try:
            yield caught_up
        finally:
            sender.terminate()
            sender.wait(5)


def exercise(reserved):
    layout = "v11" if reserved else "v10"
    root = Path(WORK, "feed-" + layout)
    root.mkdir()
    with inbox(root) as (port, env), ExitStack() as stack:
        client = [sys.executable, "-B", TOOLS / "live_events.py", "--state", root / "live"]

        running = client + ["--api-port", str(PORT), "--port", str(port)]

        def forward(count, init=False):
            args = ["--once"]
            if init:
                args.append("--init")
            proc = subprocess.run(running + args, env=env, capture_output=True, timeout=30)
            assert proc.returncode == 0 and not proc.stderr, (proc.stdout, proc.stderr)
            row = json.loads(proc.stdout)
            assert row["events"] == row["sent"] == count and row["caught_up"], row
            assert row["active"] == (len(receipts) if count == len(receipts) else 0), row
            assert not row["pending"] and not row["failed_posts"], row
            return row["cursor"]

        with socket.create_server((HOST, 0)) as blocked:
            smtp = blocked.getsockname()[1]
            config, verify = configure(root, smtp, reserved)
            config.write_text(config.read_text().replace("[api]\n", f'[api]\nadmin_token_sha256 = "{ADMIN_HASH}"\n'))
            with serve(config) as proc:
                admin(PATH + "0", token=TOKEN, status=401)
                for bad in ("01", "-1", "18446744073709551616"):
                    admin(PATH + bad, status=400)
                receipts = {"later": submit("later"), "gone": submit("gone")}
                blocked.settimeout(8)
                peer, _ = blocked.accept()
                with peer:
                    for i in range(128):
                        key = f"letter-{i}"
                        receipts[key] = submit(key)
                    page = admin(PATH + "0")
                    assert 0 < len(page["events"]) <= 128 and page["more"] and page["start"] == 0
                    admin(PATH + str(page["next"] - 1), status=409)
                    mark = forward(len(receipts), init=True)
                    assert admin(PATH + str(mark)) == dict(events=[], start=mark, next=mark,
                                                           more=False, stream=page["stream"])
                    continuous = stack.enter_context(follow(running, env))
                    assert continuous(len(receipts)) == mark
                    proc.kill()
                    assert proc.wait(5) == -signal.SIGKILL
        prefix = history(config, receipts)
        with QuickPeer(smtp) as sink:
            try:
                sink.rules = {address("later"): [TEMPORARY], address("gone"): [PERMANENT]}
                with serve(config) as proc:
                    replay(receipts, queued=True)
                    assert not sink.mail
                    sink.release.set()
                    sink.wait_for(len(receipts) - 1)
                    eventually(drained)
                    total = 2 * len(receipts) + 1
                    end = continuous(total)
                    stack.close()
                    assert end > mark and forward(total) == end
                    proc.terminate()
                    assert proc.wait(15) == 0
            finally:
                sink.release.set()
                sink.shutdown()
            missing = set(receipts) - {"gone"}
            for sender, (recipient,), raw in sink.mail:
                key = recipient.split("@")[0]
                missing.remove(key)
                assert recipient == address(key) and sender == BASE["envelope_sender"]
                assert raw.endswith(json.loads(receipts[key][0])["content"].encode())
                verify(raw)
            assert not missing and not any(sink.rules.values())
        final = history(config, receipts, final=True)
        assert final.startswith(prefix)
        sync_export(config, final)
        check = subprocess.run(client + ["--verify-export", root / "feed/events.jsonl"],
                               capture_output=True, check=True, timeout=20)
        result = json.loads(check.stdout)
        assert result["missing"] == 0 and result["export_events"] == result["sent"] == total
        uri = (root / "inbox/receiver.sqlite3").as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            rows = [json.loads(row[0]) for row in db.execute("SELECT record FROM events ORDER BY seq")]
            assert rows == [json.loads(line) for line in final.splitlines()]
        print(f"ok   {layout} paged feed across SIGKILL, 130 receipts, 258 signatures, {total} signed events match export")


if __name__ == "__main__":
    try:
        if not __debug__:
            raise RuntimeError("assertions required")
        os.umask(0o077)
        exercise(False)
        exercise(True)
    finally:
        shutil.rmtree(WORK)
