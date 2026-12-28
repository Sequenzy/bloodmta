"""Offline synthetic export and notification checkpoint tests. No relay or network."""
from contextlib import closing
import fcntl
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import notify, sync_events as sync


ACCEPTED = {"ms": 1000, "event": "accepted", "id": "1", "to": "alice@mx.test", "from": "bob@example.org"}
DEFERRED = dict(ms=2000, event="deferred", id="1", to=ACCEPTED["to"], why="451 déjà vu", attempts=1,
                until=4, source="east", site="east->mx.test@smtp_client")
DELIVERED = dict(ms=4000, event="delivered", id="1", to=ACCEPTED["to"], reply="250 ok")


def lines(*events):
    return b"".join(notify.encode(event) + b"\n" for event in events)


class Sync(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.private = self.root / "private"
        self.private.mkdir(mode=0o700)
        self.log = self.private / "events.jsonl"
        self.config = self.root / "test config; literal"
        self.config.write_bytes(lines(ACCEPTED, DEFERRED, DELIVERED))
        self.binary = self.root / "fake exporter"
        self.binary.write_text(f"""#!{sys.executable}
import os, sys, time
from pathlib import Path
assert sys.argv[1:] == ["export-events", {str(self.config)!r}]
assert not sys.stdin.buffer.read(1)
sys.stderr.write("SECRET_DIAGNOSTIC")
sys.stdout.buffer.write(Path(sys.argv[2]).read_bytes())
sys.stdout.buffer.flush()
action = os.getenv("STUB_ACTION")
if action == "fail":
    sys.exit(1)
if action == "stall":
    time.sleep(60)
""")
        self.binary.chmod(0o700)
        self.flags = ["--binary", str(self.binary), "--config", str(self.config), "--events", str(self.log)]
        self.args = sync.options(self.flags)

    def cli(self, *extra, code=0, action=""):
        result = subprocess.run([sys.executable, "-B", sync.__file__, *self.flags, *extra],
                                env=dict(os.environ, STUB_ACTION=action), input=b"ignored",
                                capture_output=True, timeout=8)
        for value in (b"SECRET", b"alice@", b"bob@", b"451", b"test config"):
            self.assertNotIn(value, result.stdout + result.stderr)
        self.assertEqual(result.returncode, code, result)
        self.assertEqual(result.stdout if code else result.stderr, b"")
        return json.loads(result.stderr if code else result.stdout)

    def seed(self, data):
        self.log.touch(mode=0o600)
        self.log.write_bytes(data)
        return self.log.stat()

    def test_create_extend_and_repeat_preserves_exact_bytes_and_inode(self):
        self.config.write_bytes(b"")
        self.assertEqual(self.cli(), dict(ok=True, bytes=0, events=0, appended_bytes=0))
        initial = self.log.stat()
        self.assertEqual(stat.S_IMODE(initial.st_mode), 0o600)
        prefix = json.dumps(ACCEPTED).encode() + b"\n"
        self.config.write_bytes(prefix)
        self.assertEqual(self.cli()["appended_bytes"], len(prefix))
        tail = lines(DEFERRED, dict(DEFERRED, attempts=2), DELIVERED)
        self.config.write_bytes(prefix + tail)
        self.assertEqual(self.cli(), dict(ok=True, events=4, bytes=len(prefix + tail), appended_bytes=len(tail)))
        mtime = self.log.stat().st_mtime_ns
        self.assertEqual(self.cli()["appended_bytes"], 0)
        self.assertEqual(self.log.stat().st_mtime_ns, mtime)
        self.assertTrue(os.path.samestat(initial, self.log.stat()))
        self.assertEqual(self.log.read_bytes(), prefix + tail)
        self.assertEqual(list(self.private.iterdir()), [self.log])

    def test_checkpointed_utf8_fragment_continues_and_dsn_keeps_separate_id(self):
        ident = str(2**64 - 1)
        dsn = dict(ACCEPTED, id=ident, **{"from": ""})
        dropped = dict(ms=5000, event="dropped", id=ident, to=dsn["to"], why="refused")
        full = lines(ACCEPTED, DEFERRED, dsn, DELIVERED, dropped)
        self.config.write_bytes(full)
        cut = full.index("é".encode()) + 1
        self.seed(full[:cut])
        with closing(sqlite3.connect(":memory:")) as db, notify.private_log(self.log) as log:
            notify.initialize(db, log, 8181, True)
            notify.read_batch(db, log, cut, 0)
            self.assertEqual(notify.status(db)["offset"], len(lines(ACCEPTED)))
            self.assertEqual(self.cli()["appended_bytes"], len(full) - cut)
            self.assertEqual(self.cli()["appended_bytes"], 0)
            self.assertEqual(self.log.read_bytes(), full)
            notify.read_batch(db, log, len(full), 0)
            status = notify.status(db)
            self.assertEqual((status["offset"], status["pending"], status["active"]),
                             (len(full), 5, 0))

    def test_busy_or_failed_export_never_publishes_even_complete_lines(self):
        self.assertEqual(self.cli(action="fail", code=2), {"error": "export_failed"})
        self.assertFalse(self.log.exists())
        self.seed(lines(ACCEPTED))
        self.assertEqual(self.cli(action="fail", code=2), {"error": "export_failed"})
        with patch.object(sync, "TIMEOUT", .1), patch.dict(os.environ, STUB_ACTION="stall"):
            with self.assertRaisesRegex(notify.Invalid, "export_timeout"):
                sync.run(self.args)
        self.binary.unlink()
        self.cli(code=2)
        self.assertEqual(self.log.read_bytes(), lines(ACCEPTED))

    def test_malformed_tail_or_late_replay_prevents_any_append(self):
        full = self.config.read_bytes()
        self.seed(lines(ACCEPTED))
        for bad in (full[:-1], full + b"\n", full + b"\xff\n", full + b'{"id":"SECRET"}\n',
                    full + lines(ACCEPTED), full + lines(DELIVERED),
                    full + lines(dict(ACCEPTED, id="01")), full + b"[" * 1500 + b"\n",
                    full + b"x" * notify.MAX_LINE + b"\n"):
            with self.subTest(length=len(bad)):
                self.config.write_bytes(bad)
                self.cli(code=2)
                self.assertEqual(self.log.read_bytes(), lines(ACCEPTED))

    def test_large_export_exact_limit_and_interior_prefix_mismatch(self):
        prefix = lines(*(dict(ACCEPTED, id=str(i)) for i in range(1, 3001)))
        self.assertGreater(len(prefix), 3 * sync.BLOCK)
        full = prefix + lines(DELIVERED)
        self.config.write_bytes(full)
        self.assertEqual(self.cli("--max-bytes", str(len(full)-1), code=2), {"error": "export_too_large"})
        self.assertFalse(self.log.exists())
        altered = prefix.replace(b"alice@", b"ALICE@", 1)
        for bad in (altered, prefix + b"{X", full + b"\n", json.dumps(ACCEPTED).encode() + b"\n"):
            with self.subTest(size=len(bad)):
                initial = self.seed(bad)
                self.cli(code=2)
                self.assertTrue(os.path.samestat(initial, self.log.stat()))
                self.assertEqual(self.log.read_bytes(), bad)
        self.seed(prefix)
        self.assertEqual(self.cli("--max-bytes", str(len(full)))["events"], 3001)
        self.assertEqual(self.log.read_bytes(), full)

    def test_notify_and_competing_first_sync_locks_are_respected(self):
        directory = os.open(self.private, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(self.cli(code=2), {"error": "events_busy"})
            self.assertFalse(self.log.exists())
        finally:
            os.close(directory)
        self.seed(b"")
        with notify.private_log(self.log) as log:
            fcntl.flock(log, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(self.cli(code=2), {"error": "events_busy"})
            self.assertEqual(self.log.read_bytes(), b"")
        self.cli()

    def test_unsafe_files_and_ancestor_links(self):
        other = self.root / "other"
        other.touch(mode=0o600)
        for make in (lambda: self.log.symlink_to(other), lambda: self.log.symlink_to("missing"),
                     lambda: self.log.hardlink_to(other), lambda: os.mkfifo(self.log, 0o600)):
            make()
            self.cli(code=2)
            self.log.unlink()
        self.assertEqual(other.read_bytes(), b"")
        self.seed(b"")
        self.log.chmod(0o640)
        self.cli(code=2)
        self.log.chmod(0o600)
        self.private.chmod(0o750)
        self.cli(code=2)
        self.private.chmod(0o700)
        alias = self.root / "alias"
        alias.symlink_to(self.root)
        self.flags[-1] = str(alias / self.private.name / self.log.name)
        self.cli(code=2)
        self.assertEqual(self.log.read_bytes(), b"")

    def test_path_or_link_count_changes_while_exporting(self):
        export = sync.export
        other = self.root / "other"
        prefix = lines(ACCEPTED)

        def race(*args):
            size = export(*args)
            change()
            return size

        def replace():
            self.log.rename(other)
            self.seed(prefix)

        for change in (lambda: other.hardlink_to(self.log), replace, lambda: self.log.chmod(0o644)):
            self.seed(prefix)
            with patch.object(sync, "export", race), self.assertRaises(notify.Invalid):
                sync.run(self.args)
            self.assertEqual(self.log.read_bytes(), prefix)
            if other.exists():
                self.assertEqual(other.read_bytes(), prefix)
                other.unlink()
            self.log.unlink()
        change = lambda: self.seed(prefix)
        with patch.object(sync, "export", race), self.assertRaises(FileExistsError):
            sync.run(self.args)
        self.assertEqual(self.log.read_bytes(), prefix)

    def test_swapped_parent_cannot_redirect_a_new_file(self):
        validate = sync.validate
        old = self.root / "old"

        def move(*args):
            count = validate(*args)
            self.private.rename(old)
            self.private.mkdir(mode=0o700)
            return count

        with patch.object(sync, "validate", move), self.assertRaisesRegex(notify.Invalid, "changed_directory"):
            sync.run(self.args)
        self.assertEqual(list(old.iterdir()), [])
        self.assertFalse(self.log.exists())

    def test_sink_substitution_after_prefix_check_aborts_before_append(self):
        prefix = lines(ACCEPTED)
        self.seed(prefix)
        old = self.root / "old"
        compare = sync.compare

        def substitute(*args):
            compare(*args)
            self.log.rename(old)
            self.seed(prefix)

        with patch.object(sync, "compare", substitute), self.assertRaisesRegex(notify.Invalid, "changed_events"):
            sync.run(self.args)
        self.assertEqual(old.read_bytes(), prefix)
        self.assertEqual(self.log.read_bytes(), prefix)

    def test_interrupted_append_resumes_at_first_missing_byte_and_syncs_both(self):
        write, fsync = os.write, os.fsync
        initial = self.seed(lines(ACCEPTED))
        full = self.config.read_bytes()
        synced = []

        def interrupt(fd, data):
            if os.fstat(fd).st_size == initial.st_size:
                return write(fd, data[:7])
            raise OSError("disk full")

        def record(fd):
            synced.append(os.fstat(fd).st_ino)
            fsync(fd)

        with patch.object(os, "write", interrupt), self.assertRaises(OSError):
            sync.run(self.args)
        self.assertEqual(self.log.read_bytes(), full[:initial.st_size + 7])
        with patch.object(os, "write", lambda fd, data: write(fd, data[:9])), patch.object(os, "fsync", record):
            result = sync.run(self.args)
            self.assertEqual(result["appended_bytes"], len(full)-initial.st_size-7)
            self.assertEqual(sync.run(self.args)["appended_bytes"], 0)
        self.assertEqual(synced, [initial.st_ino, self.private.stat().st_ino] * 2)
        self.assertEqual(self.log.read_bytes(), full)

    def test_sync_errors_and_concurrent_rewrite_cannot_report_success(self):
        for failures in ([OSError()], [None, OSError()]):
            self.seed(b"")
            with patch.object(os, "fsync", side_effect=failures), self.assertRaises(OSError):
                sync.run(self.args)
            self.assertEqual(self.cli()["appended_bytes"], 0)
        fsync = os.fsync

        def corrupt(fd):
            fsync(fd)
            if stat.S_ISREG(os.fstat(fd).st_mode):
                os.pwrite(fd_for_rewrite, b"X", 0)

        with self.log.open("r+b") as rewrite, patch.object(os, "fsync", corrupt):
            fd_for_rewrite = rewrite.fileno()
            with self.assertRaisesRegex(notify.Invalid, "prefix_mismatch"):
                sync.run(self.args)
        self.assertEqual(self.log.read_bytes(), b"X" + self.config.read_bytes()[1:])

    def test_reject_ambiguous_options_without_echoing_arguments(self):
        for extra in (["--unknown", "SECRET"], ["--binary", "SECRET"], ["--max-bytes", "-1"],
                      ["--config", "SECRET", "--help"], ["--max-bytes", "0"]):
            self.assertEqual(self.cli(*extra, code=2), {"error": "invalid_arguments"})
        self.assertFalse(self.log.exists())


class Validation(unittest.TestCase):
    def test_notify_line_limit_includes_lf(self):
        room = notify.MAX_LINE - len(lines(dict(DELIVERED, reply="")))
        data = lines(ACCEPTED, dict(DELIVERED, reply="x" * room))
        self.assertEqual(sync.validate(io.BytesIO(data), len(data)), 2)
        data = lines(ACCEPTED, dict(DELIVERED, reply="x" * (room + 1)))
        with self.assertRaisesRegex(notify.Invalid, "event_too_large"):
            sync.validate(io.BytesIO(data), len(data))

    def test_journal_variants(self):
        for kind in ("expired", "admin_bounce", "bounced"):
            terminal = dict(ms=5000, event=kind, id="1", to=ACCEPTED["to"], why="reason")
            if kind == "bounced":
                terminal.update(site="unspecified->mx.test@smtp_client")
            data = lines(ACCEPTED, terminal)
            self.assertEqual(sync.validate(io.BytesIO(data), len(data)), 2)

    def test_bad_ids_fields_types_and_order(self):
        bad = [b'{"event":"accepted","event":"bad"}\n', b'{"id":"1","event":[]}\n', b"[]\n",
               lines(ACCEPTED).replace(b"alice", b"\\ud800"), lines(ACCEPTED).replace(b"\n", b"\r\n")]
        for ident in ("", "0", "01", "-1", "+1", "١", "1\n", str(2**64), "9"*30, 1, None, True):
            bad.append(lines(dict(ACCEPTED, id=ident)))
        for change in ({"ms": 1001}, {"ms": False}, {"ms": 1000.0}, {"ms": -1000}, {"ms": 2**32 * 1000},
                       {"worker": 0}, {"from": None}, {"to": ""}, {"to": "postmaster"}, {"to": "a\n@b"}, {"site": "x"},
                       {"event": "unknown"}, {"event": "disk_trouble"}, {"event": "admin_rebind"}):
            bad.append(lines(ACCEPTED | change))
        for change in ({"attempts": True}, {"attempts": 0}, {"attempts": 2}, {"until": -1},
                       {"until": 2**32}, {"until": True}, {"why": 1}, {"source": ""}, {"site": "bad"},
                       {"source": "other"}, {"source": "!"}, {"to": "different@mx.test"}):
            bad.append(lines(ACCEPTED, DEFERRED | change))
        for event, key in ((ACCEPTED, "from"), (DEFERRED, "until"), (DELIVERED, "reply")):
            missing = dict(event)
            del missing[key]
            bad.append(lines(missing) if event is ACCEPTED else lines(ACCEPTED, missing))
        bad.extend([lines(DEFERRED), lines(DELIVERED), lines(ACCEPTED, DEFERRED, DEFERRED),
                    lines(ACCEPTED, DELIVERED, DEFERRED), lines(ACCEPTED, DELIVERED, ACCEPTED),
                    lines(dict(ACCEPTED, id="2"), ACCEPTED),
                    lines(ACCEPTED, dict(event="damaged", id="1", ms=2000)),
                    lines(ACCEPTED, dict(event="disk_trouble", ms=2000, why="io")),
                    lines(ACCEPTED, dict(event="admin_rebind", id="1", to=ACCEPTED["to"], ms=2000, why="move")),
                    lines(ACCEPTED, dict(event="dropped", id="1", to=ACCEPTED["to"], ms=2000, why="no"))])
        for data in bad:
            with self.subTest(data=data), self.assertRaises((notify.Invalid, ValueError)):
                sync.validate(io.BytesIO(data), len(data))


if __name__ == "__main__":
    unittest.main()
