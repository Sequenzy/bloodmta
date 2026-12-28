#!/usr/bin/env python3
"""Extend notify's private JSONL file from a stopped BloodMTA v8 or v9 spool."""
from contextlib import closing, ExitStack
import fcntl
import json
import os
from pathlib import Path
import re
import selectors
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time

if __package__:
    from . import notify
else:
    import notify


BLOCK = 64 * 1024
MAX_BYTES = 1 << 30
TIMEOUT = 300


def export(args, snapshot):
    """Bound even a failed export. Never send child diagnostics to the operator log."""
    deadline = time.monotonic() + TIMEOUT
    with selectors.DefaultSelector() as ready, subprocess.Popen(
            [args.binary, "export-events", args.config], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        try:
            ready.register(child.stdout, selectors.EVENT_READ)
            size = 0
            while True:
                left = deadline - time.monotonic()
                notify.require(left > 0 and ready.select(left), "export_timeout")
                data = os.read(child.stdout.fileno(), min(BLOCK, args.max_bytes + 1 - size))
                if not data:
                    break
                size += len(data)
                notify.require(size <= args.max_bytes, "export_too_large")
                notify.require(snapshot.write(data) == len(data), "short_write")
            try:
                status = child.wait(timeout=deadline - time.monotonic())
            except subprocess.TimeoutExpired:
                raise notify.Invalid("export_timeout") from None
            notify.require(status == 0, "export_failed")
            snapshot.flush()
            return size
        finally:
            if child.poll() is None:
                child.kill()


def validate(snapshot, size):
    # A disposable, disk-backed ID index bounds memory independently of fanout.
    with closing(sqlite3.connect("")) as db:
        db.execute("CREATE TABLE active(id TEXT PRIMARY KEY, recipient, dsn, attempts) WITHOUT ROWID")
        snapshot.seek(0)
        count = highest = 0
        while line := snapshot.readline(notify.MAX_LINE + 1):
            notify.require(len(line) <= notify.MAX_LINE, "event_too_large")
            notify.require(line.endswith(b"\n") and b"\r" not in line, "invalid_line")
            highest = notify.validate_event(db, notify.decode(line.decode("utf-8")), highest)
            count += 1
        notify.require(snapshot.tell() == size, "short_export")
        return count


def check_directory(path, directory):
    with notify.private_directory(path.parent) as current:
        notify.require(os.path.samestat(os.fstat(current), os.fstat(directory)), "changed_directory")


def lock(fd):
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise notify.Invalid("events_busy") from None


def version(info):
    ident = notify.check_file(info)
    notify.require(stat.S_IMODE(info.st_mode) == 0o600, "private_regular_file_required")
    return ident, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def check_sink(path, directory, fd):
    check_directory(path, directory)
    named = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
    current = version(os.fstat(fd))
    notify.require(version(named) == current, "changed_events")
    return current


def open_sink(stack, path, directory, create=False):
    flags = os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
    if create:
        flags |= os.O_CREAT | os.O_EXCL
    fd = os.open(path.name, flags, 0o600, dir_fd=directory)
    stack.callback(os.close, fd)
    lock(fd)  # Same inode and exclusive flock as notify.py.
    return fd


def compare(fd, snapshot, length):
    snapshot.seek(0)
    for start in range(0, length, BLOCK):
        size = min(BLOCK, length - start)
        expected = snapshot.read(size)
        notify.require(len(expected) == size and os.pread(fd, size, start) == expected, "prefix_mismatch")


def run(args):
    path = args.events
    notify.require(path.name not in ("", ".."), "invalid_arguments")
    with ExitStack() as stack:
        directory = stack.enter_context(notify.private_directory(path.parent))
        lock(directory)  # Also serialize first sync when there is no file to lock.
        try:
            named = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            fd, start = None, 0
        else:
            before = version(named)
            start = named.st_size
            notify.require(start <= args.max_bytes, "events_too_large")
            fd = open_sink(stack, path, directory)
            notify.require(check_sink(path, directory, fd) == before, "changed_events")

        snapshot = stack.enter_context(tempfile.TemporaryFile())
        size = export(args, snapshot)
        count = validate(snapshot, size)
        notify.require(start <= size, "shorter_export")
        if fd is None:
            check_directory(path, directory)
            fd = open_sink(stack, path, directory, create=True)
            before = check_sink(path, directory, fd)
            notify.require(before[1] == 0, "changed_events")
        compare(fd, snapshot, start)
        notify.require(check_sink(path, directory, fd) == before, "changed_events")

        # compare left the snapshot exactly at EOF of the old sink, even
        # for a torn JSON or UTF-8 sequence. Never rewrite a single byte.
        offset = start
        while offset < size:
            data = memoryview(snapshot.read(min(BLOCK, size - offset)))
            notify.require(data, "short_export")
            while data:
                notify.require(version(os.fstat(fd))[1] == offset, "changed_events")
                written = os.write(fd, data)
                notify.require(written > 0, "short_write")
                offset += written
                data = data[written:]
        os.fsync(fd)
        os.fsync(directory)
        after = check_sink(path, directory, fd)
        notify.require(after[1] == size, "changed_events")
        compare(fd, snapshot, size)
        notify.require(check_sink(path, directory, fd) == after, "changed_events")
        return dict(ok=True, events=count, bytes=size, appended_bytes=size - start)


def options(argv):
    parser = notify.Parser(description=__doc__, allow_abbrev=False, add_help=len(argv) == 1,
                           epilog="Stop the relay and notifier first. See docs/notifications.md.")
    parser.add_argument("--binary", action="append", help="BloodMTA executable, default bloodmta")
    parser.add_argument("--config", required=True, action="append", help="configuration for the stopped v8 or v9 spool")
    parser.add_argument("--events", required=True, action="append", type=Path, help="notify's private JSONL file")
    parser.add_argument("--max-bytes", action="append", help=f"maximum complete export size, default {MAX_BYTES}")
    args = parser.parse_args(argv)
    for name, values in vars(args).items():
        if values is not None:
            notify.require(len(values) == 1 and values[0], "invalid_arguments")
            setattr(args, name, values[0])
    args.binary = args.binary or "bloodmta"
    if args.max_bytes is not None:
        notify.require(re.fullmatch(r"[1-9][0-9]{0,18}", args.max_bytes)
                       and int(args.max_bytes) < 2**63, "invalid_arguments")
    args.max_bytes = int(args.max_bytes or MAX_BYTES)
    return args


def main():
    os.umask(0o077)
    try:
        print(json.dumps(run(options(sys.argv[1:]))))
        return 0
    except notify.Invalid as exc:
        error = str(exc)
    except (OSError, sqlite3.Error, ValueError, RecursionError, OverflowError, subprocess.SubprocessError):
        error = "invalid_export_or_storage_error"
    except KeyboardInterrupt:
        return 130
    print(json.dumps({"error": error}), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
