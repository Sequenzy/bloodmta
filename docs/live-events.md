# Live signed notifications

[The live sender](../tools/live_events.py) reads committed records from
a running relay's retained journal over its loopback administrator API.
It stores each new event in a private SQLite outbox and posts ordered
batches to [the signed inbox](../tools/event_receiver.py). A separate
[offline export](notifications.md) can check the sender's history after
shutdown. Keep relay stdout separate. Its timestamps can differ, decisions
can appear before sync, and a crash can lose lines.

Use a single-worker [retained event journal](event-atomicity.md) (`v10`/`v11`
for automatic cleanup, or legacy `v8`/`v9`) with `api.event_journal_bytes`
enabled from creation. Configure a separate
[administrator credential](queue-admin.md#enable-the-api) under
`[api]`. This credential grants broad queue access across tenants.
Run on a trusted Linux host with Python 3.11+, local storage that honors
SQLite WAL and sync, and one reader per relay. Keep both ports private.
The relay API uses plain HTTP with a bearer token. Only the sender to
inbox exchange uses [signed requests and receipts](notifications.md#wire-format-and-replay).

## First use

Choose new private directories outside the spool and separate from any
offline notifier state. Protect temporary files and backups. The outbox
and inbox can contain envelope addresses and remote replies.

```sh
umask 077
RUN="$HOME/bloodmta-live"
API_PORT=8000
PORT=9187
mkdir -m 700 "$RUN" "$RUN/audit"
```

Supply a dedicated `BLOODMTA_NOTIFY_SECRET` with at least 32 random
bytes of entropy to the sender and inbox through a secret manager.
Give only the sender the relay's `BLOODMTA_ADMIN_TOKEN`. Use a different
secret for each sender and inbox pair. Keep credentials out of arguments
and logs. Start the inbox in its own terminal and wait for its port report.

```sh
python3 -B tools/event_receiver.py --init --state "$RUN/inbox" --port "$PORT"
```

With the relay running, start the sender in a second terminal with the
same paths and port values. It reads from the beginning of the journal.

```sh
python3 -B tools/live_events.py --init --state "$RUN/outbox" \
    --api-port "$API_PORT" --port "$PORT"
```

Use `--init` only once per program. On every restart omit it and keep
both ports and state directories unchanged. Preserve both SQLite
databases. Each inbox accepts one sender UUID. Feeding the offline
notifier into the same inbox would conflict with this stream.

## Polling and recovery

The authenticated request is `GET /api/admin/events/v1/<start>`.
Start at decimal `0` and use the exact returned `next` for each follow-up.
A successful response is a JSON object with `stream` (64 lowercase hex
digits identifying the spool), `start`, `next`, `events` and `more`.
The cursor counts journal records including headers, receipts and
padding. A page may advance with zero events. Pages cover up to 256 raw
records, 128 events and 512 KiB. Each native event has a 128 KiB line
limit. The relay can track up to 65,536 unresolved acceptances during
projection. If any prefix exceeds that bound, HTTP 422
`event_projection_limit` stops the reader, even after drain. Preserve
its state and use a stopped export to reconcile the remainder. The
server also rejects pages that would exceed the response bound.
The reader stops on an invalid transition or inconsistent
response. A stream identifier alone cannot authenticate a server or
prove the contents of a journal.

Cursor `0` (or the current `floor` after cleanup) resets the relay's single
reader. Avoid competing API reads. After sender restart or HTTP 409 the
sender reads again from zero. If earlier segments were intentionally cleaned
up, the relay answers HTTP `410 Gone` (`code: "events_reclaimed"`) with the
`stream`, `floor` and `reclaimed_events`. The sender verifies the stream and
that `floor` and `reclaimed_events` do not exceed its already-delivered
checkpoint, then resumes verification from `floor` through its current cursor
and compares frozen and waiting events against it before retrying or sending
new events. Changed history, a shorter prefix, a different spool or repeated
cursor conflicts require investigation. HTTP 503, a connection failure or a
truncated response pauses forwarding. A new spool may have no segment yet.
Investigate sustained failures and check the relay's health and disk capacity.

The sender commits new events, active recipients and progress together.
It queues at most 100,000 waiting records plus a frozen batch and can
hold one more bounded page in memory. An invalid or lost acknowledgment
keeps the original batch for retry. Backoff starts at 30 seconds and
doubles to a 20-minute ceiling. The inbox deduplicates retries after a
restart. Pass `--ack` (and optional `--ack-consumer NAME`, default `live`)
on `v10`/`v11` spools to post the cursor to `POST /api/admin/events/v1/ack`
only after every queued event through that cursor has a signed inbox
acknowledgment. Without `--ack`, reading events frees no spool space.

For a bounded pass, stop the continuous sender and use `--once`. The two
status commands need no credentials and make no network requests.

```sh
python3 -B tools/live_events.py --once --state "$RUN/outbox" \
    --api-port "$API_PORT" --port "$PORT"
python3 -B tools/live_events.py --status --state "$RUN/outbox"
python3 -B tools/event_receiver.py --status --state "$RUN/inbox"
```

- Exit 0 from `--once` means the last page reported no more events,
  the inbox signed receipts for all events through that point, and (with
  `--ack`) the relay acknowledged the cursor.
- Exit 1 indicates an unavailable feed, a pending retry, an unrecorded
  `--ack` (`ack_pending: true`), or more pages.
  Inspect `caught_up`, `pending` and `retry_at` (Unix seconds). Each pass
  includes full prefix verification and up to 64 pages from the checkpoint
  onward. Prefer continuous polling for larger histories.
- Exit 2 requires investigation. Preserve the spool, feed and databases.
  Never delete state to clear a mismatch.

## Reconcile a stopped batch

Pause admissions, drain if final verdicts are needed, let the sender
catch up and stop it. Stop the relay and disable automatic restarts.
Using the original configuration, run a checked offline sync and require
exit 0 before comparing. Keep the audit file separate from relay stdout.
Note that `tools/sync_events.py` and `--verify-export` expect an
un-reclaimed export starting at cursor `0`; once `v10`/`v11` cleanup has
reclaimed earlier segments, `export-events` starts at `first_retained_cursor`
and writes the cleanup boundary summary to stderr.

```sh
TMPDIR="$RUN/audit" SQLITE_TMPDIR="$RUN/audit" \
    python3 -B tools/sync_events.py --binary .blood/bloodmta \
    --config "$CONFIG" --events "$RUN/audit/events.jsonl"
SQLITE_TMPDIR="$RUN/audit" python3 -B tools/live_events.py \
    --state "$RUN/outbox" --verify-export "$RUN/audit/events.jsonl"
```

The comparison validates the complete sync file and checks every
consumed event against the outbox digest, independent of JSON key order.
It reads local files only. Exit 0 means matching event history. Exit 1
with `missing` greater than zero means the export extends a matching
prefix. Resume the original relay and sender with submissions paused to
catch up, then repeat the stopped comparison. On exit 2 preserve evidence
and investigate any conflict before resuming.

Also check that `pending` is zero, `sent` equals `export_events` and the
inbox event and active counts agree. Compare IDs and verdicts with the
independent submission and SMTP records. A successful comparison cannot
identify a coordinated rollback or resolve ambiguous remote acceptance.
Run `python3 -B tests/test_live_events.py` for fixture tests and
`python3 -B tests/live_feed.py .blood/bloodmta` for the two-layout
loopback drill. The latter keeps the same sender running across a relay
kill, replays 130 receipts per layout and checks the signed inbox against
all 261 exported events, including one retry and one bounce.
