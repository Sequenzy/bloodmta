# Signed notifications for a retained BloodMTA journal

The [export synchronizer](../tools/sync_events.py) reads a stopped relay's
event history into a private JSONL file. The [notifier](../tools/notify.py)
queues each record in SQLite and posts ordered batches to a single
[loopback inbox](../tools/event_receiver.py). The inbox signs a receipt
after its SQLite commit. Both programs require authentication in both
directions. The inbox is the final destination in this example.

Use this for **finite, single-worker v8 or v9 spools** with
`api.event_journal_bytes` enabled from creation. Earlier layouts lack the
retained history. Keep live relay stdout separate. It can miss a decision
on process failure and may contain diagnostics outside this format.
Sync runs offline and reads the full retained history each time. It does
not acknowledge or reclaim spool space. The inbox records local verdicts.
An SMTP disconnect after remote acceptance can still leave delivery
uncertain.

For a running relay, choose the [live sender](live-events.md) with a
separate inbox and sender state. Never point two senders at one inbox.

## First use

Use Linux, Python 3.11+ with SQLite, a dedicated account, and trusted local
storage with working `flock`, SQLite WAL, file sync and directory sync.
Choose a **new**, private run directory outside the spool. Keep the same
paths, original relay configuration and receiver port for all subsequent
runs. Protect temporary storage, backups, logs, the feed and databases.
They can contain envelope addresses and remote replies.

```sh
umask 077
RUN="$HOME/bloodmta-events"
PORT=9187
mkdir -m 700 "$RUN" "$RUN/feed"
```

Pause submissions. Drain the queue first if you need final verdicts.
Stop the relay, prevent automatic restarts and wait for it to exit.
With `CONFIG` set to the relay configuration, run from the project root.

```sh
TMPDIR="$RUN/feed" SQLITE_TMPDIR="$RUN/feed" \
    python3 -B tools/sync_events.py --binary .blood/bloodmta \
    --config "$CONFIG" --events "$RUN/feed/events.jsonl"
```

Require exit 0. Sync starts `bloodmta export-events CONFIG` and waits for
successful completion before extending the feed. A failed exporter can
emit valid lines before failing, so never redirect it straight to the
feed. Leave sync as the only writer. The exporter has five minutes to
finish. The default `--max-bytes` is 1 GiB for the entire export. Budget
temporary space for a full copy plus its SQLite validation index, in
addition to the feed, retained spool and both databases.

Give both processes the same dedicated `BLOODMTA_NOTIFY_SECRET` from a
secret manager. Generate at least 32 random bytes, e.g. with
`openssl rand -hex 32`, and keep the result out of command arguments and
logs. Use a separate secret for each pair. The example assumes it has
already been supplied in the environment. The receiver binds exclusively
to `127.0.0.1`. Its first output line reports the listening port.

```sh
python3 -B tools/event_receiver.py --init --state "$RUN/inbox" --port "$PORT" &
receiver_pid=$!
# Once the receiver reports its port, run the sender.
python3 -B tools/notify.py --init --state "$RUN/outbox" --port "$PORT" \
    --events "$RUN/feed/events.jsonl" --once
```

Use `--init` only once per program. It creates a new state directory in a
private parent and refuses to reuse an existing one. On restart omit
`--init` on **both** commands. Never delete or recreate either database to
clear a retry. Each receiver accepts one persisted stream UUID. The
notifier binds the feed inode and destination port on first use.

## Repeat, verify and recover

For each new export stop the relay and notifier, run the same sync, then
start the notifier again. The receiver can stay running. Run the following
checks after a successful sync, with the original receiver listening.

```sh
python3 -B tools/notify.py --state "$RUN/outbox" --port "$PORT" \
    --events "$RUN/feed/events.jsonl" --once
python3 -B tools/notify.py --status --state "$RUN/outbox"
python3 -B tools/event_receiver.py --status --state "$RUN/inbox"
```

- A successful `--once` returns 0 when all complete records have signed
  receipts and no unread bytes remain. Exit 1 means work remains. For
  failed requests, `retry_at` is the Unix time of the next attempt.
  Backoff starts at 30 seconds and doubles to a 20-minute ceiling.
  Rerun after that deadline or omit `--once` to poll. A running notifier
  holds the feed lock, including while idle.
- Compare sync's `events`, the notifier's `sent` and the receiver's
  `events`. Check `pending` and `unread_bytes` in the one-shot report.
  The two `active` counts should agree once caught up. An active ID still
  lacks a terminal decision. These counts cannot establish completeness
  against an independent submission list. Reconcile native IDs and
  verdicts with that list before declaring a batch finished. To inspect
  the inbox locally, read `SELECT seq,id,record FROM events ORDER BY seq`
  from `receiver.sqlite3` in a read-only transaction. Each `record` is
  UTF-8 JSON. Keep sensitive output private.
- Error exit 2 requires investigation. On an export error or interrupted
  append keep the notifier stopped, fix the cause and rerun sync. Sync
  verifies each existing byte against the new export, including partial
  UTF-8, appends the suffix, syncs file and directory, then checks the
  full result. A mismatch, shorter export, replaced file or lost state
  requires preserving the original files and reconciling backups.
  Never trim a fragment or rotate the feed.
- The notifier verifies the entire consumed prefix on restart. While
  running it checks the ends and sweeps interior blocks over successive
  polls. A live interior change can take multiple polls to detect. Keep
  directories at mode 0700, files at 0600 and all other writers out.
  Advisory locks cannot prevent an uncooperative writer or detect a
  coordinated rollback of all copies.
- The notifier keeps up to 100,000 waiting records and one frozen batch.
  The feed, inbox and retained journal grow with history. Monitor free
  space and plan a finite stopping point. This procedure has no automatic
  retention or online spool export.

## Wire format and replay

`POST /v1/events` uses `application/json` with an explicit length. A batch
contains `node` (the outbox UUID), `start` (the zero-based ordinal of the
first event) and `events` (1–128 native event objects). A batch is at most
512 KiB. Each input record is a UTF-8 JSON object with a trailing LF,
at most 128 KiB including the LF. Acceptance IDs are increasing decimal
strings. Recipients stay fixed and each ID has at most one terminal verdict.
Delivery status notifications use distinct IDs and empty envelope senders.

For each ID, `attempts` starts at 1 on the first `deferred` event and
increases by one until it reaches 65535. Each later deferral keeps
`attempts` at 65535 and carries its own `until` deadline. Use the event's
position in the stream to distinguish these deferrals.

`Idempotency-Key` is the lowercase hexadecimal SHA-256 digest of the exact
body. `X-BloodMTA-Timestamp` contains decimal Unix seconds, with a five-minute
clock tolerance. `X-BloodMTA-Signature` is `sha256=` followed by the lowercase
hexadecimal HMAC-SHA256 of `timestamp + "." + body`. Both sides use the
secret's UTF-8 bytes.

The inbox commits events, stream position and the batch receipt together.
A retry must match the stored batch digest and records. An overlapping,
reordered or conflicting batch fails. HTTP 200 carries the exact compact
JSON `{"stored":N}` and `X-BloodMTA-Ack`, using the same HMAC encoding over
`"ack." + timestamp + "." + digest + "." + reply`. The sender keeps the
exact original batch until it verifies the signature and count. A retry
may use a fresh timestamp. The network can carry a batch more than once.
Any further consumer needs its own durable handling of duplicate effects.

Run the synthetic tests without a live relay.

```sh
python3 -B tests/test_sync_events.py
python3 -B tests/test_notify.py
```
