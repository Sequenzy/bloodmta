# Recovering journal events across a crash

Retained event journals store the evidence needed to reconstruct committed
local decisions even if the relay dies before writing a single stdout byte.
New spools use `LOCK/v15` (append) or `LOCK/v16` (reserved) and support
automatic, crash-safe event cleanup and receipt expiry once every message
in an oldest segment is finished (or compacted forward), its events have
been durably acknowledged by all consumers (plus optional minimum event
retention), and its receipts have aged past `api.receipt_retention_seconds`.
Pre-existing `LOCK/v10`/`v11` spools keep event cleanup with permanent
receipts, and `LOCK/v8`/`v9` spools keep their original non-reclaimable
behavior without conversion.

| Layout | Configuration under `[api]` | Storage |
|---|---|---|
| `LOCK/v15` | `journal_receipts = true`, `sign_on_delivery = true`, `event_journal_bytes` from 1 MiB through 1 TiB, optional `event_retention_seconds`, `receipt_retention_seconds` (default 604,800 s / 7 days) | Append records (segment target `min(64 MiB, max(256 KiB, event_journal_bytes / 4))`). Reclaimable events after consumer acknowledgment; crash-safe `BLODARC2` receipt archives and `receipt-floor-v1` expiry. |
| `LOCK/v16` | Same settings plus `reserved_journal = true`, threshold greater than 8 MiB through 1 TiB | Initialize each 8 MiB segment with checksummed padding and overwrite unused space in whole 4 KiB blocks. Optional `prefill_journal = true` prepares a successor in the background. `resume-v16` clean restarts, reclaimable events, and crash-safe receipt expiry. |
| `LOCK/v10`, `LOCK/v11` | Pre-existing spools opened without explicit `receipt_retention_seconds` | Reclaimable retained events with permanent v1 receipt archives, kept untouched without conversion. |
| `LOCK/v8`, `LOCK/v9` | Pre-existing spools opened with `event_journal_bytes > 0`, `event_retention_seconds = 0`, and no explicit `receipt_retention_seconds` | Legacy non-reclaimable retained layouts kept untouched without conversion. |

Use one worker, no grouped receipts, no asynchronous submission or
pipeline options, and the [signing prerequisites](../API.md#sign-on-delivery).
HTTP 201 waits for the receipt and all recipient records to commit. A
matching replay returns 200 with the original IDs and adds no events.
These layouts never issue provisional 202 responses. Preserve the entire
spool, original account, configuration, signing keys and consumer state.
There is no in-place conversion between layouts.

### Upgrade and downgrade

- **Existing `LOCK/v8` and `LOCK/v9` spools**: opening an existing v8 or v9
  spool keeps it in legacy non-reclaimable mode. It never writes `event-floor-v1`,
  `event-ack-v1`, `receipt-floor-v1`, receipt archives or relocated message
  records, and refuses consumer acknowledgments (`409 layout_not_reclaimable`),
  nonzero `event_retention_seconds`, and explicit `receipt_retention_seconds`.
- **Existing `LOCK/v10` and `LOCK/v11` spools**: keep consumer-acknowledged
  event cleanup with permanent v1 receipt archives when `receipt_retention_seconds`
  is omitted, and refuse explicit `receipt_retention_seconds` or
  `max_receipts > 1,000,000`. To adopt receipt expiry, drain and export the
  old spool and start a fresh spool directory (which initializes `LOCK/v15` or
  `LOCK/v16`).
- **Downgrade**: older BloodMTA binaries refuse to open `LOCK/v15` and
  `LOCK/v16` spools because the version marker does not match. Never rename
  or edit files under `LOCK/` by hand.

## What survives

| Decision | Evidence in the spool | Export |
|---|---|---|
| Acceptance | The original envelope has the sender, recipient and receipt time. The submission proof binds the complete set of HTTP recipients. | One `accepted` line per recipient, in journal order, including recipients already retired. |
| Compaction copy (`v10`/`v11`) | A `Relocated` record (kind 8) carries a live message's envelope, body, due time and attempt count forward so an old segment can be reclaimed. | No duplicate `accepted` event; keeps recipient verification intact for later deferrals and verdicts. |
| Temporary failure | The retry record carries its due time, deferral count and the exact JSON line describing the decision. | `deferred`, with `attempts` increasing from 1 to 65535 and staying at 65535 for every later deferral. |
| Retirement | The finish record includes the exact JSON line describing the verdict that released the recipient. | `delivered`, `bounced`, `expired`, `admin_bounce` or `dropped` as applicable. |
| Administrative reschedule | A retry header can update a deadline without increasing the attempt count. | No delivery event. Keep a separate audit trail of admin actions. |

The 16-bit deferral count can reach its limit before the message expires.
The [retry policy](../pkg/queue/policy.blood) still determines the next
deadline or expiry. Each further deferral commits a separate event.

The [engine](../pkg/mta/events.blood) uses the time of the decision.
The [exporter](../pkg/mta/export.blood) uses the original envelope time
for acceptance. All exported `ms` values are Unix seconds multiplied by
1,000. IDs are decimal strings, local to this spool. Segment and record
order determines output order, even when timestamps tie. Decision payloads
are bounded at 128 KiB including the terminating LF. A full staging batch
can postpone recording a verdict. The engine holds the decision and time
in memory until it can stage the record. A process kill can still lose an
uncommitted decision.

**HTTP failure handling changes in these layouts.** A permanent failure
or expiry of a recipient bound to a committed HTTP receipt is reported
through its retained event. The relay sends no separate SMTP delivery
status notification (DSN) for it. This also applies to fan-out and mail
signed before commit. The [delivery code](../pkg/mta/deliver.blood)
uses receipt membership, independent of tenant labels. For unbound SMTP
mail a generated DSN still commits first, with its own ID and empty
sender. A crash before the original finish can lead to another DSN.
Keep SMTP submission disabled for the HTTP test.

## Automatic cleanup and compaction (`v10` and `v11`)

Without a durable consumer acknowledgment, `v10` and `v11` never delete any
events and keep the full-journal refusal (`503 event_journal_full`) as a
safety stop.

1. **Durable consumer acknowledgment (`event-ack-v1`)**: an authenticated
   administrator consumer records its position with
   `POST /api/admin/events/v1/ack` (`{"stream","cursor","consumer"}`),
   reads state with `GET /api/admin/events/v1/ack`, and removes a retired
   consumer with `DELETE /api/admin/events/v1/ack`. The file is atomically
   replaced, bound to the spool's immutable genesis stream salt, checksummed
   with `xxh64`, monotonic per consumer, and safe to repeat. Up to 64 named
   consumers are supported; with multiple consumers, the **slowest**
   acknowledged cursor decides what may be reclaimed.
2. **Optional minimum retention time**: `api.event_retention_seconds` (0
   through 31,536,000; default 0) holds every sealed segment until the
   relay clock reaches at least `newest_event_time + event_retention_seconds`,
   even after all consumers have acknowledged it.
3. **Compaction**: once the oldest sealed segment's events are acknowledged
   and past minimum retention, any remaining live messages in it can be
   copied forward into the active segment as `Relocated` records so one old
   undelivered message cannot pin gigabytes of finished data. Compaction runs
   only when relocating strictly reduces on-disk bytes (never ping-ponging a
   full segment for zero net savings). Normal maintenance compacts when live
   bytes are at most 25% of the segment or when finished acknowledged
   successors behind it exceed the live bytes moved; when the journal is full,
   urgent maintenance compacts up to 90% live or whenever relocating unlocks
   any finished acknowledged successor segment.
4. **Crash-safe 4-step reclaim**: once the oldest sealed segment `K` has zero
   live messages, no damage, `end_cursor <= ack_position`, and satisfies
   minimum retention:
   1. Durably write and sync `receipts-<K>.log` (preserving all submission
      receipts from segment `K` for idempotency replay and conflict checks).
   2. Durably write and sync `event-floor-v1` (magic `BLODFLR1`, immutable
      `stream_salt`, `reclaimed_through = K`, `first_retained = K+1`,
      `first_retained_salt`, `first_retained_cursor`, `reclaimed_events`,
      `reclaimed_max_id`, and `xxh64` checksum).
   3. Unlink `seg-<K>.log`.
   4. `fsync` the spool directory before considering `K+1`.

   A crash after step 1 leaves an orphan `receipts-<K>.log` that recovery
   cleans up while keeping `seg-<K>.log`. A crash after step 2 (before step 3
   or 4) leaves `event-floor-v1` pointing to `K+1` with `seg-<K>.log` still
   present; recovery verifies `receipts-<K>.log` and `seg-<K+1>.log`'s salt
   and completes the unlink + directory sync.
5. **Crash-safe 3-step receipt expiry (`v15` and `v16`)**: once the oldest
   archived `receipts-<K>.log` (`BLODARC2`) has zero live recipients (including
   relocated copies), `K <= event_floor.reclaimed_through`, no retained segment
   holds any event for an ID `<= archive.max_id`, and the relay clock has
   reached `newest_created + receipt_retention_seconds`:
   1. Durably write and sync `receipt-floor-v1` (magic `BLODRFL1`, immutable
      `stream_salt`, `expired_through = K`, `first_retained = K+1`,
      `first_retained_salt`, cumulative `expired_receipts`, `expired_max_id`,
      and `xxh64` checksum).
   2. Unlink `receipts-<K>.log`.
   3. `fsync` the spool directory before evicting archive `K` from memory or
      considering `K+1`.

   In-memory hash-table slots for expired batches are scrubbed in bounded
   batches per turn so expiry never stalls mail. A crash after step 1 leaves
   `receipt-floor-v1` pointing to `K+1` with `receipts-<K>.log` still present;
   recovery verifies `first_retained_salt` and finishes the unlink + directory
   sync. Missing or tampered `receipt-floor-v1` or retained archives fail closed.

## Recovery and failure behavior

1. The [writer](../pkg/spool/store.blood) durably publishes the segment
   and its header before writing records. It saves the same checksummed
   header in `event-tip-v1` by durable replacement. The tip identifies a
   segment and leaves the final length open. A failure during creation can
   leave an empty successor beyond the tip.
2. [Recovery](../pkg/spool/recover.blood) verifies `event-floor-v1`,
   `event-ack-v1`, the complete `receipts-*.log` archive chain (loaded in
   chronological segment order so submission lookup stays ordered), and the
   retained segment chain from `first_retained` through `event-tip-v1` and
   any empty successors. It syncs the newest segment and checks framing,
   checksums, submission membership, increasing recipient IDs and valid
   transitions (including `Relocated` copies and post-cleanup boundary
   retirements). It checks sealed segments too, including unused v9/v11
   padding. Missing or tampered `event-floor-v1`, `event-ack-v1`,
   `event-tip-v1`, receipt archives, or retained segments fail closed rather
   than being mistaken for cleanup.
3. [Offline reading](../pkg/spool/event_read.blood) requires the existing
   marker (`v8`/`v10` or `v9`/`v11`) and the exclusive spool lock. It runs
   recovery first, which can sync files and clean up abandoned reservation
   or temporary files. It refuses receipt uncertainty, damage and quarantined
   history. After intentional cleanup, `export-events` exits 0, streams all
   retained events as JSONL on stdout, and writes one JSON summary line on
   stderr (`stream`, `reclaimed_through_segment`, `first_retained_segment`,
   `first_retained_cursor`, `reclaimed_events`, `acknowledged_cursor`) so
   callers distinguish a post-cleanup suffix from a full export or error.
4. A failed journal write or sync disables further commits on that
   writer. An unrepresentable delivery decision or quarantine stops new
   work. A recovered quarantine also blocks engine startup even if the
   quarantine record has a valid checksum. Keep admissions paused, preserve
   all files, fix the storage issue and reconcile before restarting delivery.
   Never remove a lock, tip, floor, ack, archive, marker or segment to get
   past a refusal. A visible torn tail can block recovery of the whole
   spool, including earlier receipts.

A successful sync depends on the filesystem and device honoring the
barrier. Checksums detect many forms of damage. They cannot detect every
rollback, including restoration of a valid earlier ending of the newest
segment or a coordinated rollback of all files. If independent receipts,
the previous export and the current spool disagree, stop and investigate.

## Clean v9 and v11 restarts

After a healthy v9 or v11 close, an optional [resume hint](../pkg/spool/resume.blood)
(`resume-v9` for v9, `resume-v11` for v11) identifies a partially used
reservation. Full recovery still verifies the entire chain and padding.
Only the newest segment at the durable tip can resume, with the original
identity, allocation, committed length and next ID. The writer unlinks the
hint and syncs the directory **before** its first write. A failure at either
step stops commits. Reopening for export or without writing leaves the hint
available. No hint can restore mail, authorize reuse of a committed block or
reclaim old data.

A missing or invalid hint, an unclean stop after writing, or a full segment
can require a new allocation. Never recreate the hint by hand. Keep disk
headroom for another segment. For continuous operation with cleanup in v11,
set `event_journal_bytes` to at least 24 MiB (32 MiB with `prefill_journal = true`)
so sealed segments can be reclaimed while the active segment accepts traffic.
[The restart test](../tests/restart_budget.py) checks ten small messages
across clean stops, continuous operation and idle restarts with a 64 MiB
threshold. Each case must keep a single 8 MiB allocation.

## Getting the events to a receiver

Check [receipt capacity](receipt-capacity.md) and available disk space.
The admission threshold counts segment bytes, reservations and staged
bytes. At the threshold the API is unready and rejects fresh keys with
503 `event_journal_full`. A crossing group, retries and terminal decisions
can take usage above it. In `v10` and `v11`, acknowledging consumed events
allows the relay to reclaim finished segments and compact long-lived
messages forward while running, bringing usage back below the threshold.

For updates during delivery, run a [live signed sender](live-events.md)
with a dedicated local inbox. Passing `--ack` records the cursor back to the
relay only after the signed inbox acknowledges delivery. After cleanup,
requesting a cursor below the journal floor returns HTTP `410 Gone`
(`events_reclaimed`) with the new `floor` and `reclaimed_events`, whereas
missing or damaged data returns HTTP `503` (`events_unavailable`).

Pause admission, drain for a final audit and stop the relay. Run
`bloodmta export-events CONFIG` with the original configuration. Use
a fresh, private output file and **discard all output on any failure**.
Check the exit status before processing records. Keep `serve` stdout
separate. It can be missing, partial or ahead of a durable verdict.
Reconcile every original receipt and recipient against the export and
the controlled SMTP sink.

## Limits and regression coverage

A lost final SMTP reply or a crash after a peer
accepted DATA but before the finish survived can lead to duplicate
delivery. A retained 250 proves only acceptance by that peer. The journal
does not resolve remote ambiguity or establish mailbox delivery.

Earlier layouts cannot recover missing historical verdicts. The
[v6/v7 diagnostic](../pkg/mta/event_atomicity_tests.blood) shows that
delivery and administrative expiry can produce identical finish bytes.
An outbox reading stdout cannot reconstruct those differences. Never
relabel an older spool or retry one of its uncertain keys in a new spool.

- [Writer faults](../pkg/spool/event_writer_tests.blood),
  [history checks](../pkg/spool/event_read_tests.blood),
  [cleanup and simulated crash/fault tests](../pkg/spool/event_cleanup_tests.blood)
  and [export tests](../pkg/mta/export_tests.blood) cover failed writes,
  disk errors at every cleanup step, lost output, missing segments,
  compaction and inconsistent transitions.
- [Reserved journal tests](../pkg/spool/event_reserved_tests.blood)
  exercise mixed receipt and verdict writes with selected 512-byte
  sector tears, rollover failures and repeated recovery.
- [Loopback export tests](../tests/event_export.py) and
  [cleanup/SIGKILL tests](../tests/journal_cleanup.py) exercise threshold
  refusal, multi-consumer acknowledgment, minimum retention, compaction,
  replay after cleanup and restart, `410 Gone` rewind, tamper rejection,
  legacy v8/v9 preservation and independent DKIM verification. Physical
  power loss remains untested.
- The [crash and replay drill](retained-drill.md) runs both formats
  with stdout discarded. It checks recovery after SIGKILL and covers
  a temporary refusal, a permanent refusal and a lost final SMTP reply.
