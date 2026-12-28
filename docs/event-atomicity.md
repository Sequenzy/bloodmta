# Recovering journal events across a crash

For a **finite, supervised test batch**, v8 and v9 retain the data needed
to reconstruct committed local decisions even if the relay dies before
writing a single stdout byte. Both layouts keep the entire spool, including
message bodies, through delivery, restart and export. Use a new private
directory, leave room for every retry and final outcome, and choose a
stopping point before starting the batch.

| Layout | Configuration under `[api]` | Storage |
|---|---|---|
| `LOCK/v8` | `journal_receipts = true`, `sign_on_delivery = true`, `event_journal_bytes` from 1 MiB through 1 TiB | Append records. |
| `LOCK/v9` | Same settings plus `reserved_journal = true`, threshold greater than 8 MiB through 1 TiB | Initialize each segment with checksummed padding and overwrite unused space in whole 4 KiB blocks. Optional `prefill_journal = true` prepares a successor in the background. |

Use one worker, no grouped receipts, no asynchronous submission or
pipeline options, and the [signing prerequisites](../API.md#sign-on-delivery).
HTTP 201 waits for the receipt and all recipient records to commit. A
matching replay returns 200 with the original IDs and adds no events.
These layouts never issue provisional 202 responses. Preserve the entire
spool, original account, configuration, signing keys and consumer state.
There is no conversion between layouts.

## What survives

| Decision | Evidence in the spool | Export |
|---|---|---|
| Acceptance | The original envelope has the sender, recipient and receipt time. The submission proof binds the complete set of HTTP recipients. | One `accepted` line per recipient, in journal order, including recipients already retired. |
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

## Recovery and failure behavior

1. The [writer](../pkg/spool/store.blood) durably publishes the segment
   and its header before writing records. It saves the same checksummed
   header in `event-tip-v1` by durable replacement. The tip identifies a
   segment and leaves the final length open. A failure during creation can
   leave an empty successor beyond the tip.
2. [Recovery](../pkg/spool/recover.blood) verifies the chain from the
   first segment through the tip and any empty successors. It syncs the
   newest segment and checks framing, checksums, submission membership,
   increasing recipient IDs and valid transitions. It checks sealed
   segments too, including unused v9 padding. It rejects visible gaps,
   incomplete submissions, bad frames, inconsistent tip evidence and
   unexpected receipt archives. A complete write can survive a failed
   sync or a lost client reply. Resolve uncertainty against the original
   spool and key.
3. [Offline reading](../pkg/spool/event_read.blood) requires the existing
   marker and the exclusive spool lock. It runs recovery first, which can
   sync files and clean up abandoned reservation files. It refuses receipt
   uncertainty, damage and quarantined history. The exporter decodes
   envelopes and verifies each stored decision by re-encoding it against
   the recipient, ID, transition and, for retries, count and due time.
   Runtime diagnostics and administrative rebinds stay outside this feed.
4. A failed journal write or sync disables further commits on that
   writer. An unrepresentable delivery decision or quarantine stops new
   work. A recovered quarantine also blocks engine startup even if the
   quarantine record has a valid checksum. Keep
   admissions paused, preserve all files, fix the storage issue and
   reconcile before restarting delivery. Never remove a lock, tip, marker
   or segment to get past a refusal. A visible torn tail can block recovery
   of the whole spool, including earlier receipts.

A successful sync depends on the filesystem and device honoring the
barrier. Checksums detect many forms of damage. They cannot detect every
rollback, including restoration of a valid earlier ending of the newest
segment or a coordinated rollback of all files. If independent receipts,
the previous export and the current spool disagree, stop and investigate.

## Clean v9 restarts

After a healthy v9 close, an optional [resume hint](../pkg/spool/resume.blood)
identifies a partially used reservation. Full recovery still verifies the
entire chain and padding. Only the newest segment at the durable tip can
resume, with the original identity, allocation, committed length and next
ID. The writer unlinks the hint and syncs the directory **before** its
first write. A failure at either step stops commits. Reopening for export
or without writing leaves the hint available. No hint can restore mail,
authorize reuse of a committed block or reclaim old data.

A missing or invalid hint, an unclean stop after writing, or a full segment
can require a new allocation. Never recreate the hint by hand. Keep disk
headroom for another segment. [The restart test](../tests/restart_budget.py)
checks ten small messages across clean stops, continuous operation and
idle restarts with a 64 MiB threshold. Each case must keep a single 8 MiB
allocation. This is a space regression test, independent of throughput.

## Getting the events to a receiver

Check [receipt capacity](receipt-capacity.md) and available disk space.
The admission threshold counts segment bytes, reservations and staged
bytes. At the threshold the API is unready and rejects fresh keys with
503 `event_journal_full`. A crossing group, retries and terminal decisions
can take usage above it. Draining and exporting free no space. There is
no archive, compaction, reclamation, automatic expiry or consumer
checkpoint in these layouts.

For updates during delivery, run a [live signed sender](live-events.md)
with a dedicated local inbox. It reads committed records through one
administrator cursor. The live reader checks frame boundaries, receipt
and padding checksums, envelopes and projected decisions. It skips body
data and unallocated history. Use full recovery to check message payloads
and all reservation bytes.

Pause admission, drain for a final audit and stop the relay. Run
`bloodmta export-events CONFIG` with the original configuration. Use
a fresh, private output file and **discard all output on any failure**.
Check the exit status before processing records. Keep `serve` stdout
separate. It can be missing, partial or ahead of a durable verdict.
Reconcile every original receipt and recipient against the export and
the controlled SMTP sink.

The [offline notification tools](notifications.md) enforce these export
and prefix checks before extending a private feed. The local receiver
signs each batch acknowledgment after storing the events. An acknowledgment
does not reclaim segments or establish remote delivery.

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
  [history checks](../pkg/spool/event_read_tests.blood) and
  [export tests](../pkg/mta/export_tests.blood) cover failed writes,
  lost output, missing segments and inconsistent transitions.
- [Reserved journal tests](../pkg/spool/event_reserved_tests.blood)
  exercise mixed receipt and verdict writes with selected 512-byte
  sector tears, rollover failures and repeated recovery.
- [Loopback export tests](../tests/event_export.py) exercise threshold
  refusal, replay after restart, conflicting layouts, failed output and
  independent DKIM verification for both formats. These tests cover
  controlled process failures and simulated storage faults.
  Physical power loss remains untested.
- The [crash and replay drill](retained-drill.md) runs both formats
  with stdout discarded. It checks recovery after SIGKILL and covers
  a temporary refusal, a permanent refusal and a lost final SMTP reply.
