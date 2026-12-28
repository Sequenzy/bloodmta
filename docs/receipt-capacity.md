# Native receipt capacity and expiry

Each distinct native HTTP submission key consumes one retained receipt slot,
even for 100 recipients. Identical replays do not consume an extra slot.
Pending or ambiguous outcomes also consume capacity while retained.

## Receipt expiry (`LOCK/v12`–`v16`)

New journal spools (`journal_receipts = true`) use layouts `LOCK/v12`–`v16`
and expire archived submission receipts automatically after
`api.receipt_retention_seconds` (default **604,800 seconds / 7 days**;
allowed production range **3,600–31,536,000 seconds**, and never less than
`api.event_retention_seconds`). While a receipt is retained, replaying its
`Idempotency-Key` returns the original result and never sends twice.

A receipt is **never** expired while:
- any of its recipients is still queued (even after compaction relocates a
  live message into a later segment), or
- on retained event journals (`v15`/`v16`), before its acceptance, deferral,
  and terminal events have all been cleaned up under the consumer-acknowledged
  event journal rules.

**After expiry, a key is unknown and will be accepted as a new submission if
sent again.** Clients must bound their automatic retries strictly below
`api.receipt_retention_seconds` (well below the 7-day default). Unsafe low
values (`< 3600` seconds, `0`, or `< event_retention_seconds`) are refused at
configuration time. (Only an explicit loopback test flag
`allow_short_receipt_retention = true` allows values from 1 to 3599 seconds.)

Because expired receipts free slots continuously, `api.max_receipts` is a
bound on **concurrently retained** receipts rather than a lifetime total:
- **Expirable journal spools (`v12`–`v16`)**: default 100,000; supported
  ceiling **10,000,000** concurrent receipts.
- **Measured scaling** (Linux arm64, `bench/spool/main.blood`, `BLODARC2`
  binary archives, 3 open trials each):
  - **1,000,000 receipts**: ~114–116 bytes/receipt (~110 MiB delta RSS),
    ~0.30 s median restart (`0.28–0.40 s`), 79.2 MiB archive disk.
  - **5,000,000 receipts**: ~102 bytes/receipt (~490 MiB delta RSS),
    ~1.95 s median restart (`1.86–2.05 s`), 374 MiB archive disk.
  - **10,000,000 receipts**: ~102 bytes/receipt (~975 MiB delta RSS),
    ~3.49 s median restart (`3.21–5.63 s`), 748 MiB archive disk.
- When `max_receipts` is reached on an expirable journal spool, fresh keys
  receive HTTP `503 Service Unavailable` with
  `{"code":"receipt_limit","field":"idempotency_key","retryable":true}` and
  a `Retry-After` header estimating when the oldest retained receipt is due
  to expire. Existing replays, conflicts, and lookups remain available.

## Pre-existing and file-based spools

Existing `LOCK/v5`–`v11` journal spools and file-based receipt spools
(`journal_receipts = false`) are **never silently converted or reinterpreted**:
- File-based receipts keep the 1,000,000 ceiling, never expire, reject
  `api.receipt_retention_seconds`, and return `retryable: false` on
  `receipt_limit`.
- Pre-existing `v5`–`v11` spools keep their original permanent-receipt
  behavior when `api.receipt_retention_seconds` is omitted (ceiling 1,000,000,
  `retryable: false` on `receipt_limit`), and **refuse to open** if
  `api.receipt_retention_seconds` is explicitly configured or
  `max_receipts > 1,000,000`. To adopt receipt expiry, drain and export the
  old spool and start a fresh spool directory.
- Older binaries refuse `LOCK/v12`–`v16` spools at lock validation without
  modifying any files.

## Check a planned burst or monitor growth

Have the secret manager set `BLOODMTA_TOKEN` to the native API bearer
on the trusted relay host. As with [submit.py](../tools/submit.py),
`BLODMTA_TOKEN` is used only when the current variable is absent.
Never pass credentials on the command line. The native token can
authorize submissions too. Keep it out of monitoring logs and away
from untrusted clients. Verify which local process owns the port.
Plain loopback HTTP authenticates the caller but cannot authenticate
the listener to the caller.

Run [receipt_capacity.py](../tools/receipt_capacity.py) from the checkout
with Python 3.11 or later. Each invocation exits after one or two reads.

```sh
# Cover 2,000 new keys now, keeping 1,000 slots free.
python3 tools/receipt_capacity.py --budget 2000 --reserve 1000

# Also cover four hours of independent traffic at 4,000 new keys/hour.
python3 tools/receipt_capacity.py --port 8000 --budget 2000 --reserve 1000 \
  --rate-per-hour 4000 --min-seconds 14400

# Estimate net growth from two readings and check an hour of headroom.
python3 tools/receipt_capacity.py --sample-seconds 60 --min-seconds 3600 --reserve 1000
```

For retained `v8`–`v11` and `v15`–`v16` spools, add a separate minimum in bytes.

```sh
python3 tools/receipt_capacity.py --budget 2000 --journal-reserve-bytes 33554432
```

This example also requires at least 32 MiB below the journal admission
threshold. Each read checks the current charge against the threshold.
In `v15` and `v16`, consumer-acknowledged journal cleanup frees segment
bytes while archiving submission receipts, and receipt expiry subsequently
frees aged receipt archives and in-memory slots once retention elapses. An
older server without the charge gauge or a layout without event retention
gives exit 3. A shortfall gives exit 1. This is a snapshot. The threshold
can be crossed by a single commit. It cannot reserve disk, predict retries
or guarantee that the next 2,000 messages will fit. Account for a full
extra segment if background preparation is enabled.

At 81,000 of 100,000 retained keys, the four-hour example exits with status
0 and prints this report (with `expired`, `oldest_receipt_seconds` and
`retention_seconds` included when reported by the server):

```json
{"budget":2000,"code":"capacity_ok","expired":42000,"limit":100000,"oldest_receipt_seconds":1700000000,"rate_per_hour":4000,"remaining":19000,"required":19000,"reserve":1000,"retention_seconds":604800,"seconds_to_exhaustion":17100,"used":81000}
```

One more occupied slot would block that plan. The check requires
`budget + reserve + ceil(rate_per_second × min_seconds)` free slots.
Count all producers sharing the spool. Avoid counting the same burst
in both the budget and the sustained rate. Omit the budget for no burst,
or the horizon for no sustained allowance. The reserve defaults to one
and cannot be zero because the server becomes unready at the ceiling.
Options take positive decimal integers (up to 10,000,000 for `--budget`
and `--reserve`). See `--help` for ranges.

When sampling (`--sample-seconds`) against an expiring server, the tool
tracks both `blodmta_receipts` and `blodmta_receipts_expired`. If receipt
expiry keeps pace with or outpaces fresh admissions (`used` stays flat or
decreases while `expired` increases and `used + expired` is monotonic),
net growth is reported as `0` (`seconds_to_exhaustion: null`) rather than
failing as inconsistent. A decrease in `blodmta_receipts_expired` or in
`used + expired` still fails with exit 3 `inconsistent_samples`. An idle
sample with zero submissions and zero expirations still returns exit 3
`no_observed_growth`.

| Exit | Operator action |
| --- | --- |
| 0 | `capacity_ok` means this snapshot covers the requested plan. |
| 1 | Pause or throttle fresh admissions on `insufficient_capacity`, `insufficient_journal_capacity`, `event_journal_full` or `event_log_failed`. |
| 2 | Correct invalid arguments or credentials. No request was made. |
| 3 | Treat availability, authorization, framing, invalid gauges, inconsistent samples or no observed growth as unknown. Do not rely on a prior success. |

For automation require both exit 0 and a JSON object with `code` equal
to `capacity_ok`. Alert on missing output, timeout or any other result.
Schedule repeated checks outside the tool. A check neither reserves
slots nor replaces [native health](../API.md#monitoring), disk and memory
monitoring, or reconciliation.

The only request is an authenticated `GET /v1/metrics` on IPv4
`127.0.0.1` (default port 8000). Each read uses a fresh socket, ignores
proxy settings, rejects redirects, and requires the current native
HTTP/1.1 success headers and complete body within 16 KiB. It checks
`blodmta_receipts`, `blodmta_receipt_limit`, `blodmta_receipts_remaining`,
`blodmta_receipts_expired`, `blodmta_receipt_oldest_seconds`,
`blodmta_receipt_retention_seconds` and `blodmta_event_log_failed`.

When blocked on a legacy non-expiring spool, pause fresh jobs, reconcile
saved keys, and either raise `api.max_receipts` within the 1,000,000
legacy limit or migrate to a fresh `v12`–`v16` spool after draining. When
blocked on an expirable spool, wait for aged receipts to expire (or raise
`api.max_receipts` up to 10,000,000 if memory and restart budget allow)
and ensure retained event consumers are acknowledging so archived receipts
can expire. Never remove `receipt-floor-v1`, receipt archives, locks, or
uncertainty markers by hand.
