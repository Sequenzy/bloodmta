# Native receipt capacity

Each distinct native HTTP submission key consumes one slot, even for
100 recipients. Delivery, queue drain, compaction, restart and identical
replay do not free that slot. Pending or ambiguous outcomes can also
consume capacity. The default ceiling is 100,000 keys and the maximum
is 1,000,000. See the [request contract](../API.md#request-contract).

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

# Estimate the rate from two readings and check an hour of headroom.
python3 tools/receipt_capacity.py --sample-seconds 60 --min-seconds 3600 --reserve 1000
```

For retained `v8`–`v11` spools, add a separate minimum in bytes.

```sh
python3 tools/receipt_capacity.py --budget 2000 --journal-reserve-bytes 33554432
```

This example also requires at least 32 MiB below the journal admission
threshold. Each read checks the current charge against the threshold.
In `v10` and `v11`, consumer-acknowledged journal cleanup frees segment
bytes while archiving submission receipts; receipt slot usage still grows
monotonically up to `api.max_receipts` (receipt expiry is not implemented
yet). An older server without the charge gauge or a layout without event
retention gives exit 3. A shortfall gives exit 1. This is a snapshot.
The threshold can be crossed by a single commit. It cannot reserve disk,
predict retries or guarantee that the next 2,000 messages will fit.
Account for a full extra segment if background preparation is enabled.

At 81,000 of 100,000 keys, the four-hour example exits with status 0
and prints this report.

```json
{"budget":2000,"code":"capacity_ok","limit":100000,"rate_per_hour":4000,"remaining":19000,"required":19000,"reserve":1000,"seconds_to_exhaustion":17100,"used":81000}
```

One more occupied slot would block that plan. The check requires
`budget + reserve + ceil(rate_per_second × min_seconds)` free slots.
Count all producers sharing the spool. Avoid counting the same burst
in both the budget and the sustained rate. Omit the budget for no burst,
or the horizon for no sustained allowance. The reserve defaults to one
and cannot be zero because the server becomes unready at the ceiling.
Options take positive decimal integers. See `--help` for ranges.

The exhaustion estimate starts at the latest count and assumes only
sustained traffic. It is the number of free slots divided by the rate,
rounded down to whole seconds. A supplied rate or a sample alone reports
the estimate. Add `--min-seconds` to gate on it. Without a rate the
estimate is null, or zero when already full. Sampling excludes both HTTP
round trips from elapsed monotonic time, conservatively estimating growth
over the observed interval. Only the displayed hourly rate rounds up.
An idle sample provides no forecast. Use a planned peak rate for sparse
or bursty traffic. Two gauges cannot prove continuity across restarts
or detect every spool replacement.

| Exit | Operator action |
| --- | --- |
| 0 | `capacity_ok` means this snapshot covers the requested plan. |
| 1 | Stop fresh admissions on `insufficient_capacity`, `insufficient_journal_capacity`, `event_journal_full` or `event_log_failed`. |
| 2 | Correct invalid arguments or credentials. No request was made. |
| 3 | Treat availability, authorization, framing, invalid gauges, inconsistent samples or no observed growth as unknown. Do not rely on a prior success. |

For automation require both exit 0 and a JSON object with `code` equal
to `capacity_ok`. Alert on missing output, timeout or any other result.
Schedule repeated checks outside the tool. A check neither reserves
slots nor replaces [native health](../API.md#monitoring), disk and memory monitoring, or reconciliation. For example, a
failed receipt write can make the server unready without changing the
two capacity gauges. Check health independently before admitting work.

The only request is an authenticated `GET /v1/metrics` on IPv4
`127.0.0.1` (default port 8000). Each read uses a fresh socket, ignores
proxy settings, rejects redirects, and requires the current native
HTTP/1.1 success headers and complete body within 16 KiB. Header or
metric format changes may require updating the tool. It checks
`blodmta_receipts`, `blodmta_receipt_limit` and `blodmta_event_log_failed`.
Allow five seconds per read plus the sample interval and scheduling
margin. The tool has no spool access, mutation endpoint or local state.
As with any authenticated observation, the server can settle an
already pending journal group before responding. Avoid tight polling.

When blocked, pause fresh jobs and reconcile saved keys and exact request
bytes. Preserve the entire spool, lock, receipts, client ledger and event
state together. If resources permit, plan a reviewed increase of
`api.max_receipts` within the supported ceiling and verify recovery and
replay before resuming. Never remove receipts, clear uncertainty markers,
rotate account names, substitute an empty spool or issue replacement keys
to regain capacity. No expiry or cleanup is implemented here.
