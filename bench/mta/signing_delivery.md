# Paired DKIM delivery benchmark

See the [Arm and EPYC measurements](results/parallel-dkim/README.md)
for verified trials and placement controls. The [sustained delivery results](results/sustained/README.md)
compare metered and unmetered accounts at eight and sixteen clients.

Run from the repository root on Linux with Python 3.11+, uvloop, multidict,
dkimpy, OpenSSL and Bubblewrap. Set `BEFORE` and `AFTER` to absolute paths
to trusted relay executables. Use a fresh private directory for each run.
The benchmark checks for a loopback-only network and an unset `BLOOD_THREADS`.

```sh
unset BLOOD_THREADS
RUN=$(mktemp -d "$PWD/.blood/signing-delivery.XXXXXXXX")
bwrap --ro-bind / / --dev /dev --proc /proc --unshare-net \
  --bind "$RUN" "$RUN" -- python3 -B bench/mta/signing_delivery.py \
  --baseline "$BEFORE" --candidate "$AFTER" --root "$RUN/spools" \
  --messages 256 --rounds 4 --case text:2 --output "$RUN/paired.json"
```

The default comparison requires two different builds. It leaves
`api.parallel_dkim` at each build's default, currently off. To isolate
the option, use the same executable for both sides and add
`--parallel-dkim`. The driver then sets `parallel_dkim = true` in the
candidate's `[api]` section only. This flag also works with different
builds. The report records the requested override in
`candidate_parallel_dkim` and in each trial's `parallel_dkim` field.

Leave `--delivery-cpus` unset for automatic placement. An empty
`delivery_cpus` list in the report means the driver omitted the setting.
To fix placement on both sides, pass an ordered comma-separated list of
2–17 distinct CPU IDs from 0 to 1023 within the inherited affinity mask.
The first CPU runs the socket loop and the rest run signers. A split needs
at least two signer CPUs. Each trial records the sorted singleton thread
masks as `pinned_cpus`. That snapshot cannot identify worker roles.

By default the benchmark runs all three short modes with two RSA-2048 signatures
per text message. Repeat `--case` for `text:1`, `html:2`, `attachment:2` or
other one- and two-key combinations. Repeat `--mode` to select modes.

* `sparse` uses one persistent client. The next POST waits for both the
  durable HTTP 201 and the complete SMTP body at the sink.
* `mixed` alternates eight sparse messages with eight concurrent messages.
  Each burst drains before serial sending resumes. A final partial block
  is allowed. Use a multiple of 16 for equal phase counts.
* `saturated` uses eight persistent clients. Each posts its next message
  after its own HTTP 201, allowing SMTP delivery to overlap later requests.

Each pair uses identical synthetic messages and keys in separate fresh
spools. Order reverses each round. The driver uses the native
`/v1/submissions` route and the journal settings in [http_groups.py](http_groups.py).
A trial checks every receipt digest and ID, SMTP envelope, original header,
body and DKIM signature. By default the driver recovers accepted and
delivered events from the stopped relay. Only use reports with `complete`
true and every trial marked `ok`.

## Sustained dual-signature delivery

Use a separate run for `--mode sustained`. By default each persistent client
starts a new POST after its durable 201, even with SMTP deliveries pending.
This example tests eight and sixteen clients in separate paired trials.

```sh
unset BLOOD_THREADS
RUN=$(mktemp -d "$PWD/.blood/signing-sustained.XXXXXXXX")
bwrap --ro-bind / / --dev /dev --proc /proc --unshare-net \
  --bind "$RUN" "$RUN" -- python3 -B bench/mta/signing_delivery.py \
  --baseline "$BEFORE" --candidate "$AFTER" --root "$RUN/spools" \
  --mode sustained --messages 8192 --warmup 512 --clients 8 --clients 16 \
  --rounds 2 --rate-per-second 100000 --output "$RUN/paired.json"
```

Only `text:2` is supported in this mode. Repeat `--clients` with distinct
widths from 1 to 16 (default 8). The count in `--messages` includes all
warmup and tail messages and may reach 32,768 per trial. The default trim
at **each** end is the larger of the maximum client width and one eighth of
the message count rounded down. Each trim and the remaining window must
cover at least one full wave at the widest setting.

Add `--wait-delivery` to bound outstanding messages to the client count.
Each connection then waits for both its own durable HTTP 201 and complete
SMTP body before posting again. Other clients can continue independently.
The wait ends at body arrival, just before the sink replies 250. It works
with either signing mode. Compare runs with matching `wait_delivery` values
in the report, as this changes the offered load.

Use `--delivery-cpus` to hold placement fixed. To compare placement
policies, `--baseline-delivery-cpus` and `--candidate-delivery-cpus`
override that list for their respective relays. Keep the CPU budget equal
and check `delivery_cpus_by_role` and each trial's `pinned_cpus`.
`--baseline-parallel-dkim` enables splitting on the baseline independently
of `--parallel-dkim` on the candidate. A single executable is valid on both
sides when placement or splitting differs.

In any mode, `--rate-per-second` sets the same `api.message_rate` on both
relays (1 to 1,000,000,000 messages per second). This enables quota
accounting even when the limit is high and can affect commit grouping.
Omit it for an unmetered comparison. Any submission response other than
HTTP 201, including a quota refusal (429), fails the trial without retry.

By default each sustained trial uses a fresh prefilled v9 journal with a
384 MiB admission threshold. Allow extra disk space for segment allocation and
delivery records. The measurement timeout is 180 seconds per trial and
event export has a separate 60-second timeout. Checking every delivered
message and both signatures after timing can take longer than the run.

### Signing before acceptance

Add `--sign-on-submit` to the sustained command to compare two distinct
builds that both sign before HTTP 201. This uses fresh
[v5 receipt journals](../../API.md#inline-receipt-journal) on both sides.
The relay commits the signed messages and receipts together. Omit
`--rate-per-second` to exercise the unmetered HTTP worker path. Set a
shared CPU mask on the benchmark process with `taskset` if needed.
Delivery CPU lists and both parallel DKIM flags require delivery-time
signing and cannot be combined with this option.

V5 supports durable receipts and a live JSON event log. It lacks reserved
segments, prefill and retained event export. Each trial checks exactly one
accepted event followed by one delivered event per ID in stdout, then
restarts the relay on the same spool. It verifies readiness, an empty
queue and the exact receipt count before looking up every receipt in
groups of up to 128. Any changed response, new event on restart, or unexpected
SMTP delivery fails the trial. The 60-second lookup timeout, restart and
event checks are outside the timed interval.

These reports record `sign_on_submit` as true and `event_journal_bytes`
as zero. Look for `stdout_sha256`, `observed_accepted`,
`observed_delivered` and `recovered_receipts` in each row. Stdout evidence
applies only to this clean run. Comparing v5 with v9 also changes the
durability and scheduling work, so keep the journal layout fixed within
each performance comparison.

## Reading results

Each trial reports p50 and nearest-rank p99 in microseconds from the start
of each recipient's POST. The `http_` fields end at the full HTTP reply.
The `smtp_` fields end at the complete body in the local sink, just before
the final SMTP 250. The `confirmed_` latency fields use the later of those
two timestamps per recipient. Mixed trials include separate latency
distributions in `phases`. No event export or DKIM verification runs inside
the timer.

Each client's first POST includes opening its loopback HTTP connection.
In `mixed` mode the first burst opens seven new connections. With 256
messages, the burst p99 is the second slowest of 128 samples, so connection
setup can affect it.

`confirmed` is messages per second through the last HTTP response and the
sink's final reply write. `accept` stops at the last HTTP response. Both
include the pacing waits imposed by the selected mode. `cpu_us` and
`write_bytes` are MTA process CPU microseconds and Linux I/O accounting per
message. `cpu_cores` measures average MTA cores during the run, and `rss`
is peak MiB. The load generator and sink share the host with the relay.

Sustained rows retain full-trial rates and latencies, including warmup and
drain. For the central window, the driver orders recipients by the later
of the HTTP reply and complete SMTP body. It starts the clock at the last
warmup completion and ends it at the last retained completion.

* `steady_confirmed` divides retained completions by `steady_seconds`.
  `steady_latency` covers the same recipients. `samples` splits the window
  into up to eight adjacent groups of nearly equal count, each with elapsed
  seconds and a confirmation rate.
* `warmup_seconds` and `submit_seconds` run from trial start to the last
  warmup completion and final HTTP reply respectively. `drain_seconds` is
  the elapsed time after the last HTTP reply until the sink writes its
  final reply, or zero if it already did.
* `steady_post_overlap` is the number of central-window seconds before the
  last HTTP reply. A zero value means the entire sample measured draining
  queued mail. Compare this with `steady_seconds`, latency tails and the
  full `confirmed` rate before drawing conclusions about sustained load.

For each side with `--parallel-dkim` or `--baseline-parallel-dkim` enabled,
the driver reads its authenticated `/v1/metrics` once after timing and
resource sampling. The following fields cover the whole trial, including
both phases of a mixed run.

* `parallel_pairs` counts two-key jobs that ran across two signing workers.
  A count of zero is valid with one key, a single signer or busy workers.
* `parallel_backoffs` counts the subset where one worker lagged enough to
  temporarily suspend splitting. These are scheduling decisions. They
  do not count SMTP retries.

Rows without the override omit both fields. The trial fails if the
metrics request fails, a gauge is missing, duplicated or malformed,
or the counts violate `0 <= parallel_backoffs <= parallel_pairs <= count`.
Check that `parallel_pairs` is positive before attributing any change to
parallel signing.

Match rows by mode, case, client count and round. Report the median of
paired rate ratios, their range, latency changes and CPU cost. Check burst
behavior separately from sparse delivery. Short trials and small p99
samples are sensitive to scheduling. Repeat under the intended load before
changing defaults.

Run the offline checks from this directory with
`python3 -B -m unittest test_signing_delivery test_http_groups`.
