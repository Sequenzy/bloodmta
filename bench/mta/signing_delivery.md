# Paired DKIM delivery benchmark

See the [Arm and EPYC measurements](results/parallel-dkim/README.md)
for verified trials and placement controls.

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

By default the benchmark runs all three modes with two RSA-2048 signatures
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
body and DKIM signature, then recovers accepted and delivered events from
the stopped relay. Only use reports with `complete` true and every trial
marked `ok`.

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

With `--parallel-dkim` the driver reads the candidate's authenticated
`/v1/metrics` once after timing and resource sampling. The following
fields cover the whole trial, including both phases of a mixed run.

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

Match rows by mode, case and round. Report the median of paired rate ratios,
their range, latency changes and CPU cost. Check burst behavior separately
from sparse delivery. Short trials and small p99 samples are sensitive to
scheduling. Repeat under the intended load before changing defaults.

Run the offline checks from this directory with
`python3 -B -m unittest test_signing_delivery test_http_groups`.
