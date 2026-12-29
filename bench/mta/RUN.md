# Running the performance gate

See [the 10× results](SCALING.md), [earlier paired runs](RESULTS.md),
and the [post-merge benchmark audit](POST_MERGE_AUDIT.md) (reproducible via
`bench/mta/post_merge_bench.py`) for individual measurements. To isolate RSA signing, use the
[provider and worker scaling benchmark](signing_provider.md). Measure the time
for two signatures on spare CPUs with the [latency probe](signing_latency.md). To measure
two-key signing through durable HTTP and SMTP, use the
[paired delivery benchmark](signing_delivery.md).

On Linux, build a release binary and point `KUMOD` at a KumoMTA executable. The runner needs
Python 3.9 or later, OpenSSL and writable space in `~/.cache` for one run at a time. Stop other
heavy jobs first. Run from the repository root.

```sh
blood build bloodmta.main --release -o .blood/bloodmta
KUMOD=/opt/kumomta/sbin/kumod
python3 bench/mta/compare.py --bloodmta .blood/bloodmta --kumod "$KUMOD" \
    --rounds 3 --messages 20000 --output .blood/comparison.json
```

The default matrix covers 5 KB, 5 KB with RSA-2048 DKIM, and 50 KB. Each round runs the
candidate and both KumoMTA modes sequentially. The next round reverses that order. The
first round of the next case also switches which server starts. Every trial starts fresh
processes and an empty spool. Signed trials across one invocation share one ephemeral key.
KumoMTA runs the [same Lua policy](kumomta.lua) in both modes. The default mode is `kumod`.
The `kumod-sync` mode requests durable writes before acceptance and uses 32 SMTP threads.
See the [original measurements](README.md) for the tuning and limitations.

- Repeat `--case` to replace the matrix, e.g. `--case 1000 --case 50000:dkim`.
- Use `--connections` and `--out` for incoming and outgoing concurrency, normally 200 and 50.
- Use `--baseline PATH` to include a prior BloodMTA binary and check for regressions. Use
  a separate empty `BLOOD_DB` outside the source tree when building each checkout. The runner
  rejects a byte-identical baseline and records SHA-256 fingerprints of all binaries,
  the policy and the two scripts. Keep those files unchanged until the run ends.
- Use `--sink PATH` to choose another fixed receiver for all trials. The default is the
  candidate's `sink` command.
- Each trial allows `--timeout` seconds for submission and the same amount again for delivery.
  The default is 300 seconds per phase.
- Add `--unique-bodies` to compare, load or diagnose distinct attachment data. The default
  still reuses one body per loader. Keep this setting identical across results you compare.

## Reading the result

Each comparison divides the candidate's measurement by the reference's from the same
case and round. A speedup of 2 means twice as many messages delivered per second.
A CPU ratio of 0.6 means 40% less server CPU time per message.

| Exit | Meaning |
| --- | --- |
| 0 | All rounds in every selected case passed against both KumoMTA modes and any supplied baseline. |
| 1 | At least one performance or resource target was missed. |
| 2 | Invalid input or an incomplete measurement. Check stderr and the report's `error` field. |

The default gate requires at least 2× throughput **and** strictly lower CPU time per
message and peak resident memory in every pair. Select `--target 3`, `--target 4`,
`--target 5` or `--target 10` for a higher threshold. JSON reports all five thresholds. The optional baseline requires
throughput at least as high and CPU cost and peak memory no higher, also in every pair.
Even a small regression counts. Inspect individual rounds and repeat under stable load
before attributing a small difference to code.

The output path is replaced atomically after each trial. Check `complete` before using a
report. The `cases` array includes raw `rounds` and per-reference `comparisons`, with the minimum
and median speedup, maximum CPU and memory ratios, and all paired measurements. A CPU
sample of zero ticks on either side cannot establish a resource win and gives a null ratio.
The top-level `passes` summarizes the full selected matrix. `passed` refers to the selected target.

For the 4× target with 50 KB messages, run the following command. Inspect
`cases[0].comparisons.kumod.passes["4x"]` for the default KumoMTA result alone.
The overall gate still requires both KumoMTA modes and lower resource use in every pair.

```sh
python3 bench/mta/compare.py --bloodmta .blood/bloodmta --kumod "$KUMOD" \
    --case 50000 --target 4 --rounds 3 --output .blood/50k-4x.json
```

## One process with several SMTP workers

Use a single candidate instance and a fixed receiver. Point
`SINK` at a copy of the receiver executable, kept unchanged throughout all trials.
The following commands build the measured release for the local CPU and run
the unique 50 KB workload on the test machine. Use a portable release build
for other CPU models.

```sh
BLOOD_CPU=native blood build bloodmta.main --release --opt 3 -o .blood/bloodmta
BLOOD_THREADS=8 uclampset -m 1024 python3 bench/mta/compare.py --bloodmta .blood/bloodmta \
  --sink "$SINK" --kumod "$KUMOD" --case 50000 --unique-bodies \
  --messages 20000 --connections 200 --out 50 --rounds 3 --target 4 \
  --bloodmta-workers 4 --bloodmta-cpus 2,3,4,5,6,7 --output .blood/workers.json
```

The Linux `uclampset` command sets the benchmark process's minimum CPU
utilization hint to 1024 on a scale of 0–1024. Both MTAs, the loaders and the receiver inherit the hint.
It can increase power use and expires with those processes. Remove
`uclampset -m 1024` to run the ordinary scheduling control. The runner does
not detect scheduling hints. Record the command alongside the report.

`--bloodmta-workers` sets the number of loops in the one candidate PID. One listener
feeds all the loops. They divide the outgoing limit and sync separate queues.
The optional `--bloodmta-cpus` uses Linux `taskset` only for the candidate. The example
uses the six performance cores on the test machine. Omit the option to inherit
the runner’s affinity. KumoMTA, the generators and the sink retain the runner's affinity.
The report records the requested and observed CPU sets. Multiple workers are
incompatible with `--baseline` and multiple candidate instances. Signed cases
use the same RSA-2048 key on all workers and both KumoMTA modes. To test the
tenfold target, select `--target 10` and repeat `--case` for `5000`, `50000`,
`5000:dkim` and `50000:dkim`. Run with and without `--unique-bodies`.
The same `--bloodmta-workers` and `--bloodmta-cpus` flags work with `diagnose.py`.
Use `--phase flow` there to examine CPU usage and I/O counts without the force-sync
control.

In the three-worker test, use `--bloodmta-workers 3` with the same CPU set and
`BLOOD_THREADS=8`. The higher I/O priority experiment prefixed the command
with `ionice -c 2 -n 0` for all processes. The connection-count and runtime
thread controls changed only `--connections` or `BLOOD_THREADS`, respectively.

To repeat the longer delivery diagnostic with the same scheduling hint, run

```sh
BLOOD_THREADS=8 uclampset -m 1024 python3 bench/mta/diagnose.py --bloodmta .blood/bloodmta \
  --sink "$SINK" --kumod "$KUMOD" --size 50000 --unique-bodies --phase flow \
  --messages 40000 --connections 200 --out 50 --rounds 3 \
  --bloodmta-workers 4 --bloodmta-cpus 2,3,4,5,6,7 --output .blood/workers-long.json
```

Run `python3 tests/workers.py .blood/bloodmta` to check one and two listeners
with four workers. It tests login quotas across listeners, TLS submission,
DKIM signatures after restart and mixed connection lifetimes. It checks which process holds the locks, restarts after SIGKILL,
verifies 96 recipient copies over TLS and 32 immediate deliveries byte for byte,
and exercises shutdown and startup failures. A separate test defers the first
delivery on one worker, writes over 16 MiB to the same segment, then checks
the retried message and all intervening deliveries byte for byte.
A separate socket peer checks that
the next envelope can precede the previous verdict, that a refused recipient
receives no body and that a disconnect requeues an unsent message. It also
checks a lost DATA verdict and shutdown with both envelopes outstanding.

## Independent SMTP clients

The standard loader waits for the last final reply in a wave before sending
the next wave. To measure that effect, use the separate poll-based driver.
Each client sends its next envelope as soon as its own body gets a final
250. Each socket still carries the same messages in the same order. The
direct control uses the same driver against the sink alone.

```sh
BLOOD_THREADS=8 uclampset -m 1024 python3 bench/mta/independent.py --bloodmta .blood/bloodmta \
  --sink "$SINK" --kumod "$KUMOD" --size 5000 --unique-bodies --phase flow --phase sink \
  --messages 20000 --connections 200 --out 50 --rounds 3 \
  --bloodmta-workers 4 --bloodmta-cpus 2,3,4,5,6,7 --output .blood/independent-5k.json
```

For the 50 KB run, change the size to 50000. The higher concurrency run
uses 40000 messages at size 5000 and 1000 connections. Use separate output
files for the three diagnostic runs. These are separate comparisons against
default KumoMTA with the matching client behavior.

For sustained traffic, use `diagnose.py` with `--phase flow --timeline`,
`--size 5000 --messages 650000 --rounds 1` and the standard 200 connections.
Omit `--unique-bodies` to match the repeated-body run. Repeat with
`--rounds 2` and another output path for the two follow-up pairs. The timeline samples
cumulative deliveries after each elapsed second and at completion. The
intervals can vary. Spool samples report the total logical size of visible
candidate segment files, including finished mail awaiting reclamation.

## Comparing deployments with multiple processes

`compare.py` and `load.py` accept `--bloodmta-instances` and `--kumod-instances`.
Each takes 1, 2 or 4 and defaults to 1. The original single-process experiment stays
unchanged. Treat runs with more processes as a separate deployment experiment.
The baseline uses the candidate's instance count. Both KumoMTA modes use the same
KumoMTA instance count. `diagnose.py` continues to run one MTA process at a time.

For example, the first command compares four candidate processes to one KumoMTA
process. Run the second command as a four-against-four control on the same host.
Keep the binaries, workload, `BLOOD_THREADS` setting, CPU affinity and receiver fixed
between runs. Each report includes SHA-256 fingerprints in `metadata.files` and the
inherited `BLOOD_THREADS` string in `metadata.blood_threads` (null when unset).

```sh
export BLOOD_THREADS=2
python3 bench/mta/compare.py --bloodmta .blood/bloodmta --kumod "$KUMOD" \
    --case 50000 --target 4 --rounds 3 --bloodmta-instances 4 --kumod-instances 1 \
    --output .blood/50k-4-vs-1.json
python3 bench/mta/compare.py --bloodmta .blood/bloodmta --kumod "$KUMOD" \
    --case 50000 --target 4 --rounds 3 --bloodmta-instances 4 --kumod-instances 4 \
    --output .blood/50k-4-vs-4.json
unset BLOOD_THREADS
```

Each process has a private spool and a separate loopback listener. All processes in a
trial deliver to one receiver. The loaders connect directly to those listeners, so the
measurement excludes the cost of a production load balancer. The same four loaders
submit the same messages, recipients and connections for each deployment. Loader `k`
uses instance `k % instances`, keeping its own seed and message order. With four
instances, each process sees one loader's repeated attachment, which can affect
sharing and batching. Use `--unique-bodies` to measure the effect with distinct attachments.

`--messages`, `--connections` and `--out` are totals across all processes. With the
defaults and four instances each process gets 5,000 messages and 50 incoming connections.
The outgoing caps are 13, 13, 12 and 12, totaling 50. For tiny workloads the number of
loaders shrinks to the smaller of four, the message count and incoming connections.
Each total must be at least the largest selected instance count.

Check `metadata.instances` and the `candidate_instances` and `reference_instances` fields
in each paired result. Every trial lists the loader seeds, workload shares, outgoing cap
and resource counters under `per_instance`. Server CPU ticks are summed across processes
before division by total messages. Peak RSS sums each process's own lifetime high-water
mark, even when peaks occurred at different times. This can count shared pages more
than once. The receiver is excluded from both sums. Report the instance counts alongside
any result, especially when they differ.

## What is timed

The stopwatch starts when the load workers receive their work and ends when the common
receiver reports the requested count. Each worker uses a repeatable attachment-like body.
The requested size describes the base64 text before wrapping, headers and SMTP framing.
The receiver counts messages and reports totals at roughly 20 ms intervals. Use enough
messages for runs lasting seconds. Small smoke runs only test the harness.

Server CPU comes from Linux process user and system ticks during the workload. Peak RSS
is the server's lifetime `VmHWM`, in bytes. Loader and receiver CPU are excluded from the
server comparison. The receiver's own CPU is recorded separately. Resources such as disk
bandwidth and kernel page cache need separate measurements.

All mail stays on loopback. DNS, TLS, throttling, slow receivers, message integrity and crash
recovery need their own tests. The sink measures counts, so it cannot identify duplicate
messages replacing missing ones or check a DKIM signature. Run the independent
[delivery tests](../../tests/e2e.py) alongside the benchmark.

Run `python3 tests/bulk.py .blood/bloodmta` to check the 50 KB workload's integrity
on loopback. Twenty SMTP clients submit messages with shared attachments, one-byte
variations, unique headers and three recipients each. The test kills the server with
the next twenty messages incomplete, then checks every accepted copy byte for byte
after recovery. It holds some copies for an additional restart after their sibling
recipients have left the spool. The independent receiver checks all 720 copies.
Run `python3 tests/group_crash.py .blood/bloodmta` with Python 3.11 or later to
kill four queues with their receiver offline. It verifies all 48 recipient copies,
their exact payloads and which queue sent each one across two restarts.

## Check the 50 KB workload by stage

Run the diagnostic separately from the performance gate. It uses the same worker code,
SMTP commands, incoming connections, outgoing limits, spool filesystem, KumoMTA policy
and fixed receiver. The defaults are 20,000 messages, 50,000 bytes, one round, no signing
and the default KumoMTA mode. Each additional round reverses the server order.

```sh
python3 bench/mta/diagnose.py --bloodmta .blood/bloodmta --kumod "$KUMOD" \
    --size 50000 --messages 20000 --rounds 2 --output .blood/diagnosis.json
```

Use `--baseline PATH` for a previous BloodMTA build, `--sink PATH` to fix the receiving
binary across builds, `--sync` to include KumoMTA's synchronous mode and `--dkim` to
sign submissions. Repeat `--phase` to select a subset of the following measurements.

| Phase | Clocks and checks |
| --- | --- |
| `flow` | Time the usual path through each MTA to the common sink. Also record when every submitting client has its final SMTP 250. |
| `sink` | Send the workload directly to the sink once per round. This measures the loaders and receiver together. The clients use DATA, so this is a reference for that path. An MTA may use different framing and concurrency. |
| `split` | Pause the listening sink before starting the MTA. Measure `ingest` through all final 250s and record held RSS. Verify the sink stayed quiet. After the workers exit, resume the same sink and time `drain` until the full count arrives. |

Pausing the receiver leaves its TCP listener in place. The normal policy remains active,
including KumoMTA's usual ready-queue limit. A long preload can still encounter connection
or greeting timeouts. Drain may benefit from warm data and connections started during
preload. Ingestion and delivery overlap in normal service, so isolated rates cannot be
added or substituted for the flow rate. The runner checks increasing totals, rejects
counts above the target and checks for extra output for 100 ms outside the clock.
As with the gate, this cannot detect a duplicate that replaces a missing message.

Exit 0 means the selected diagnostic measurements completed. Exit 2 means incomplete
or invalid. Each entry in `rounds` has `results` by server and stage, with the direct
test under `direct.sink`. When flow is included, `summary.target_4x_per_s` is four times
that round's default KumoMTA flow. The summary gives the observed speedup and the
fraction of this target reached at each stage. The field `target_10x_per_s`
records the corresponding tenfold target. The diagnostic never grants a gate pass.

Use `--timeline` with `--phase flow` to sample cumulative delivery counts at the
first sink observation after each elapsed second and at completion. The candidate
also records the number and total logical size of segment files visible at each
sample. Files can roll or disappear during sampling. Intervals can exceed one
second. Divide consecutive count differences by the actual elapsed differences.

`independent.py` accepts the same flags as `diagnose.py`. Each connection starts
another envelope after its own final 250. The standard loader waits for the
entire wave on each loader process. Message assignment, reply validation, the
preparation barrier and receiver are retained. Run both MTAs and a direct sink
under this separate pacing control. Its reports include `metadata.pacing` set
to `independent`. Keep them separate from the standard performance gate.

### Resource attribution

Read each stage's `resources.processes` for the MTA (`server`), receiver (`sink`),
parent (`driver`) and active loaders. The diagnostic samples Linux process counters
around the timed work. `avg_cores` divides user plus system CPU seconds by the
resource sample interval. The flow sample covers both final acceptance and delivery.
RSS at each boundary is phase-specific. The high-water mark covers the process's
lifetime, so the drain peak includes preload.

- Context switches are summed from per-thread status files outside the throughput
  clock. Threads that exit between samples can leave uncounted switches. Check
  `vanished_threads` and use process CPU counters for total CPU.
- `io.read_bytes` and `io.write_bytes` are Linux storage charges from `/proc/PID/io`.
  Reads served by cache can report zero, and buffered writes can reach storage later.
  Inspect `cancelled_write_bytes` separately. `rchar` and `wchar` count bytes handled
  by read/write system calls, including cached I/O. Restricted counters appear as null.
- `resources.host` samples `/proc/stat` on CPUs in the runner's affinity mask.
  `external_busy_cores_estimate` subtracts measured processes' CPU from observed busy
  CPU and divides by the interval. This residual includes other jobs, interrupt work,
  steal time, tick rounding and sample skew. The signed value is `unaccounted_cpu_s`.
  Large changes between paired trials warrant a repeat under steadier conditions.

### Distinct attachments

```sh
python3 bench/mta/compare.py --bloodmta .blood/bloodmta --kumod "$KUMOD" \
    --case 50000 --unique-bodies --output .blood/unique.json
```

Workers use a deterministic random stream per loader. Up to eight bytes at the end of
each binary attachment encode a distinct loader and message index before base64 encoding.
The SMTP headers, wrapped body length and recipients follow the same workload. Very small
inputs fail if the distinct indices cannot fit. Every trial reuses the same sequence.

Workers generate their own share before the CPU and wall clocks start. Only readiness
signals and final timestamps cross to the parent. Allow about 1.03 GB of payload memory
across the workers for 20,000 × 50 KB, plus Python overhead and the MTA's working set.
Preparation has its own `--timeout` budget. Check `metadata.unique_bodies` in the report.

## Checking the harness

```sh
python3 bench/mta/test_compare.py
python3 bench/mta/test_diagnose.py
python3 bench/mta/test_independent.py
BLOODMTA=.blood/bloodmta KUMOD="$KUMOD" python3 bench/mta/test_compare.py
BLOODMTA=.blood/bloodmta KUMOD="$KUMOD" python3 bench/mta/test_diagnose.py
```

The environment variables enable live smoke tests with 120 signed messages per server
in the single-process gate, 400 messages for the four-against-four control and 32
messages per trial for the diagnostic.
The original `load.py` command remains available for single workloads and queued-memory
tests such as `--hold --messages 100000 --size 1000`.

## Other cases for the same release

Keep the same receiver, target, affinity, message count and scheduling hint.
Replace the case, worker and unique-body options of the worker command with
the following arguments. Use a separate output file for every invocation.

| Report | Arguments |
|---|---|
| Unique 50 KB run and repeat | `--bloodmta-workers 4 --case 50000 --unique-bodies` |
| Repeated messages | `--bloodmta-workers 4 --case 5000 --case 50000` |
| Unique 5 KB messages | `--bloodmta-workers 4 --case 5000 --unique-bodies` |
| Single loop, repeated messages | `--bloodmta-workers 1 --case 5000 --case 5000:dkim --case 50000 --case 50000:dkim` |
| Single loop, unique messages | `--bloodmta-workers 1 --case 50000 --unique-bodies` |

For the ordinary scheduling control, remove only `uclampset -m 1024` from the
unique 50 KB command. A separate observer sampled host counters approximately
every 20 ms during the three four-worker unique 50 KB comparisons. The
observer ran outside both servers. The timing scripts are unmodified across
these measurements.

The [longer diagnostic](#one-process-with-several-smtp-workers) above used
40,000 messages. The following commands reproduce the separate
[component tests](results/release-components.csv). All three rounds use
the same temporary key. Each write trial uses an empty directory on
the benchmark filesystem.

```sh
export BLOOD_CPU=native BLOOD_THREADS=8
blood build dkimbench.main --release --opt 3 -o .blood/dkimbench
blood build spoolbench.main --release --opt 3 -o .blood/spoolbench
(
  set -eu
  work=$(mktemp -d "$HOME/.cache/bloodmta-components.XXXXXXXX")
  trap 'rm -rf -- "$work"' EXIT
  openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/key"
  for round in 1 2 3; do
    for workload in "5000 1 1000" "5000 64 16384" "5000 512 16384" "50000 64 4096" "50000 256 4096"; do
      set -- $workload
      queue=$(mktemp -d "$work/queue.XXXXXXXX")
      uclampset -m 1024 .blood/spoolbench write "$queue" "$3" "$1" "$2"
      uclampset -m 1024 .blood/spoolbench verify "$queue" "$1"
      rm -rf -- "$queue"
    done
    for size in 5000 50000; do
      uclampset -m 1024 .blood/dkimbench rate "$work/key" 2048 1 "$size"
      uclampset -m 1024 .blood/dkimbench rate "$work/key" 8192 8 "$size"
    done
  done
)
```

## Measuring a backlog

The [queue tests](results/release-queue.csv) used the same server binaries,
CPU placement and utilization hint as the main worker comparison. There
was no receiver. The load script sampled RSS five seconds after submission,
once per server and workload. The 100,000-message trial ran KumoMTA first.

```sh
(
  export BLOOD_THREADS=8
  run_held_mail() {
    uclampset -m 1024 python3 bench/mta/load.py --hold --connections 200 --out 50 \
      --bloodmta-workers 4 --bloodmta-cpus 2,3,4,5,6,7 "$@"
  }
  run_held_mail --size 50000 --messages 20000 --unique-bodies bloodmta=.blood/bloodmta "kumod=$KUMOD"
  run_held_mail --size 1000 --messages 100000 "kumod=$KUMOD" bloodmta=.blood/bloodmta
  run_held_mail --size 1000 --messages 300000 bloodmta=.blood/bloodmta "kumod=$KUMOD"
)
```

## Comparing durable HTTP submissions across builds

Use `http_groups.py` on Linux with two trusted BloodMTA executables, Python
3.11+, uvloop, multidict, dkimpy and OpenSSL. Run from the repository root.
Set `BEFORE` and `AFTER` to absolute executable paths. This example uses a
new private directory on the local filesystem for disposable spools. It
requires Bubblewrap with unprivileged user namespaces.

```sh
unset BLOOD_THREADS
RUN=$(mktemp -d "$PWD/.blood/http-groups.XXXXXXXX")
bwrap --ro-bind / / --dev /dev --proc /proc --unshare-net \
  --bind "$RUN" "$RUN" -- python3 -B bench/mta/http_groups.py \
  --baseline "$BEFORE" --candidate "$AFTER" --root "$RUN/spools" \
  --clients 8 --rounds 4 --output "$RUN/paired.json"
```

Each process serves one fresh v9 journal with prefill, a 64 MiB retained
event budget and signing on delivery. Each persistent connection has one
request outstanding. All clients share the same loopback listener. The
default route is `/api/inject/v1` with Static MIME, keyed receipts and
`deferred_generation=true`. The counters are zero on success, and the server
still waits for durable acceptance. Use `--route native` to exercise
`/v1/submissions` or `--clients 1` to measure a serial sender. Use a new
output file each time. Compare both builds at identical concurrency.

By default, the runner submits 1,024 unique messages per trial, with one
recipient and one or two RSA-2048 DKIM signatures. Use `--case text:1`,
`--case html:2` or `--case attachment:1` to narrow the matrix. Each pair
uses the same messages and keys. Trial order reverses in successive rounds.
`accept` counts HTTP replies per second. `confirmed` divides message count
by time through both the final HTTP reply and final SMTP sink acceptance.
`p50_us` and `p99_us` measure HTTP latency. `cpu_us` and `write_bytes` are
MTA process CPU microseconds and Linux process I/O accounting per message.
`rss` is peak MiB. The timer excludes Static receipt lookups, shutdown,
event export and signature verification. A trial only passes after exact
receipt digests, IDs, accepted and delivered events, SMTP envelopes,
original headers and bodies, and every signature verify. The report retains
counts and the event export digest. Repeat the run to recheck the messages.

Use only reports with `complete=true`. Divide candidate `confirmed` by
baseline `confirmed` for the same case and round. Inspect every ratio and
its median per case. This local diagnostic excludes network latency, DNS,
TLS, quotas, live traffic and slow receivers.
