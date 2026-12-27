# Experimental v7 journal on Linux with durable HTTP 201

[Tuned v7 with both clients](TUNED.md)

**BloodMTA confirmed more messages per second than KumoMTA in all 36 pairs.
It reached 2× in 25 and 4× in none.** All 11 misses were text or HTML with
one signature. The median of the paired ratios was 2.635×. This requires
a [second experimental patch](reserved.patch) on top of the original
[candidate](candidate.patch). The default executable is unchanged.

[Prebuilt client comparison](FRAMED.md) · [Longer runs and queue limits](#longer-runs-and-ready-queue-capacity) · [Both complete runs](server/http-201-reserved.json) · [Original 201 and opt-in 202](HTTP.md) · [Chart trials](../../../../../site/trials.csv)

## Confirmed delivery

Values show **BloodMTA / KumoMTA**. Speed is the median of the individual
BloodMTA rates divided by their paired KumoMTA rates. The threshold uses
unrounded ratios. All other columns show independent medians, so dividing
the displayed rates can give a different result. CPU usage is the MTA
process's share of four available vCPUs at its own rate. CPU time includes
all MTA threads. Peak memory is the process RSS high-water mark.

| Workload | Confirmed/s | Speed | ≥2× | CPU usage % | CPU µs/msg | Peak MiB |
|---|---:|---:|---:|---:|---:|---:|
| Text, 1 DKIM | 1,043 / 579 | 1.833× | 1/6 | 38.4 / 55.4 | 1,458.1 / 3,827.5 | 10.3 / 136.8 |
| HTML, 1 DKIM | 971 / 566 | 1.721× | 0/6 | 36.8 / 54.9 | 1,498.8 / 3,929.0 | 10.4 / 140.4 |
| Attachment, 1 DKIM | 751 / 322 | 2.351× | 6/6 | 36.0 / 48.8 | 1,913.9 / 6,084.5 | 10.9 / 202.1 |
| Text, 2 DKIM | 1,120 / 373 | 2.926× | 6/6 | 54.4 / 48.3 | 1,969.5 / 5,126.5 | 10.3 / 145.4 |
| HTML, 2 DKIM | 1,072 / 376 | 2.855× | 6/6 | 54.1 / 47.7 | 2,010.8 / 5,140.7 | 10.4 / 154.8 |
| Attachment, 2 DKIM | 731 / 255 | 2.868× | 6/6 | 48.2 / 46.1 | 2,708.4 / 7,205.0 | 10.9 / 202.3 |
| **All cases** | 1,005 / 373 | 2.635× | 25/36 | 42.8 / 49.2 | 1,921.7 / 5,134.6 | 10.4 / 149.7 |
| Run 1 | 983 / 382 | 2.672× | 12/18 | 43.3 / 49.5 | 1,901.5 / 5,076.9 | 10.4 / 148.8 |
| Run 2 | 1,010 / 370 | 2.525× | 13/18 | 42.5 / 48.4 | 1,942.8 / 5,134.6 | 10.4 / 149.7 |

BloodMTA used less CPU time per message and lower peak RAM in all 36 pairs.
At full throughput, median CPU utilization was higher on all three
double-signature workloads. The client and sink share the same machine
and their CPU and memory are excluded from the MTA counters.

## Every paired ratio

The first invocation was intended as a smoke test. The launcher actually
ran the full matrix twice. Both reports have 1,024 messages per trial,
three rounds, six workloads and `smoke=false`. We kept both, in order.
Each run alternates which MTA goes first and restarts the order at round 1.
Here and in the CSV, rounds 4–6 refer to the second run.

| Workload | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---:|---:|---:|---:|---:|---:|
| Text, 1 DKIM | 1.854× | 1.811× | 1.576× | 1.795× | 2.192× | 1.862× |
| HTML, 1 DKIM | 1.808× | 1.647× | 1.633× | 1.795× | 1.878× | 1.558× |
| Attachment, 1 DKIM | 2.342× | 2.150× | 2.580× | 2.361× | 2.362× | 2.232× |
| Text, 2 DKIM | 2.813× | 2.837× | 3.292× | 3.016× | 3.107× | 2.733× |
| HTML, 2 DKIM | 2.894× | 3.025× | 3.470× | 2.807× | 2.817× | 2.689× |
| Attachment, 2 DKIM | 2.763× | 2.936× | 2.828× | 2.873× | 2.933× | 2.862× |

## POST latency and writes

These are medians of the per-trial POST percentiles in milliseconds.
The responses differ. BloodMTA returns a 201 after sync and KumoMTA
returns 200 for deferred generation. Neither response promises SMTP
delivery. Writes are Linux process `write_bytes` deltas per message in the
timed interval. The first segment is prepared before measurement.

| Workload | p50 ms | p99 ms | Write bytes/msg |
|---|---:|---:|---:|
| Text, 1 DKIM | 0.937 / 0.684 | 1.784 / 2.950 | 4,308 / 16,488 |
| HTML, 1 DKIM | 0.995 / 0.728 | 1.857 / 3.381 | 16,600 / 24,680 |
| Attachment, 1 DKIM | 1.189 / 0.936 | 3.333 / 3.531 | 82,232 / 118,888 |
| Text, 2 DKIM | 0.840 / 0.680 | 1.891 / 3.633 | 4,308 / 16,488 |
| HTML, 2 DKIM | 0.856 / 0.746 | 2.111 / 3.541 | 16,600 / 24,680 |
| Attachment, 2 DKIM | 1.217 / 1.010 | 3.273 / 3.927 | 82,236 / 122,984 |
| **All cases** | 0.958 / 0.740 | 2.238 / 3.562 | 16,600 / 24,680 |

## Test conditions

The client, MTA and SMTP receiver shared four vCPUs and a 4 GiB memory
limit in an isolated Ubuntu 24.04 x86-64 container on an AMD EPYC Rome
virtual machine with ext4. The only network interface was loopback.
One MTA ran at a time with a fresh spool. One persistent HTTP client
submitted one unique message per POST, waiting for each response.
Each attachment carries a different 37,500-byte binary payload.

KumoMTA `2026.12.14-73ab3827` used `deferred_generation=true`,
`deferred_spool=false`, the default LocalDisk flush policy and the
[synthetic Lua policy](http-bundle/synthetic.lua). Both MTAs used the
same RSA-2048 keys within a run. Their second signatures used different
domains, `example.org` on BloodMTA and `platform.test` on KumoMTA.
The x86-64 BloodMTA build used OpenSSL.

Timing includes every POST, receipt check and SMTP delivery. Every trial
then passed exact envelope, message and DKIM verification. Across 72 trials
the harness checked 73,728 deliveries, 36,864 unique receipt IDs within
their respective spools and 110,592 signatures. There were no provisional
responses. Each KumoMTA trial is paired only with the BloodMTA trial for
the same workload, round and run.

## What changed

The [second candidate patch](reserved.patch) adds an experimental journal
for a fresh spool. BloodMTA creates and syncs an 8 MiB segment filled with
checksummed padding before announcing readiness. Each group overwrites whole
unused 4 KiB pages, preserving the pages of earlier groups. The server still
waits for the data sync before sending 201. Ordinary append changes the file
length on each submission. Preparing the file up front avoids that work
during most syncs on this ext4 system.

The first reservation falls outside the timed interval. Later rollovers,
including their initialization, count. The format costs extra disk space,
write traffic and startup time. The patch also changes the worker spin
decision on CPUs with unknown capacities, accelerates MIME packing on AVX2,
reserves space for DKIM headers and skips an idle lookup lock. The results
measure these changes together.

Use a separate disposable spool. The v7 layout requires journal receipts
and delivery-time signing. It excludes provisional submissions and the
async pipeline. Do not open an existing v6 spool with v7 enabled. The
layout marker prevents switching formats on a live queue.

Tests cover interrupted writes, selected torn sector patterns, failed
syncs, insufficient space, rollover, compaction, process termination and
replay. A damaged tail with unidentified receipts can block new keys until
an operator reconciles them. A full disk can still prevent progress.
A storage device that loses an entire acknowledged page and restores its
original padding could leave no evidence of that write. These tests assume
the storage stack honors completed syncs. We did not test a physical power
cut or send Internet mail.

## Reproduce both runs

Use the [build instructions](REPRODUCE.md#build-the-candidate-in-a-fresh-directory)
through the first patch and build. Keep the shell variables, use the same
Python dependencies and set `KUMOD` to an absolute executable path.
Use only a disposable local disk with external networking disabled during
the trials. Run these Bash commands once in that new directory.

```bash
cd "$RUN/src"
echo "9e9f9430415efa81135c08fdcced9d91e3b42ce111a3b7f0c04113fe31ad2c32  $REPORT/reserved.patch" | sha256sum -c -
GIT_CEILING_DIRECTORIES="$RUN" git apply --whitespace=error-all "$REPORT/reserved.patch"
blood check
blood test
export BLOODMTA="$RUN/src/.blood/bloodmta-v7"
BLOOD_CPU=native blood build bloodmta.main --release --opt 3 -o "$BLOODMTA"
mkdir "$RUN/v7"
cd "$RUN/v7"
cp "$REPORT/http-bundle/synthetic.lua" .
sed 's/journal_receipts = true\\nkeep_alive/journal_receipts = true\\nreserved_journal = true\\nkeep_alive/' \
  "$REPORT/http-bundle/serial_http.py" > reserved_http.py
echo "936ac29e1a1cb96bfa1eaf4c3d3b0308252640bf65a5a935f83e627b29a4544e  reserved_http.py" | sha256sum -c -
export PYTHONPATH="$RUN/src/bench/mta"
unset BLOOD_THREADS
for run in 1 2; do
    python3 -B reserved_http.py --bloodmta "$BLOODMTA" --kumod "$KUMOD" \
      --root "$RUN/spools" --mode 201 --output "$RUN/v7/run-$run.json"
done
```

The runner changes one configuration line, adding `reserved_journal = true`.
The raw JSON array retains both original reports, with the binary, script
and policy hashes in each. Our x86-64 executable's SHA-256 was
`66ce194248d2091f68f324a7fe058a67872e86c249230edbcc5eb4de683c180c`.
Native binaries may differ across build environments.

## Longer runs and ready queue capacity

We repeated the two single-signature workloads that most often missed
2× with 12,288 messages per trial. Each trial crosses multiple journal
segments. We kept the original policy for the first four pairs. We then
set `max_ready = 80000` in KumoMTA’s synthetic egress path and repeated
all four pairs. The second policy applies to every path handled by the
same Lua hook. The LocalDisk flush policy stayed at its default, with
deferred generation enabled and deferred spooling disabled in both series.

[Both raw reports](server/http-201-reserved-long.json) are in run order.
The data below is separate from the six-round chart. The executable hashes
match the primary comparison. Each series used fresh test keys. We restarted
the disposable container between series. Both used only loopback, one MTA
process at a time, one persistent connection and one outstanding request.

Cells give BloodMTA / KumoMTA. The POST phase ends at the last HTTP
response. Total time also includes finishing SMTP delivery. The speed
column always compares confirmed rates in the same pair. CPU usage is
averaged across the entire interval, including time waiting for delivery.

### Original policy

| Case and round | Confirmed/s | Speed | POST phase s | Total s | CPU % | CPU µs/msg | Peak MiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| Text 1 | 1,002 / 165 | 6.079× | 12.27 / 14.78 | 12.27 / 74.58 | 35.8 / 18.0 | 1,430.2 / 4,367.7 | 11.7 / 273.7 |
| Text 2 | 1,006 / 168 | 5.978× | 12.22 / 14.33 | 12.22 / 73.06 | 36.4 / 18.3 | 1,448.3 / 4,341.0 | 11.7 / 269.9 |
| HTML 1 | 1,041 / 166 | 6.277× | 11.80 / 14.18 | 11.80 / 74.06 | 35.9 / 18.0 | 1,377.3 / 4,341.0 | 11.6 / 286.8 |
| HTML 2 | 979 / 165 | 5.926× | 12.55 / 15.29 | 12.55 / 74.38 | 34.5 / 17.9 | 1,409.6 / 4,337.9 | 11.6 / 274.2 |

Median paired speed was 6.029×. 4/4 reached 2× and 4/4 reached 4×.
KumoMTA needed 58.72–59.88 s after the last HTTP response to finish delivery.

### Larger ready queue

| Case and round | Confirmed/s | Speed | POST phase s | Total s | CPU % | CPU µs/msg | Peak MiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| Text 1 | 1,033 / 485 | 2.130× | 11.89 / 13.96 | 11.89 / 25.33 | 36.0 / 51.6 | 1,395.6 / 4,257.1 | 11.7 / 278.7 |
| Text 2 | 1,132 / 489 | 2.318× | 10.85 / 15.76 | 10.85 / 25.15 | 35.0 / 50.0 | 1,237.6 / 4,095.2 | 11.7 / 291.1 |
| HTML 1 | 1,049 / 493 | 2.129× | 11.71 / 15.76 | 11.71 / 24.93 | 35.7 / 51.6 | 1,359.1 / 4,189.1 | 11.6 / 297.4 |
| HTML 2 | 960 / 492 | 1.954× | 12.79 / 14.70 | 12.80 / 25.00 | 34.0 / 51.7 | 1,416.9 / 4,208.1 | 11.4 / 318.6 |

Median paired speed was 2.130×. 3/4 reached 2× and 0/4 reached 4×.
KumoMTA needed 9.17–11.37 s after the last HTTP response to finish delivery.

### What this shows

The delay between HTTP acceptance and final delivery depends heavily on
the configured KumoMTA queue size in this test. Increasing capacity
shortened that delay in all four comparisons. The original long-run
ratio includes that wait and would overstate the difference under the
larger queue setting. The two series ran sequentially, so machine load
and run order can also contribute. We did not record internal queue
counters and cannot attribute each delay to a specific queue.

The receiver verified all 196,608 deliveries and signatures across the
two series. The client verified 98,304 BloodMTA receipts. Each row uses
a new spool, so this run exercises rollover without testing multi-day
receipt retention or production traffic.

### Repeat the longer runs

After reproducing v7 above, stay in the same shell and use fresh output
paths. Only the message count, round count and workload list change in
the runner. The second directory also changes the ready queue limit.

```bash
cd "$RUN/v7"
mkdir long room
sed -e 's/else (1024, 3)/else (12288, 2)/' -e 's/else LABELS$/else LABELS[:2]/' \
  reserved_http.py >long/long_http.py
cp long/long_http.py room/
cp synthetic.lua long/
sed '/^    connection_limit = 50,$/a\    max_ready = 80000,' synthetic.lua >room/synthetic.lua
sha256sum long/{long_http.py,synthetic.lua} room/{long_http.py,synthetic.lua}
for suite in long room; do
    python3 -B "$suite/long_http.py" --bloodmta "$BLOODMTA" --kumod "$KUMOD" \
      --root "$RUN/spools" --mode 201 --output "$RUN/v7/$suite.json"
done
```
