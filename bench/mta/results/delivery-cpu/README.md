# CPU time per delivery with v5 HTTP journal receipts

BloodMTA can keep receiving new requests during short disk syncs. With
eight live connections the loop can start a commit as soon as three
eligible results are ready. Previously, a burst often led to a batch of
six followed by a blocking sync for two. The loop now takes all eligible
results available at the time, skips repeated admission scans for a fully
assigned group, and lets one worker wake it per poll. A separate wake
reports disk completion.

The [HTTP-only v5 worker pool](../../../../API.md#inline-receipt-journal)
can restrict signing workers to fast cores on supported hybrid CPUs.
The socket loop and disk writer retain the full CPU set. Both builds used
the same two RSA-2048 DKIM signatures per message, success after a durable
commit, identical receipt and quota rules, and the same CPU allocation.

## Fixed CPU budgets

[Trial data](trials.csv) compares
[b14c511](https://github.com/Sequenzy/bloodmta/commit/b14c511bd590414e006e4e6a43b311d333337b74)
with the same revision plus the scheduling changes in this patch. Both
builds predate the inbound authentication and journal cleanup merges. Each arrow
shows the medians of the two builds. The speedup is the median of the
individual paired throughput ratios, with
their range in parentheses. It can differ from the ratio of the two
displayed medians.

| Host | Account rate | Clients | Messages per trial | Confirmed/s | Speedup (range) | CPU µs/message | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|
| EPYC | 10,000/s | 8 | 4,096 | 783 → 1,106 | 1.45× (1.35–1.53) | 2,434 → 2,128 | 20.7 → 14.9 |
| EPYC | 10,000/s | 16 | 4,096 | 1,955 → 1,950 | 1.00× (0.97–1.10) | 1,541 → 1,547 | 18.4 → 18.0 |
| EPYC | None | 8 | 2,048 | 786 → 1,218 | 1.55× (1.52–1.58) | 2,441 → 2,025 | 20.5 → 14.2 |
| EPYC | None | 16 | 2,048 | 1,905 → 1,958 | 1.03× (1.02–1.03) | 1,587 → 1,572 | 19.7 → 20.9 |
| EPYC | None | 1 | 384 | 184 → 206 | 1.12× (1.10–1.13) | 3,563 → 3,037 | 9.1 → 9.6 |
| EPYC | None | 4 | 384 | 490 → 592 | 1.21× (1.15–1.26) | 3,280 → 3,161 | 15.4 → 14.8 |
| EPYC | None | 4 | 2,048 | 495 → 598 | 1.17× (1.13–1.24) | 2,998 → 2,905 | 15.0 → 12.9 |
| M1 Pro | 10,000/s | 8 | 4,096 | 2,090 → 3,674 | 1.82× (1.76–2.92) | 1,373 → 823 | 10.0 → 6.5 |
| M1 Pro | 10,000/s | 16 | 4,096 | 4,921 → 5,144 | 1.03× (0.83–1.06) | 911 → 797 | 8.1 → 7.6 |
| M1 Pro | None | 8 | 2,048 | 3,419 → 3,840 | 1.12× (1.02–1.23) | 943 → 838 | 7.5 → 5.4 |
| M1 Pro | None | 16 | 2,048 | 5,078 → 5,085 | 1.00× (1.00–1.00) | 915 → 806 | 8.1 → 7.4 |
| M1 Pro | None | 1 | 384 | 276 → 425 | 1.53× (1.38–1.68) | 3,003 → 1,826 | 9.4 → 9.5 |
| M1 Pro | None | 4 | 384 | 866 → 958 | 1.12× (1.08–1.16) | 2,082 → 2,538 | 24.2 → 10.7 |
| M1 Pro | None | 4 | 2,048 | 664 → 839 | 1.33× (1.02–1.49) | 2,542 → 2,726 | 16.7 → 12.9 |

With eight metered clients, the median CPU time per delivery fell by
13% on EPYC and 40% on M1 Pro. At a fixed hourly rate, the change in
median confirmed deliveries per second implies about 29% and 43% less
machine time per million messages, respectively. Eight unmetered clients
also gained throughput on both machines.

Sixteen clients gave the highest confirmed rates in both builds. At
that concurrency, throughput changed little. CPU time fell by about
12% on M1 Pro and stayed within 1% on EPYC. Some individual trials
slowed down, and the unmetered EPYC p99 rose from 19.7 to 20.9 ms.

The short runs with one or four clients varied considerably. We repeated
the four-client test with 2,048 messages per trial. On M1 Pro, median
throughput rose 26% but median CPU time per message rose 7%. On EPYC,
throughput rose 21% and CPU time per message fell 3%. These percentages
compare the two medians in each row. A sender paying by CPU time may
prefer to keep more requests in flight.

At the same hourly machine price, a fully utilized sender can estimate
compute cost per million messages as
`hourly price × 1,000,000 / (3,600 × confirmed/s)`. For a CPU-time budget,
divide one million by CPU µs/message to get messages per CPU-second.
These estimates exclude storage pricing, network charges and idle time.
The tests use loopback SMTP with no TLS, remote throttling or webhook
endpoints. Production senders can have different bottlenecks.

## Reproducing the measurements

Build both versions with Blood 0.0.23 on Linux. The EPYC VM ran in an
isolated container with CPUs 4–7, a 3 GiB memory limit, overlayfs and
`BLOOD_CPU=native blood build bloodmta.main --release --opt 3`. The
M1 Pro used all eight cores, Btrfs and the standard release build. The
clients, sink and relay shared each host's CPU allocation. The CPU metric
counts only the relay process, including its worker threads.

Follow the [delivery driver instructions](../../signing_delivery.md) with
`--mode sustained --sign-on-submit`, the default `text:2` case, and each
of these argument sets. Use a fresh output file for every invocation.

```sh
--clients 8 --clients 16 --messages 4096 --warmup 256 --rounds 3 --rate-per-second 10000
--clients 8 --clients 16 --messages 2048 --warmup 128 --rounds 2
--clients 1 --clients 4 --messages 384 --warmup 24 --rounds 2
--clients 4 --messages 2048 --warmup 128 --rounds 4
```

The 10,000/s setting enables quota checks above the observed send rates.
Each client submits a distinct authenticated request, waits for its
HTTP response and immediately submits the next one. Confirmation rate
includes the full send and drain interval through the last HTTP response
and SMTP sink reply. The p99 uses the later of each recipient's HTTP
response and complete SMTP body. Warmup affects only the separate
`steady_confirmed` column. Each pair uses fresh spools and the same
inputs, and the run order reverses between rounds.

Across 72 trials the driver checked 169,984 deliveries and 339,968 DKIM
signatures. After timing, it verified acceptance and delivery events,
restarted each relay, checked readiness, queue depth and receipt count,
and read every original receipt back.
