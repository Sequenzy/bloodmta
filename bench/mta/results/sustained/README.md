# Sustained dual-RSA delivery

On a four-vCPU EPYC VM the largest improvement came from serving
concurrent, rate-limited accounts that sign **before acceptance**. The
previous relay signed and synced each metered request separately. It
can now use the signing workers for independent requests and share a
journal sync while preserving quota order. Unmetered accounts already
had access to these workers.

The [admission rules](../../../../API.md#inline-receipt-journal) apply
automatically. Keep the existing journal format and the rate your sender
needs. The high allowance in this test keeps the quota check active while
allowing all the test mail through. A sender already at its limit cannot
exceed it.

## Measured delivery rates

[Every trial](trials.csv) compares main at [1d8f178](https://github.com/Sequenzy/bloodmta/commit/1d8f1788f56ddaf1bc83717e3f0580ae1669f126)
with this change on the same host. Both sides use one authenticated POST
per unique recipient, a durable HTTP 201 and a loopback SMTP sink. Each
message has two RSA-2048 DKIM signatures. No dedicated accelerator or
external relay participated.

Values show baseline → candidate medians. **Full** counts confirmations
per second including startup of the send stream and final drain. **Middle**
omits the first and last 6.25% of confirmations. The speedup is the median
of paired full-rate ratios with their range. It can differ from the ratio
of the displayed medians. The p99 column uses the later of HTTP completion
and receipt of the complete SMTP body. CPU is relay CPU time per message.

| Host | Journal | Account rate | Clients | Full/s | Speedup (range) | Middle/s | p99 ms | CPU µs |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| EPYC | v5 | 10,000/s | 8 | 238 → 778 | 3.31× (3.22–3.40) | 237 → 786 | 56.2 → 21.9 | 2,524 → 2,254 |
| EPYC | v5 | 10,000/s | 16 | 258 → 1,901 | 7.51× (7.20–7.52) | 260 → 1,949 | 97.7 → 17.9 | 2,320 → 1,590 |
| EPYC | v5 | None | 8 | 840 → 845 | 1.01× (1.00–1.01) | 843 → 858 | 18.7 → 19.2 | 2,324 → 2,275 |
| EPYC | v5 | None | 16 | 1,649 → 1,935 | 1.18× (1.12–1.23) | 1,698 → 2,003 | 24.0 → 19.7 | 1,665 → 1,579 |
| EPYC | v9 | 10,000/s | 8 | 1,561 → 1,911 | 1.22× (1.18–1.27) | 1,581 → 1,949 | 42.6 → 24.2 | 1,841 → 1,648 |
| EPYC | v9 | 10,000/s | 16 | 1,530 → 2,026 | 1.32× (1.32–1.33) | 1,540 → 2,059 | 26.1 → 30.0 | 1,777 → 1,585 |
| EPYC | v9 | None | 8 | 2,083 → 2,254 | 1.08× (1.07–1.09) | 2,122 → 2,292 | 675.9 → 757.3 | 1,553 → 1,507 |
| EPYC | v9 | None | 16 | 2,070 → 2,145 | 1.04× (1.01–1.07) | 2,133 → 2,204 | 1133.5 → 1005.9 | 1,542 → 1,579 |
| EPYC bounded | v9 | None | 8 | 1,852 → 1,874 | 1.01× (0.96–1.07) | 1,897 → 1,910 | 8.3 → 8.4 | 1,647 → 1,605 |
| EPYC bounded | v9 | None | 16 | 2,043 → 1,990 | 0.98× (0.91–1.04) | 2,074 → 2,020 | 13.3 → 13.4 | 1,576 → 1,613 |
| Arm | v5 | 10,000/s | 8 | 736 → 1,281 | 1.75× (1.63–1.86) | 756 → 1,308 | 27.8 → 16.6 | 961 → 2,129 |
| Arm | v5 | 10,000/s | 16 | 645 → 4,757 | 7.37× (7.16–7.59) | 656 → 5,202 | 49.4 → 13.4 | 1,041 → 951 |

V5 signs before acceptance. V9 retains delivery events and signs these
messages after acceptance. They provide different guarantees and use
different storage paths. Compare within each row. Neither the signer
nor the number of signatures changed.

## What limits the improvement

* Metered delivery signing pauses grouped admission when at least 16
  messages are outstanding. In the 16-client EPYC run, the maximum drain
  was under 8 ms. The median delivery p99 still rose from 26 to 30 ms.
* With no account limit, the client can get far ahead of delivery. In
  the unbounded v9 runs as little as 36% of the middle window overlapped
  submissions. The rest measured the backlog draining. The bounded runs
  wait for both confirmations before the next request on each connection.
  Shorter runs are sensitive to scheduling, especially the p99s.
* The [standalone signer](signing-epyc.csv) produced a median of 5,624
  verified signatures/s using all four EPYC CPUs. At two per message,
  that corresponds to about 2,812 messages/s before queue and network
  work. Doubling 2,070 deliveries/s would require about 8,280 signatures/s.
  Scheduling alone did not close that gap in these tests.

## Reproduction and verification

Follow the [paired benchmark instructions](../../signing_delivery.md).
Build the two releases with Blood 0.0.23. The EPYC runs used Linux,
CPUs 4–7, OpenSSL 3.0.13, an isolated container with a 3 GiB limit and
overlayfs, and `BLOOD_CPU=native blood build bloodmta.main --release --opt 3`.
The M1 Pro used all eight CPUs on Linux, Btrfs and the standard release
build. The clients and sink share the same CPU allocation with the relay.
These are synthetic measurements on shared machines.

Use `--mode sustained --clients 8 --clients 16 --messages 4096 --warmup 256`
and a fresh output file for each run. Include the following options as
applicable.

* V5 uses `--sign-on-submit`. For the unmetered v5 control, use 2,048
  messages and trim 128 at each end.
* Metered rows add `--rate-per-second 10000`. Bounded rows add
  `--wait-delivery`. The unbounded clients post again after HTTP 201.
* The metered EPYC v5 comparison uses three paired rounds. All other
  comparisons use two. Each pair shares keys and messages across fresh
  spools. The order reverses in successive rounds.

Across 52 runs the driver checked 196,608 deliveries and 393,216 signatures.
V5 checks the live event log, restarts the relay, verifies readiness,
an empty queue and the receipt count, and looks up every receipt. V9
checks the stopped journal export. These checks and independent DKIM
verification are outside the timer. The two unbounded v9 reports used
the earlier driver helper before v5 restart checks were strengthened.
Their v9 path was unchanged. CSV fields `window_1` through `window_8`
give rates for successive equal-count parts of the middle window.

For the [signer probe](../../signing_provider.md), use
`--threads 3,4 --rounds 6 --pairs 4096`. That separate test verified
98,304 signatures.
