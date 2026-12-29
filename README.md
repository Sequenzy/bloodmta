# BloodMTA

BloodMTA is a mail transfer agent for high-volume outbound email, written in
[Blood](https://blood-lang.org). It accepts SMTP and local HTTP submissions,
queues them on disk, signs mail with DKIM when configured and delivers over SMTP.

> [!NOTE]
> **Production-tested for outbound delivery.** BloodMTA is verified on live
> outbound traffic with multi-worker disk-backed spools (`workers = 1..8`),
> durable group-commit fsync, an [independently reviewed RSA DKIM signer](docs/security/rsa-signing-review.md),
> live configuration and key reloads, port 25 DSN/ARF report receivers, and
> KumoMTA-compatible HTTP injection and queue administration APIs.

SMTP `250` after DATA and HTTP `201` wait for a successful disk sync.
They confirm queue acceptance. Delivery can still fail or repeat after a crash.
An opt-in [HTTP 202](API.md#pending-responses) is provisional and can be lost.

## Key capabilities

To test locally first, start with the [loopback walkthrough](#try-it-on-loopback).
The test suite runs against a disposable spool and local recipients. No
application repository or external mail account is required.

- [SMTP recipient suppression](docs/configuration.md#smtp-recipient-suppression)
  refuses individual recipients at `RCPT TO`. A separate
  [HTTP list](API.md#http-recipient-suppression) rejects a whole new batch
  if any recipient is listed. Existing receipts remain valid.
- [Queue administration](docs/queue-admin.md) uses a separate token for
  inspection, holds, cancellation and relabeling. Keep all rule and label
  files with the spool when restoring a test. The [queue CLI](docs/queue-cli.md)
  can inspect counts and manage temporary holds on individual queues.
- [Signing profiles](docs/dkim-identities.md) bind each envelope domain
  to a visible From domain and up to two DKIM identities.
  With delivery signing, [parallel DKIM](API.md#optional-parallel-dkim-signing)
  can use a second idle worker for two RSA signatures on one message.
  See [sustained delivery results](bench/mta/results/sustained/README.md)
  for the effects of quota checks and signing time on throughput.
  The [v5 delivery measurements](bench/mta/results/delivery-cpu/README.md)
  compare CPU time per message and throughput at fixed CPU budgets.
- [Delivery limits](docs/configuration.md) bound outbound connections,
  message buffers and outstanding MX lookups. A fixed relay with
  `outbound_tls = "verified"` now requires `smart_host_name`.
- [Retained events](docs/event-atomicity.md) recover committed decisions
  after a crash. These opt-in formats require a fresh finite spool, retain
  message bodies and change DSN handling. Stop the relay before export.
- [Bounce classification, VERP, and report processing](docs/bounces-feedback.md)
  classifies SMTP failures using operator-editable rule files, rewrites or
  decodes VERP return paths, adds an authenticated tracking header before DKIM
  signing, and durably logs inbound RFC 3464 DSN and RFC 5965 ARF reports.

For KumoMTA clients, [native Static injection](docs/kumo-native.md)
accepts raw MIME at `POST /api/inject/v1` on an opt-in journal account.
The [Python adapter](docs/kumo-static.md) adds single-recipient
[MIME building and attachments](docs/kumo-builder.md) and optional
[simple substitutions](docs/kumo-substitutions.md). Both require a
bearer token and an idempotency key. Both wait for a durable receipt.
The [raw](docs/kumo-compare.md) and [structured](docs/kumo-compare-builder.md)
loopback checks compare the delivered messages with KumoMTA. See
[monitoring](docs/kumo-monitor.md) for queue depths and traffic counters.

The [live sender](docs/live-events.md) forwards committed retained journal
events (`v10`/`v11`, and legacy `v8`/`v9`) to a signed loopback inbox. Compare
the result against a [stopped journal export](docs/notifications.md). A [report importer](docs/feedback.md)
matches collector-authenticated feedback to delivered mail for manual review.
The [crash drill](docs/retained-drill.md) exercises
both journal layouts and shows how a lost final SMTP reply can still
produce duplicate delivery. The [endurance test](docs/endurance.md)
checks each receipt, SMTP copy, signature and event in a longer run.

See the [feature checklist](FEATURES.md) for the complete capability matrix,
including MTA-STS/DANE, ARC/DMARC reporting, Redis cluster throttles,
external log sinks (Kafka/AMQP/NATS), HashiCorp Vault secrets, LMTP, and
multi-worker parity.

## Benchmarks

### Bare-metal same-server paired benchmark (6C/12T x86-64)

Measured head-to-head on the same bare-metal Linux server (AMD Ryzen 5 5600X
6C/12T, 31 GB RAM, NVMe RAID-1, Rocky Linux 9.9, all 12 hardware threads
available to both servers) using [`bench/mta/compare.py`](bench/mta/compare.py)
with a compiled loopback receiver (`bloodmta sink`), 3 alternating rounds per
workload, and 20,000 unique messages per trial (200 inbound connections, 50
outbound connections, 50 domains). BloodMTA always syncs every batch to disk
(`fdatasync`) before returning `250 OK`; KumoMTA (`2026.12.14-73ab3827`) was
tested in both its default async RocksDB mode and durable `set_force_sync(true)`
mode.

**Raw SHA-256-fingerprinted proof:** [`bench/mta/results/ryzen-5600x-paired.json`](bench/mta/results/ryzen-5600x-paired.json)

| Workload (20,000 unique msgs) | KumoMTA (default) | KumoMTA (durable sync) | **BloodMTA (durable)** | Speedup (default / sync) | Peak RAM (Blood vs Kumo) | CPU / msg (Blood vs Kumo) |
|---|---:|---:|---:|---:|---:|---:|
| **5 KB unsigned** | 13,481 /s | 8,296 /s | **38,278 /s** | **2.84× / 4.61×** | **29 MB** vs 442 / 503 MB | **46 µs** vs 606 / 502 µs |
| **50 KB unsigned** | 9,273 /s | 2,730 /s | **21,281 /s** | **2.31× / 7.85×** | **54 MB** vs 770 / 1,408 MB | **142 µs** vs 914 / 723 µs |
| **5 KB + RSA-2048 DKIM** | 7,171 /s | 6,244 /s | **11,308 /s** | **1.58× / 1.82×** | **30 MB** vs 718 / 773 MB | **833 µs** vs 1,297 / 1,242 µs |
| **50 KB + RSA-2048 DKIM** | 5,756 /s | 2,498 /s | **9,666 /s** | **1.68× / 3.87×** | **52 MB** vs 1,352 / 1,565 MB | **908 µs** vs 1,551 / 1,502 µs |

**Live production outbound on the same server (367 DKIM domains):** **154 MB**
steady RAM vs **1,865 MB** KumoMTA + TSA (**12× less**), and **5 / 5 ms**
p95/max HTTP injection latency vs **45 / 1,779 ms** (**9× lower p95**) with
zero injection errors.

### Cloud 2-vCPU VM paired benchmark (Intel Xeon Platinum 8488C)

Same harness (`bench/mta/compare.py`, 20,000 unique messages, 3 alternating
rounds, `--bloodmta-workers 2`, both vCPUs available to both servers) on a
2-vCPU cloud VM (7.5 GB RAM, NVMe, Rocky Linux 9.8).
**Raw proof:** [`bench/mta/results/xeon-8488c-2vcpu-paired.json`](bench/mta/results/xeon-8488c-2vcpu-paired.json)

| Workload (20,000 unique msgs) | KumoMTA (default) | KumoMTA (durable sync) | **BloodMTA (durable)** | Speedup (default / sync) | Peak RAM (Blood vs Kumo) | CPU / msg (Blood vs Kumo) |
|---|---:|---:|---:|---:|---:|---:|
| **5 KB unsigned** | 3,637 /s | 2,255 /s | **19,532 /s** | **5.37× / 8.68×** | **23 MB** vs 288 / 407 MB | **0.03 ms** vs 0.45 / 0.45 ms |
| **50 KB unsigned** | 2,281 /s | 620 /s | **4,121 /s** | **1.80× / 6.63×** | **54 MB** vs 583 / 1,377 MB | **0.10 ms** vs 0.72 / 0.83 ms |
| **5 KB + RSA-2048 DKIM** | 1,732 /s | 1,460 /s | **3,081 /s** | **1.80× / 2.09×** | **22 MB** vs 579 / 692 MB | **0.58 ms** vs 1.04 / 1.02 ms |
| **50 KB + RSA-2048 DKIM** | 1,292 /s | 566 /s | **2,508 /s** | **1.94× / 4.44×** | **36 MB** vs 1,205 / 1,676 MB | **0.69 ms** vs 1.37 / 1.44 ms |

### Apple M3 Pro paired benchmark (11-core ARM64 Linux VM)

Same harness (`--bloodmta-workers 6`, custom 2-lane NEON RSA signer active on
ARM64) vs `kumod 2026.09.29-b90d8bc1` arm64.
**Raw proof:** [`bench/mta/results/m3-pro-arm64-paired.json`](bench/mta/results/m3-pro-arm64-paired.json)

| Workload (20,000 unique msgs) | KumoMTA (default) | KumoMTA (durable sync) | **BloodMTA (durable)** | Speedup (default / sync) | Peak RAM (Blood vs Kumo) | CPU / msg (Blood vs Kumo) |
|---|---:|---:|---:|---:|---:|---:|
| **5 KB unsigned** | 3,886 /s | 4,158 /s | **47,576 /s** | **12.32× / 11.40×** | **27 MB** vs 412 / 438 MB | **0.03 ms** vs 2.23 / 1.48 ms |
| **50 KB unsigned** | 4,085 /s | 2,564 /s | **20,300 /s** | **4.97× / 8.23×** | **54 MB** vs 755 / 870 MB | **0.11 ms** vs 2.00 / 1.23 ms |
| **5 KB + RSA-2048 DKIM** | 3,728 /s | 3,130 /s | **13,612 /s** | **3.66× / 4.26×** | **28 MB** vs 657 / 726 MB | **0.47 ms** vs 2.26 / 2.04 ms |
| **50 KB + RSA-2048 DKIM** | 2,861 /s | 1,473 /s | **7,787 /s** | **2.72× / 5.29×** | **51 MB** vs 1,047 / 1,182 MB | **0.62 ms** vs 2.47 / 2.51 ms |

Reproduce on any Linux host:

```sh
blood build bloodmta.main --release --opt 3 -o .blood/bloodmta
python3 bench/mta/compare.py --bloodmta .blood/bloodmta --kumod /opt/kumomta/sbin/kumod \
  --case 5000 --case 50000 --case 5000:dkim --case 50000:dkim \
  --unique-bodies --messages 20000 --connections 200 --out 50 \
  --rounds 3 --bloodmta-workers 6 --output .blood/comparison.json
```

### Linux HTTP 201 with recoverable events

The [retained-journal benchmark](bench/mta/results/deferred/dkim-stack/RETAINED.md)
used synthetic messages and a loopback SMTP sink. Follow the pinned build
instructions to reproduce the measurements.

The server HTTP 201 chart uses the release build at
[`fc0b856`](https://github.com/Sequenzy/bloodmta/commit/fc0b856d6f2826373886447f8311f55f0cb133a2).
The median paired rate was **2.417× KumoMTA**. All nine dual-signature
pairs cleared 2×, as did all three single-signature attachment pairs.
Single-signature text and HTML missed in all six rounds. No pair reached
4×. The two-key tests used less CPU time per message but a larger share
of the four CPUs at BloodMTA's higher throughput.

| HTTP 201 journal and client | Confirmed/s | Speed | ≥2× | ≥4× | CPU usage % | CPU µs/msg | Peak MiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| v9 stream, fc0b856 | 1,000 / 385 | 2.417× | 12/18 | 0/18 | 39.7 / 50.4 | 1,801.8 / 5,156.2 | 11.1 / 153.3 |
| Earlier v9 stream | 960 / 364 | 2.495× | 12/18 | 0/18 | 37.3 / 50.1 | 1,733.4 / 5,566.4 | 10.9 / 152.0 |
| Earlier v8 append, stream | 452 / 359 | 1.215× | 0/18 | 0/18 | 22.8 / 48.7 | 2,358.4 / 5,429.7 | 10.7 / 147.3 |
| Earlier v9 prebuilt | 1,052 / 361 | 2.887× | 16/18 | 0/18 | 40.1 / 48.4 | 1,650.4 / 5,380.9 | 11.0 / 155.9 |

Paired values show independent medians for BloodMTA / KumoMTA. Speed
uses the median of within-round ratios. These native benchmarks exclude
the application, TLS and notification delivery. v9 prepares the first
8 MiB segment before timing. Later segments count toward elapsed time.
Both formats require a fresh finite spool and keep all history. See
[all 72 pairs, measured builds and limits](bench/mta/results/deferred/dkim-stack/RETAINED.md).
The earlier candidates use different builds. Each series has its own
KumoMTA controls.

### Earlier candidates

**These measurements use an experimental candidate.** The [candidate patch](bench/mta/results/deferred/dkim-stack/candidate.patch)
applies to [BloodMTA `41b3d01`](https://github.com/Sequenzy/bloodmta/commit/41b3d0142534a36749ff0e3c5b9918a8164914d1)
with Blood 0.0.23. See [build commands and reproduction steps](bench/mta/results/deferred/dkim-stack/REPRODUCE.md)
and [download the chart data](site/trials.csv).

**The experimental v7 journal beat KumoMTA in all 36 Linux server pairs
with durable HTTP 201.** The median paired ratio was **2.635×**. It passed
2× in 25 pairs. All 11 misses were text or HTML with one DKIM signature.
This server-only trial requires a [second patch and fresh spool](bench/mta/results/deferred/dkim-stack/RESERVED.md).
Preparing the first 8 MiB segment happens before timing starts. Each
submission still waits for disk sync.

The [tuned v7 build](bench/mta/results/deferred/dkim-stack/TUNED.md) adds a third
patch and uses one signer for single-key mail. With the original client
it reached 2× in 30/36 Linux pairs. Single-key HTML still missed at
1.928× by median. The prebuilt client reached 2× in 36/36 pairs on this
build. Each series has its own KumoMTA controls.

A separate [prebuilt client test](bench/mta/results/deferred/dkim-stack/FRAMED.md)
cleared 2× in 35 of 36 pairs, with one miss at 1.765×. Both MTAs used
preassembled requests, a blocking socket and an independent SMTP receiver.
The MTA binaries stayed the same. Median CPU usage at each server’s own
rate was 44.8% for BloodMTA and 49.4% for KumoMTA.

The original 201 candidate was slower than KumoMTA in 9 of 18 laptop
pairs and 6 of 18 server pairs.
The opt-in 202 mode reached 2× in all 36 pairs through confirmation.
Its initial response has a weaker durability guarantee.

### Serial HTTP through confirmed delivery

One client sends one unique message per POST with one request outstanding.
The timer includes SMTP delivery and every outstanding durable receipt lookup.
BloodMTA waits for disk sync before returning 201. Opt-in 202 can acknowledge
pending mail before sync. Its response alone does not guarantee durability.

KumoMTA uses `deferred_generation=true`, `deferred_spool=false`, the default
LocalDisk flush policy and synthetic Lua. The two servers use different
domains for the second signature. The harness verifies every delivery,
BloodMTA receipt and DKIM signature.

Paired medians show **BloodMTA / KumoMTA**. Speed is the median of paired
rate ratios across six workloads. The v7 journal has six rounds and its own
KumoMTA controls. Other series have three rounds. Hit counts use unrounded
ratios. See [per-workload results, misses and reproduction steps](bench/mta/results/deferred/dkim-stack/HTTP.md).

| Host and BloodMTA response | Confirmed/s | Speed | ≥2× | ≥4× | CPU µs/msg | Avg cores | Peak MiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| AMD EPYC server, [durable 201 v7](bench/mta/results/deferred/dkim-stack/RESERVED.md) | 1,005 / 373 | 2.635× | 25/36 | 0/36 | 1,921.7 / 5,134.6 | 1.71 / 1.97 | 10.4 / 149.7 |
| AMD EPYC server, [201 v7, prebuilt client](bench/mta/results/deferred/dkim-stack/FRAMED.md) | 1,110 / 367 | 2.825× | 35/36 | 0/36 | 1,797.2 / 5,311.9 | 1.79 / 1.98 | 10.5 / 151.0 |
| AMD EPYC server, [201 v7 tuned, stream](bench/mta/results/deferred/dkim-stack/TUNED.md) | 1,033 / 373 | 2.616× | 30/36 | 0/36 | 1,785.2 / 5,256.6 | 1.55 / 1.97 | 10.5 / 152.2 |
| AMD EPYC server, [201 v7 tuned, prebuilt](bench/mta/results/deferred/dkim-stack/TUNED.md) | 1,089 / 374 | 2.861× | 36/36 | 0/36 | 1,596.8 / 5,188.2 | 1.65 / 1.96 | 10.7 / 152.3 |
| AMD EPYC server, original 201 | 490 / 374 | 1.317× | 0/18 | 0/18 | 2,987.5 / 4,959.7 | 1.32 / 1.94 | 10.3 / 148.7 |
| AMD EPYC server, opt-in 202 | 1,877 / 378 | 4.485× | 18/18 | 10/18 | 1,601.9 / 5,107.3 | 2.43 / 1.97 | 11.4 / 151.5 |
| Apple M1 Pro laptop, durable 201 | 1,349 / 1,294 | 1.002× | 1/18 | 0/18 | 1,548.3 / 3,561.6 | 1.97 / 4.56 | 13.2 / 155.6 |
| Apple M1 Pro laptop, opt-in 202 | 4,323 / 1,184 | 3.747× | 18/18 | 6/18 | 1,060.9 / 3,584.9 | 4.59 / 4.37 | 14.2 / 152.9 |

See [laptop 201 diagnostics](bench/mta/results/deferred/dkim-stack/HTTP.md#laptop-201-diagnostics) for the repeat and scheduler experiment.

### Concurrent SMTP delivery

We tested two KumoMTA sync policies on each host. Each trial used one MTA
process, a fresh disk spool, 20,000 synthetic messages with repeated bodies,
200 sending connections and up to 50 outbound connections. The servers took
turns delivering to a local sink. Each workload links to all three rounds.

BloodMTA waits for disk sync before SMTP acceptance. KumoMTA uses RocksDB.
Its default sync policy allows earlier acceptance. Forced sync uses
`msg:set_force_sync(true)` and 32 SMTP server threads. See the [policy](bench/mta/kumomta.lua)
and [load generator](bench/mta/load.py).

Rates and costs are medians. Each ratio divides BloodMTA's delivery rate by
the matching KumoMTA rate in the same round, then takes the median. Counts
in parentheses show how many rounds reached 2× before rounding.
The [strict check](bench/mta/RUN.md) requires at least 2×, less CPU per
message and less peak RAM against both KumoMTA modes in every round.
When a previous build is present, no metric may regress against it.

Costs cover the MTA process alone. CPU time includes user and kernel time
across all threads. Average cores equal CPU seconds divided by delivery
seconds at each server's own rate. Peak RAM is the median of the process
high-water marks (Linux `VmHWM`).

### AMD EPYC server

Linux on Ubuntu 24.04 x86-64, virtual EPYC-Rome CPU, ext4, KumoMTA `2026.12.14-73ab3827`.
The client, MTA and sink shared four vCPUs in an isolated container.
The [interactive benchmarks](https://blood-mta.com/#benchmarks) open on this server.
The CPU usage chart shows the MTA’s share of available CPU time.
One fully used core counts as 25% on the server and 12.5% on the laptop.
CPU time per email measures the work required at each MTA’s own rate.
This x86-64 build uses OpenSSL for RSA signing. The candidate's
accelerated signer is available only on supported Arm systems.

BloodMTA reached 2× in **15/18** pairs against default KumoMTA and
**18/18** against forced sync. It used less CPU time per message and
less peak RAM in every comparison with KumoMTA.
The strict check failed for RSA-2048 and three-prime RSA-2048.

#### Delivered messages per second

| SMTP workload | BloodMTA | KumoMTA default | KumoMTA forced sync | vs. default | vs. forced sync |
|---|---:|---:|---:|---:|---:|
| [5 KB, unsigned](bench/mta/results/deferred/dkim-stack/server/smtp-plain.json) | 15,091 | 2,650 | 2,142 | 5.58× (3/3) | 6.79× (3/3) |
| [50 KB, unsigned](bench/mta/results/deferred/dkim-stack/server/smtp-plain.json) | 9,731 | 1,797 | 946 | 5.41× (3/3) | 10.29× (3/3) |
| [5 KB, RSA-2048](bench/mta/results/deferred/dkim-stack/server/smtp-signed.json) | 4,099 | 2,023 | 1,772 | 2.03× (2/3) | 2.31× (3/3) |
| [50 KB, RSA-2048](bench/mta/results/deferred/dkim-stack/server/smtp-signed.json) | 3,811 | 1,508 | 793 | 2.54× (3/3) | 4.81× (3/3) |
| [5 KB, three-prime RSA-2048](bench/mta/results/deferred/dkim-stack/server/smtp-three-primes.json) | 3,934 | 1,950 | 1,695 | 1.99× (1/3) | 2.32× (3/3) |
| [50 KB, three-prime RSA-2048](bench/mta/results/deferred/dkim-stack/server/smtp-three-primes.json) | 3,676 | 1,469 | 821 | 2.53× (3/3) | 4.42× (3/3) |

#### CPU time per message (µs)

| SMTP workload | BloodMTA | KumoMTA default | KumoMTA forced sync |
|---|---:|---:|---:|
| [5 KB, unsigned](bench/mta/results/deferred/dkim-stack/server/smtp-plain.json) | 72.5 | 945.0 | 1,033.0 |
| [50 KB, unsigned](bench/mta/results/deferred/dkim-stack/server/smtp-plain.json) | 128.0 | 1,305.5 | 1,798.5 |
| [5 KB, RSA-2048](bench/mta/results/deferred/dkim-stack/server/smtp-signed.json) | 803.5 | 1,632.5 | 1,701.5 |
| [50 KB, RSA-2048](bench/mta/results/deferred/dkim-stack/server/smtp-signed.json) | 885.5 | 2,076.5 | 2,777.0 |
| [5 KB, three-prime RSA-2048](bench/mta/results/deferred/dkim-stack/server/smtp-three-primes.json) | 842.0 | 1,713.5 | 1,767.5 |
| [50 KB, three-prime RSA-2048](bench/mta/results/deferred/dkim-stack/server/smtp-three-primes.json) | 930.5 | 2,111.0 | 2,726.0 |

#### Average CPU cores in use

| SMTP workload | BloodMTA | KumoMTA default | KumoMTA forced sync |
|---|---:|---:|---:|
| [5 KB, unsigned](bench/mta/results/deferred/dkim-stack/server/smtp-plain.json) | 1.08 | 2.50 | 2.21 |
| [50 KB, unsigned](bench/mta/results/deferred/dkim-stack/server/smtp-plain.json) | 1.30 | 2.33 | 1.70 |
| [5 KB, RSA-2048](bench/mta/results/deferred/dkim-stack/server/smtp-signed.json) | 3.29 | 3.30 | 2.99 |
| [50 KB, RSA-2048](bench/mta/results/deferred/dkim-stack/server/smtp-signed.json) | 3.38 | 3.13 | 2.21 |
| [5 KB, three-prime RSA-2048](bench/mta/results/deferred/dkim-stack/server/smtp-three-primes.json) | 3.31 | 3.33 | 3.00 |
| [50 KB, three-prime RSA-2048](bench/mta/results/deferred/dkim-stack/server/smtp-three-primes.json) | 3.38 | 3.10 | 2.24 |

#### Peak RAM (MiB)

| SMTP workload | BloodMTA | KumoMTA default | KumoMTA forced sync |
|---|---:|---:|---:|
| [5 KB, unsigned](bench/mta/results/deferred/dkim-stack/server/smtp-plain.json) | 13.4 | 261.9 | 339.4 |
| [50 KB, unsigned](bench/mta/results/deferred/dkim-stack/server/smtp-plain.json) | 30.6 | 564.5 | 1,095.5 |
| [5 KB, RSA-2048](bench/mta/results/deferred/dkim-stack/server/smtp-signed.json) | 12.5 | 514.4 | 655.4 |
| [50 KB, RSA-2048](bench/mta/results/deferred/dkim-stack/server/smtp-signed.json) | 26.4 | 1,089.5 | 1,387.4 |
| [5 KB, three-prime RSA-2048](bench/mta/results/deferred/dkim-stack/server/smtp-three-primes.json) | 12.7 | 517.3 | 627.1 |
| [50 KB, three-prime RSA-2048](bench/mta/results/deferred/dkim-stack/server/smtp-three-primes.json) | 26.4 | 1,068.4 | 1,416.9 |

### Apple M1 Pro laptop

Linux arm64, eight cores, Btrfs on dm-crypt, KumoMTA `2026.12.24-e632e0ea`.

BloodMTA reached 2× in **17/18** pairs against default KumoMTA and
**18/18** against forced sync. It used less CPU time per message and
less peak RAM in every comparison with KumoMTA.
All three suites missed the strict target.

Against the previous BloodMTA build, the candidate used less CPU time per
message and delivered faster in 12/12 signed trials. Peak RAM rose in
11/12 signed trials. The 50 KB unsigned workload also regressed on all
three medians against that build.

#### Delivered messages per second

| SMTP workload | BloodMTA | KumoMTA default | KumoMTA forced sync | vs. default | vs. forced sync |
|---|---:|---:|---:|---:|---:|
| [5 KB, unsigned](bench/mta/results/deferred/dkim-stack/laptop/smtp-plain.json) | 30,202 | 10,925 | 6,402 | 2.81× (3/3) | 5.11× (3/3) |
| [50 KB, unsigned](bench/mta/results/deferred/dkim-stack/laptop/smtp-plain.json) | 18,396 | 7,446 | 1,203 | 2.47× (3/3) | 15.29× (3/3) |
| [5 KB, RSA-2048](bench/mta/results/deferred/dkim-stack/laptop/smtp-signed.json) | 12,527 | 5,594 | 4,187 | 2.25× (2/3) | 2.84× (3/3) |
| [50 KB, RSA-2048](bench/mta/results/deferred/dkim-stack/laptop/smtp-signed.json) | 11,166 | 4,106 | 1,143 | 2.82× (3/3) | 9.63× (3/3) |
| [5 KB, three-prime RSA-2048](bench/mta/results/deferred/dkim-stack/laptop/smtp-three-primes.json) | 18,052 | 6,061 | 4,666 | 2.94× (3/3) | 3.85× (3/3) |
| [50 KB, three-prime RSA-2048](bench/mta/results/deferred/dkim-stack/laptop/smtp-three-primes.json) | 14,570 | 4,340 | 1,080 | 3.36× (3/3) | 12.72× (3/3) |

#### CPU time per message (µs)

| SMTP workload | BloodMTA | KumoMTA default | KumoMTA forced sync |
|---|---:|---:|---:|
| [5 KB, unsigned](bench/mta/results/deferred/dkim-stack/laptop/smtp-plain.json) | 28.5 | 463.0 | 552.5 |
| [50 KB, unsigned](bench/mta/results/deferred/dkim-stack/laptop/smtp-plain.json) | 72.5 | 648.5 | 1,057.0 |
| [5 KB, RSA-2048](bench/mta/results/deferred/dkim-stack/laptop/smtp-signed.json) | 411.0 | 1,152.0 | 1,202.0 |
| [50 KB, RSA-2048](bench/mta/results/deferred/dkim-stack/laptop/smtp-signed.json) | 455.5 | 1,518.5 | 2,154.0 |
| [5 KB, three-prime RSA-2048](bench/mta/results/deferred/dkim-stack/laptop/smtp-three-primes.json) | 234.5 | 1,062.0 | 1,088.0 |
| [50 KB, three-prime RSA-2048](bench/mta/results/deferred/dkim-stack/laptop/smtp-three-primes.json) | 285.0 | 1,377.0 | 2,147.5 |

#### Average CPU cores in use

| SMTP workload | BloodMTA | KumoMTA default | KumoMTA forced sync |
|---|---:|---:|---:|
| [5 KB, unsigned](bench/mta/results/deferred/dkim-stack/laptop/smtp-plain.json) | 0.88 | 5.06 | 3.54 |
| [50 KB, unsigned](bench/mta/results/deferred/dkim-stack/laptop/smtp-plain.json) | 1.31 | 4.78 | 1.27 |
| [5 KB, RSA-2048](bench/mta/results/deferred/dkim-stack/laptop/smtp-signed.json) | 5.15 | 6.55 | 5.03 |
| [50 KB, RSA-2048](bench/mta/results/deferred/dkim-stack/laptop/smtp-signed.json) | 5.08 | 6.24 | 2.46 |
| [5 KB, three-prime RSA-2048](bench/mta/results/deferred/dkim-stack/laptop/smtp-three-primes.json) | 4.23 | 6.44 | 5.01 |
| [50 KB, three-prime RSA-2048](bench/mta/results/deferred/dkim-stack/laptop/smtp-three-primes.json) | 4.15 | 5.98 | 2.32 |

#### Peak RAM (MiB)

| SMTP workload | BloodMTA | KumoMTA default | KumoMTA forced sync |
|---|---:|---:|---:|
| [5 KB, unsigned](bench/mta/results/deferred/dkim-stack/laptop/smtp-plain.json) | 17.1 | 265.0 | 319.9 |
| [50 KB, unsigned](bench/mta/results/deferred/dkim-stack/laptop/smtp-plain.json) | 38.7 | 506.0 | 1,233.4 |
| [5 KB, RSA-2048](bench/mta/results/deferred/dkim-stack/laptop/smtp-signed.json) | 18.4 | 539.2 | 616.5 |
| [50 KB, RSA-2048](bench/mta/results/deferred/dkim-stack/laptop/smtp-signed.json) | 47.5 | 1,117.9 | 1,465.5 |
| [5 KB, three-prime RSA-2048](bench/mta/results/deferred/dkim-stack/laptop/smtp-three-primes.json) | 19.1 | 550.2 | 587.7 |
| [50 KB, three-prime RSA-2048](bench/mta/results/deferred/dkim-stack/laptop/smtp-three-primes.json) | 45.8 | 1,122.9 | 1,393.6 |

These runs exclude Internet latency, MX lookups, TLS and slow receivers.
The hardware, storage and KumoMTA builds differ, so compare servers within
each host. See the [SMTP run guide](bench/mta/RUN.md), [prior trials](bench/mta/results/deferred/rsa)
and [earlier results](bench/mta/RESULTS.md).

## Try it on loopback

Start at the root of a fresh checkout on Linux arm64 or x86-64. Install
Clang 16+, OpenSSL 3 development files, Git, curl, tar and Python 3.11+.
The first two commands install [Blood 0.0.23](https://github.com/anomalyco/blood/releases/tag/v0.0.23)
locally and select it for this shell. Skip both if that version is already on PATH.

```sh
sh .github/install-blood.sh
export PATH="$PWD/.blood/toolchain:$PATH"
blood --version
mkdir -p .blood
blood pkg fetch
blood build bloodmta.main --release -o .blood/bloodmta
.blood/bloodmta init .blood/local.toml
.blood/bloodmta check .blood/local.toml --json
.blood/bloodmta sink 127.0.0.1:2626
```

Leave the sink running. In a second terminal at the same root, start the relay.

```sh
.blood/bloodmta serve .blood/local.toml
```

In a third terminal, submit one test message. The sink counts and discards it.

```sh
python3 - <<'PY'
import smtplib
with smtplib.SMTP("127.0.0.1", 2525, timeout=10) as smtp:
    smtp.sendmail("sender@example.test", "reader@example.test",
                  "From: sender@example.test\r\nSubject: Local test\r\n\r\nHello!\r\n")
PY
```

Look for delivery in the relay log. Stop the relay, then the sink, with Ctrl-C.
On later runs reuse the configuration. Initialization refuses an existing file or spool.

## Configuration

- Keep `listen`, `relay_from` and `smart_host` on loopback for this test.
  Removing `smart_host` enables direct MX routing.
- HTTP is off by default. Follow the [local client guide](tools/README.md)
  for a separate authenticated configuration. See [API recovery](API.md)
  and [OpenAPI](openapi.yaml) before automating retries.
- Keep the entire spool private, including locks and receipts. See
  [routing, TLS, authentication, limits and workers](docs/configuration.md)
  before changing settings or moving a queue.

## Development

```sh
blood check
blood test
```

See [Contributing](CONTRIBUTING.md) for the full suite, [Architecture](ARCHITECTURE.md)
for recovery rules, [Features](FEATURES.md) for planned work and
[Security](SECURITY.md) for private reporting.

## License

MIT License. See [LICENSE](LICENSE).
