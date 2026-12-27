# Single-process SMTP throughput at the 10× target

**The build missed the target.** On 26 December 2026, none of 24 paired
rounds against default KumoMTA reached 10×. Six of 24 against force-sync
KumoMTA cleared it, all on unsigned 50 KB messages. The candidate used less
CPU per delivery and less peak resident memory in all 48 comparisons and all
33 additional diagnostic pairs.

For unique 50 KB messages the three default comparisons were **2.293×, 4.145×
and 4.311×**. The slowest run delivered 17,260/s. Doubling the burst to
40,000 messages gave 4.053×, 2.641× and 2.859×. The 4× median on the short
burst does not carry over to longer bursts.

## Main comparison

Each case used 20,000 messages with 200 inbound connections and 50 outgoing
slots. Both references run the same KumoMTA binary. The sync column uses
the [force-sync policy](kumomta.lua). BloodMTA waits for its own batch to
sync before it can return SMTP success or start delivery in every case.

All rates are median deliveries per second. Each pair of speedups shows
**median / minimum** across three rounds. Each ratio uses the two rates in
the same round, so it can differ from a ratio of rate medians. CPU time per
delivery and peak RSS are medians for BloodMTA. Click a workload for its
rounds and both references' resource measurements.

| Workload | BloodMTA/s | Default/s | Sync/s | vs default | vs sync | CPU µs | RSS MiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| [50 KB unique](results/scaling/unique.json) | 32,063 | 7,528 | 1,395 | 4.145× / 2.293× | 22.039× / 12.387× | 63.5 | 47.1 |
| [5 KB unique](results/scaling/unique.json) | 45,100 | 12,625 | 7,318 | 3.539× / 3.205× | 6.163× / 4.949× | 25.5 | 20.1 |
| [5 KB unique · DKIM](results/scaling/unique.json) | 8,607 | 5,837 | 4,686 | 1.475× / 1.458× | 1.857× / 1.786× | 630.0 | 19.9 |
| [50 KB unique · DKIM](results/scaling/unique.json) | 7,705 | 4,344 | 1,312 | 1.772× / 1.676× | 5.872× / 5.809× | 690.0 | 36.0 |
| [50 KB repeated](results/scaling/repeated.json) | 40,756 | 8,004 | 1,470 | 5.092× / 4.883× | 27.734× / 25.676× | 47.0 | 40.6 |
| [5 KB repeated](results/scaling/repeated.json) | 46,186 | 11,185 | 6,628 | 4.218× / 3.645× | 6.968× / 6.529× | 25.0 | 19.8 |
| [5 KB repeated · DKIM](results/scaling/repeated.json) | 8,438 | 6,011 | 4,718 | 1.400× / 1.320× | 1.789× / 1.695× | 629.5 | 20.1 |
| [50 KB repeated · DKIM](results/scaling/repeated.json) | 7,921 | 4,301 | 1,261 | 1.843× / 1.827× | 6.260× / 5.476× | 675.5 | 33.3 |

The main workloads encode random bytes in canonical Base64 with short
headers. The 5 KB and 50 KB labels correspond to 5,186 and 51,370 message
bytes before the DATA terminator. Unique rows use a new deterministic
payload for every message. Repeated rows use one payload per loader. DKIM
uses RSA-2048. Every message in a signed trial gets its own signature.

## Additional workloads against default KumoMTA

These comparisons use the same binary and smart-host route. The text, HTML
and multipart messages have distinct order tags and measure 1,145, 5,230
and 51,715 bytes. Multipart includes text and a unique 37,500-byte binary
attachment. The other rows use the main comparison's Base64 messages.
The direct column measures the same independently paced clients talking
straight to the sink. It does not include an MTA.

| Workload | BloodMTA/s | Default/s | Median / minimum | Direct/s | CPU µs | RSS MiB |
|---|---:|---:|---:|---:|---:|---:|
| [1 KB text](results/scaling/text.json) | 54,585 | 13,259 | 4.235× / 4.095× | — | 22.0 | 16.9 |
| [5 KB HTML](results/scaling/html.json) | 47,861 | 12,523 | 3.822× / 3.412× | — | 26.0 | 20.0 |
| [50 KB multipart](results/scaling/multipart.json) | 31,412 | 7,881 | 3.956× / 3.813× | — | 66.0 | 47.3 |
| [1 KB text · DKIM](results/scaling/text-signed.json) | 8,608 | 6,178 | 1.393× / 1.325× | — | 623.5 | 18.0 |
| [5 KB HTML · DKIM](results/scaling/html-signed.json) | 8,322 | 5,925 | 1.390× / 1.385× | — | 630.0 | 20.0 |
| [50 KB multipart · DKIM](results/scaling/multipart-signed.json) | 7,346 | 4,337 | 1.694× / 1.668× | — | 691.5 | 36.1 |
| [50 KB unique · 40k](results/scaling/long-unique.json) | 21,836 | 7,843 | 2.859× / 2.641× | — | 66.2 | 46.9 |
| [5 KB repeated · 650k](results/scaling/sustained.json) | 54,433 | 13,039 | 4.175× / 4.136× | — | 30.0 | 20.5 |
| [5 KB independently paced](results/scaling/independent-5000.json) | 66,309 | 11,906 | 5.491× / 4.794× | 93,418 | 22.5 | 21.0 |
| [50 KB independently paced](results/scaling/independent-50000.json) | 33,717 | 7,760 | 4.345× / 3.772× | 57,324 | 59.5 | 55.7 |
| [5 KB · 1,000 clients](results/scaling/independent-1000c.json) | 68,233 | 10,264 | 6.414× / 5.833× | 88,546 | 25.0 | 39.1 |

Ordinary rows have 20,000 messages and three rounds. The longer unique and
1,000-client rows each have 40,000 messages and three rounds. The 650,000-message row combines the
[first run](results/scaling/sustained.json) and [two later repeats](results/scaling/sustained-repeat.json)
with the same inputs. All independent runs use unique
bodies. The 1,000-client test also changes the message count, so it cannot
isolate the effect of concurrency. It achieved the best diagnostic median
at 6.414×. None of the 33 diagnostic pairs reached 10×.

The 650,000-message ratios were 4.136×, 4.175× and 4.234×. BloodMTA took
11.70–12.13 s to complete each run. KumoMTA took 49.52–50.18 s.
The [timeline](results/scaling/timeline.csv) sampled 4–8 segment files
across the four workers, with up to 500.6 MiB of logical segment lengths.
In the first run, a 1.39 s interval near the first scheduled cleanup
delivered about 35,850/s.
The samples cannot establish the cause of the slowdown or predict behavior
under sustained deferrals. They can miss peaks between observations.

## What limits this build

* **Signing.** Unique signed mail would need 58,367/s at 5 KB and 43,441/s
  at 50 KB at the median default rate. An [isolated OpenSSL RSA-2048 control](results/scaling/raw.log)
  with changing digests on the same six cores measured a median of 10,146
  signatures/s, with a best one-second count of 10,242. At the observed
  end-to-end costs of 630 and 690 µs per message the targets would consume
  about 37 and 30 CPU cores at the same per-core speed. The control measures
  this implementation and machine. A different host needs a fresh baseline.
* **Large unique mail.** Linux charged the candidate about 42.4 kB of writes
  per message in the 40,000-message test. At its median 10× target that
  projects to 3.32 GB/s before allowing for pauses. These are process I/O
  counters, which can differ from physical disk traffic. Multipart packing
  reduced the corresponding unsigned multipart median from 56.4 kB in an
  earlier session to 42.5 kB. Different sessions can have different host load.
* **Short messages.** The standard four loaders wait for entire waves of
  replies. Letting each socket advance independently gave 66,309/s on
  unique 5 KB mail at 200 connections. Even the direct control measured
  just 93,418/s against a target of 119,056/s. That indicates limited test
  headroom. It is not a hard throughput bound for other client patterns.
* **Rate limits.** When two senders both saturate an identical fixed delivery
  cap, their sustained throughput ratio approaches 1×. CPU cost, queueing
  delay and memory can still improve under that cap.

In [separate DKIM tests](results/scaling/pairs.log) using six tasks, the
median rate for 50 KB messages rose from 7,990 to 9,349 signatures/s with
the new body scanner. The 5 KB medians were 9,534 and 9,987/s. These
measure signing alone. In a [storage experiment](results/scaling/group.csv)
with four groups of 50 records of 5,400 bytes each, gathering writes into
one synced file sustained a median 143,310 records/s against 233,824/s
using four synchronized writers. With 1,250-byte records the shared writer
did better. [System call timings](results/scaling/syscalls.csv) on the
larger 256 MiB segment experiment still show sync stalls over 80 ms.
These pilot results motivated keeping the independent writers and 64 MiB
segments.

The build uses parallel SMTP workers, bounded signing work, vectorized DKIM
body scans, lossless packing of canonical multipart attachment data and
incremental reclamation of empty segments. Fresh worker queues use v4.
Existing v3 queues keep their original format. An experimental shared writer,
larger segments and extra polling did not consistently improve the results.
The default worker count remains one.

## Scope and reproducibility

One process per MTA, four candidate workers, one fixed receiver, four loaders
and 50 recipient domains ran on a shared eight-core M1 Pro Linux laptop
with Btrfs on encrypted storage. The benchmark used a fresh spool per trial
and reversed server order between rounds within each invocation. All inherited the Linux utilization hint
`uclampset -m 1024`. Only the candidate had CPU affinity set to 2–7. The
Blood build used `BLOOD_CPU=native`, release optimization level 3 and
`BLOOD_THREADS=8` at runtime. The receiver reports counts approximately
every 20 ms, which affects short runs. Process-crash tests and simulated
filesystem faults do not certify hardware behavior on power loss.

The timed route uses plaintext SMTP over loopback. TLS, SMTP AUTH, multiple
listeners, sender pools and shared login quotas have functional coverage.
Direct MX, HTTP submission, provider overrides and outbound rate controls
still require a single worker. This matrix gives no throughput guarantee
for those settings, other storage, remote networks or arbitrary MIME input.

See the [run guide](RUN.md), [summary](results/scaling/summary.csv),
[paired rounds](results/scaling/pairs.csv), [I/O measurements](results/scaling/diagnostics.csv)
and [SHA-256 fingerprints](results/scaling/fingerprints.json). The saved JSON
uses executable basenames and `~/.cache` in place of machine-specific paths.
The launch hint and build flags were added to its metadata. Each original
input was checked against its recorded hash. [Earlier measurements](RESULTS.md)
use other builds.

## Validation

The rebuilt executable matched the benchmark binary byte for byte.
All 335 workspace tests and 265 guarded tests passed. Three randomized
properties ran with 128 seeds each. The spool survived 20 process kills
without losing any acknowledged message. The worker tests verified
signed multipart recovery, TLS delivery and eight intact stored attachments
after SIGKILL. Both scalar and native packing ran 1,109,766 checks per build
with and without AddressSanitizer and UndefinedBehaviorSanitizer.
