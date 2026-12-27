# End-to-end SMTP results

See the [newer 10× comparison](SCALING.md) for the signed worker build,
multipart messages, independent clients and a 650,000-message run. The results
below describe earlier builds and retain their original performance targets.

## One process on unique 50 KB messages

On December 26, 2026, the four-worker build passed the full 4× gate in one
three-round comparison. The slowest pair was **4.196×** against default
KumoMTA. An immediate repeat missed once at **2.449×**. Over the six pairs
with the same settings, five cleared 4× and the paired median was **4.231×**.
The median rates were 32,458 and 7,679 deliveries/s. Removing the scheduling
hint produced two passes in three pairs.

| 20,000 unique messages | Round 1 | Round 2 | Round 3 | Median vs default | Median vs sync | Full 4× gate |
|---|---:|---:|---:|---:|---:|---|
| [First run](results/blood-native.json) | 4.196× | 4.206× | 4.398× | 4.206× | 22.552× | Pass |
| [Same settings, fresh run](results/blood-native-repeat.json) | 2.449× | 4.255× | 4.360× | 4.255× | 21.766× | Miss |
| [Ordinary scheduling](results/blood-native-normal.json) | 4.260× | 4.443× | 2.997× | 4.260× | 32.335× | Miss |

The [40,000-message diagnostic](results/release-long.json) doubled the burst.
It measured 21,341, 25,783 and 18,753 deliveries/s against 7,691, 8,027
and 7,886/s. The three paired speedups were 2.775×, 3.212× and 2.378×.
The longer burst missed 4× in every round.

The first run used 63.5 µs of server CPU per delivery and 46.2 MiB peak
RSS at the median. Default KumoMTA used 645.0 µs and 561.5 MiB. All six
pairs with the scheduling hint used less CPU and peak memory than both
references. No unique 50 KB pair reached 5× against the default.

Each server had one PID and a single listener. The candidate divided the
50 outbound slots among four loops. Each attachment carried its own 37,500-byte
binary payload before Base64 encoding, wrapping and headers. The relay waited
for a successful sync before SMTP success or delivery. These are brief
loopback bursts on a shared laptop. During separate diagnostic runs, all four
disk writers sometimes stalled at once. The cause of each slow pair is unknown.

Release `1ed9f54f79c5` reuses up to 256 KiB of packing storage per worker
and asks Linux to release older clean pages from lightly occupied segments.
The [run guide](RUN.md#one-process-with-several-smtp-workers) gives the build
and benchmark commands. The first run and its repeat used `uclampset -m 1024`
on all benchmark processes. All three used `BLOOD_THREADS=8` and candidate
CPUs 2–7. The common receiver was `379f7fbfd666`.

An [experimental build](results/blood-overlap.json) started the next disk
write before other work in the loop and used `BLOOD_THREADS=10`. It recorded
2.438×, 4.321× and 4.537×. The extra cross-turn state did not improve the
worst round, so the release keeps commit completion within a single turn.

## Release comparisons

Every row uses one process per MTA, three rounds, 20,000 messages per trial,
200 clients and 50 outgoing slots. The rows use the same hint and CPU settings
as the first run. Rates and server resource figures are separate medians.
Speedups are medians of the ratios within each round. The last column counts
pairs reaching 4× against the default. The gate checks both references and
server resources in every pair. The JSON reports include all individual rounds.

| Workload | Loops | BloodMTA/s | Default/s | Sync/s | vs default | vs sync | CPU µs/mail | RSS MiB | ≥4× |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| [50 KB unique](results/blood-native.json) | 4 | 32,308 | 7,677 | 1,433 | 4.206× | 22.552× | 63.5 | 46.2 | 3/3 |
| [50 KB unique repeat](results/blood-native-repeat.json) | 4 | 32,608 | 7,708 | 1,471 | 4.255× | 21.766× | 63.5 | 46.6 | 2/3 |
| [50 KB repeated](results/release-workers.json) | 4 | 41,064 | 7,626 | 1,595 | 5.226× | 24.726× | 47.0 | 41.1 | 3/3 |
| [5 KB unique](results/release-small-unique.json) | 4 | 51,494 | 11,599 | 7,383 | 4.345× | 6.974× | 28.0 | 20.2 | 3/3 |
| [5 KB repeated](results/release-workers.json) | 4 | 42,900 | 12,469 | 7,122 | 3.441× | 6.624× | 25.0 | 20.4 | 0/3 |
| [50 KB unique](results/release-single-unique.json) | 1 | 6,487 | 7,777 | 1,490 | 0.895× | 4.355× | 71.5 | 52.4 | 0/3 |
| [50 KB repeated](results/release-single.json) | 1 | 22,319 | 7,809 | 1,504 | 2.875× | 14.836× | 52.5 | 41.3 | 0/3 |
| [5 KB repeated](results/release-single.json) | 1 | 26,811 | 12,652 | 6,764 | 2.119× | 4.106× | 25.5 | 17.6 | 0/3 |
| [50 KB repeated, DKIM](results/release-single.json) | 1 | 7,942 | 4,325 | 1,409 | 1.882× | 5.636× | 683.5 | 42.3 | 0/3 |
| [5 KB repeated, DKIM](results/release-single.json) | 1 | 8,864 | 5,713 | 4,628 | 1.562× | 1.915× | 632.5 | 16.7 | 0/3 |

All 66 release pairs including the ordinary scheduling control used less CPU
and lower peak RSS than their references. The 50 KB repeated case passed 5× in
each pair. Its two-case report missed the overall 4× gate because the 5 KB
repeated case missed. The unique single-loop control was slower than default
KumoMTA in two rounds. Signing uses the single loop. These results apply to
the tested workloads and settings only.

### Memory while the receiving server was offline

The [queue measurements](results/release-queue.csv) used one fresh process
per server and workload. The four workers shared one listener. The loader
measured server RSS five seconds after the last acceptance, with no receiver
listening. These are single samples. They measure a backlog separately from
the delivery runs above.

| Queued messages | Body | BloodMTA RSS MiB | Default RSS MiB | BloodMTA peak MiB | Default peak MiB |
|---:|---|---:|---:|---:|---:|
| 20,000 | 50 KB unique | 148.7 | 275.5 | 148.7 | 349.7 |
| 100,000 | 1 KB repeated | 26.0 | 248.7 | 26.0 | 377.3 |
| 300,000 | 1 KB repeated | 38.0 | 322.0 | 38.0 | 434.1 |

With 20,000 large messages queued, the worker build retained more memory
than during immediate delivery. Its bounded cache can hold up to 2,048
recent first-attempt bodies of up to 64 KiB each across all four workers.
A retry or restart reads the checksummed spool.

### Component benchmarks

The [raw component trials](results/release-components.csv) time storage and
signing separately from SMTP. The medians below use three runs per setting.
Both programs used the same native release flags, eight Blood threads and the
utilization hint with all eight CPUs available. The single-threaded spool
writer stored distinct generated bytes on disk and synced each batch.
Verification reopened every spool and checked the count, IDs and contents.
The signing benchmark used one temporary RSA-2048 key and test messages
padded to at least the requested size.

| Program | Size | Batch or tasks | Count per trial | Median operations/s |
|---|---:|---|---:|---:|
| Spool | 5 KB | 1 per sync | 1,000 | 1,901 |
| Spool | 5 KB | 64 per sync | 16,384 | 53,542 |
| Spool | 5 KB | 512 per sync | 16,384 | 98,107 |
| Spool | 50 KB | 64 per sync | 4,096 | 10,395 |
| Spool | 50 KB | 256 per sync | 4,096 | 12,337 |
| DKIM | 5 KB | 1 task | 2,048 | 1,659 |
| DKIM | 5 KB | 8 tasks | 8,192 | 7,243 |
| DKIM | 50 KB | 1 task | 2,048 | 1,403 |
| DKIM | 50 KB | 8 tasks | 8,192 | 6,606 |

## Earlier pipeline measurements

On the 20,000-message burst, the worker build delivered a median **32,880
unique 50 KB messages/s** against **7,826/s** for default KumoMTA in one
three-round run. The median paired speedup reached **4.21×**. Repeating the
same command gave **3.45×**. Across those six pairs the median was **3.82×**
and three pairs reached 4×. The gate requires every pair to pass.

Three workers produced the highest three-round median, **4.29×**, and a
**2.45×** repeat. That configuration also cleared 4× in three of six pairs.
None of these earlier configurations met the target in all three rounds.

Both MTAs used one process. Every message had a different attachment. Unless
noted, four SMTP workers shared one listener, four generators used 200 incoming
connections and the relay shared 50 outbound slots. Each row gives the two
median rates and all three paired ratios against default KumoMTA. Each report
also includes the separate force-sync comparison.

| Unique 50 KB run | BloodMTA/s | Default/s | Round 1 | Round 2 | Round 3 | Paired median | ≥4× |
|---|---:|---:|---:|---:|---:|---:|---:|
| [Scheduling hint](results/pipeline-unique.json) | 32,880 | 7,826 | 3.364× | 4.309× | 4.214× | **4.214×** | 2/3 |
| [Same settings, fresh run](results/pipeline-repeat.json) | 27,316 | 7,914 | 2.836× | 4.194× | 3.452× | **3.452×** | 1/3 |
| [Ordinary scheduling](results/pipeline-normal.json) | 29,002 | 7,881 | 3.680× | 4.209× | 2.190× | **3.680×** | 1/3 |
| [Hint, 256 connections](results/pipeline-256.json) | 27,630 | 7,806 | 3.454× | 3.227× | 3.991× | **3.454×** | 0/3 |
| [Hint, BLOOD_THREADS=4](results/pipeline-threads4.json) | 26,577 | 7,712 | 4.127× | 3.446× | 2.581× | **3.446×** | 1/3 |
| [Hint, higher I/O priority](results/pipeline-io.json) | 18,962 | 7,779 | 4.050× | 2.361× | 2.643× | **2.643×** | 1/3 |
| [Hint, three SMTP workers](results/pipeline-three.json) | 32,907 | 7,725 | 4.294× | 4.327× | 3.102× | **4.294×** | 2/3 |
| [Hint, three workers again](results/pipeline-three-repeat.json) | 19,269 | 7,864 | 2.310× | 2.450× | 4.337× | **2.450×** | 1/3 |

In the first two runs, median server CPU per delivery was 64.5 and 63.5 µs for
BloodMTA against 642.5 and 635.0 µs for KumoMTA. Median peak RSS was 45.7 and
46.7 MiB against 580.3 and 558.0 MiB. Both resource measurements favored
BloodMTA in every pair. Against the force-sync reference the paired median
speedups were 21.92× and 19.15×.

The three-worker runs used 58.0 and 57.5 µs per message with peak RSS of 47.8
and 48.0 MiB. The corresponding default KumoMTA figures were 659.5 and 641.0 µs
with 576.2 and 547.7 MiB peak RSS.

The [40,000-message diagnostic](results/pipeline-long.json) doubled the length
of each burst. It measured 21,450, 22,445 and 33,195 deliveries/s against
7,758, 8,124 and 7,719/s. The median paired speedup was 2.76×. Server CPU
stayed between 61 and 66 µs per message and Linux charged roughly 1.6 GiB of
writes to the relay per burst. These are brief loopback runs on a shared laptop.
They do not establish a sustained rate. No pair reached 5× against default KumoMTA.

The [run guide](RUN.md#one-process-with-several-smtp-workers) gives the command.
The scheduling hint was `uclampset -m 1024` on the **whole benchmark**.
The candidate used CPUs 2–7. KumoMTA, the loaders and the fixed receiver
(`379f7fbfd666`) could use all eight CPUs. All runs used `BLOOD_THREADS=8` unless labeled
otherwise. The reports record the command prefix as additional metadata.

This build (`1f5c2cce5295`) stages new arrivals during a disk sync, reuses
the receive buffer, and pipelines the next SMTP envelope on eligible
connections. Each batch waits for its own successful sync before SMTP
acceptance or delivery. The [first pipeline experiment](results/pipeline-first.json)
predated the partial-write and disconnect fixes and is retained for comparison.

## Earlier four-worker relay

On December 26, 2026, the worker build delivered a median **24,714 unique 50 KB
messages/s** against **7,810/s** for default KumoMTA. The median paired speedup
was **3.20×**. None of the three pairs cleared the 4× target. The earlier
single-loop build delivered 11,118/s on this workload. Comparing those medians
gives 2.22×, with different CPU affinity and separate runs.

| Round | Unique BloodMTA/s | Default/s | Speedup | Required for 4×/s | Repeated BloodMTA/s | Default/s | Speedup |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1 | 25,828 | 7,830 | 3.299× | 31,319 | 32,109 | 7,884 | 4.073× |
| 2 | 17,571 | 7,810 | 2.250× | 31,241 | 31,156 | 7,813 | 3.988× |
| 3 | 24,714 | 7,718 | 3.202× | 30,873 | 27,289 | 7,516 | 3.631× |

The [unique run](results/worker-relay.json) used 82.5 µs of server CPU per message
and 59.9 MiB peak RSS at the median. Default KumoMTA used 637.5 µs and 614.9 MiB.
The [repeated-body control](results/worker-repeated.json) measured 68.5 µs and
58.6 MiB against 631.5 µs and 547.2 MiB. Only one repeated-body pair cleared 4×.
The respective median paired speedups over the force-sync reference were 25.31×
and 32.97×. Both reports failed the gate against the default reference.

Both worker reports above used the same release executable, one PID per MTA, one listener,
200 inbound connections, 50 outbound slots and 20,000 messages. The candidate ran
with `BLOOD_THREADS=8` and Linux CPU affinity 2–7 (six performance cores).
KumoMTA, the four generators and the frozen receiver could use all eight cores.
The [run guide](RUN.md#one-process-with-several-smtp-workers) gives the command.
Omit `--unique-bodies` for the repeated control. The worker spool used Btrfs on
the same local disk and synced each batch before returning SMTP success.

The unique generator creates a fresh deterministic 37,500-byte attachment for every
message and tags the last eight bytes. The 50,000-character Base64 representation
has canonical line breaks, so the worker spool can store the binary bytes and
reconstruct the exact input. No shared body is needed. Results do not predict
throughput for arbitrary 50 KB input, multipart mail, signing or TLS.

Variation is substantial. An [earlier worker build](results/workers-unique.json)
measured 2.64× (1.94–2.85) on the same unique test. Separate traces saw occasional
45–63 ms sync stalls across all four queues. Those traces were outside the timed
comparisons and cannot identify the cause of an individual slow pair.

The earlier four-process result of 4.54× below applies to repeated attachments.
Those processes had separate listeners and a different distribution of clients.

## Earlier runs with one loop per process

Process counts list BloodMTA first. Each server column shows the median of three trials.
Each ratio column shows the median of the **paired** speedups and the range from worst
to best. The ratio of two independently chosen medians can differ. The default and
force-sync columns use the same KumoMTA binary and [loopback policy](kumomta.lua).

| Workload | Processes | BloodMTA | Kumo default | Kumo sync | vs default | vs sync |
|---|---|---:|---:|---:|---:|---:|
| 50 KB repeated | 1 vs 1 | 18,438 | 7,372 | 1,015 | 2.49× (2.47–2.51) | 18.17× (17.64–20.94) |
| 50 KB repeated | 4 vs 1 | 34,877 | 7,630 | 982 | 4.54× (4.51–4.69) | 36.14× (32.38–36.45) |
| 50 KB repeated | 4 vs 4 | 30,318 | 10,757 | 3,810 | 3.11× (2.77–3.17) | 8.69× (7.96–8.92) |
| 50 KB unique | 1 vs 1 | 11,118 | 7,413 | 964 | 1.50× (1.32–1.66) | 12.12× (10.36–12.43) |
| 50 KB unique | 4 vs 1 | 18,619 | 7,129 | 996 | 2.69× (2.47–2.69) | 19.05× (9.70–19.27) |
| 50 KB RSA DKIM | 1 vs 1 | 7,788 | 4,296 | 1,144 | 1.80× (1.79–1.94) | 6.75× (6.61–7.54) |
| 5 KB unsigned | 1 vs 1 | 30,211 | 12,440 | 6,761 | 2.53× (2.34–2.60) | 4.78× (3.93–5.09) |
| 5 KB RSA DKIM | 1 vs 1 | 8,409 | 5,801 | 4,635 | 1.41× (1.38–1.53) | 1.80× (1.76–1.81) |

## Server resources in the earlier runs

BloodMTA used less CPU time per message and lower peak resident memory in 48 of 48
paired comparisons with KumoMTA. CPU is measured in microseconds per message. RSS
is in MiB. Each column shows a median. For multiple processes, each trial sums
server CPU and the individual peaks. Those peaks can occur at different times,
and shared pages can count more than once. The figures exclude the generators,
receiver, kernel page cache and storage bandwidth.

| Workload | Processes | CPU BloodMTA | CPU default | CPU sync | RSS BloodMTA | RSS default | RSS sync |
|---|---|---:|---:|---:|---:|---:|---:|
| 50 KB repeated | 1 vs 1 | 72.0 | 658.5 | 1,196.5 | 36.4 | 583.1 | 1,242.7 |
| 50 KB repeated | 4 vs 1 | 63.5 | 672.0 | 1,193.5 | 76.7 | 526.6 | 1,244.7 |
| 50 KB repeated | 4 vs 4 | 66.5 | 534.0 | 858.5 | 77.5 | 1,144.1 | 1,650.9 |
| 50 KB unique | 1 vs 1 | 89.5 | 651.0 | 1,164.0 | 45.8 | 532.3 | 1,260.3 |
| 50 KB unique | 4 vs 1 | 85.0 | 640.5 | 1,166.5 | 86.1 | 603.1 | 1,184.3 |
| 50 KB RSA DKIM | 1 vs 1 | 789.5 | 1,485.5 | 2,191.5 | 44.0 | 1,151.6 | 1,407.9 |
| 5 KB unsigned | 1 vs 1 | 28.5 | 452.0 | 529.5 | 16.8 | 272.8 | 343.3 |
| 5 KB RSA DKIM | 1 vs 1 | 723.5 | 1,145.0 | 1,183.5 | 16.9 | 563.5 | 606.2 |

## Changes from the original build

The reference is the single-process release at `5801b61`, rebuilt with a separate
Blood database. The rates below are its median deliveries/s. Speedup is the new
build's paired median. The CPU and RSS columns show the **highest** new/old
ratio in any pair. A value above 1 indicates a regression in at least one round.
The gate also requires that no pair regress in delivery throughput.

| Workload | Old rate | Speedup | Worst CPU ratio | Worst RSS ratio | Gate |
|---|---:|---:|---:|---:|---|
| 5 KB unsigned | 15,431 | 2.01× | 0.77× | 1.07× | Miss |
| 5 KB RSA DKIM | 5,305 | 1.53× | 1.04× | 0.90× | Miss |
| 50 KB repeated | 3,904 | 4.70× | 0.58× | 0.79× | Pass |

## Build details

The earlier four-worker relay and repeated-body comparisons used release `445cebfac6bb` and the fixed receiver
from `379f7fbfd666`. The latter is the last single-loop build before worker development.

The first seven single-loop workloads used release `1eab6f0550e3`. The two subsequent
socket fixes suspend input on waiting connections with queued replies and retire
disconnected peers that cannot be read. The 50 KB RSA DKIM case and the longer burst below use the patched
release `379f7fbfd666`. Each identifier is a prefix of the executable's SHA-256.

## Longer repeated-body burst

The [80,000-message control](results/longer.txt) used the patched binary, four
independent queues and one default KumoMTA process. Each trial quadrupled the
message count, with the same four repeated 50 KB attachments. It took about
2.3–2.5 seconds per BloodMTA trial. This additional check is still a burst.

| Round | BloodMTA/s | KumoMTA/s | Speedup | Server CPU seconds, BloodMTA / KumoMTA | Peak MiB, BloodMTA / KumoMTA |
|---|---:|---:|---:|---:|---:|
| 1 | 33,773 | 8,056 | 4.19× | 5.1 / 50.8 | 81 / 711 |
| 2 | 34,845 | 7,850 | 4.44× | 5.0 / 52.9 | 80 / 806 |
| 3 | 32,643 | 7,752 | 4.21× | 5.2 / 52.9 | 82 / 648 |

The median paired speedup was 4.21×. Run this command three times and reverse
the two trailing arguments in the middle round. The plain load runner reports
rounded counters. This extra control excludes the force-sync reference.

```sh
BLOOD_THREADS=2 python3 bench/mta/load.py --messages 80000 --size 50000 \
  --bloodmta-instances 4 --sink .blood/bloodmta \
  bloodmta=.blood/bloodmta kumod="$KUMOD"
```

## How to reproduce

Follow the [run guide](RUN.md). The JSON reports contain all trials, SHA-256
fingerprints and per-process counters. Absolute executable and script paths were
shortened and the spool parent was replaced by `~/.cache`. Archived pipeline
reports use `blodmta` for the verified candidate binary and add the runner prefix
to document any process scheduling options.
The measurements and all pass/fail fields are unchanged.

| Report | Process counts | Options after the standard binary and output arguments |
|---|---|---|
| [Single process](results/single.json) | 1 vs 1 | `--baseline PATH_TO_5801B61` |
| [Four independent queues](results/four-vs-one.json) | 4 vs 1 | `--case 50000 --target 4 --bloodmta-instances 4` |
| [50 KB RSA DKIM](results/signed.json) | 1 vs 1 | `--case 50000:dkim --target 4` |
| [Equal process count](results/four-vs-four.json) | 4 vs 4 | `--case 50000 --target 4 --bloodmta-instances 4 --kumod-instances 4` |
| [Unique attachments](results/unique.json) | 1 vs 1 | `--case 50000 --target 4 --unique-bodies` |
| [Unique attachments with four queues](results/unique-four-vs-one.json) | 4 vs 1 | `--case 50000 --target 4 --bloodmta-instances 4 --unique-bodies` |

- One M1 Pro laptop, 8 cores, Linux arm64, 16 KiB pages, Btrfs on local disk,
  Blood 0.0.23 in release mode, KumoMTA at `e632e0ea`. Other applications were
  running. The tests used new, empty spools on every trial.
- Unless marked otherwise, three alternating rounds with 20,000 submissions per
  server and workload. Four generators opened 200 incoming connections in total. The configured
  outbound allowance was 50, divided 13/13/12/12 for four processes. All trials
  used a common local receiver within each comparison. Time includes SMTP connection setup and ends at
  the receiver's final count. Some worker and four-process trials took under a second, so
  timing noise matters.
- In the earlier runs `BLOOD_THREADS` was unset for one process and set to 2 for four queues.
  The four-queue test sends each loader directly to a different process. It
  excludes a load balancer. Spools, IDs, quotas and rate limits are independent.
  Repeated workloads reuse one deterministic attachment per generator. The
  unique variant creates a separate attachment per message before timing.
  Sizes refer to base64 text before wrapping, headers and SMTP framing.
- Every BloodMTA acceptance waits for a successful disk sync. Default KumoMTA
  uses its normal acknowledgement policy. The sync control enables
  `msg:set_force_sync(true)` and 32 SMTP threads per KumoMTA process. DKIM
  trials share a temporary RSA-2048 key. The two servers sign different header
  sets. Neither signing results nor completed deliveries are cached.
- Loopback tests omit DNS latency, TLS negotiation, provider shaping and slow
  receivers. The receiver counts deliveries. Separate [single-loop](../../tests/bulk.py),
  [four-process](../../tests/group_crash.py) and [worker](../../tests/workers.py) tests check individual copies,
  payload bytes, duplicates and restart behavior. This benchmark does not
  measure HTTP submission, production latency or sustained capacity.
