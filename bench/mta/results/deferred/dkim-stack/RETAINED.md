# Durable HTTP 201 with recoverable events

These Linux measurements cover a single relay, a persistent HTTP
client and a loopback SMTP sink. Each request carries one unique
synthetic message. The client verifies a durable 201 from BloodMTA or
a generator handoff from KumoMTA before sending the next request.
The tests exclude TLS, adapters and notification delivery.

The [reproduction steps](#reproduce) pin each measured build. For a
separate correctness check on current source,
run the [crash and replay drill](../../../../../docs/retained-drill.md).
It covers process crashes. Device power loss remains untested.

## Linux server measurements

Each cell with two values shows **BloodMTA / KumoMTA**. Speed is the
median of the paired confirmed-rate ratios. Counts use unrounded values.
Throughput, CPU and peak RSS are independent medians measured at each
MTA's own rate. The denominator for every speed comparison is the matched
KumoMTA trial.

### Release build fc0b856

The Linux HTTP 201 chart uses [commit fc0b856](https://github.com/Sequenzy/bloodmta/commit/fc0b856d6f2826373886447f8311f55f0cb133a2),
measured on 28 December 2026. This is a regular release build with v9
enabled in the test configuration. The subsequent admin request limits
and test changes are outside the measured revision. Download the
[one-key report](server/http-201-retained-v9mainsingle.json.gz) and
[two-key report](server/http-201-retained-v9main.json.gz) as gzipped JSON.

| Stream client | Confirmed/s | Speed | ≥2× | ≥4× | CPU % | CPU µs/msg | Peak MiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| All | 1,000 / 385 | 2.417× | 12/18 | 0/18 | 39.7 / 50.4 | 1,801.8 / 5,156.2 | 11.1 / 153.3 |
| 1 DKIM | 967 / 513 | 1.902× | 3/9 | 0/9 | 28.6 / 55.5 | 1,152.3 / 4,052.7 | 11.1 / 147.6 |
| 2 DKIM | 1,006 / 368 | 2.727× | 9/9 | 0/9 | 52.2 / 48.8 | 2,148.4 / 5,341.8 | 11.1 / 154.5 |

| Body and signatures | Rounds in order | Median | Confirmed/s | CPU % | CPU µs/msg | Peak MiB |
|---|---|---:|---:|---:|---:|---:|
| Text, 1 | 1.9524×, 1.8148×, 1.6599× | 1.8148× | 1,009 / 572 | 27.1 / 56.0 | 1,084.0 / 4,033.2 | 10.7 / 138.4 |
| HTML, 1 | 1.9023×, 1.8730×, 1.8834× | 1.8834× | 967 / 513 | 27.9 / 55.5 | 1,152.3 / 4,052.7 | 11.1 / 147.6 |
| Attachment, 1 | 2.1761×, 2.3310×, 2.2676× | 2.2676× | 729 / 322 | 29.0 / 49.5 | 1,601.6 / 6,259.8 | 11.6 / 205.2 |
| Text, 2 | 2.7285×, 2.6492×, 2.5029× | 2.6492× | 1,018 / 387 | 52.6 / 50.5 | 2,050.8 / 5,097.7 | 11.0 / 144.4 |
| HTML, 2 | 2.7272×, 2.7237×, 2.8985× | 2.7272× | 1,006 / 368 | 53.1 / 48.9 | 2,109.4 / 5,341.8 | 11.1 / 152.1 |
| Attachment, 2 | 2.8746×, 2.6811×, 3.0643× | 2.8746× | 734 / 255 | 49.5 / 46.8 | 2,695.3 / 7,294.9 | 11.6 / 203.0 |

All six single-signature text and HTML pairs missed 2×. Every other
pair cleared it. CPU time per message and peak RSS were lower for
BloodMTA in all 18 pairs. Dual signing consumed a larger share of
the four CPUs by median. Across both MTAs the sinks verified 36,864
deliveries and 55,296 RSA-2048 signatures. Each of the 18,432 BloodMTA
receipts matched one recovered acceptance and one delivery. There were
no pending responses. Host scheduling, storage latency and build flags
can all differ between series. These runs cannot establish the effect
of a single code change.

### Earlier experimental builds

The following 54 pairs use the earlier patches and separate controls.

| Journal and HTTP client | Confirmed/s | Speed | ≥2× | ≥4× | CPU % | CPU µs/msg | Peak MiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| v9 prewritten, stream | 960 / 364 | 2.495× | 12/18 | 0/18 | 37.3 / 50.1 | 1,733.4 / 5,566.4 | 10.9 / 152.0 |
| v8 append, stream | 452 / 359 | 1.215× | 0/18 | 0/18 | 22.8 / 48.7 | 2,358.4 / 5,429.7 | 10.7 / 147.3 |
| v9 prewritten, prebuilt | 1,052 / 361 | 2.887× | 16/18 | 0/18 | 40.1 / 48.4 | 1,650.4 / 5,380.9 | 11.0 / 155.9 |

**All nine dual-signature v9 pairs reached 2× with each client.**
The stream median was 3.026×, with a low of 2.272×. Every single-key
text and HTML pair missed with that client. With prebuilt requests all
six workload medians cleared 2×, but one text pair (1.4421×) and one
HTML pair (1.9804×) still missed. The append control was slower than
KumoMTA in all six single-key text and HTML pairs. None of the 54 pairs
reached 4×.

BloodMTA used less CPU time per message and lower peak RSS in all 54
pairs. The faster dual-key v9 runs used more of the available CPU by
median. The figures below include the cost of signing each delivery.

| Journal, client and signature count | Confirmed/s | Speed | ≥2× | ≥4× | CPU % | CPU µs/msg | Peak MiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| v9 prewritten, stream, 1 DKIM | 947 / 541 | 1.985× | 3/9 | 0/9 | 27.7 / 54.7 | 1,171.9 / 4,169.9 | 10.7 / 142.6 |
| v9 prewritten, stream, 2 DKIM | 973 / 352 | 3.026× | 9/9 | 0/9 | 51.9 / 48.0 | 2,119.1 / 5,693.4 | 10.9 / 162.1 |
| v8 append, stream, 1 DKIM | 438 / 554 | 0.887× | 0/9 | 0/9 | 19.0 / 54.7 | 1,728.5 / 4,013.7 | 10.5 / 142.3 |
| v8 append, stream, 2 DKIM | 462 / 345 | 1.345× | 0/9 | 0/9 | 28.9 / 48.1 | 2,617.2 / 5,625.0 | 10.7 / 155.1 |
| v9 prewritten, prebuilt, 1 DKIM | 1,065 / 524 | 2.244× | 7/9 | 0/9 | 30.8 / 56.1 | 1,093.8 / 4,248.0 | 10.8 / 141.0 |
| v9 prewritten, prebuilt, 2 DKIM | 1,039 / 360 | 3.055× | 9/9 | 0/9 | 52.9 / 46.8 | 2,002.0 / 5,390.6 | 11.0 / 159.0 |

Over the six series the sinks verified 110,592 deliveries and 165,888
RSA-2048 signatures. Each BloodMTA run checked the IDs and digests for
1,024 durable receipts. The offline checks matched 55,296 receipts to
110,592 recovered acceptance and delivery events in total.
The [CSV](../../../../../site/trials.csv) includes every individual trial.

### v9 prewritten, stream

Download the full [one-key report](server/http-201-retained-v9single.json.gz)
and [two-key report](server/http-201-retained-v9.json.gz) as gzipped JSON.

| Body and signatures | Rounds in order | Median | Confirmed/s | CPU % | CPU µs/msg | Peak MiB |
|---|---|---:|---:|---:|---:|---:|
| Text, 1 | 1.9854×, 1.8125×, 1.7576× | 1.8125× | 1,032 / 570 | 26.2 / 55.1 | 1,025.4 / 3,837.9 | 10.6 / 136.6 |
| HTML, 1 | 1.9986×, 1.7447×, 1.7474× | 1.7474× | 947 / 541 | 27.8 / 56.4 | 1,171.9 / 4,169.9 | 10.7 / 142.6 |
| Attachment, 1 | 2.5447×, 2.4451×, 2.2194× | 2.4451× | 720 / 306 | 28.1 / 48.2 | 1,562.5 / 6,328.1 | 11.2 / 202.0 |
| Text, 2 | 3.0259×, 3.0305×, 2.8381× | 3.0259× | 1,109 / 367 | 52.5 / 48.0 | 2,021.5 / 5,136.7 | 10.8 / 147.6 |
| HTML, 2 | 2.8904×, 2.6094×, 2.2721× | 2.6094× | 973 / 352 | 47.8 / 50.1 | 2,119.1 / 5,693.4 | 10.9 / 155.3 |
| Attachment, 2 | 3.3494×, 3.5087×, 3.7818× | 3.5087× | 863 / 246 | 47.0 / 43.5 | 2,255.9 / 7,187.5 | 11.4 / 207.8 |

### v8 append, stream

Download the full [one-key report](server/http-201-retained-v8single.json.gz)
and [two-key report](server/http-201-retained-v8.json.gz) as gzipped JSON.

| Body and signatures | Rounds in order | Median | Confirmed/s | CPU % | CPU µs/msg | Peak MiB |
|---|---|---:|---:|---:|---:|---:|
| Text, 1 | 0.8285×, 0.9212×, 0.8875× | 0.8875× | 492 / 564 | 19.3 / 56.0 | 1,543.0 / 3,945.3 | 10.3 / 136.9 |
| HTML, 1 | 0.8870×, 0.7908×, 0.7446× | 0.7908× | 438 / 554 | 18.9 / 56.1 | 1,728.5 / 4,013.7 | 10.4 / 142.3 |
| Attachment, 1 | 1.0615×, 1.1643×, 1.2464× | 1.1643× | 350 / 300 | 18.9 / 48.4 | 2,158.2 / 6,474.6 | 10.9 / 201.7 |
| Text, 2 | 1.3447×, 1.3803×, 1.3338× | 1.3447× | 477 / 345 | 29.1 / 49.7 | 2,441.4 / 5,625.0 | 10.7 / 145.8 |
| HTML, 2 | 1.3076×, 1.1836×, 1.3002× | 1.3002× | 466 / 361 | 28.8 / 48.1 | 2,578.1 / 5,156.2 | 10.7 / 147.5 |
| Attachment, 2 | 1.5117×, 1.4171×, 1.4166× | 1.4171× | 343 / 242 | 26.1 / 45.3 | 3,164.1 / 7,539.1 | 11.2 / 223.6 |

### v9 prewritten, prebuilt

Download the full [one-key report](server/http-201-retained-v9presingle.json.gz)
and [two-key report](server/http-201-retained-v9pre.json.gz) as gzipped JSON.

| Body and signatures | Rounds in order | Median | Confirmed/s | CPU % | CPU µs/msg | Peak MiB |
|---|---|---:|---:|---:|---:|---:|
| Text, 1 | 2.5464×, 2.0975×, 1.4421× | 2.0975× | 1,200 / 566 | 31.6 / 56.1 | 1,035.2 / 3,984.4 | 10.8 / 136.1 |
| HTML, 1 | 2.1364×, 1.9804×, 2.2443× | 2.1364× | 1,138 / 533 | 30.8 / 56.6 | 1,093.8 / 4,248.0 | 10.7 / 138.9 |
| Attachment, 1 | 2.9632×, 3.4614×, 2.6919× | 2.9632× | 921 / 311 | 30.6 / 47.4 | 1,318.4 / 6,132.8 | 11.4 / 213.1 |
| Text, 2 | 2.9272×, 3.0095×, 3.2092× | 3.0095× | 1,089 / 362 | 54.1 / 46.8 | 2,002.0 / 5,390.6 | 10.8 / 150.3 |
| HTML, 2 | 3.0549×, 2.8474×, 2.7970× | 2.8474× | 1,039 / 361 | 54.1 / 49.0 | 1,962.9 / 5,371.1 | 10.9 / 156.1 |
| Attachment, 2 | 3.4796×, 3.5639×, 3.3924× | 3.4796× | 828 / 243 | 48.9 / 42.9 | 2,255.9 / 6,875.0 | 11.6 / 219.6 |

## What ran

- Ubuntu 24.04 x86-64 on an AMD EPYC Rome host, ext4, four vCPUs
  (4–7), a 4 GiB memory limit and only loopback networking during tests.
  GNU stat identifies this ext4 filesystem as `ext2/ext3`. These are
  short runs on a shared host. Scheduling, other activity and disk
  latency can vary.
- One active MTA, one persistent HTTP connection, one outstanding
  request and 1,024 unique messages per trial. Each POST has one
  recipient and one message. Both servers get identical MIME in each
  pair. Each workload alternates which MTA starts first. Text and HTML
  vary with the order ID. Attachments include 37,500 unique binary
  bytes before base64 encoding. The two RSA-2048 keys are independent.
  The second signature uses example.org on BloodMTA and platform.test
  on KumoMTA.
- KumoMTA `2026.12.14-73ab3827` uses the [synthetic policy](http-bundle/synthetic.lua),
  `deferred_generation=true`, `deferred_spool=false` and default LocalDisk
  flush behavior. HTTP 200 confirms generator handoff. BloodMTA returns
  HTTP 201 after syncing the submission and receipt. No 202 responses,
  polling, batching of POSTs or asynchronous acceptance. The response
  contracts differ.
- Timing starts before the first POST and ends after the final response
  check and the last SMTP acceptance at the sink. The client verifies
  each native ID and request digest or the KumoMTA injection counts
  **before the next POST**. Verification after timing checks exact
  recipients, original header fields, body and every DKIM signature.
  After shutdown, a separate offline export of each BloodMTA spool must
  agree with every acceptance, ID, recipient and delivery.
- CPU is process user plus kernel ticks from `/proc/PID/stat` over the
  confirmed window, at 100 ticks per second. One busy core is 25%.
  Peak RAM is the process high-water mark sampled at confirmation.
  Sender, sink, startup, shutdown and offline audit costs are outside
  the CPU window. Startup allocations can affect peak RSS.
- v8 appends to the journal. v9 prewrites 8 MiB segments, initializes
  the first one before timing and prepares later segments during the
  trial. The latter trades extra writes and disk space for lower sync
  latency. Both configurations use a fresh spool per trial, a 64 MiB
  threshold, 1,025 receipt slots, signing at delivery, OpenSSL and
  HTTP keep-alive. A single key uses `delivery_cpus = [4, 7]`, two
  keys use automatic placement.
- The stream runs use one event loop for submission and the sink.
  The prebuilt runs assemble both servers' HTTP frames before timing,
  then use one blocking socket and a separate sink process within the
  same four CPUs. They also include the quarantine guard patch below.
  These experiments change multiple factors. They cannot isolate the
  effect of the HTTP client alone.

## Operational limits

The retained formats keep acceptance envelopes and delivery decisions
in a checksummed journal. A decision and its retry or retirement record
commit together. Use a new private spool. There is no conversion from
older layouts. A missing or inconsistent segment, checksum failure or
unreadable event can block recovery. The guard patch also stops intake
after quarantine and refuses to serve a retained spool containing a
quarantined message. Use the guarded build for any QA drill.

No retained segment is reclaimed. A full journal refuses new keys,
and the last crossing group, retries and final outcomes can still grow
the spool. A stopped writer is required for `bloodmta export-events CONFIG`.
Discard the entire export on failure. HTTP receipt-bound permanent
failures produce events instead of SMTP DSNs in these layouts. No test
establishes physical power-loss safety, detection of a rollback to a
previously valid history, or exactly-once SMTP delivery. A lost final
SMTP reply can cause a duplicate. Live retry, suppression, complaint
and event processing need separate integration and validation.

## Reproduce

Use a private disposable Linux environment with the four selected CPUs,
no external networking during tests, a local disk and a full clone of the
repository. Install [the prerequisites](REPRODUCE.md), Blood 0.0.23,
OpenSSL, Python 3.12, dkimpy 1.1.8, multidict 7.3.0 and uvloop 0.24.0.
Set `KUMOD` to an absolute path for the KumoMTA executable.

### Release build used by the chart

Run from the root of a clone containing the reports. The build host
used Ubuntu 24.04, Clang 18.1.3 and OpenSSL 3.0.13. Use a fresh ext4
working directory on the benchmark volume. The measured executable's
SHA-256 was `f586b46b274b7f73958b7c4743ee9951c5770379d0151e30f2998e43a072e641`.
The drivers and helpers in this revision also validate the archived data.

```bash
set -euo pipefail
umask 077
unset BLOOD_THREADS BLOOD_CPU
export REPORT="$PWD/bench/mta/results/deferred/dkim-stack"
mkdir -p .blood
RUN=$(mktemp -d "$PWD/.blood/release.XXXXXXXX")
mkdir "$RUN/src"
git archive fc0b856d6f2826373886447f8311f55f0cb133a2 | tar -xf - -C "$RUN/src"
cd "$RUN/src"
mkdir -p .blood
blood pkg fetch
blood check
blood test
blood build bloodmta.main --release -o .blood/bloodmta
for driver in pilot_single pilot_bench; do
  key=v9main
  if [ "$driver" = pilot_single ]; then key=v9mainsingle; fi
  gzip -dc "$REPORT/server/http-201-retained-$key.json.gz" >"$RUN/audit-$key.json"
  python3 -B "$REPORT/code/$driver.py" --validate "$RUN/audit-$key.json"
  python3 -B "$REPORT/code/$driver.py" --reserved --bloodmta "$PWD/.blood/bloodmta" \
    --kumod "$KUMOD" --root "$RUN/spools" --output "$RUN/$key.json"
done
```

### Earlier patched builds

Start again from the repository root. The native patch is self-contained
against the public commit below. Apply it once.

```bash
set -euo pipefail
umask 077
export REPORT="$PWD/bench/mta/results/deferred/dkim-stack"
mkdir -p .blood
export RUN=$(mktemp -d "$PWD/.blood/retained.XXXXXXXX")
mkdir "$RUN/src"
git archive 7b08fd42502fc27b6e4570939e6339247a742a37 | tar -xf - -C "$RUN/src"
cd "$RUN/src"
export GIT_CEILING_DIRECTORIES="$RUN"
echo "c856e33a9baa953a12206001f114ec7293b0938dea68d410b9867e765e0274fb  $REPORT/retained.patch" | sha256sum -c -
git apply --whitespace=error-all "$REPORT/retained.patch"
mkdir -p .blood
blood pkg fetch
blood check
blood test
BLOOD_CPU=native blood build bloodmta.main --release --opt 3 -o .blood/retained
unset BLOOD_THREADS
run_trial() {
  local name=$1 driver=$2 binary=$3
  shift 3
  python3 -B "$REPORT/code/$driver.py" --bloodmta "$PWD/.blood/$binary" \
    --kumod "$KUMOD" --root "$RUN/spools" --output "$RUN/$name.json" "$@"
}
run_trial v9 pilot_bench retained --reserved
run_trial v8 pilot_bench retained
run_trial v9single pilot_single retained --reserved
run_trial v8single pilot_single retained
echo "a4763d79866432429d16cf10db5df54bc900214f374d2b8822ac1248fc712c84  $REPORT/retained-guard.patch" | sha256sum -c -
git apply --whitespace=error-all "$REPORT/retained-guard.patch"
blood check
blood test
BLOOD_CPU=native blood build bloodmta.main --release --opt 3 -o .blood/guarded
run_trial v9presingle pilot_prebuilt guarded --reserved --single
run_trial v9pre pilot_prebuilt guarded --reserved
```

Download the [retained patch](retained.patch) and [quarantine guard](retained-guard.patch).
The binary hashes in each report identify the measured builds. Toolchains,
libraries and CPU features may affect the executable. To recheck the archived
trials without launching either MTA, run this in the same shell.

```bash
for name in v9 v8 v9single v8single v9presingle v9pre; do
  driver=pilot_bench
  flags=()
  case "$name" in
    v9presingle) driver=pilot_prebuilt; flags=(--single) ;;
    v9pre) driver=pilot_prebuilt ;;
    *single) driver=pilot_single ;;
  esac
  gzip -dc "$REPORT/server/http-201-retained-$name.json.gz" >"$RUN/audit-$name.json"
  python3 -B "$REPORT/code/$driver.py" "${flags[@]}" --validate "$RUN/audit-$name.json"
done
```

Validation rechecks stored receipts, recovered event mappings, counts,
CPU measurements and ratios. Repeat the live tests to verify DKIM again.
The raw messages and ephemeral keys are discarded after each trial.
[Chart data](chart_data.py) pins each uncompressed report by SHA-256.
