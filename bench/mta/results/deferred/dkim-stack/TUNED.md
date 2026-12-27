# Tuning the v7 journal and signer count on Linux

The [stream client](server/http-201-tuned-stream.json) reached 2× in
**30 of 36 pairs** with an overall paired median of **2.616×**. Two
single-signature text trials and four single-signature HTML trials missed.
HTML’s median was 1.928×. The [prebuilt client](server/http-201-tuned-prebuilt.json)
reached **36/36 pairs** at **2.861×** overall. Keep the two client designs
separate. Neither result describes the public default build.

[Third patch](code/epyc_ahead.patch) · [Test driver](code/epyc_tuned.py) · [Complete chart data](../../../../../site/trials.csv)

## Setup and controls

We used the [same Linux host setup](RESERVED.md#test-conditions) with
four virtual CPUs, 4 GiB RAM, ext4 and only the loopback interface.
KumoMTA 2026.12.14-73ab3827 used the same synthetic Lua policy,
`deferred_generation=true`, `deferred_spool=false` and default LocalDisk
flushes. Both MTAs used RSA-2048 keys. The second signing domain was
`example.org` on BloodMTA and `platform.test` on KumoMTA.

One MTA ran at a time with a fresh spool. One persistent HTTP client
sent 1,024 unique messages per trial, one per POST with one outstanding.
The client checked each HTTP response and every receipt digest and ID
before sending the next request. The attachments had a different
37,500-byte binary payload in every message. The timer included every
HTTP exchange and SMTP delivery. Exact envelope, message and DKIM
checks ran after timing. In each series, 72 trials verified 73,728
deliveries, 36,864 native receipt IDs and 110,592 signatures.

The original client uses asynchronous streams and shares the event loop
with the SMTP receiver. The [prebuilt client](FRAMED.md) assembles the
request bytes before timing, uses blocking I/O and puts the receiver in a
separate process. Both MTAs use the same client within a series. Each series
has two runs of three rounds in alternating MTA order, with fresh controls
per workload. We ran stream, prebuilt, stream and prebuilt in that order.
Rounds 4–6 refer to each client's second run. All trials count.

## What changed

The patch combines a single pass over submission headers and optional
background segment preparation. We used one signing thread for one
key with `delivery_cpus = [4, 7]`, and automatic placement with two keys.
The first CPU runs the socket loop and the second signs queued mail.
These CPU numbers belong to this particular isolated guest.

The v7 journal still requires a fresh spool. It prepares the first
8 MiB segment before timing. Once a segment reaches 60% occupancy,
`prefill_journal = true` lets an available worker prepare and sync
checksummed padding in a private temporary file. The locked writer
verifies the file identity, writes the final header and completes the
file, rename and directory barriers. Late or unavailable preparation
leaves ordinary foreground initialization available. Later work, including
rollovers, counts during the trial. Budget an extra 8 MiB of temporary
disk space. The writer waits for the receipt and message sync before
returning 201. We used no provisional 202 responses.

The [one-key diagnostic](server/http-201-tuned-screen.json) includes
each of the three variants and a shared KumoMTA control in each of four
rotating rounds per workload. The base v7 build reached 2× in 8/12 pairs
with a median of 2.086× and 1,473.6 CPU µs/message. The patched build with
automatic placement reached 6/12 at 2.036× and 1,490.4 CPU µs/message.
The patched build with a single signer reached 9/12 at 2.202× and
1,077.7 CPU µs/message. The CPU savings were clearest with one signer.
The data does not establish a general throughput gain from background
preparation alone. It stays opt-in.

## How to read the tables

Paired values show **BloodMTA / KumoMTA**. Speed is the median of individual
BloodMTA confirmed rates divided by their paired KumoMTA rates. Threshold
counts use unrounded ratios. Other columns show independent medians. CPU usage
is the MTA process’s share of the four CPUs at its own rate. CPU time counts
all MTA threads. Peak RAM is the resident high-water mark. The client and
receiver share the host but their resource use is excluded from MTA figures.

## Original stream client

| Workload | Confirmed/s | Speed | ≥2× | CPU usage % | CPU µs/msg | Peak MiB |
|---|---:|---:|---:|---:|---:|---:|
| Text, 1 DKIM | 1,136 / 542 | 2.088× | 4/6 | 29.4 / 55.8 | 1,031.2 / 4,018.3 | 10.3 / 138.3 |
| HTML, 1 DKIM | 1,055 / 553 | 1.928× | 2/6 | 29.1 / 57.0 | 1,098.8 / 4,000.6 | 10.6 / 141.1 |
| Attachment, 1 DKIM | 746 / 302 | 2.526× | 6/6 | 28.9 / 48.9 | 1,515.4 / 6,290.2 | 10.7 / 197.8 |
| Text, 2 DKIM | 1,139 / 367 | 3.094× | 6/6 | 56.2 / 47.8 | 1,948.0 / 5,282.6 | 10.4 / 153.6 |
| HTML, 2 DKIM | 1,109 / 375 | 2.956× | 6/6 | 55.5 / 49.0 | 1,988.3 / 5,237.7 | 10.5 / 149.7 |
| Attachment, 2 DKIM | 761 / 256 | 3.001× | 6/6 | 47.8 / 45.7 | 2,598.4 / 7,172.8 | 11.0 / 201.5 |
| All cases | 1,033 / 373 | 2.616× | 30/36 | 38.9 / 49.2 | 1,785.2 / 5,256.6 | 10.5 / 152.2 |

| Workload | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---:|---:|---:|---:|---:|---:|
| Text, 1 DKIM | 1.838× | 2.033× | 2.157× | 2.142× | 1.920× | 2.304× |
| HTML, 1 DKIM | 2.086× | 1.955× | 1.900× | 2.039× | 1.712× | 1.680× |
| Attachment, 1 DKIM | 2.527× | 2.630× | 2.265× | 2.525× | 2.301× | 2.548× |
| Text, 2 DKIM | 3.205× | 2.801× | 2.982× | 2.950× | 3.239× | 3.277× |
| HTML, 2 DKIM | 3.432× | 2.953× | 2.613× | 2.679× | 3.157× | 2.958× |
| Attachment, 2 DKIM | 2.619× | 3.180× | 2.966× | 3.036× | 2.850× | 3.042× |

| Workload | POST p50 ms | POST p99 ms | Write bytes/msg |
|---|---:|---:|---:|
| Text, 1 DKIM | 0.843 / 0.769 | 1.656 / 3.545 | 4,308 / 16,488 |
| HTML, 1 DKIM | 0.913 / 0.774 | 1.989 / 3.284 | 16,600 / 24,680 |
| Attachment, 1 DKIM | 1.226 / 1.012 | 4.460 / 3.739 | 82,236 / 118,888 |
| Text, 2 DKIM | 0.822 / 0.755 | 1.666 / 3.329 | 4,308 / 16,488 |
| HTML, 2 DKIM | 0.839 / 0.732 | 1.821 / 3.179 | 16,600 / 24,680 |
| Attachment, 2 DKIM | 1.189 / 0.973 | 4.660 / 3.566 | 82,236 / 122,984 |
| All cases | 0.913 / 0.799 | 2.122 / 3.497 | 16,600 / 24,680 |

## Prebuilt client

| Workload | Confirmed/s | Speed | ≥2× | CPU usage % | CPU µs/msg | Peak MiB |
|---|---:|---:|---:|---:|---:|---:|
| Text, 1 DKIM | 1,293 / 557 | 2.308× | 6/6 | 32.8 / 55.1 | 1,008.7 / 3,954.6 | 10.4 / 139.3 |
| HTML, 1 DKIM | 1,267 / 548 | 2.298× | 6/6 | 32.8 / 55.5 | 1,030.7 / 4,019.6 | 10.9 / 142.2 |
| Attachment, 1 DKIM | 905 / 316 | 2.861× | 6/6 | 31.0 / 49.1 | 1,352.5 / 6,197.5 | 11.3 / 206.9 |
| Text, 2 DKIM | 1,119 / 370 | 3.087× | 6/6 | 55.6 / 48.8 | 1,973.7 / 5,302.5 | 10.4 / 146.3 |
| HTML, 2 DKIM | 1,087 / 374 | 2.899× | 6/6 | 54.9 / 48.1 | 2,021.6 / 5,135.4 | 10.5 / 153.7 |
| Attachment, 2 DKIM | 810 / 255 | 3.148× | 6/6 | 49.8 / 45.5 | 2,567.0 / 7,074.6 | 11.1 / 201.7 |
| All cases | 1,089 / 374 | 2.861× | 36/36 | 41.3 / 48.9 | 1,596.8 / 5,188.2 | 10.7 / 152.3 |

| Workload | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---:|---:|---:|---:|---:|---:|
| Text, 1 DKIM | 2.426× | 2.305× | 2.133× | 2.228× | 2.312× | 2.396× |
| HTML, 1 DKIM | 2.217× | 2.144× | 2.491× | 2.491× | 2.268× | 2.329× |
| Attachment, 1 DKIM | 3.381× | 2.580× | 3.005× | 2.798× | 2.764× | 2.925× |
| Text, 2 DKIM | 2.760× | 3.083× | 3.253× | 2.885× | 3.091× | 3.189× |
| HTML, 2 DKIM | 2.859× | 2.992× | 2.862× | 2.816× | 3.277× | 2.937× |
| Attachment, 2 DKIM | 3.345× | 3.292× | 3.003× | 3.509× | 2.996× | 2.927× |

| Workload | POST p50 ms | POST p99 ms | Write bytes/msg |
|---|---:|---:|---:|
| Text, 1 DKIM | 0.739 / 0.615 | 1.262 / 3.056 | 4,308 / 16,488 |
| HTML, 1 DKIM | 0.727 / 0.641 | 1.982 / 3.033 | 16,600 / 24,680 |
| Attachment, 1 DKIM | 1.003 / 0.846 | 3.862 / 3.703 | 82,236 / 118,888 |
| Text, 2 DKIM | 0.790 / 0.644 | 2.672 / 3.407 | 4,308 / 16,488 |
| HTML, 2 DKIM | 0.797 / 0.625 | 2.843 / 3.334 | 16,600 / 24,680 |
| Attachment, 2 DKIM | 1.071 / 0.826 | 4.419 / 3.616 | 82,236 / 122,984 |
| All cases | 0.801 / 0.658 | 2.843 / 3.250 | 16,600 / 24,680 |

BloodMTA used less CPU time per message and lower peak RAM in every pair.
The two-signature cases can consume a higher share of CPU while processing
more mail. A higher confirmed rate can coincide with a slower POST. The
responses have different contracts. KumoMTA returns HTTP 200 after accepting
a deferred generation job. Neither server promises SMTP delivery in a POST
response. These native tests exclude adapters, Internet mail and physical
power-loss testing. See the [v7 storage caveats](RESERVED.md#what-changed).

## Reproduce

Follow the [v7 setup](RESERVED.md#reproduce-both-runs) up to creation of
`reserved_http.py`. Use the same dependencies, a disposable spool, no external
network and allowed CPU IDs 4 through 7. These commands start in that
disposable directory before its benchmark loop. Use Bash.

```bash
cd "$RUN/src"
echo "bacee57356cc73238faec0ef9d854c579f6f465a8ecb652e842485d1adea9320  $REPORT/code/epyc_ahead.patch" | sha256sum -c -
GIT_CEILING_DIRECTORIES="$RUN" git apply --whitespace=error-all "$REPORT/code/epyc_ahead.patch"
blood check
blood test
BLOOD_CPU=native blood build bloodmta.main --release --opt 3 -o "$RUN/src/.blood/tuned"
mkdir "$RUN/tuned"
cd "$RUN/tuned"
mkdir code http-bundle
cp "$RUN/v7/"{reserved_http.py,synthetic.lua} http-bundle/
cp "$REPORT"/code/epyc_{ahead,framed,split,client,tuned}.py code/
args=(--kumod "$KUMOD" --root "$RUN/spools")
python3 -B code/epyc_ahead.py "${args[@]}" --candidate "$BLOODMTA" \
    --variant "$RUN/src/.blood/tuned" --output screen.json
args+=(--bloodmta "$RUN/src/.blood/tuned" --prefill --single-signer)
for run in 1 2; do
    python3 -B code/epyc_tuned.py "${args[@]}" --output "stream-$run.json"
    python3 -B code/epyc_tuned.py "${args[@]}" --prebuilt --output "prebuilt-$run.json"
done
```

The measured x86-64 binary’s SHA-256 was
`0df06c7064a01bbbe23528537b9524f0ba26a930df4eafb8e78865b7959cb1f7`.
Builds can differ by toolchain and machine. Each published full report
contains both input JSON objects in run order. The [data generator](chart_data.py)
checks their hashes, controls, completeness and per-trial accounting.
