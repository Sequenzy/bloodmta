# Durable HTTP 201 on Linux with prebuilt requests

[Tuned v7 with both clients](TUNED.md)

**BloodMTA reached 2× KumoMTA in 35 of 36 pairs.** Every workload median
exceeded 2×. The median of all paired ratios was **2.825×**. None reached
4×. The [original stream client](RESERVED.md) reached 2× in 25 of 36
pairs using the same two MTA binaries. These are separate client experiments.
Both servers used the same client within each experiment. The difference
cannot be attributed to an improvement in the BloodMTA executable.

[Two full runs](server/http-201-framed.json) · [Earlier six-pair check](server/http-201-framed-screen.json) · [All chart trials](../../../../../site/trials.csv)

## Confirmed delivery

Paired values show **BloodMTA / KumoMTA**. Speed is the median of individual
BloodMTA confirmed rates divided by the corresponding KumoMTA rates. We use
unrounded ratios for the threshold. Other columns show independent medians.
CPU usage measures each MTA’s share of four vCPUs at its own rate. CPU time
includes all MTA threads. Peak MiB is the process RSS high-water mark.
The client and SMTP receiver share the same host and their CPU and RAM
are excluded from the MTA counters.

| Workload | Confirmed/s | Speed | ≥2× | CPU usage % | CPU µs/msg | Peak MiB |
|---|---:|---:|---:|---:|---:|---:|
| Text, 1 DKIM | 1,229 / 564 | 2.173× | 5/6 | 40.0 / 55.6 | 1,299.3 / 3,949.2 | 10.2 / 138.3 |
| HTML, 1 DKIM | 1,253 / 539 | 2.334× | 6/6 | 40.8 / 56.4 | 1,266.5 / 3,977.4 | 10.4 / 139.9 |
| Attachment, 1 DKIM | 894 / 328 | 2.729× | 6/6 | 34.8 / 49.0 | 1,540.4 / 6,068.8 | 10.9 / 207.5 |
| Text, 2 DKIM | 1,179 / 381 | 3.067× | 6/6 | 56.9 / 49.2 | 2,068.4 / 5,176.2 | 10.3 / 145.2 |
| HTML, 2 DKIM | 1,123 / 360 | 3.163× | 6/6 | 55.9 / 48.4 | 1,979.6 / 5,377.9 | 10.6 / 157.3 |
| Attachment, 2 DKIM | 788 / 253 | 3.132× | 6/6 | 51.0 / 45.2 | 2,584.1 / 7,219.1 | 10.9 / 220.7 |
| All cases | 1,110 / 367 | 2.825× | 35/36 | 44.8 / 49.4 | 1,797.2 / 5,311.9 | 10.5 / 151.0 |

BloodMTA used less CPU time per message and lower peak RAM in all 36 pairs.
It consumed more of the available CPU capacity at full rate on all three
two-signature workloads by median. The client also holds complete request
frames in memory before timing, which increases client memory use.

## Every paired ratio

Rounds 1–3 are the first full run and 4–6 the second. Each run alternates
which MTA goes first and restarts the order at round 1. The earlier short
check covered one-signature text and HTML only. It cleared 2× in all six
pairs with a median of 2.250×. We keep it separate from the full runs.

| Workload | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---:|---:|---:|---:|---:|---:|
| Text, 1 DKIM | 2.127× | 2.176× | 2.170× | 2.614× | 1.765× | 2.214× |
| HTML, 1 DKIM | 2.222× | 2.536× | 3.039× | 2.076× | 2.446× | 2.160× |
| Attachment, 1 DKIM | 2.687× | 2.614× | 2.770× | 2.880× | 2.935× | 2.602× |
| Text, 2 DKIM | 3.245× | 3.169× | 3.068× | 3.066× | 2.683× | 2.761× |
| HTML, 2 DKIM | 3.257× | 3.367× | 3.069× | 3.063× | 2.622× | 3.472× |
| Attachment, 2 DKIM | 3.136× | 3.097× | 3.128× | 3.179× | 3.264× | 2.930× |

The miss was text with one signature in round 5. BloodMTA confirmed 999.46
messages/s and KumoMTA confirmed 566.11. Their POST p99 values were 3.883
and 3.122 ms. The host-wide estimate of activity outside the MTA and HTTP
client was unusually high during that BloodMTA trial. It includes the SMTP
receiver and can include work outside the container. It cannot prove the
cause of the miss.

## POST latency and writes

These are medians of trial percentiles and process write-byte deltas per
message. A faster confirmed rate does not guarantee a faster POST. BloodMTA
waits for disk sync before returning 201. KumoMTA returns 200 with generation
deferred. Neither response promises SMTP delivery.

| Workload | p50 ms | p99 ms | Write bytes/msg |
|---|---:|---:|---:|
| Text, 1 DKIM | 0.762 / 0.623 | 2.730 / 3.286 | 4,308 / 16,488 |
| HTML, 1 DKIM | 0.736 / 0.697 | 1.599 / 3.566 | 16,598 / 24,680 |
| Attachment, 1 DKIM | 0.962 / 0.828 | 3.749 / 3.294 | 82,224 / 118,888 |
| Text, 2 DKIM | 0.742 / 0.595 | 2.615 / 3.308 | 4,308 / 16,488 |
| HTML, 2 DKIM | 0.742 / 0.622 | 2.941 / 3.310 | 16,600 / 24,680 |
| Attachment, 2 DKIM | 1.044 / 0.794 | 4.303 / 3.809 | 82,228 / 122,984 |
| All cases | 0.784 / 0.697 | 2.941 / 3.469 | 16,600 / 24,680 |

## What the timer includes

The [v7 setup](RESERVED.md#test-conditions) is unchanged. The four-vCPU
Ubuntu 24.04 container on EPYC Rome used ext4 and 4 GiB RAM. Its only
network interface was loopback. KumoMTA 2026.12.14-73ab3827 used synthetic
Lua with `deferred_generation=true`, `deferred_spool=false` and the default
LocalDisk flush policy. One MTA ran at a time with a fresh spool. BloodMTA
prepared the first 8 MiB segment before timing. Rollover costs count.
Each trial used 1,024 unique messages, one per POST, one persistent connection
and one outstanding request. Each attachment had a unique 37,500-byte binary
payload. Both MTAs used RSA-2048, with different second signing domains.

The [prebuilt client](code/epyc_framed.py) prepares HTTP headers and frames
for both MTAs before timing. It uses a blocking socket and runs the same
SMTP receiver in a separate process. The client reuses parsed response
headers only when all header bytes and the total response size match.
It still reads and validates every response body before the next request.
The standard measurement loop checks the status, receipt digest and unique
ID or the KumoMTA result. Timing starts before the first connection and
ends when both the final response and SMTP delivery are complete. The
receiver stays active through shutdown. Exact message, envelope and DKIM
checks run after timing.

The full runs verified 73,728 deliveries, 36,864 BloodMTA receipt IDs
and 110,592 signatures. No trial used provisional acceptance. This
measures the native APIs without a compatibility bridge, Internet delivery
or a physical power-loss test. The public default executable is unchanged.

## Reproduce

Follow the [v7 build and runner setup](RESERVED.md#reproduce-both-runs)
through creation of `reserved_http.py`, before its loop. Use the same
isolated environment, dependencies and variables. Keep the two full
reports as separate files or combine them into a JSON array in run order.

```bash
cd "$RUN/v7"
mkdir code http-bundle
cp reserved_http.py synthetic.lua http-bundle/
cp "$REPORT"/code/{epyc_framed,epyc_split,epyc_client,check_framed}.py code/
python3 -B code/check_framed.py
args=(--bloodmta "$BLOODMTA" --kumod "$KUMOD" --root "$RUN/spools")
python3 -B code/epyc_framed.py "${args[@]}" --output screen.json
for run in 1 2; do
    python3 -B code/epyc_framed.py --full "${args[@]}" --output "framed-$run.json"
done
```

The [client base](code/epyc_client.py) and [independent receiver](code/epyc_split.py)
are part of the measured harness. The raw reports record their hashes.
