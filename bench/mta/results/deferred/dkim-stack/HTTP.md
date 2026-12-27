# Serial HTTP submission through confirmed delivery

The [experimental v7 journal](RESERVED.md) has a separate six-round Linux
server comparison with fresh KumoMTA trials. This report covers the original
candidate and includes the laptop repeats below.

See the [candidate build and host details](../../../../../README.md#loopback-benchmarks)
and [reproduction instructions](http-bundle/README.md). Use Python 3.11+
and uvloop 0.18 or newer.

Each trial submits 1,024 unique messages, one per POST, through one persistent
HTTP connection with one request outstanding. One MTA at a time delivers to a
loopback SMTP sink using a fresh local disk spool. Each workload runs three
times with alternating MTA order. Every round counts. The six cases cover
plain text, HTML and a unique 37,500-byte attachment, each with one or two
RSA-2048 DKIM signatures. The same keys sign both servers' messages. Both
use selector `s` for `example.org`. Selector `p` signs for `platform.test` on
KumoMTA and `example.org` on BloodMTA.

KumoMTA uses static MIME, `deferred_generation=true`, `deferred_spool=false`,
the default LocalDisk flush policy and the supplied [synthetic Lua policy](http-bundle/synthetic.lua).
BloodMTA journals receipts, keeps the connection open and signs on delivery.
Durable 201 waits for disk sync. Opt-in 202 permits provisional responses
with groups of up to 64 and a 10 ms delay setting. Pending mail can be lost
before sync. These trials did not test sudden power loss.

The timer includes all POSTs, SMTP delivery and retrieval of every outstanding
durable receipt on the same connection. For provisional responses the client
reads the last receipt individually, then the rest in batches of up to 128.
It checks each BloodMTA receipt's request hash, queued state and unique ID.
After timing, the harness checks every envelope, recipient, original header,
MIME body, DKIM identity and signature. Across the four primary reports it verified
147,456 deliveries, 73,728 BloodMTA receipt IDs and 221,184 signatures.

Paired values show **BloodMTA / KumoMTA**. Speed is the median of BloodMTA's
`confirmed_per_s` divided by KumoMTA's in each matched round. Counts use
unrounded ratios. Other columns show separate medians for the two servers.
Each workload has three pairs and each total takes the median across 18 pairs.
CPU time covers all MTA threads through confirmation. Average cores equal
process CPU seconds divided by confirmed wall time. Peak RAM is the process
RSS high-water mark. The client and sink are excluded from MTA costs.

## Apple M1 Pro laptop, durable 201

BloodMTA missed 2× in **17/18** pairs and ran slower than KumoMTA in **9/18**.
Individual ratios ranged from 0.427× to 2.369×. [All rounds](laptop/http-201-full.json)

| Workload | Confirmed/s | Speed | ≥2× | ≥4× | CPU µs/msg | Avg cores | Peak MiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| Text, 1 DKIM | 878 / 1,604 | 0.545× | 0/3 | 0/3 | 1,317.1 / 2,844.4 | 1.16 / 4.51 | 12.7 / 136.7 |
| HTML, 1 DKIM | 870 / 1,611 | 0.559× | 0/3 | 0/3 | 1,466.3 / 2,876.2 | 1.28 / 4.56 | 12.8 / 137.3 |
| Attachment, 1 DKIM | 974 / 1,247 | 0.781× | 0/3 | 0/3 | 1,530.4 / 3,697.5 | 1.49 / 4.55 | 13.3 / 174.9 |
| Text, 2 DKIM | 2,118 / 1,369 | 1.547× | 1/3 | 0/3 | 1,655.0 / 3,458.8 | 3.53 / 4.76 | 13.3 / 154.8 |
| HTML, 2 DKIM | 2,246 / 1,278 | 1.714× | 0/3 | 0/3 | 1,664.1 / 3,562.2 | 3.37 / 4.55 | 13.2 / 156.4 |
| Attachment, 2 DKIM | 877 / 1,013 | 0.884× | 0/3 | 0/3 | 2,387.2 / 4,460.5 | 2.09 / 4.46 | 13.9 / 199.3 |
| **All cases** | 1,349 / 1,294 | 1.002× | 1/18 | 0/18 | 1,548.3 / 3,561.6 | 1.97 / 4.56 | 13.2 / 155.6 |

## Apple M1 Pro laptop, opt-in 202

BloodMTA missed 2× in **0/18** pairs and ran slower than KumoMTA in **0/18**.
Individual ratios ranged from 2.609× to 5.498×. [All rounds](laptop/http-202-full.json)

| Workload | Confirmed/s | Speed | ≥2× | ≥4× | CPU µs/msg | Avg cores | Peak MiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| Text, 1 DKIM | 4,274 / 1,601 | 2.696× | 3/3 | 1/3 | 969.9 / 2,813.9 | 4.17 / 4.51 | 13.3 / 133.2 |
| HTML, 1 DKIM | 5,693 / 1,453 | 3.917× | 3/3 | 1/3 | 738.3 / 2,867.8 | 4.33 / 4.17 | 14.1 / 136.2 |
| Attachment, 1 DKIM | 3,809 / 1,149 | 3.335× | 3/3 | 1/3 | 1,025.0 / 3,690.4 | 3.94 / 4.24 | 16.7 / 188.4 |
| Text, 2 DKIM | 4,354 / 1,295 | 3.237× | 3/3 | 1/3 | 1,270.5 / 3,591.7 | 5.53 / 4.65 | 13.7 / 155.0 |
| HTML, 2 DKIM | 4,287 / 1,062 | 3.653× | 3/3 | 1/3 | 1,260.6 / 3,578.2 | 5.61 / 3.80 | 14.4 / 152.8 |
| Attachment, 2 DKIM | 4,293 / 1,096 | 3.975× | 3/3 | 1/3 | 1,245.2 / 4,585.7 | 5.29 / 5.00 | 18.4 / 204.3 |
| **All cases** | 4,323 / 1,184 | 3.747× | 18/18 | 6/18 | 1,060.9 / 3,584.9 | 4.59 / 4.37 | 14.2 / 152.9 |

## AMD EPYC server, durable 201

BloodMTA missed 2× in **18/18** pairs and ran slower than KumoMTA in **6/18**.
Individual ratios ranged from 0.834× to 1.776×. [All rounds](server/http-201-full.json)

| Workload | Confirmed/s | Speed | ≥2× | ≥4× | CPU µs/msg | Avg cores | Peak MiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| Text, 1 DKIM | 512 / 569 | 0.933× | 0/3 | 0/3 | 3,173.1 / 3,807.4 | 1.64 / 2.19 | 10.2 / 138.1 |
| HTML, 1 DKIM | 481 / 554 | 0.850× | 0/3 | 0/3 | 3,359.3 / 3,894.0 | 1.63 / 2.19 | 10.1 / 143.3 |
| Attachment, 1 DKIM | 404 / 321 | 1.306× | 0/3 | 0/3 | 3,852.2 / 6,090.7 | 1.63 / 1.96 | 10.8 / 195.2 |
| Text, 2 DKIM | 533 / 372 | 1.441× | 0/3 | 0/3 | 2,413.4 / 5,004.3 | 1.29 / 1.91 | 10.2 / 143.4 |
| HTML, 2 DKIM | 520 / 377 | 1.501× | 0/3 | 0/3 | 2,248.9 / 4,915.1 | 1.23 / 1.91 | 10.3 / 158.0 |
| Attachment, 2 DKIM | 386 / 247 | 1.496× | 0/3 | 0/3 | 2,906.1 / 7,252.4 | 1.05 / 1.82 | 10.8 / 230.4 |
| **All cases** | 490 / 374 | 1.317× | 0/18 | 0/18 | 2,987.5 / 4,959.7 | 1.32 / 1.94 | 10.3 / 148.7 |

## AMD EPYC server, opt-in 202

BloodMTA missed 2× in **0/18** pairs and ran slower than KumoMTA in **0/18**.
Individual ratios ranged from 3.359× to 5.149×. [All rounds](server/http-202-full.json)

| Workload | Confirmed/s | Speed | ≥2× | ≥4× | CPU µs/msg | Avg cores | Peak MiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| Text, 1 DKIM | 2,275 / 596 | 3.827× | 3/3 | 1/3 | 1,036.9 / 3,815.3 | 2.36 / 2.23 | 10.6 / 138.0 |
| HTML, 1 DKIM | 2,011 / 580 | 3.411× | 3/3 | 0/3 | 1,111.3 / 3,865.4 | 2.23 / 2.26 | 11.1 / 139.4 |
| Attachment, 1 DKIM | 1,200 / 314 | 3.841× | 3/3 | 0/3 | 1,597.0 / 6,303.3 | 1.96 / 1.98 | 12.7 / 199.0 |
| Text, 2 DKIM | 1,872 / 374 | 5.002× | 3/3 | 3/3 | 1,632.0 / 5,192.8 | 3.14 / 1.97 | 10.9 / 146.2 |
| HTML, 2 DKIM | 1,883 / 382 | 4.931× | 3/3 | 3/3 | 1,665.7 / 5,034.0 | 3.07 / 1.92 | 11.5 / 154.1 |
| Attachment, 2 DKIM | 1,249 / 262 | 4.769× | 3/3 | 3/3 | 2,017.8 / 7,176.3 | 2.46 / 1.85 | 13.0 / 207.7 |
| **All cases** | 1,877 / 378 | 4.485× | 18/18 | 10/18 | 1,601.9 / 5,107.3 | 2.43 / 1.97 | 11.4 / 151.5 |

## Laptop 201 diagnostics

We ran the original durable 201 series with the usual scheduler settings,
then applied the Linux minimum utilization hint `uclampset -m 1024` to the
entire benchmark command. Both MTAs, the client and the sink inherited the
hint. The final repeat returned to the original settings. Run order and
other activity on the host may also affect these results.

The main comparison retains the original series. The last row below pools
the 36 pairs from the two runs with the usual settings, giving each pair
equal weight. The hinted series stands alone. “Slower” counts pairs where
BloodMTA confirmed fewer messages per second than KumoMTA.

| Laptop 201 series | Confirmed/s | Speed | ≥2× | ≥4× | Missed 2× | Slower | CPU µs/msg | Avg cores | Peak MiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| [Original](laptop/http-201-full.json) | 1,349 / 1,294 | 1.002× | 1/18 | 0/18 | 17/18 | 9/18 | 1,548.3 / 3,561.6 | 1.97 / 4.56 | 13.2 / 155.6 |
| [Minimum utilization hint](laptop/http-201-uclamp.json) | 2,912 / 1,409 | 2.064× | 11/18 | 0/18 | 7/18 | 0/18 | 1,167.1 / 3,379.3 | 2.94 / 4.70 | 13.0 / 145.1 |
| [Repeat](laptop/http-201-repeat.json) | 1,518 / 1,230 | 1.241× | 2/18 | 0/18 | 16/18 | 7/18 | 1,508.7 / 3,589.6 | 2.29 / 4.52 | 13.3 / 154.8 |
| **Original + repeat** | 1,469 / 1,270 | 1.126× | 3/36 | 0/36 | 33/36 | 16/36 | 1,535.7 / 3,567.8 | 2.05 / 4.55 | 13.3 / 155.6 |
