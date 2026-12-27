# End-to-end benchmark

Use `--bloodmta` for the candidate executable. Older flag spellings still
work. The JSON role and CSV field names retain `blodmta` so old and new
results use the same schema.

    blood build bloodmta.main -o .blood/bloodmta
    bench/mta/load.py bloodmta=.blood/bloodmta kumod=PATH kumod-sync=PATH --rounds 3
    bench/mta/load.py --help

A load script, one mail server and a receiver (`bloodmta sink`) run on one machine over loopback. All
servers get the same load, receiver and clock, and take turns.

- BloodMTA has every message on disk (`fdatasync`) before its `250`. There is no other mode.
- `kumod` is KumoMTA with its default durability: a crash of the machine can lose accepted mail.
- `kumod-sync` is KumoMTA with `msg:set_force_sync(true)`, the same promise as BloodMTA. (On a RocksDB
  spool `flush = true` does not give that: it only picks `fsync` over `fdatasync`.)

See the [10× comparison](SCALING.md) for the signed worker build, three
rounds per workload, detailed resource counts and additional mail formats.

## Original results

See the [new paired measurements](RESULTS.md) for the single-process worker
relay with a distinct attachment in every message and earlier shared storage
results. The [run guide](RUN.md) explains how to reproduce these workloads.

Measured on 2026-12-26 on an M1 Pro laptop (8 cores, Linux arm64, 16 KB pages, btrfs) with other
programs running. KumoMTA is commit `e632e0ea`, built from source. Lowest to highest of all
runs. The laptop itself is up to 30% faster in some minutes than in others, so compare builds by
alternating them. The 5 KB rows are from two
sessions, an hour apart, with both servers in each.

Messages delivered per second:

| Body | DKIM | BloodMTA | kumod-sync | kumod |
|---|---|---|---|---|
| 5 KB | no | 15,900 to 21,700 | 3,100 to 6,000 | 9,100 to 12,600 |
| 5 KB | RSA-2048 | 5,000 to 5,500 | 3,300 to 4,500 | 4,800 to 5,900 |
| 50 KB | no | 2,900 to 5,900 | 790 to 840 | 7,000 to 7,200 |

CPU time for 1,000 messages, and the most memory used:

| Body | DKIM | BloodMTA | kumod-sync | kumod |
|---|---|---|---|---|
| 5 KB | no | 0.03 s, 18 MB | 0.6 to 0.8 s, 294 MB | 0.46 s, 300 MB |
| 5 KB | RSA-2048 | 0.7 s, 20 MB | 1.2 s, 410 MB | 1.1 s, 560 MB |
| 50 KB | no | 0.1 to 0.2 s, 52 MB | 1.4 s, 531 MB | 0.7 s, 469 MB |

Memory while mail stays queued (`--hold`, 1 KB messages, one run each):

| | BloodMTA | kumod |
|---|---|---|
| Nothing queued | 11 MB | 109 MB |
| 100,000 messages | 18 MB | 271 MB |
| 300,000 messages | 34 MB | 298 MB |
| Each message from 100,000 to 300,000 | 84 bytes | 141 bytes |

## What this says

- With the same promise about crashes, BloodMTA delivers about 3 to 5 times as much at 5 KB, 4 to 7
  times at 50 KB and 1.2 to 1.5 times with DKIM.
- KumoMTA's default mode promises less. BloodMTA still beats it at 5 KB without DKIM, by 1.4 to 2
  times. With DKIM they are even, and at 50 KB KumoMTA is clearly faster.
- With DKIM the signatures are the limit for both.

## What it does not say

- KumoMTA is made for big servers. This laptop has 8 cores, shared with the load and the receiver.
  Most of BloodMTA runs on one thread, so more cores will help KumoMTA more.
- KumoMTA did more work: it runs a Lua hook for each message and compresses its logs.
- It was tuned by trying some twenty settings, not by its authors. `kumod-sync` uses 32 SMTP threads,
  the best of the numbers tried. Its speed varied a lot between runs.
- Nothing here covers TLS, real networks, slow or refusing receivers, DNS or traffic shaping.

## Building KumoMTA here

The official image does not start on kernels with 16 KB pages. Build it with
`JEMALLOC_SYS_WITH_LG_PAGE=14`. GCC 16 also needs `CXXFLAGS="-include cstdint" CFLAGS=-std=gnu17`.
