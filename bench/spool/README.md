# Spool benchmark

    blood build spoolbench.main -o .blood/spoolbench
    .blood/spoolbench write DIR COUNT SIZE BATCH
    bench/spool/kill9.sh .blood/spoolbench 20

Every commit is written and flushed (`fdatasync`) before the next starts. One thread.

Measured on 2026-12-26 on an M1 Pro laptop (Linux arm64, btrfs with zstd:1), other work running,
one run each:

| Body | Messages per commit | Messages per second |
|---|---|---|
| 5 KB | 1 | 1,841 |
| 5 KB | 64 | 43,290 |
| 5 KB | 512 | 59,940 |
| 50 KB | 64 | 7,292 |
| 50 KB | 256 | 9,732 |

One million queued 100-byte messages: 31 MB peak memory for the whole process while writing, and
86 ms to open again.

What this does not show: a comparison with KumoMTA's RocksDB spool (not run yet), an MTA end to
end, or whether this laptop's SSD honours a flush as strictly as a server disk.
