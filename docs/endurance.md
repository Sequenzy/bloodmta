# Loopback endurance test

[tests/endurance.py](../tests/endurance.py) exercises a single BloodMTA
process with a fresh v9 spool. It uses a persistent HTTP connection,
one outstanding request at a time and one loopback SMTP destination.
Every submission has its own key, recipient, Message-ID and body.

Run from the checkout on Linux with a built binary, Python 3.11 or later,
OpenSSL, readable `/proc` and a writable `~/.cache`. Keep Python assertions
enabled. The default run submits 64 messages.

```sh
python3 -B tests/endurance.py .blood/bloodmta
```

For a longer run, redirect the JSON lines to a file. The optional
`dkimpy` Python package speeds up verification by avoiding two OpenSSL
processes per message. Both paths check both RSA-2048 signatures with
the disposable local public keys. The dkimpy resolver only answers from
those keys. SMTP and HTTP use literal IPv4 loopback addresses.

```sh
python3 -B tests/endurance.py .blood/bloodmta \
    --messages 1000000 --sample-every 10000 --replay-every 1000 \
    > endurance.jsonl
```

**Check free space before a long run.** Budget roughly 10 GiB of free
space under `~/.cache` for one million small messages, including relay
logs. A submission and a separately committed delivery can each take a
4 KiB block. The test sets a 16 GiB journal admission threshold. This
setting does not reserve disk space. The temporary spool, logs and keys
are removed on normal exit or a handled failure.

The test accepts 1 through 1,000,000 submissions. At exactly one million
it fills the configured receipt limit. Health then reports unready for
new keys, while lookups and identical replays remain available. See
[receipt capacity](receipt-capacity.md). The client uses one packed
64-bit ID and two status bytes per message at peak, about 9.6 MiB for
one million, plus Python and verifier overhead. It regenerates request
bytes on demand and streams the export one line at a time.

## What the test checks

- Each new request must return HTTP 201 and a queued receipt with the
  SHA-256 of the exact request bytes and one increasing numeric ID.
  Periodic identical POSTs for earlier keys must return HTTP 200 with
  the original digest and ID. After all submissions, batched lookups
  verify every original key against its recorded ID and request digest.
- The SMTP peer checks each envelope and the exact message bytes after
  dot removal. Only a Received header and the two DKIM signatures may
  precede the original message. Duplicate and missing copies fail.
- After the queue drains and the relay exits cleanly, `export-events`
  must exit successfully. Every receipt ID must have exactly one
  acceptance followed by one delivery to its original recipient with
  the peer's exact 250 reply. A missing, extra or reordered event for
  that ID fails. The export timeout is 60 seconds or one second per
  500 submissions, whichever is longer.

## Reading the report

Require exit status zero and a final `verified` row. For N submissions
the row must report N receipts, N SMTP messages, 2N DKIM signatures
and 2N retained events. The setup row identifies the verifier. Both
interval options count new submissions, and a final replay and sample
run even for shorter batches.

Progress rows report elapsed time, verified SMTP deliveries, queue depth,
charged journal bytes, relay CPU seconds, resident MiB, open descriptors
and the Python process's peak resident MiB. The relay readings come from
Linux `/proc` at each sample. They exclude the separate offline exporter.

The driver pauses at 256 submissions awaiting SMTP verification and
reports the cumulative wait as `throttle_seconds`. This limits the
backlog when verification is slow. The run exercises correctness and
resource growth under that load. Its elapsed time includes client and
verification work. It does not measure isolated relay throughput,
simulate power loss or test remote deliverability.
