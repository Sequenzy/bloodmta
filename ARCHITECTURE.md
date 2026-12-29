# Architecture

**The one promise:** once BloodMTA answers `250 OK` to a message, that message is
delivered, bounced or expired with a record. It is never silently lost. A crash may
cause a duplicate delivery attempt, never a missing one.

Throughput goals are 2× KumoMTA across workloads and 4× its default mode for
50 KB messages, with lower server CPU per delivery and peak resident memory.
[The benchmark guide](bench/mta/RUN.md) describes the trials and gates.

## Packages

Protocol code does no I/O. It takes bytes and returns actions, so it can be fuzzed and
simulated. Only `pkg/server` and `app` touch
real sockets.

| Package | Does | `caps` |
|---|---|---|
| `pkg/smtp` | SMTP parser, server session, client session | `[]` |
| `pkg/mail` | stored envelope, durable metadata, header edits, trace headers, bounce messages | `[]` |
| `pkg/dns` | DNS codec, MX planning, cache, resolver over a transport service | `[.Random]` |
| `pkg/dkim` | canonicalization, signing and verification service, behind `Signer` and `Verifier` | `[]` |
| `pkg/mailauth` | inbound SPF, DKIM, DMARC, ARC (RFC 8617) verify/seal, DMARC `rua`/`ruf` reports, PSL and `Authentication-Results`, no sockets | `[.Random]` |
| `pkg/reports` | bounce classifier (linear-time NFA), VERP, AEAD tracking headers, RFC 3464/5965 parsers | `[.Random]` |
| `pkg/spool` | durable message store and optional native CRC32C acceleration | `[.Fs]` |
| `pkg/queue` | scheduling, retry, throttles; time is an argument | `[.Random]` |
| `pkg/policy` | compiled policy hook service (`Policy`) and zero-cost `Default` layer | `[.Random]` |
| `pkg/lua` | FFI: vendored Lua 5.4.7 optional sandboxed policy scripting layer over `pkg/policy` | FFI, `[.Fs, .Clock, .Stdio, .Random]` |
| `pkg/template` | bounded safe MiniJinja-subset template compiler/evaluator, structured MIME builder, and `BLODTPL1` deferred codec | `[]` |
| `pkg/shaping` | KumoMTA-compatible TOML traffic shaping, bounded Thompson NFA regex, dynamic slowdown/suspension layer | `[.Fs, .Clock, .Random]` |
| `pkg/cluster` | Redis RESP codec, bounded local-lease shared throttle state machine, and crash-safe queue transfer framing | `[.Random]` |
| `pkg/server` | SMTP and loopback HTTP, policy workers, signing jobs, admission and receipts | `[.Net, .Clock, .Fs, .Random, .Scheduler, .Stdio]` |
| `pkg/peer` | FFI: the address of a socket's other end, and choosing our own | FFI |
| `pkg/secure` | what the server needs from a TLS library | `[]` |
| `pkg/ossl` | FFI: OpenSSL. Implements `dkim.Signer`, `dkim.Verifier` and `secure.Tls` | FFI |
| `pkg/webhook` | Webhook URL validation, payload format, HMAC signing, HTTP/1.1 framing, retry policy, durable consumer positions and event WAL | `[.Fs, .Random]` |
| `pkg/logsink` | External log sink config, durable `sink.<name>` positions, and pure-Blood Kafka, AMQP 0-9-1, and NATS/JetStream codecs | `[.Fs, .Random]` |
| `pkg/vault` | HashiCorp Vault URL/reference validation, strict HTTP/1.1 framing (redirect refusal), KV v1/v2 and AppRole JSON parsers, lease tracking, TTL cache, and redaction | `[]` |
| `pkg/mta` | engine and scheduling without sockets | `[.Fs, .Random]` |
| `app` | the program: configuration, signals, logs, a test sink | what it needs |

## Rules

- Time and randomness are arguments or services, never read inside library code.
- Untrusted input never traps: a parser returns an error. Check lengths and arithmetic
  before indexing.
- Every buffer that a peer can grow has a limit.
- Use `std.SecureMap` for keys that come from the network.
- Bodies are byte slices, not `str`: mail is not always UTF-8.
- A package may depend on another only through its public API. Library packages do not
  depend on each other, except that `ossl` implements services of the pure packages: Blood
  lets a program use a native layer only from the package that declares the native code.
- Tests sit beside the code in `*_tests.blood`. Parsers get property tests as well as
  examples from the RFCs.

## Message flow

    client -> smtp server session -> spool.append -> fsync (group commit) -> 250 OK
                                          |
                                          v
                   queue (due time, site limits) -> dns MX plan -> smtp client session
                                          |                              |
                                          +-- retry later <-- 4xx -------+
                                          +-- spool.finish <-- 2xx / 5xx + DSN

A message's source address follows from its id and the pools alone, so it needs no storage and
every retry comes from the same address. Each pair of source and MX site has its own
connections, limits and pauses. Sites of one provider, such as the many of Microsoft 365, also
form a group in the scheduler: together they stay within the provider's limits.

A failed message's bounce is committed before the message is finished. In one commit, a crash
could keep the finish and lose the bounce.

`spool.finish` is written after the remote server accepts the message. A crash between
the two repeats the delivery, which is the safe direction.

## Outbound transport security

For [policy-aware MX delivery](docs/transport-security.md), the DNS workers
discover STS, TLSA and reporting records. Each worker owns a client TLS
context for verified HTTPS. The shared policy cache serializes disk access
and keeps network operations outside the lock. Only explicitly configured
loopback validators can supply trusted DNSSEC status. The engine includes
the routing domain in the site binding while retaining provider limits.
The socket loop applies the selected MX policy before STARTTLS and checks
the current binding before reusing a connection. OpenSSL verifies TLSA
associations during the handshake. Session results go to the JSONL journal
for offline daily aggregation.

## Outbound LMTP delivery (RFC 2033)

`pkg/smtp` extends `Client` with an opt-in `.Lmtp` protocol mode (`Client.new_lmtp`)
that sends `LHLO` (never falling back to `HELO`), supports `STARTTLS` and implicit
TLS (`lmtps://`), batches multiple accepted `RCPT TO` recipients on one `DATA` or
`BDAT LAST` transaction, and emits one `RecipientDelivered` or `RecipientRefused`
event per accepted recipient in exact RFC 2033 reply order. `pkg/peer` provides
non-blocking `AF_UNIX` stream socket dialing (`dial_unix` / `finish_unix`) for
`lmtp+unix://` targets. In `pkg/server/outbound.blood`, LMTP connections claim
matching same-sender/same-body recipients via `Engine.take_lmtp_matching`, retire
mixed `250`/`4xx`/`5xx` verdicts independently, and requeue only unconfirmed
recipients on mid-reply disconnect or `421`. Standard SMTP connections never touch
LMTP flight slots or metrics.

## Multi-worker loops and coordinator API (`workers = 2..8`)

A dispatcher hands accepted `(fd, listener_index)` pairs (`AdoptedClient`) from
all SMTP listeners to bounded worker inboxes in round-robin order, preserving
listener identity for `[[proxy_protocol]]`, `[[inbound_auth]]`, `[[report_receiver]]`,
and `[[arc]]`. It counts handoffs minus published releases to skip full workers.
Each worker owns one poller, its client and server TLS contexts, a scheduler, and
an isolated spool shard (`worker-0`..`worker-(N-1)`).

When `[api]` is configured with `workers > 1`, a dedicated `CoordinatorApi` loop
owns the single `127.0.0.1:<port>` listener, hashes `(username, idempotency_key)`
deterministically onto the owning worker shard via `WorkerRpc`, aggregates
`/metrics`, `/v1/metrics`, and `/v1/health`, fans out queue admin mutations in
parallel, and proxies `POST /api/admin/reload/v1` through the two-phase
coordinator reload barrier alongside `SIGHUP`. Process-wide subsystems
(`shaping_files`, `[suppression]`, `[[webhook]]`, `[[log_sink]]`, `[[report_receiver]]`,
`[dmarc_reporting]`, `[memory]`, `[cluster.redis]`, direct MX DNS, `[[inbound_auth]]`,
and `[[http_delivery]]`) share a single root-level handle or background pool so
events never double-fire and roots without optional shared services stay clean
(`LOCK` + `worker-0..worker-(N-1)`). All queues recover before the dispatcher
binds any listener, and shutdown closes listeners and stops the coordinator API
before draining mail workers and flushing shared sinks.

Workers keep an idle smart-host connection for up to 50 ms across brief gaps.
When the peer advertises PIPELINING on a plaintext connection and there is a
backlog, a worker can send a DATA terminator and the next envelope in one write.
This path requires an unstuffed body ending in CRLF that fits the write buffer.
The worker tracks the two deliveries separately. It waits for the first verdict
and a successful second envelope including 354 before sending the second body.
On disconnect it returns an unstarted second message to the queue. A lost
verdict can still cause the first delivery to be repeated.

The root marker `LOCK/workers-N` records the fixed count. Setup publishes it
after syncing every child. New queues use `LOCK/v4`. Existing `LOCK/v3` queues
keep the original format. All children must agree on the version.

Both formats support lossless packing of complete canonical Base64 bodies from
24 KiB through 32 MiB with 76-character lines, CRLF endings and a final CRLF.
The v4 layout also supports multiple such runs inside a bounded multipart body.
A matching delimiter pair and explicit Base64 transfer header identify a candidate.
The decoder validates every line and padding bit. A count and length pairs describe
the binary runs and intervening literal bytes. Boundaries, headers, other parts
and the epilogue stay byte-exact. Unsupported input stays in ordinary storage.
The spool checksums stored bytes. Rebuilding a packed body also checks the original
length and CRC32C. On Linux Btrfs, new worker segments request no second compression
pass when the file has no explicit compression setting. Copy-on-write, filesystem
checksums and the commit sync remain enabled.

Each worker retains up to 256 KiB of initialized packing space. Only the valid
prefix returned by the decoder enters the batch. Shorter or malformed inputs
cannot publish leftover bytes. After a successful sync, a worker crossing an
8 MiB boundary can advise Linux to release an older 8 MiB block of the
current segment when its previously committed live records total less than
8 MiB. This hint affects only the page cache. Disk reclamation still requires
the usual checks for live messages. When more than two segments accumulate,
a worker can reclaim one empty oldest segment every 100 ms between full cleanup
passes. After removing or quarantining a file, the spool retries a failed directory
sync before removing any newer segment. This preserves the order recovery needs.

A bounded, single-use cache can serve immediate delivery of a single-recipient
message up to 64 KiB from the original bytes. Only a committed, scheduled reference
can consume a matching slot. A miss, restart or retry goes through the checksummed
disk reader. This cache can delay discovery of disk damage until the next disk read.

## Storage and recovery

In single-loop mode, the event loop writes the batch, then can transfer ownership of the writer and directory
lock to a sync task. Up to eight nonblocking polls can serve other sockets while it runs.
Only the written prefix gets a verdict. New arrivals, retries, finishes and bounces stay
separate. On failure the server abandons the active segment, withdraws unacknowledged
arrivals and retains the later work. It answers senders before reporting a concurrent
poll failure.

A new default server spool uses a `LOCK/v2` file. Opening `LOCK` as a writable file fails on
older servers. A pre-existing file at `LOCK` selects the old format. The same reader can
recover both layouts. Do not change the lock layout by hand.

For a new-format spool the engine separates private headers from content. The spool
remembers at most 32 ordinary payload spans in the staging buffer. For suffixes of at
least 16 KiB, a sampled word selects a candidate. The same account and **all bytes** must
match before sharing across submissions. For unauthenticated IP-based relay, the
trusted source IP and exact envelope sender must both match. An IP-based relay
implicitly trusts senders behind that address. Use distinct logins for separate
customers. Unknown peers and null senders can share only within one submission. Each recipient still gets a separate ID, envelope, trace,
headers and retry history. A shared record stores its own prefix and a checked backward
reference to bytes in that same commit. References never chain or cross segments.
Finishing a source recipient leaves its segment in place for all surviving copies.
Damage to shared content can affect multiple recipients. Delivery checks both the
record and the referenced bytes. Recovery also verifies those spans when scanning
a potentially torn commit. Compaction estimates the full expanded size, then rewrites
survivors as standalone records.

## Submission boundaries

Each socket loop owns admission, its scheduler and its waiting sessions. Workers
share a mutex around login quota checks, in-memory staging and successful debits.
Signing and disk sync happen outside that lock. The process reserves a dispatcher
and two carriers per loop before dividing the remaining signing capacity. A loop
without a signing slot prepares mail inline. Worker-generated message and bounce
IDs include the one-based worker number. Journal workers are numbered from zero.

A signing worker owns a message body only while preparing its headers.
The body stays charged against the SMTP buffer budget after disconnect until the
worker returns. Socket serials prevent a replacement client receiving an old result.

When carriers are available, the loop can lend workers distinct plaintext sockets.
It reserves receive capacity up front and restores every session before processing
commands. A repeated event for the same socket stays in poll order. TLS, SMTP AUTH
and small bursts use the serial receive path. Outbound workers can start a large
write only after the SMTP client accepts the envelope replies. A premature final
reply during an unfinished write still fails the connection. DNS, signing and disk
tasks count against the worker budget.

The default local HTTP writer creates a durable pending intent before staging,
commits all recipients and then records their IDs. An uncertain intent blocks automatic
resubmission. This is separate from delivery history. See [the API contract](API.md).
SMTP authentication requires TLS and authorizes the envelope sender. Unauthenticated
relay by IP is configured independently. Both interfaces are for trusted test senders.

### HTTP journal

An opt-in `LOCK/v5` spool uses the same segment chain and ordered group commit.
Record kind 6 binds two 64-byte hex digests to the first recipient ID and count.
Byte 5 in each corresponding message header marks it as requiring this preceding
receipt. The marker and recipients occupy one batch. Recovery verifies membership,
contiguous IDs and batch offsets. A partial set cannot enter delivery. Compaction
moves already committed live messages without their membership flag. The original
receipt stays indexed even when every recipient finishes.

The in-memory index stores both complete SHA-256 digests as 32-byte
values inside chronological per-segment batches (`ReceiptBatch`), paired
with a flat open-addressed `u64` hash table keyed with a per-process
random seed. Each batch owns its own fanout hint vector so fanout storage
is freed with the batch and offsets never overflow. An ordinary receipt
keeps one slot hint inline. The queue checks the full message ID before
using any slot. Restart pre-sizes the table from archive lengths, loads
batches in ascending segment order, and rebuilds live hints and exact
per-batch live recipient counts by walking only live entries.

Reclaim first publishes a durable archive (`BLODARC2` binary 78-byte rows
with timestamps and segment salt in `v12`–`v16`, or v1 hex rows in legacy
`v5`–`v11`) with the segment ID, predecessor ID and checksum. An empty
archive preserves the chain through a segment without submissions. In
`v12`–`v16`, once the oldest archive has zero live recipients (including
compacted copies), no retained segment holds any event for its IDs, and
`receipt_retention_seconds` has elapsed, expiry durably writes
`receipt-floor-v1`, unlinks the archive, syncs the directory, marks the
batch expired, and scrubs its hash-table slots via backward-shift deletion
in bounded per-turn batches so expiry never stalls mail. Time-bounded
segment rollover prevents low-volume traffic from pinning old receipts
inside a single active segment indefinitely. A crash before unlink leaves
an extra copy that recovery verifies and cleans up. No lookup or delivery
relies on a stale slot without verifying the full message ID.

For an API-only sender, the socket loop can hand signing work to a bounded
pool. Only the loop stages mail. It keeps keys reserved while a task syncs
the queue and can serve previously committed mail during the sync.

For a metered journal, the loop checks that every request in the working
prefix could use the maximum recipient count before assigning work. The
pool sees a snapshot of the allowance. Only a contiguous prefix of completed
jobs may advance. The loop recalculates each debit against the preceding
successful stages and charges it once, before the next stage. During sync,
the original prefix still counts toward the next admission bound. Mixed
SMTP and HTTP servers finish group preparation on the loop before handling
another debit. See [the operating contract](API.md#inline-receipt-journal).

### Signing after the journal commit

The optional [v6 queue](API.md#sign-on-delivery) uses the same receipt records,
recovery and archive chain. Envelope flag 4 adds a length-prefixed 64-character
SHA-256 fingerprint and a 32-bit trace length before any packing metadata. Both
are covered by the envelope checksum. The fingerprint covers the signing format,
header selection, ordered domains and selectors, and digest of each PEM. The
trace length excludes the locally added Received field from the signing input.
Compaction copies the envelope. Neither a cache hit nor a restart can remove
its signing requirement.

In this mode the server reserves the worker budget for delivery signing.
After commit, the scheduler returns an opaque unsigned job. Only a successful
signer can turn it into an outbound message. The socket loop owns the SMTP
session and checks the slot and connection serial before emitting MAIL.
The signed size includes every signature. A stale completion puts the message
back. A failed signer schedules a retry. The loop limits queued, active and
completed jobs together to 16. Without spare carriers it signs inline. A stop
joins the workers and returns any unsent mail to the queue.

The loop dispatches jobs for already committed messages before it handles the
next journal sync. It arms one shared wake flag before waiting for a completion
and checks the result queue again after arming. Only the first returning worker
claims the wake. When the loop is already busy, workers can just enqueue their
results. A relay at the 16-job limit can resume when a slot opens without
repeated one-millisecond polls.

### Pending v6 HTTP writes

[Pending responses](API.md#pending-responses) require opt-in by the operator
and by the caller on each request. The loop retains an ordered list of pending
keys. It charges receipt capacity and quota before replying. The spool keeps
the staged bytes and an index of the first unwritten record. Each append writes
only the new suffix at the same batch origin. Shared-body offsets and prepared
checksums stay valid across writes. Rollover happens between commits, including
when a growing group crosses the usual segment size.

Only a successful sync publishes receipts, schedules delivery or releases IDs
to clients. A failed write withdraws all unconfirmed arrivals. A failed sync
follows the same recovery path. Both preserve previously staged delivery results
for a later commit and freeze unrecognized keys. The recovery scan can restore
a complete written tail after process loss. Machine failure can erase those
bytes before sync. No receipt format or SMTP acknowledgement changed.

An authenticated observation, duplicate key or ordinary submission forces the
loop to settle the group first. One authenticated receipt lookup can read up to
128 distinct keys in request order. All keys use the same tenant and read
barrier. An uncertain result aborts the entire response.

The first pending write starts a monotonic timer. Neither later writes nor
a busy loop reset its deadline. The default thresholds are eight keys and
two milliseconds, adjustable up to 64 keys and ten milliseconds. Staging
1 MiB still forces a sync. The loop also settles before compaction so steady traffic
cannot defer cleanup forever. Shorter maintenance intervals retire at most one
empty sealed segment at a time. Clean, older pages are eligible for eviction
when little live mail remains in the current segment.

### Overlapping provisional writes

`async_pipeline` defaults to false. In a v6 server with asynchronous signing
and a spare carrier, the loop can start a sync before the group fills. It
requires at least four allowed keys, at least half the key limit pending,
less than 512 KiB staged, and time left before the oldest deadline and
maintenance. This avoids starting extra syncs for large attachments.

The socket loop owns both groups. A scoped Blood task borrows the first
group's writer and records the sync result once in a mutex. The loop can
append an independent provisional request after that prefix through the
same descriptor. It keeps both sets of keys and bytes charged and stops
at the first ordering barrier. A request that fills the combined group
gets a 201 only after both syncs succeed. Committed mail can continue
through SMTP while the task runs.

Joining the task returns exclusive ownership. A successful first sync
publishes only its own receipts, arrivals and delivery results. The
remaining writes keep their own timer, proof indices and offsets. While
the sync is outstanding their headers certify only the previous durable
length. The next header after success records the new boundary. When
there is no such header before the next sync, an empty Finish for
reserved ID zero carries the boundary. This uses the existing v6 format.
Recovery can trust the boundary in a checksummed header even if the
following payload tore.

An overlapping write or sync error withdraws unconfirmed arrivals, keeps
earlier confirmed receipts, and prevents further use of that writer. The
server stops with the segment unsealed so recovery can examine both
groups. A later error syncing a prewritten suffix follows the same rule.

### Inbound PROXY protocol and outbound SOCKS5

Per-listener HAProxy PROXY protocol (`pkg/server/proxy_protocol.blood`) and
per-source outbound SOCKS5 (`pkg/server/socks5.blood`) keep all per-connection
state in side tables (`Server.proxy_slots`, `Server.socks5_slots`) that remain
empty when unconfigured so the default socket path pays zero extra allocation
or framing work.

On a PROXY-enabled SMTP or HTTP listener, `add_client_on` / `accept_http_listener`
checks the raw socket peer IP against pre-parsed IPv4/IPv6 `trusted_proxies`
CIDRs before reading any bytes or emitting a `220` greeting, closing untrusted
peers immediately. Trusted connections buffer at most 4112 bytes with a bounded
handshake deadline, preserve any pipelined trailing bytes, normalize IPv4-mapped
IPv6 addresses, and propagate the resolved client IP/port and proxy peer IP to
`relay_from`, `Received:`, `pkg/mailauth` SPF checks, `pkg/policy`, live traces,
and accepted event logs.

On a SOCKS5-configured `[[source]]`, `dial_site` connects non-blockingly to the
configured proxy address (optionally bound to `socks5_proxy_source_address`),
completes RFC 1928 method negotiation, optional RFC 1929 username/password auth
(wiping password bytes after queuing), and RFC 1928 `CONNECT` (`ATYP` 1/3/4)
before feeding any pipelined target banner into `smtp.Client`. `STARTTLS`,
MTA-STS, DANE, and connection pooling operate transparently over the tunnel.

### Per-tenant budgets, global memory accounting, and cancel-by-recipient

When `[tenant_headers]`, `[tenant_defaults]`/`[[tenant]]`, or `[memory]` are
unconfigured, their runtime flags stay false/zero so the default scheduler,
engine, and socket loops execute no extra lookups or allocations.

- **Header-selected tenants (`pkg/server/tenant_headers.blood`):** Single-pass
  header extraction (`mail.first_header_value`) reads only up to the blank line
  without copying the body. Optional stripping (`mail.strip_headers_ci`) runs
  before DKIM signing so outbound signatures cover the exact transmitted headers.
- **Per-tenant scheduling and spool budgets (`pkg/queue/tenants.blood`,
  `pkg/mta/tenants.blood`):** `Engine` tracks live and staged message/byte
  counts per tenant via an O(1) slot-charge table indexed by `ref.token()`,
  rebuilding counts from the spool on recovery and updating them on commit,
  abort, finish, quarantine, transfer, and rebind. `Scheduler` enforces
  per-tenant `max_ready` via a per-queue FIFO overflow list in the existing
  wheel arena, enforces per-tenant `max_connections` and `message_rate` across
  shared MX sites without starving peer tenants, and schedules ready queues by
  tenant weight (`weight`) rather than raw queue count.
- **Global memory accounting (`pkg/server/memory.blood`):** Periodically sums
  exact inbound, outbound, TLS session/wire, spool/scheduler index, and
  first-delivery body cache bytes alongside Linux `/proc/self/status` `VmRSS`
  and glibc `mallinfo2()`. Crossing `soft_limit` evicts `Engine.recent`, shrinks
  scratch buffers, caps per-queue ready promotion to `soft_ready_cap`, pauses
  prefetch, and triggers `malloc_trim(0)`. Crossing `hard_limit` applies SMTP
  (`421`/`452`) and HTTP (`503`) intake backpressure while outbound draining
  continues until pressure recovers below `low_thresh`.
- **Cancel-by-recipient (`pkg/mta/admin.blood`, `pkg/queue/admin.blood`):**
  `Scheduler.withdraw_matching` selectively removes matching tokens from ready,
  overflow, and retry-wheel lists while keeping non-matching messages untouched
  in place. `Engine.admin_cancel` narrows candidate queues by recipient domain,
  stages durable finish/verdict records, commits (`fsync`) before returning
  `200 OK`, and emits `admin_bounce` events unless `suppress_logging` is set.
