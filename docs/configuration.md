# Configuration and storage

Start with the [local test](../README.md#try-it-on-loopback). Keep the smart host pointed at the sink.

## Routing options

    # Without `smart_host`, mail goes to the servers in each domain's MX records, on port 25.
    # `outbound_tls` is "opportunistic" (the default), "required", "verified" or "off".
    # For TLS with clients, add a [tls] section with `cert_file` and `key_file`.
    # To send from several addresses, name them and say who uses which, in what shares:
    #   [[source]]
    #   name = "a"
    #   ipv4 = "192.0.2.10"         # and `ipv6`
    #   ehlo = "a.out.example.org"  # `hostname` if left out
    #   [[pool]]
    #   sources = { a = 1, b = 3 }
    #   sender_domains = ["news.example.org"]  # without it, the pool is for everybody else
    # Google, Microsoft, Yahoo and Apple have careful limits of their own, for each source. Change
    # them, or add other providers. [limits] is for each set of mail servers outside of these.
    #   [limits]
    #   connections = 10
    #   connect_rate = "100/min"    # or "/s", "/h", "/day"
    #   [[provider]]
    #   name = "google"             # also "outlook", "microsoft365", "yahoo", "apple"
    #   connections = 20
    #   message_rate = "50/s"
    #   messages_per_connection = 50
    #   [[provider]]
    #   name = "example"
    #   mx = ["mx.example.net"]     # the domain of its mail servers, or `domains` of recipients

## SMTP memory limits

Set `max_inbound_bytes` at the top level to limit total SMTP input and message buffer capacity
across connections. The default is 268,435,456 bytes (256 MiB). Size it above `max_message` to
leave room for socket reads and concurrent senders. The limit includes unused buffer capacity.
TLS state, envelope addresses, replies, queued messages and HTTP requests use separate memory.

When a body no longer fits, the server discards it through the DATA terminator or the end of
the current BDAT chunk and replies `452`. If even the incoming read cannot fit, it replies
`421` and closes the connection. In both cases the client can retry later.

## Authenticated SMTP submission

To require login for all clients, set `relay_from = []` at the top level. Otherwise the listed
addresses and networks can still relay without logging in. Add the certificate and one
`[[auth]]` section per account.

```toml
[tls]
cert_file = "/path/to/chain.pem"
key_file = "/path/to/key.pem"

[[auth]]
username = "news"
token_sha256 = "<replace with the 64 hexadecimal digits generated below>"
sender_domains = ["news.example.org"]
```

Generate each token in a private terminal. Keep the first line in the sending client's secret
store as its SMTP password. Copy only the second line into `token_sha256`.

```sh
python3 - <<'PYTHON'
import hashlib, secrets
token = "bm1_" + secrets.token_hex(32)
print(token)
print(hashlib.sha256(token.encode()).hexdigest())
PYTHON
```

Clients must verify the server certificate, use STARTTLS and send EHLO again before AUTH PLAIN
or LOGIN. Usernames are case-sensitive. The token must contain the prefix and 64 random lowercase
hexadecimal digits. The digest covers the entire token without a newline. Human passwords are
unsuitable for this scheme. Change or remove the account and restart to revoke a token. Three
failed logins close that connection. Login failures have no cross-connection throttle.

After login the account's exact domains govern `MAIL FROM`, even for clients on trusted networks.
List subdomains separately. Null senders are refused. This rule does not check the message's
`From` header. The verified username becomes the queue tenant.

## Submission rates

Set `message_rate = "100/min"` inside an individual `[[auth]]` or `[api]` section to
limit recipients submitted by that account. The default is unlimited. Each bucket starts
full, refills continuously with monotonic time and resets on process restart. A message
with three recipients costs three credits when staged. A subsequent disk error can leave
acceptance uncertain, so those credits stay spent. Validation, receipt reads and identical
replays are free. IP-based relay without a login has no account bucket.

A temporary shortage gets SMTP 452 with a delay, or HTTP 429 with `Retry-After`.
A submission larger than the full bucket needs smaller batches. SMTP returns 452 4.5.3
and HTTP returns 422. Use a distinct key per new HTTP batch.

## One relay process with several workers

For a high-volume relay to one IPv4 smart host, set `workers` at the top level
of a **new** configuration. The default is one. This example uses a loopback sink.

```toml
hostname = "mx.test"
listen = ["127.0.0.1:2525"]
relay_from = ["127.0.0.1"]
smart_host = "127.0.0.1"
remote_port = 2626
spool = "./relay-spool"
workers = 4

[limits]
connections = 50
```

With 2–8 workers, one process accepts connections across all SMTP listeners.
The dispatcher looks for a worker with space, counting sockets still in transit.
Each worker owns its sessions, queue and TLS contexts. Workers divide the incoming
connection and buffer limits and the outgoing connection limit per source and site.
For example, 50 outgoing slots split into 13, 13, 12 and 12. A busy worker cannot
borrow another worker’s unused outgoing slots. The optional first-delivery cache uses up to 128 MiB of payload
memory across the process in addition to the incoming buffer budget. Use the
journal's `worker` and `id` together to identify a queued recipient.

While one batch syncs to disk, a worker can prepare the next batch. Each message
waits for its own successful sync before SMTP acceptance and delivery. For a
plaintext smart host offering PIPELINING, a busy worker can send the next envelope
with the preceding DATA terminator. It waits for the replies before sending the
next body. Workers keep idle connections open for up to 50 ms between bursts.

Workers support IP-based relay, STARTTLS, SMTP AUTH, DKIM signing and weighted
source IP pools. A login’s recipient allowance is shared across workers and
listeners. As with one worker, AUTH requires a server certificate and TLS.
Use one worker for direct MX routing, HTTP submission, provider overrides or
outgoing message and connection rate limits.

Start with an empty spool. Keep the same worker count and back up the entire root,
including `LOCK` and every `worker-N` directory. A missing queue or a different count
prevents startup. To change layouts, drain the old queue first and select a fresh
directory. There is no automatic conversion. Fresh worker queues use `LOCK/v4`
and can store canonical Base64 attachments inside multipart mail in binary form.
Existing `LOCK/v3` queues keep their original format. Older executables that only
understand v3 cannot open new v4 queues.

## Spool compatibility

New server spools can share repeated payloads within one commit. Keep the entire private
spool directory together, including its `LOCK` directory and receipts. Old executables cannot
open this layout. A spool created with an older `LOCK` file stays on the original format
and writes each body separately. Do not remove or replace the lock to switch formats.
See [storage and recovery](../ARCHITECTURE.md#storage-and-recovery).
