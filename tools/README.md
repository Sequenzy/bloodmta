# Submit from an agent

The Python 3 client connects directly to `127.0.0.1:8000`. Use `--port N` for
another local port. It ignores proxy settings and never follows redirects.

## Set up a local test

If you already have a running `[api]` account, have your secret manager set
`BLOODMTA_TOKEN` to its bearer token and skip to validation. For a fresh demo,
generate a token in the shell that will run the client.

```sh
export BLOODMTA_TOKEN="$(python3 -c 'import secrets; print("bm1_" + secrets.token_hex(32))')"
bloodmta init local.toml --api
bloodmta check local.toml --json
```

Both `bloodmta init --api` and the client accept the older `BLODMTA_TOKEN`
only when `BLOODMTA_TOKEN` is absent. An empty or invalid new value fails
validation even if the old token is valid.

The private configuration stores only the SHA-256 digest. It enables the
`demo` API account for senders at `example.org` and disables SMTP relay.
In two separate terminals, start `bloodmta sink 127.0.0.1:2626` and then
`bloodmta serve local.toml`. Neither process needs the token. The sink counts
and discards the test mail. Keep the token private and unset it after testing.

## Validate and submit

Save one UTF-8 request as `mail.json`. Use a permitted sender domain.

```json
{"envelope_sender":"ann@example.org","recipients":[{"email":"bob@example.net"}],"content":{"subject":"Hello","text":"One test message."}}
```

```sh
python3 tools/submit.py capabilities
python3 tools/submit.py < mail.json
```

`capabilities` reports `max_receipt_lookup_keys` when the server provides it.
A value of 128 enables [batch receipt lookup](../API.md#batch-receipt-lookup)
over HTTP. If the value is zero or absent, look up each key with `status`.

The default command validates without queuing. To enqueue, explicitly run
`submit` with a unique, persistent key of 1–128 ASCII letters, digits, underscores
or hyphens. Keep the key and the original bytes together, including whitespace.

```sh
python3 tools/submit.py submit --key=job-42 < mail.json
python3 tools/submit.py status --key=job-42
python3 tools/submit.py queue --key=job-42
```

If the submit reply is lost, the client looks up the key once. It checks the
receipt's `request_sha256` against the exact input and never repeats the POST.
A queued receipt confirms acceptance. Final delivery can still fail.

`queue` reads a [snapshot](../API.md#inspect-one-submission) in original recipient
order. A live entry includes its retry count and due time in Unix seconds.
`no_longer_queued_or_unknown` leaves the outcome open. If `lookup_limited` is
true, the server reached its search budget. Use the event log to resolve missing
entries and keep the original key.

## Batch receipt lookup

For journal accounts with `max_receipt_lookup_keys = 128`, send 1–128
distinct keys as a JSON array on standard input.

```sh
printf '%s\n' '["job-42","job-43"]' | python3 tools/submit.py lookup
```

This makes one read-only request. The client checks key order, receipt
structure and unique message IDs across the batch. Compare each returned
`request_sha256` with the exact bytes you saved. A `null` receipt means
the server has no record yet. The original request may still be in flight.
Keep its key and bytes and follow the [recovery rules](../API.md#submission-and-recovery).
The command never enqueues or retries mail. An unknown outcome stops
the whole lookup without returning partial results.

## Exit status

Each invocation writes one JSON object. Errors include `code`, `field` and
`retryable`. Treat the exit status as follows.

| Exit | Meaning |
| --- | --- |
| 0 | Capabilities, validation result, receipt, batch lookup (possibly including nulls) or queue snapshot |
| 1 | API rejection, unknown key on explicit lookup, or key conflict |
| 2 | Invalid arguments, token or input size (maximum 1 MiB) |
| 3 | Connection failed before sending, or a read-only request failed or returned an invalid response |
| 4 | Outcome unknown. Check status with the same key and reconcile before taking further action. A missing receipt may race the original submission. |

## Add local attachments

The optional [attachment builder](attach.py) converts the structured request above
into the API's raw MIME format. It runs locally and needs no token. Only pass trusted
files selected by the operator. Fields in a request cannot select files to read.

```sh
(
    umask 077
    set -C
    python3 tools/attach.py --attach ./sample.bin < mail.json > prepared.json &&
        python3 tools/submit.py < prepared.json
)
```

Check for a successful validation before submitting. The example uses shell
noclobber mode to protect saved requests. A failed build can leave an empty or
partial file. Discard that failed output. Use a new private path for each message. Keep the **saved bytes** with the key. Even one changed attachment
or a different filename changes the request digest.

```sh
python3 tools/submit.py submit --key=job-43 < prepared.json
python3 tools/submit.py status --key=job-43
```

Repeat `--attach FILE` for up to 16 regular files. Symlinks and parent-directory
components are rejected. The helper needs POSIX file handling. The envelope sender must have an ASCII
dot-atom local part and a DNS hostname. The API validates recipient addresses
and canonicalizes internationalized domains.
All recipients get the same content and their addresses stay out of the MIME headers.
The 1 MiB request limit includes JSON escaping, MIME headers and base64 expansion.
The builder exits 2 on error and writes a JSON diagnostic to stderr. A successful
build only constructs the request. Server validation still checks sender policy,
recipient limits and total size.

## Create independent local SMTP test queues

With Python 3.11+ on Linux or macOS and bloodmta on your PATH, choose a new
directory under an existing parent. Use `--binary PATH` for a local build.

```sh
python3 tools/local_group.py create ./local-queues --instances 4 --connections 50
```

This creates a private directory, runs `bloodmta init` for each configuration
and validates each with `bloodmta check CONFIG --json`. It refuses existing
paths. It starts no servers, reserves no ports and sends no mail.

The JSON result contains one `sink` and an `instances` array. Each entry has
an `endpoint` and an `argv` array ready for a subprocess without a shell.
Start the sink first and confirm it is listening on `127.0.0.1:2626` before
starting the instances in separate terminals. Use only disposable test mail.
Any local process can submit over SMTP, and the sink discards all messages.

Four queues listen on `127.0.0.1` ports 2525 through 2528. A cap of 50 outbound
connections gives them 13, 13, 12 and 12 respectively. Use `--instances 2`
for ports 2525 and 2526. Provider overrides are off, so every domain uses
the same loopback sink and counts toward that instance's share.

Each instance creates its own spool on first start. Quotas, message IDs and
receipt namespaces are independent. Keep the instance endpoint with every ID.
These configurations leave the HTTP API disabled. Stop the instances before
stopping the sink. Remove the test directory only after all instances exit
and any remaining queued mail can be discarded.

Exit 0 indicates success. On failure, read the JSON `code`. Exit 2 indicates
invalid arguments and exit 1 indicates a setup failure. Cleanup leaves any
unrecognized files or directories for inspection.

## Additional local tools

- [Static HTTP adapter](../docs/kumo-static.md) accepts raw MIME,
  [structured messages](../docs/kumo-builder.md) and opt-in
  [simple placeholders](../docs/kumo-substitutions.md). For raw MIME
  on a journal account, [native injection](../docs/kumo-native.md)
  works without a separate adapter.
- [Signed notifications](../docs/notifications.md) synchronize the
  stopped relay's retained events and send them to a loopback inbox with
  authenticated acknowledgments. Use dedicated private storage.
- [Live event sender](../docs/live-events.md) reads one retained relay
  and checks its outbox against a stopped export.
- [Queue CLI](../docs/queue-cli.md) inspects counts and manages temporary
  holds using a separate administrator credential.
- [Feedback import](../docs/feedback.md) checks collector authentication
  and delivery evidence before proposing suppressions for human review.
- [Receipt capacity](../docs/receipt-capacity.md) checks available receipt
  slots and estimates exhaustion from authenticated local metrics. It
  cannot reserve slots or guarantee enough free disk.
- [Offline report inspection](../docs/mail-reports.md) parses synthetic
  delivery status and abuse reports. Output is unverified. It cannot
  change queues, suppress recipients or deliver mail.
