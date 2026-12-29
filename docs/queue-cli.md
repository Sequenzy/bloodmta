# Inspect queues and manage temporary holds

[queue_cli.py](../tools/queue_cli.py) is a Python 3.11+ client for the
[queue administration API](queue-admin.md). It connects directly to
`127.0.0.1:8000`. Use `--port N` **before** the command for a different
local port. It ignores proxy settings, follows no redirects and never
retries a request. Run only on a trusted host and verify the listener
before sending the token.

[Enable the admin API](queue-admin.md#enable-the-api) and supply its
separate `bm1_` token in `BLOODMTA_ADMIN_TOKEN`. Keep it out of arguments,
URLs and logs. Anyone with this credential can use other API clients
for destructive actions. This client exposes queue counts,
temporary suspensions, and targeted recipient cancellation.

## Read first

Use names from [queue metrics](queue-admin.md#observe-before-changing-a-queue)
verbatim, omitting the `smtp_client:` metric prefix for a ready queue.
Quote arguments so the shell preserves punctuation. If a name starts
with a hyphen, put `--` before it, as in `inspect scheduled -- "$QUEUE"`.

When no explicit tenant label is set, the scheduled queue can use the
SMTP or API username as its tenant. For example, the login
`Ops+US@example.org` can appear in `Ops+US@example.org@target.test` or
`pool:Ops+US@example.org@target.test`. Keep the literal `+` and every
`@` when passing the name. The last `@` separates the destination domain.
Campaign and explicit tenant labels still exclude `+` and `@`.

The longest `campaign:tenant@domain` name is 765 bytes before URL encoding.
Each label can use 255 bytes and the destination domain can use 253 bytes.
Ready queue names remain limited to 512 bytes. Older relays that cap all
names at 512 bytes cannot reload a stored rule with a longer selector.

```sh
QUEUE='pool:route@target.test'
READY='unspecified->smart-host@smtp_client'
python3 -B tools/queue_cli.py inspect scheduled "$QUEUE"
python3 -B tools/queue_cli.py list scheduled
python3 -B tools/queue_cli.py inspect ready "$READY"
python3 -B tools/queue_cli.py list ready
```

- `inspect` requests zero message samples. It prints the queue name,
  `num_scheduled`, `held` and `delayed_metric`. For a ready queue the
  total counts only ready mail, delay is zero and `connection_count`
  is also present. The same mail can appear in both totals. An empty
  queue can return 404. Missing work may already be assigned.
- `list` shows active holds of the requested kind with UUID, remaining
  duration and selector. Reasons, envelope addresses and message content
  stay out of the results. Treat queue labels and rule IDs as private.
  The client rejects unfamiliar selector formats.

## Hold one exact queue

Try this on a disposable spool first. Use a short reason safe to expose in
process listings and server state. Enter a duration of 1–86,400 whole seconds
followed by a nonblank reason of at most 512 printable ASCII characters.

```sh
python3 -B tools/queue_cli.py hold scheduled "$QUEUE" 300 'maintenance'
python3 -B tools/queue_cli.py list scheduled
```

A scheduled hold sends one exact `queue_names` entry. With no campaign,
use `tenant@domain`. With neither label, a bare domain names only the
unlabelled queue. The selector matches **every queue with that public
name**. Shared labels can span multiple senders. A ready hold uses the
complete source and site name and can affect several scheduled queues
that share that site. Both kinds
stop new assignments. Existing SMTP transactions can finish and new mail
can accumulate under the hold.

## Remove one hold

Copy the `id` from the successful hold or list output into `RULE_ID`.
Confirm the queue, kind and ID before running the command.

```sh
python3 -B tools/queue_cli.py resume scheduled "$QUEUE" "$RULE_ID"
```

For ready queues substitute `ready "$READY"` for `scheduled "$QUEUE"` in
both commands. The client lists holds first, checks the exact single-name
selector and UUID, then sends one DELETE for that ID. It refuses field
selectors and multi-queue holds. A rule can expire between requests.
Other matching holds remain active. Recheck both lists if mail stays held.

## Cancel queued mail by recipient

Immediately and durably cancel already-queued messages for one recipient address
(optionally scoped by `--tenant`, `--campaign`, `--domain`, or `--routing-domain`,
and `--suppress-logging`):

```sh
python3 -B tools/queue_cli.py cancel alice@example.org 'recipient unsubscribed' --tenant acme
```

This sends `POST /api/admin/cancel/v1`, leaves other recipients in the same queue
untouched, and prints `{"cancelled":N,"ids":[...],"by_queue":{...},"truncated":false}`.

## Exit status

Success prints JSON on stdout. Errors print a fixed JSON diagnostic on
stderr. Keep a separate operator audit trail.

| Exit | Meaning |
| --- | --- |
| 0 | Counts, active rules, a new hold ID or the removed ID |
| 1 | API rejection or no matching exact hold |
| 2 | Invalid arguments or admin token |
| 3 | Connection failure or invalid read response, including a failed resume lookup |
| 4 | Mutation outcome unknown after attempting POST or DELETE, including an incomplete or malformed error reply |

On exit 4, list active holds and reconcile with the operator record before
acting again. Repeating a hold can create overlapping rules. A missing
rule could also have expired. The client cannot bounce, rebind or expire
messages.

Run `python3 -B tests/test_queue_cli.py` for the local HTTP peer and
`python3 -B tests/queue_cli_live.py .blood/bloodmta` for the disposable
relay exercise after building the binary.
