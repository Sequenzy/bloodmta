# Review signed delivery reports locally

[feedback.py](../tools/feedback.py) records one DSN or abuse feedback
report at a time in private SQLite storage. It checks a **trusted collector's
signature** and the envelope in a [notification inbox](notifications.md).
Only a reviewer-selected subset can produce a JSON proposal. No command
changes relay policy, queue state or event records.

## Trust boundary

Use a collector that authenticates its upstream source and independently
maps each report to one original delivery. For example, use a verified
provider feed and a private mapping from a unique return path to a node,
native ID and original envelope sender. Reject uncertain matches before
signing. Never sign arbitrary incoming mail or infer an ID from a recipient
alone. Anyone can forge MIME fields and a visible return address.

The collector and that mapping are external prerequisites. The relay
doesn't set SMTP ENVID. The importer cannot establish authorship of the
original report, detect a dishonest collector or prove final delivery.
Keep one dedicated secret per collector and stream, separate from all
other credentials. Both parties use the UTF-8 bytes of
`BLOODMTA_FEEDBACK_SECRET`. Supply at least 32 random bytes encoded as
hex via a secret manager. Only `import` needs it.

## Collector handoff

Write this ASCII prefix with single spaces, followed by a space, the
lowercase hex signature, a single LF and the exact MIME message bytes.

```text
feedback-v1 TIMESTAMP NODE ID SENDER
```

Use current decimal Unix seconds (five minutes of clock tolerance), the
notification stream UUID, the positive decimal native ID and the original
bare envelope sender. Sign the **prefix plus LF plus MIME bytes**, excluding
the space and signature field. This Python fragment assumes the collector
has already verified provenance and resolved the envelope.

```python
import hmac
import os
import time

def frame(node, ident, sender, raw):
    key = os.environ["BLOODMTA_FEEDBACK_SECRET"].encode()
    prefix = f"feedback-v1 {int(time.time())} {node} {ident} {sender}".encode("ascii")
    mac = hmac.digest(key, prefix + b"\n" + raw, "sha256").hex().encode()
    return prefix + b" " + mac + b"\n" + raw
```

The [report parser's bounds](mail-reports.md#limits-and-rejection) apply.
Each ID must have a nonempty sender at acceptance and a `delivered`
verdict in the same inbox. That verdict means the next hop accepted the
mail. Match one DSN `Final-Recipient` or one ARF `Original-Rcpt-To` to the
recorded recipient. Both envelope addresses must use ASCII dot-atom local
parts and DNS domains. Domain case is ignored, local case preserved.
A DSN `Original-Recipient` must agree with the final address. An ARF must
represent one incident and any `Original-Mail-From` must match the sender.
If present, `Original-Envelope-Id` must equal the signed native ID.
Returned headers and prose supply no evidence.

## Import and select

Use Linux with Python 3.11+ and the private `RUN` directory from the
[notification setup](notifications.md#first-use). Wait until the inbox
contains the delivery. Keep its databases, feedback state and all input
and output files private. Run once to create a fresh directory bound to
that inbox's stream UUID.

```sh
umask 077
python3 -B tools/feedback.py init "$RUN/feedback" "$RUN/inbox"
```

For each signed report, pass the collector's frame on standard input.

```sh
python3 -B tools/feedback.py import "$RUN/feedback" "$RUN/inbox" < "$RUN/frame"
python3 -B tools/feedback.py review "$RUN/feedback" > "$RUN/review.jsonl"
```

Review lists the native ID, node, recipient, outcome, import time in Unix
seconds, SHA-256 of the exact MIME bytes and eligibility. Preserve only
approved lines **unchanged**, including the trailing LF, in a separate
private `approved.jsonl`. Check the delivery history, later reports and
ownership before choosing. Only `dsn:failed:5.1.1` and `arf:abuse` qualify.
Other outcomes stay visible for review and never remove suppressions.

```sh
python3 -B tools/feedback.py export "$RUN/feedback" < "$RUN/approved.jsonl"
```

Export checks every line against stored evidence before printing one JSON
object with `node` and sorted, distinct `proposed_suppressions`. It accepts
1–10,000 selected lines. [HTTP recipient policy](../API.md#http-recipient-suppression)
folds ASCII case on both sides, so review the impact on case-sensitive
mailboxes. A human must reconcile the proposal with existing policy.

Commands exit 0 on success or 2 on input or storage errors. Discard output
from a failed command. After uncertain import, re-sign the same bytes and
envelope with a fresh timestamp. Exact retries return `"imported":false`.
Reusing those bytes under another ID fails. Changed MIME bytes are distinct
reports. The database keeps metadata and addresses, excluding message
content and diagnostics. Preserve the state for replay protection. Imports
scan the local inbox and history grows without automatic cleanup. Use this
for finite runs on trusted storage.

Run `python3 -B tests/test_feedback.py` for a synthetic local exercise.
