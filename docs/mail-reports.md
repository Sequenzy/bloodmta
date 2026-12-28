# Inspect synthetic mail reports offline

[mail_reports.py](../tools/mail_reports.py) reads one synthetic MIME message
from standard input and writes a redacted JSON summary. Use this private
fixture tool to inspect delivery status notifications (DSNs) and abuse
feedback reports (ARFs) in loopback tests.

**Every result has `"trusted":false`.** Anyone can fabricate a report.
Even `"action":"delivered"` only describes a claim. This tool cannot
authenticate a sender, establish ownership, reconcile a receipt, suppress
a recipient, or change delivery state. It opens no sockets, follows no
links and writes no files. Keep its output separate from the event inbox.

## Try a DSN

From the repository root, run the following command with Python 3.10 or later.

```sh
python3 -B tools/mail_reports.py <<'MAIL'
MIME-Version: 1.0
Content-Type: multipart/report; report-type=delivery-status; boundary=example

--example
Content-Type: text/plain

The test relay gave up.
--example
Content-Type: message/delivery-status

Reporting-MTA: dns; relay.test

Final-Recipient: rfc822; user@recipient.test
Action: failed
Status: 4.4.7
--example--
MAIL
```

The output preserves the reported action and enhanced status separately.
As [RFC 3464 §2.3.3](https://www.rfc-editor.org/rfc/rfc3464.html#section-2.3.3)
explains, a relay can abandon retries after a temporary error.

```json
{"kind":"dsn","trusted":false,"recipients":[{"action":"failed","status":"4.4.7","final_recipient":{"type":"rfc822","number":1}}]}
```

Within a single report, the same mailbox receives the same number. Domain
case is ignored and local-part case is preserved. Numbers start over for each
report. They are unsuitable for matching reports to each other or to jobs.
Addresses, hashes, hostnames, raw diagnostics, links, sender details and
original message content stay out of the output. Counts, order and repeated
mailbox relationships are still visible.

## Supported fixtures

- The top level must be `multipart/report`. A plain-text description comes
  first, followed by a matching 7-bit machine part. A returned message uses
  `message/rfc822` or `text/rfc822-headers`. The reader skips the description
  and returned content after checking their part types and presence.
- [DSNs](https://www.rfc-editor.org/rfc/rfc3464.html#section-2.1) use
  `report-type=delivery-status` and `message/delivery-status`. A DNS
  `Reporting-MTA` precedes one or more blank-line-separated recipient
  blocks. Each needs a typed `Final-Recipient`, `Action` and `Status`.
  An optional typed `Original-Recipient` gets its own number. The returned
  part is optional. Failed accepts status classes 4 or 5, delayed accepts
  class 4 and delivered, relayed and expanded accept class 2. A single
  simple trailing status comment is discarded.
- [ARFs](https://www.rfc-editor.org/rfc/rfc5965.html#section-2) use
  `report-type=feedback-report` and `message/feedback-report`. Include
  the returned part, `Version: 1`, a simple product `User-Agent` and one
  `Feedback-Type` from `abuse`, `fraud`, `virus`, `other` or `not-spam`.
  `Incidents` defaults to 1 and accepts positive decimal values through
  4,294,967,295. Each optional `Original-Rcpt-To` must hold one
  `<user@recipient.test>` path. When absent, the result stays empty, even
  if the original message contains a `To` field.

```json
{"kind":"arf","trusted":false,"feedback_type":"abuse","incidents":1,"original_rcpt_to":[]}
```

## Limits and rejection

The reader takes at most 1 MiB plus one overflow byte. It accepts consistent
CRLF or LF, fewer than 16,384 newline characters and up to 998 bytes per
line. After newline normalization, the machine section can occupy 64 KiB
and each field block 16 KiB, with up to 128 fields and 4,096 bytes per
unfolded field value. The limit is 100 DSN recipient blocks or 100 ARF
recipient paths. A bad block rejects the entire report. Failures exit with
code 2 and a fixed JSON error on standard error, leaving standard output empty.

The supported subset uses ASCII fields, `rfc822` dot-atom mailboxes with
DNS domains, a simple MIME boundary and unencoded parts. It excludes
internationalized and quoted addresses, address literals, complex comments,
encoded MIME parameters, base64 and quoted-printable parts, nested report
discovery and free-form bounce detection. Unknown extension fields are
ignored. Syntax of unused metadata such as dates and source IPs and the
contents of the original message are outside these checks.

Run `python3 -B tests/test_mail_reports.py` for the synthetic fixtures.
