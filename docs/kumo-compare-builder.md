# Compare structured injection on loopback

[tests/kumo_compare_builder.py](../tests/kumo_compare_builder.py) sends two
single-recipient jobs to a local KumoMTA, stops it, then sends the same
JSON bytes through the [Python adapter](kumo-static.md) to BloodMTA. This
optional check exercises the real adapter HTTP handler with
`simple_substitutions=True`. The [native comparison](kumo-compare.md)
covers the separate raw MIME path.

## Run

Use the [local comparison prerequisites](kumo-compare.md#run) and a Linux
host with Bubblewrap and unprivileged user namespaces available. Set
`KUMOD` to the absolute path of the local executable. Run from the
checkout with both binaries outside the temporary mounts.

```sh
bwrap --ro-bind / / --dev /dev --proc /proc --unshare-net \
  --tmpfs /tmp --tmpfs "$HOME/.cache" -- \
  python3 -B tests/kumo_compare_builder.py \
    --kumod "$KUMOD" --bloodmta .blood/bloodmta
```

The network namespace isolates the loopback listeners. KumoMTA uses the
[synthetic Lua policy](../bench/mta/results/deferred/dkim-stack/http-bundle/synthetic.lua)
and a disposable signing key. Each server delivers to its own SMTP receiver.
The adapter accepts a fresh bearer credential and submits the translated
message to `/v1/submissions` with a different credential. Both jobs must
return HTTP 200 with one success and zero failures. The test checks two
BloodMTA receipts for distinct IDs and digests of the translated JSON.

## What the two jobs check

Both deliveries must have the expected envelope, From, To and Reply-To
addresses and display names, a Ukrainian subject, and UTF-8 plain text
and HTML alternatives. The receiver checks the exact decoded content
against independent expectations for each job. It normalizes CRLF to LF
in text and HTML only. Missing, extra or duplicate deliveries fail.

- The [Static builder](kumo-builder.md) preserves literal `{{ name }}`
  and includes a binary attachment. The filename, media type, disposition
  and decoded bytes must match.
- [Simple Jinja](kumo-substitutions.md) inserts the recipient name
  `Zoë` and uses the recipient's Tuesday over the request's Monday.
  It leaves the shop name literal in subject and plain text and escapes
  all six special characters in HTML. A final template newline disappears
  from each body. This job has no attachment.

## Observed differences

With the local `2026.12.24-e632e0ea` KumoMTA build, both jobs passed.
The test prints the following details for inspection. Different settings
and versions may produce different results.

| Property | KumoMTA | Adapter and BloodMTA |
|---|---|---|
| Message-ID | Absent | Generated |
| Decoded plain-text line break | LF | CRLF |
| Static text and HTML | Quoted-printable | Base64 |
| Jinja text and HTML | Base64 text, quoted-printable HTML | Base64 |

This comparison covers two immediate jobs. It makes no claim about
identical wire bytes, signature validity, full Jinja support, queue
behavior or throughput.
