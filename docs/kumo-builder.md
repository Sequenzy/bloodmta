# Build static MIME for one recipient

The [optional adapter](kumo-static.md) accepts a KumoMTA-style `content`
object at `POST /api/inject/v1`. Keep [kumo_builder.py](../tools/kumo_builder.py)
beside [kumo_static.py](../tools/kumo_static.py). Use one request and one
unique idempotency key per recipient. The builder creates a visible To
header for that person. The native envelope contains only the address.

Follow the [local setup and recovery steps](kumo-static.md) with a saved
request like this one.

```json
{
  "template_dialect": "Static",
  "envelope_sender": "bounce@example.org",
  "recipients": [{"email": "maya@example.test", "name": "Maya"}],
  "content": {
    "from": {"email": "news@example.org", "name": "Café news"},
    "reply_to": {"email": "help@example.org"},
    "subject": "Opening hours",
    "text_body": "We open at 9.\n",
    "html_body": "<p>We open at <b>9</b>.</p>",
    "headers": {"X-Campaign": "hours"},
    "attachments": [
      {"content_type": "text/plain", "file_name": "hours.txt", "data": "9–5"}
    ]
  }
}
```

Save the exact request and key before sending. To calculate the receipt
digest offline, use the same adapter and builder versions used for the send.

```sh
python3 tools/kumo_static.py --digest < notice.json
```

The builder creates the MIME before submission in both response modes.
The digest covers the translated native JSON. It includes the rendered
headers and body. Sorted header names, fixed MIME boundaries and Base64
parts make the result reproducible. BloodMTA adds Date and Message-ID
before signing. The MIME serialization differs from KumoMTA's.

## Fields

- Require `template_dialect` set to `Static`. Expressions such as
  `{{ name }}` stay literal. Omit substitutions, metadata, extra fields
  and nulls. The adapter rejects duplicate JSON keys.
- Set `from` and optionally `reply_to` using the same `email` and optional
  `name` fields as the recipient. Use the adapter's bare ASCII mailbox
  syntax with dotted domains. Display names allow 255 UTF-8 bytes.
  The optional `subject` allows 989 UTF-8 bytes. Supply printable Unicode
  text without pre-encoding or folding. Sender and DKIM identity policy
  still apply.
- Include `text_body`, `html_body` or both. The optional `amp_html_body`
  follows plain text and precedes HTML. Each part uses UTF-8.
  LF and CRLF become CRLF. Bare CR and NUL fail validation. The adapter
  performs no markup sanitization or AMP validation.
- The optional `headers` map accepts case-insensitive names once each.
  `X-Tenant`, `X-Campaign`, `X-Campaign-ID`, `X-Request-ID`, `X-Tag` and
  `X-Test` take printable strings up to 989 UTF-8 bytes. These values
  are visible to the recipient. They do not set native queue labels.
  The builder rejects all address overrides, Cc, Bcc, trace and MIME fields.
- `List-Unsubscribe` accepts a single target like
  `<mailto:unsubscribe@example.org>` or
  `<https://news.example.org/unsub?key=abc-1>`. Use a dotted DNS host,
  a slash and a simple ASCII path or query containing letters, digits
  and `._~+/?=&-`. The whole value must fit in 978 bytes. The HTTPS form
  also allows `List-Unsubscribe-Post` set to `List-Unsubscribe=One-Click`.
  Only send these headers for an operational unsubscribe endpoint and
  verify the signing configuration covers both fields.

## Attachments and size

Use up to 16 objects in `attachments`. Each needs `data` and a bare
`content_type` such as `application/pdf` or `image/png`. Allowed top-level
types are application, audio, font, image, model, text and video. Omit
parameters. For text, supply a UTF-8 string. The builder marks these
`text/*` parts with `charset=utf-8`. For binary files, use
`"base64": true` and canonical padded standard Base64 without whitespace.
The builder preserves the data bytes. It never opens a file or fetches a URL.

An optional `file_name` is a printable file name up to 255 UTF-8 bytes
without path separators, colons or surrounding whitespace. An optional
unique bare `content_id` such as `logo` or `logo@example.org` makes the
part inline. Reference it as `cid:logo` in HTML. Inline parts wrap the
body alternatives in `multipart/related`. Other files follow that body
in `multipart/mixed`.

The incoming request, generated MIME and translated JSON each have a
1 MiB ceiling. Allow room for Base64, line breaks, metadata and JSON
escaping. A smaller source request can still exceed the translated limit.
Overflow at any of these three stages returns HTTP 413 before submission.
Run `python3 -B tests/test_kumo_builder.py` for offline MIME checks.
