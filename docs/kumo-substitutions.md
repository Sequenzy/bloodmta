# Personalize one builder message

Pass `--simple-substitutions` to the [Python adapter](kumo-static.md)
to enable a small subset of KumoMTA's Jinja dialect. Without that flag
the adapter rejects Jinja jobs. Keep
[kumo_substitutions.py](../tools/kumo_substitutions.py) beside the
[static builder](kumo-builder.md). Use one request and one stable
idempotency key per recipient. For example, save this as `notice.json`.

```json
{
  "template_dialect": "Jinja",
  "envelope_sender": "bounce@example.org",
  "substitutions": {"shop": "Books & More", "day": "Monday"},
  "recipients": [
    {
      "email": "maya@example.test",
      "name": "Maya",
      "substitutions": {"day": "Tuesday"}
    }
  ],
  "content": {
    "from": {"email": "news@example.org", "name": "Shop news"},
    "subject": "{{shop}} opens on {{ day }}",
    "text_body": "Hi {{name}}, see you at {{shop}} on {{day}}.",
    "html_body": "<p>Hi {{name}}, see you at <b>{{shop}}</b> on {{day}}.</p>"
  }
}
```

The subject becomes `Books & More opens on Tuesday`. The HTML contains
`<b>Books &amp; More</b>`. The helper renders once, removes both
substitution maps and hands a fresh `Static` job to the builder. The
receipt digest covers the translated native request. Use the same flag
to calculate it offline.

```sh
python3 tools/kumo_static.py --simple-substitutions --digest < notice.json
```

Save the original request, key and adapter version for
[recovery](kumo-static.md#acceptance-and-recovery).
The optional `deferred_generation` flag affects the response count only.
Keep `deferred_spool` false or omit it.

## What resolves

The lookup order follows KumoMTA's
[`Compiled::expand_for_recip`](https://github.com/KumoCorp/kumomta/blob/e632e0ea9c926e2a1991cbf8b04f5f32023b44d9/crates/kumod/src/http_server/inject_v1.rs#L617-L645).
Later entries win.

1. Start with the request's `substitutions` map.
2. Set `email` from the recipient, set `name` if supplied, and construct
   `to_header` from that mailbox. A missing display name leaves any
   global `name` available. With no display name, `to_header` is
   `<maya@example.test>`. With a name such as `Maya Lee` it becomes
   `"Maya Lee" <maya@example.test>`. Automatic formatting supports only
   nonempty ASCII names that fit with the address on one 75-byte line.
   Unicode names still work in `{{name}}`.
3. Apply the recipient's `substitutions` map. Even an override of
   `email`, `name` or `to_header` changes only template text. The actual
   envelope recipient and visible To header still use the original mailbox.

Use explicit `"template_dialect": "Jinja"`, a literal `from`, an optional
literal `reply_to`, and at least one of `text_body` and `html_body`.
Only those bodies and the optional `subject` can contain placeholders.
Raw MIME, extra headers, AMP, attachments, metadata, extra fields and
multiple recipients are outside this subset. Use the static builder for
pre-rendered content with more fields.

## Syntax and limits

- Write `{{ identifier }}` with optional spaces or tabs. Names are
  case-sensitive ASCII letters, digits and underscores, up to 64 characters.
  Leading digits, a leading `__` and the words `true`, `false`, `none`,
  `not`, `and`, `or`, `is`, `in`, `if`, `else` and `self` in any case are
  rejected. Supply strings only. Every supplied key must appear in
  a template, including keys overridden by a later map. Every placeholder
  must resolve. Empty strings are valid.
- No other braces, nested templates, expressions, filters, object lookups,
  calls, comments, control flow or whitespace controls. An unsupported
  field or malformed placeholder rejects the entire job.
- Each map allows 64 keys, 4,096 UTF-8 bytes per value and 64 KiB of values
  in total. The three fields together allow 1,024 placeholders, 256 KiB of
  UTF-8 source and 256 KiB of UTF-8 output including HTML escapes.
  The adapter's request and translated size limits still apply.
- As in [kumo-template](https://github.com/KumoCorp/kumomta/blob/e632e0ea9c926e2a1991cbf8b04f5f32023b44d9/crates/kumo-template/src/lib.rs#L95-L106),
  one trailing LF or CRLF is removed from each body template before
  insertion. Line endings supplied by a value remain. Bare CR, NUL and
  other ASCII controls except tab and line endings are rejected.
- Display names must be printable and fit in 255 UTF-8 bytes. The rendered
  subject must be printable and fit in 989 UTF-8 bytes. Line breaks and
  encoded-word markers (`=?`) in the subject are rejected.

## HTML

Use trusted literal markup. Kumo selects HTML escaping for
[`html_body.html`](https://github.com/KumoCorp/kumomta/blob/e632e0ea9c926e2a1991cbf8b04f5f32023b44d9/crates/kumod/src/http_server/inject_v1.rs#L770-L786).
Only inserted HTML values use the six escapes verified against the
MiniJinja 2.24.0 `HtmlEscape` formatter in the local KumoMTA build.
Plain text and subject values stay literal.

| Input | `&` | `<` | `>` | `"` | `'` | `/` |
| --- | --- | --- | --- | --- | --- | --- |
| Output | `&amp;` | `&lt;` | `&gt;` | `&quot;` | `&#x27;` | `&#x2f;` |

Place variables in ordinary HTML text. For HTML with placeholders, use
literal tags with quoted attributes such as `<p class="notice">`. The
supported tags are `html head title body div p span a strong em b i u s
small h1 h2 h3 h4 h5 h6 br hr img ol ul li blockquote pre code table thead
tbody tfoot tr th td` and `<!doctype html>`. Interpolation inside tags or
attributes is rejected, as are comments, scripts and style elements.
Authors remain responsible for the literal markup and links.

Run `python3 -B tests/test_kumo_substitutions.py` for the offline checks.
