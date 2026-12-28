# Custom Policy Example (External Consumer)

This standalone Blood package sits outside BloodMTA's `workspace.blood` and shows
how a separate private repository builds its own BloodMTA binary with compiled
policy hooks by depending on BloodMTA's packages via a Git URL and pinned ref.

## What it demonstrates

- **Hook 1 (`on_rcpt`)**: Rejects `blocked@example.net` with `550 5.7.25` and
  delegates `check-*` recipients to a local HTTP helper on a background worker
  (`async_inbound: true`) without stalling other SMTP connections.
- **Hook 2 (`on_message`)**: Inspects SMTP and HTTP messages, runs optional slow
  HTTP checks off the event loop, adds `X-Policy-Applied`, replaces `X-Tag`,
  attaches durable metadata (`env`, `via`, `trace`), sets `tenant`/`campaign`/
  `pool` labels, and rejects messages carrying `X-Policy-Deny: yes` or
  `X-Policy-Temp: yes`.
- **Hook 3 (`queue_config`)**: Customizes retry interval and maximum age for
  `fast-retry` / `expire-fast` campaigns and routes `tenant = "vip"` to the
  `vip` pool.
- **Hook 4 (`select_source`)**: Selects `src-b` inside the `vip` pool for
  `tenant = "vip"`.
- **Hook 5 (`site_config`) + Hook 7 (`observe_log`)**: Observes every emitted
  event; upon seeing a `421` deferral, tightens `max_connections`,
  `message_rate`, and `per_connection` at runtime without a restart.
- **Hook 6 (`dkim_sign`)**: Chooses the default key, selects an alternate key
  when `X-Dkim-Alt: yes`, or skips signing when `X-No-Dkim: yes`.
- **Optional TOML traffic shaping composition**: Set `CUSTOM_SHAPING` to a
  shaping TOML path to stack `shaping.Layer` on top of `ExamplePolicy` and
  expose `/api/admin/shaping/v1` and `/api/admin/shaping/reload/v1`.

## Building from a separate repository

1. Copy this directory into your own repository.
2. Point every `source: .Git { url, rev, path }` entry in `package.blood` at the
   BloodMTA Git URL and commit SHA (or tag) you want to pin.
3. Run:

```sh
blood pkg lock
blood check
blood build custom_mta.main --release -o custom-mta
```

See [docs/policy-hooks.md](../../docs/policy-hooks.md) for the full hook
reference and [tests/external_policy.py](../../tests/external_policy.py) for the
automated end-to-end test that clones BloodMTA and builds this package as an
outside consumer.
