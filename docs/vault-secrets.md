# HashiCorp Vault secrets integration

BloodMTA can fetch DKIM private keys, TLS private keys, webhook HMAC secrets
and authentication headers, HTTP delivery bearer/HMAC secrets, SOCKS5 proxy
passwords, and cluster Redis/transfer credentials directly from HashiCorp Vault
(KV v1 and KV v2) without writing fetched secrets to disk.

When `[vault]` is omitted from `config.toml`, BloodMTA stays on its original
zero-overhead path: no Vault state is used, no background threads are spawned,
and no extra network calls occur.

## Configuration

Add a `[vault]` section to `config.toml` and authenticate with **either** a
Vault token (`token_env` / `token_file`) **or** AppRole (`role_id_*` +
`secret_id_*`):

```toml
[vault]
address = "https://vault.example.org:8200"
ca_file = "/etc/bloodmta/vault-ca.pem"
namespace = "mail-prod"           # optional X-Vault-Namespace header
mount = "secret"                  # default KV mount
kv_version = 2                    # 1 or 2 (default 2)
timeout_ms = 5000                 # 100..60000 ms (default 5000)
cache_ttl_seconds = 300           # 0..86400 s (default 300; 0 disables cache)
max_response_bytes = 262144       # 4096..1048576 bytes (default 262144)

# Option 1: AppRole authentication (recommended; lease-aware token renewal)
approle_mount = "approle"
role_id_file = "/run/secrets/vault-role-id"
secret_id_file = "/run/secrets/vault-secret-id"

# Option 2: Vault token (mutually exclusive with AppRole)
# token_env = "VAULT_TOKEN"
# token_file = "/run/secrets/vault-token"
```

### `[vault]` settings

| Setting | Default | Rules |
|---|---|---|
| `address` | required | `https://` URL (no embedded credentials, query string, or fragment). Plain `http://` is rejected unless `allow_insecure_http = true` **and** the host is strictly loopback (`127.0.0.1`, `[::1]`, or `localhost`). |
| `allow_insecure_http` | `false` | Local loopback test opt-in only. Plain HTTP to any non-loopback address is always refused, including after DNS resolution. |
| `ca_file` | system store | Optional PEM CA bundle for strict OpenSSL 3 certificate, SNI, and hostname/IP SAN verification. Must be a regular file (not a symlink on the final component), up to 1 MiB. |
| `namespace` | `""` | Optional Vault Enterprise / HCP namespace sent in `X-Vault-Namespace`. |
| `mount` | `"secret"` | Default KV secrets engine mount path. |
| `kv_version` | `2` | Default KV engine version: `2` (`/v1/<mount>/data/<path>`) or `1` (`/v1/<mount>/<path>`). |
| `timeout_ms` | `5000` | Strict end-to-end timeout per Vault request (DNS, TCP connect, TLS handshake, write, response), `100`–`60000` ms. |
| `cache_ttl_seconds` | `300` | In-memory secret cache TTL (`0`–`86400` s; bounded by Vault's `lease_duration` when lower). Set `0` to disable caching. Always invalidated on live reload. |
| `max_response_bytes` | `262144` | Hard cap on Vault HTTP response bodies (`4096`–`1048576` bytes). |
| `auth_method` | inferred | Optional explicit `"token"` or `"approle"`. |
| `token_env` / `token_file` | — | Token authentication (mutually exclusive with AppRole). `token_file` must be a regular file (not a symlink) with private permissions (`0600` or `0640`). |
| `approle_mount` | `"approle"` | Auth mount for `POST /v1/auth/<approle_mount>/login`. |
| `role_id_env` / `role_id_file` | — | AppRole `role_id`. File source enforces regular-file, no-symlink, `0600`/`0640` permissions. |
| `secret_id_env` / `secret_id_file` | — | AppRole `secret_id`. File source enforces regular-file, no-symlink, `0600`/`0640` permissions. |

## Secret references

### DKIM private keys (`[[dkim]]` and `dkim_files`)

Specify **either** `key_file` **or** `vault_path` in any inline `[[dkim]]`
section or external `dkim_files` entry:

```toml
[[dkim]]
domain = "example.org"
selector = "s1"
vault_path = "dkim/example.org/s1"
vault_field = "private_key"       # optional, default "key"
# vault_mount = "mail-kv"         # optional, overrides [vault].mount
# vault_kv_version = 2            # optional (1 or 2), overrides [vault].kv_version
```

### `vault:` secret URI references

All other secret-bearing settings accept a `vault:` URI in their `*_vault`
field (mutually exclusive with the corresponding `*_env` / `*_file` fields):

```
vault:<path>[?mount=<mount>&kv=<1|2>][#<field>]
```

- `mount` overrides `[vault].mount`.
- `kv` (`1` or `2`) overrides `[vault].kv_version`.
- `#<field>` selects the JSON string field inside the Vault secret.

Supported `*_vault` settings:

| Section | Setting | Default `#<field>` | Hot-reloadable? |
|---|---|---|---|
| `[tls]` | `key_vault` | `key` | Restart-only |
| `[[source]]` | `socks5_proxy_password_vault` | `password` | Yes |
| `[[webhook]]` | `secret_vault` | `secret` | Restart-only |
| `[[webhook]]` | `auth_header_vault` (with optional `auth_header_name`, default `"Authorization"`) | `value` | Restart-only |
| `[[http_delivery]]` | `bearer_token_vault` | `token` | Restart-only |
| `[[http_delivery]]` | `secret_vault` | `secret` | Restart-only |
| `[cluster]` | `xfer_token_vault` | `token` | Restart-only |
| `[cluster.redis]` | `password_vault` | `password` | Restart-only |

Example combining Vault-backed DKIM, webhooks, HTTP delivery, SOCKS5, and Redis:

```toml
[[webhook]]
name = "events"
url = "https://hooks.example.org/v1/bloodmta"
secret_vault = "vault:webhooks/events?mount=kv1&kv=1#hmac"
auth_header_name = "X-Webhook-Auth"
auth_header_vault = "vault:webhooks/events?mount=kv1&kv=1#auth"

[[http_delivery]]
domain = "deliver.example.org"
url = "https://ingest.example.org/mail"
bearer_token_vault = "vault:delivery/http#bearer"
secret_vault = "vault:delivery/http#hmac"

[[source]]
name = "egress-a"
ehlo = "out.example.org"
socks5_proxy_server = "socks5://192.0.2.20:1080"
socks5_proxy_username = "mta"
socks5_proxy_password_vault = "vault:socks/egress-a#password"

[cluster.redis]
url = "rediss://redis.example.org:6379/0"
username = "default"
password_vault = "vault:cluster/redis#password"
```

## Live key rotation, lease renewal, and Vault outage resilience

1. **Zero-downtime rotation:** Rotate a DKIM private key in Vault and trigger
   `POST /api/admin/reload/v1` or `SIGHUP`. BloodMTA explicitly invalidates
   and volatile-zeros its in-memory secret cache, fetches the new key from
   Vault, runs OpenSSL private-key validation, and atomically publishes a new
   generation-pinned `ossl.KeyRing` table while in-flight messages finish on
   their pinned generation.
2. **Lease-aware AppRole renewal:** When using AppRole authentication, BloodMTA
   tracks the issued `client_token` lease duration and renews via
   `POST /v1/auth/token/renew-self` when entering the renewal window, falling
   back automatically to a fresh `POST /v1/auth/<mount>/login` if the token
   reaches its max TTL or returns HTTP `403`.
3. **Outage rollback:** If Vault is unreachable, sealed, returns HTTP 4xx/5xx,
   or returns a destroyed/deleted/corrupt secret during a live reload, BloodMTA
   returns HTTP `422` (`code: "vault_error"`), emits a `config_reload_failed`
   event, increments `bloodmta_config_reload_errors_total`, and keeps all
   previously loaded active DKIM keys and secrets serving mail uninterrupted.

## Security guarantees

- **No redirect following:** Any HTTP `3xx` response from Vault is rejected
  immediately without inspecting `Location`, ensuring `X-Vault-Token` and
  AppRole credentials are never forwarded to another host.
- **Strict TLS verification:** HTTPS uses OpenSSL 3 with TLS 1.2+ minimum,
  certificate chain verification, SNI, and hostname/IP SAN checks.
- **No secrets on disk:** Vault-fetched secrets stay strictly in memory and are
  never written to the spool or temporary files.
- **Volatile zeroization and redaction:** Transient HTTP request/response
  buffers, DKIM PEM buffers after OpenSSL loading, expired/invalidated cache
  entries, and rotated AppRole tokens are overwritten with `volatile_zero`.
  Vault tokens, credentials, and secret payloads are never logged or emitted in
  `bloodmta check --json` (which returns fixed `code: "vault_error"` diagnostics).

## Verification

Run the loopback HTTPS Vault integration suite on Linux:

```sh
python3 tests/vault.py .blood/bloodmta
```
