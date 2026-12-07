# opngw-apn

The push relay behind `apn.opngw.com`. Apple delivers notifications to the opngw app only when
they are signed with the app publisher's APNs key. Self-hosted opngw installations do not hold
that key, so they send their notifications here, and the relay signs and forwards them to APNs.
Installations that run their own build of the app talk to APNs directly (`[push] provider = "apns"`
in opngw-control) and need no relay.

## Design

Modelled on ntfy's upstream polling: the relay only wakes the app. It never receives content,
names, ids of anything on the self-hosted server, or the server's address.

- **What the relay sees per push:** a relay token and nothing else. No category, no text, no
  request or event id, no console origin. The APNs payload it sends is always the same:
  a fixed alert ("New activity"), `mutable-content: 1`, and an empty `opngw` object.
- **The app fills in the content itself.** A Notification Service Extension in the app receives
  the push, asks its own server for pending notifications (`GET /api/v1/app/notifications`, with
  the app session from the shared keychain group), and replaces the alert with the real text, for
  example the sign-in request with its number choice. If the server cannot be reached in time, the
  generic alert stays and opening the app loads the details.
- **Relay tokens.** The app sends its raw APNs token, the APNs environment, its bundle id (the
  APNs topic) and its server's relay installation id (from `GET /api/v1/app/push/config`) to
  `POST /v1/devices` and receives a relay token: all four sealed (XChaCha20-Poly1305) under the
  relay's key. Only that installation can push with the token, so a stolen relay token is useless
  to any other server. The app hands it to its own server
  (`PUT /api/v1/app/push`, `provider = "relay"`). The self-hosted server never sees the raw APNs
  token; the relay never learns which server holds the relay token.
- **Installations are pseudonymous.** A self-hosted server registers once with an Ed25519 public
  key only (`POST /v1/installations`, no origin, no name, no contact) and signs each
  `POST /v1/push` (`{"relay_token": "…"}`, nothing else; method, path, date and body digest
  signed, ±5 min skew, ±60 s with a nonce, see below). The installation id exists for rate limits and blocking abuse, not to
  identify anyone.
- **Replay guard.** A control plane adds `X-Opngw-Nonce` (16 random bytes, base64url without
  padding) and signs it as a fifth line; with a nonce, `Date` may be at most 60 s off and a nonce
  is accepted once (remembered for 120 s, in memory). Without the header the four-line format and
  ±5 minutes still work, so control planes that do not send a nonce yet keep working;
  `OPNGW_APN_REQUIRE_NONCE=1` refuses them once all do.
- **APNs** over HTTP/2 with a token-based (`.p8`) provider JWT, refreshed every 50 minutes.
  `410 Unregistered` is passed back so the server forgets the device.
- **Stores nothing about people or content:** installation ids, their public keys and counters.
  Relay tokens are not stored; they are opened per request. No request bodies or tokens in logs.
- **Operations:** one stateless Rust binary (axum, SQLite for installations), configuration from
  the environment (`OPNGW_APN_KEY_FILE`, `OPNGW_APN_KEY_ID`, `OPNGW_APN_TEAM_ID`,
  `OPNGW_APN_TOPIC`, `OPNGW_APN_SEAL_KEY_FILE`). It deploys as a container on opngw itself, never
  behind nginx.

## API

The control-plane side is opngw-control's `push/relay.rs`; ADR-0163 §3 in opngw is the contract.
Errors are `{"error": "<code>"}`; bodies are limited to 4 KiB.

| Request | Answer |
|---|---|
| `POST /v1/installations` `{"public_key": "<base64url, raw 32-byte Ed25519 key>"}` | `201 {"installation_id": "inst_…"}`; the same key always gets the same id. `400 invalid_public_key` |
| `POST /v1/devices` `{"token": "<hex APNs token>", "environment": "sandbox" \| "production", "topic": "com.opngw.app" \| "com.opngw.authenticator", "installation": "inst_…", "kind"?: "alert" \| "liveactivity_start" \| "liveactivity_update"}` (the apps, no auth; `bundle_id` is accepted for `topic`; `kind` defaults to `alert`) | `201 {"relay_token": "…"}`; the same input gives an equivalent token. `400 {"error", "message"}` with `bad_request`, `invalid_token`, `invalid_environment`, `invalid_topic` (not in `OPNGW_APN_TOPIC`), `invalid_kind` or `unknown_installation` |
| `POST /v1/push` `{"relay_token": "…"}`, or for a Live Activity `{"relay_token", "kind", "event": "start" \| "update" \| "end", "expires_at": <unix seconds>, "status"?: "pending" \| "approved" \| "denied" \| "expired"}`, with `Date`, `Content-Digest`, optionally `X-Opngw-Nonce`, and `Authorization: Signature installation="…", signature="…"` (Ed25519 over `POST\n/v1/push\n<Date>\n<Content-Digest>`, plus `\n<nonce>` with a nonce) | `204` delivered. `401 unknown_installation` (register again), `bad_signature`, `bad_digest`, `stale_date`, `bad_nonce`; `400 kind_mismatch` (the token's kind does not fit the event or the named kind), `bad_request`; `403 blocked`, `installation_mismatch` (the token belongs to another installation); `410 unregistered` / `unknown_device` (forget the device); `429 rate_limited` with `Retry-After`; `502 apns_error` |
| `GET /healthz` | `200 ok` |

Rate limits (in memory, per relay process):

| What | Burst | Then |
|---|---|---|
| Pushes per installation | 300 | 10 per second |
| Pushes per device | 20 | one every 6 s |
| Installation registrations per client address | 10 | one every 6 min |
| Device registrations per client address | 30 | one per minute |
| Live Activity starts per push-to-start token | 5 | 5 per 10 min |
| Live Activity updates and ends per activity token | 10 | 10 per minute |

Live Activity pushes also count against the per-device limit.

## Live Activities

A pending sign-in request shows as a Live Activity (ADR-0163 addendum). The app registers two
more tokens with their `kind`: the push-to-start token (`liveactivity_start`, `start` only) and
the activity token of a request (`liveactivity_update`, `update` and `end` only). The kind is
sealed into the relay token; any other use answers `400 kind_mismatch`.

The control plane names only the kind, the event, the deadline and, at the end, the final status.
The relay builds the payload itself and sends it with `apns-push-type: liveactivity` to
`<topic>.push-type.liveactivity`, priority 10:

- **start:** `attributes-type` `SignInActivity`, `attributes` `{"surface": null, "host": null}`
  (the relay never learns an origin; the app shows "Sign-in request"), `content-state`
  `{"expires_at", "status": "pending"}`, `stale-date` = `expires_at`, alert "Sign-in request".
- **update:** `content-state` `{"expires_at", "status": "pending"}`, `stale-date` = `expires_at`.
- **end:** `content-state` with `approved`, `denied` or `expired`; `dismissal-date` 30 s later.

A deadline more than an hour ahead or a day behind is refused (`400 bad_request`); a start needs
a deadline in the future.

Client addresses are used for the limits only and never stored or logged. Per-device limits key
on an HMAC-SHA256 of the APNs token under a secret derived from the seal key, so the keys cannot be
linked to tokens from outside.

## Running

```sh
opngw-apn seal-key /var/lib/opngw-apn/seal.key      # 32 random bytes, mode 0600, once
OPNGW_APN_KEY_FILE=/run/secrets/AuthKey.p8 \
OPNGW_APN_KEY_ID=ABC123 OPNGW_APN_TEAM_ID=TEAM123456 \
OPNGW_APN_TOPIC=com.opngw.app,com.opngw.authenticator \
OPNGW_APN_SEAL_KEY_FILE=/var/lib/opngw-apn/seal.key \
opngw-apn                                            # serves on 0.0.0.0:8080
opngw-apn block inst_…                               # stop an abusive installation (unblock: undo)
```

| Variable | Default | Meaning |
|---|---|---|
| `OPNGW_APN_KEY_FILE` | required | Path of the APNs `.p8` key; read to sign provider tokens, never logged |
| `OPNGW_APN_KEY_ID`, `OPNGW_APN_TEAM_ID` | required | Key id and Apple team id |
| `OPNGW_APN_TOPIC` | required | Bundle ids devices may register for, comma-separated |
| `OPNGW_APN_SEAL_KEY_FILE` | required | 32-byte key (raw or base64) sealing relay tokens; losing it invalidates every relay token |
| `OPNGW_APN_DATABASE` | `/var/lib/opngw-apn/relay.sqlite3` | Installations |
| `OPNGW_APN_LISTEN` | `0.0.0.0:8080` | Listen address |
| `OPNGW_APN_REQUIRE_NONCE` | off | `1`: refuse pushes without `X-Opngw-Nonce` |
| `OPNGW_APN_TRUST_FORWARDED` | off | `1`: rate-limit by the last `X-Forwarded-For` hop (behind opngw's gateway) |
| `OPNGW_APN_ENDPOINT` | Apple's hosts | APNs base URL override, for tests |
| `OPNGW_APN_LOG` | `info` | Log filter |

The container (`Dockerfile`) is a static binary in an empty image; mount the keys and `/data`.

## Development

`scripts/check.sh` runs every gate (format, Clippy, tests against a mock APNs, cargo deny,
cargo audit, gitleaks). There is no CI.

## License

AGPL-3.0-only.
