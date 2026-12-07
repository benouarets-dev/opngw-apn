# opngw-apn

The push relay behind `apn.opngw.com`. Apple delivers notifications to the opngw app only when
they are signed with the app publisher's APNs key. Self-hosted opngw installations do not hold
that key, so they send their notifications here, and the relay signs and forwards them to APNs.
Installations that run their own build of the app talk to APNs directly (`[push] provider = "apns"`
in opngw-control) and need no relay.

## Design

- **Installations register.** An opngw control plane registers once
  (`POST /v1/installations`, Ed25519 public key, its console origin) and receives an installation
  id. It signs every later request with its key (`Authorization: Signature`, covering method, path,
  date and body digest; ±5 min clock skew).
- **The app registers its device token here, not in plain text with the control plane.** The app
  sends its raw APNs token, the installation id and the APNs environment to
  `POST /v1/devices` and receives a *relay token*: the APNs token sealed (XChaCha20-Poly1305) under
  the relay's key and bound to that installation id. The app hands the relay token to its control
  plane (`PUT /api/v1/app/push`, `provider = "relay"`). A control plane never sees the raw APNs
  token, and a relay token is useless to any other installation.
- **Sending.** `POST /v1/push` (signed) with the relay token, a category from a fixed list
  (`mfa_request`, `deployment_failed`, `certificate_expiring`, `security_event`), an opaque id and
  a short alert text from a fixed template per category. No free text, no personal data; the app
  fetches details from its own server. Payloads over 1 KB are refused.
- **APNs** over HTTP/2 with a token-based (`.p8`) provider JWT, refreshed every 50 minutes.
  `410 Unregistered` answers are passed back so the control plane forgets the device.
- **Limits** per installation and per relay token (rate, daily volume), and installations can be
  blocked.
- **Stores nothing about people:** only installation ids, their public keys and counters. Relay
  tokens are not stored; they are opened per request.
- **Operations:** one stateless Rust binary (axum, SQLite for installations), configuration from
  the environment (`OPNGW_APN_KEY_FILE`, `OPNGW_APN_KEY_ID`, `OPNGW_APN_TEAM_ID`,
  `OPNGW_APN_TOPIC`, `OPNGW_APN_SEAL_KEY_FILE`). It deploys as a container on opngw itself, never
  behind nginx.

## License

AGPL-3.0-only.
