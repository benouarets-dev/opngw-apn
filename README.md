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
- **Relay tokens.** The app sends its raw APNs token and the APNs environment to
  `POST /v1/devices` and receives a relay token: the APNs token sealed (XChaCha20-Poly1305) under
  the relay's key, bound to a random installation id. The app hands it to its own server
  (`PUT /api/v1/app/push`, `provider = "relay"`). The self-hosted server never sees the raw APNs
  token; the relay never learns which server holds the relay token.
- **Installations are pseudonymous.** A self-hosted server registers once with an Ed25519 public
  key only (`POST /v1/installations`, no origin, no name, no contact) and signs each
  `POST /v1/push` (`{"relay_token": "…"}`, nothing else; method, path, date and body digest
  signed, ±5 min skew). The installation id exists for rate limits and blocking abuse, not to
  identify anyone.
- **APNs** over HTTP/2 with a token-based (`.p8`) provider JWT, refreshed every 50 minutes.
  `410 Unregistered` is passed back so the server forgets the device.
- **Stores nothing about people or content:** installation ids, their public keys and counters.
  Relay tokens are not stored; they are opened per request. No request bodies or tokens in logs.
- **Operations:** one stateless Rust binary (axum, SQLite for installations), configuration from
  the environment (`OPNGW_APN_KEY_FILE`, `OPNGW_APN_KEY_ID`, `OPNGW_APN_TEAM_ID`,
  `OPNGW_APN_TOPIC`, `OPNGW_APN_SEAL_KEY_FILE`). It deploys as a container on opngw itself, never
  behind nginx.

## License

AGPL-3.0-only.
