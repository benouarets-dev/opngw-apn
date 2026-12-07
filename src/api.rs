//! The HTTP API (ADR-0163 §3):
//!
//! - `POST /v1/installations` `{"public_key"}` → `201 {"installation_id"}`: a control plane
//!   registers its Ed25519 key, nothing else.
//! - `POST /v1/devices` `{"token", "environment", "topic", "installation"}` → `201
//!   {"relay_token"}`: the app seals its APNs token for its server's relay installation; the relay
//!   stores nothing.
//! - `POST /v1/push` `{"relay_token"}`, signed → `204`; `410` when the device is gone, `401
//!   {"error": "unknown_installation"}` to make the control plane register again, `403
//!   installation_mismatch` for a token of another installation, `429` when rate limited.
//! - `GET /healthz` → `200`.
//!
//! No request body, token or key is ever logged.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;

use crate::apns::{Apns, Outcome};
use crate::ratelimit::{Limiter, limits};
use crate::seal::{DEVICE_KEY_LEN, Device, Environment, Sealer, decode_device_token};
use crate::signature::{NonceGuard, Refusal, Signed, parse_authorization, verify};
use crate::store::Store;

/// Shared state of the handlers.
#[derive(Debug)]
pub struct Relay {
    /// Installations.
    pub store: Store,
    /// Seals and opens relay tokens.
    pub sealer: Sealer,
    /// Sends to APNs.
    pub apns: Apns,
    /// Bundle ids devices may register for.
    pub topics: Vec<String>,
    /// Use the last `X-Forwarded-For` hop as the client address.
    pub trust_forwarded: bool,
    /// Refuse pushes without `X-Opngw-Nonce` (`OPNGW_APN_REQUIRE_NONCE=1`).
    pub require_nonce: bool,
    nonces: NonceGuard,
    per_installation: Limiter<String>,
    per_device: Limiter<[u8; DEVICE_KEY_LEN]>,
    register_per_ip: Limiter<IpAddr>,
    devices_per_ip: Limiter<IpAddr>,
}

impl Relay {
    /// The relay's state with the default limits.
    #[must_use]
    pub fn new(
        store: Store,
        sealer: Sealer,
        apns: Apns,
        topics: Vec<String>,
        trust_forwarded: bool,
    ) -> Self {
        Self {
            store,
            sealer,
            apns,
            topics,
            trust_forwarded,
            require_nonce: false,
            nonces: NonceGuard::default(),
            per_installation: Limiter::new(limits::INSTALLATION),
            per_device: Limiter::new(limits::DEVICE),
            register_per_ip: Limiter::new(limits::REGISTER),
            devices_per_ip: Limiter::new(limits::DEVICES),
        }
    }

    /// Requires `X-Opngw-Nonce` on every push.
    #[must_use]
    pub fn with_require_nonce(mut self, require: bool) -> Self {
        self.require_nonce = require;
        self
    }
}

/// The router.
pub fn router(relay: Arc<Relay>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/installations", post(register_installation))
        .route("/v1/devices", post(register_device))
        .route("/v1/push", post(push))
        .layer(DefaultBodyLimit::max(4 * 1024))
        .with_state(relay)
}

fn error(status: StatusCode, code: &str) -> Response {
    (status, axum::Json(serde_json::json!({ "error": code }))).into_response()
}

/// An error with a human-readable message, as the apps show it.
fn error_with(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        axum::Json(serde_json::json!({ "error": code, "message": message })),
    )
        .into_response()
}

fn too_many(retry_after: Duration) -> Response {
    let mut response = error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    let secs = retry_after.as_secs().max(1).to_string();
    if let Ok(value) = HeaderValue::from_str(&secs) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

fn internal(context: &str, e: &str) -> Response {
    tracing::error!(context, error = e, "internal error");
    error(StatusCode::INTERNAL_SERVER_ERROR, "internal")
}

/// The client address for rate limits; never logged or stored.
fn client_ip(relay: &Relay, parts: &Parts) -> IpAddr {
    if relay.trust_forwarded
        && let Some(ip) = parts
            .headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .and_then(|v| v.trim().parse().ok())
    {
        return ip;
    }
    parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::from([0, 0, 0, 0]), |c| c.0.ip())
}

fn json<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Option<T> {
    serde_json::from_slice(body).ok()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallationRequest {
    public_key: String,
}

async fn register_installation(
    State(relay): State<Arc<Relay>>,
    parts: Parts,
    body: Bytes,
) -> Response {
    if let Err(retry) = relay
        .register_per_ip
        .take(client_ip(&relay, &parts), Instant::now())
    {
        return too_many(retry);
    }
    let Some(request) = json::<InstallationRequest>(&body) else {
        return error(StatusCode::BAD_REQUEST, "bad_request");
    };
    let key = match URL_SAFE_NO_PAD.decode(request.public_key.trim_end_matches('=')) {
        Ok(key) if key.len() == 32 => key,
        _ => return error(StatusCode::BAD_REQUEST, "invalid_public_key"),
    };
    let id = match relay.sealer.random::<16>() {
        Ok(bytes) => format!("inst_{}", URL_SAFE_NO_PAD.encode(bytes)),
        Err(e) => return internal("installation id", &e),
    };
    match relay.store.register(&id, &key) {
        Ok(id) => (
            StatusCode::CREATED,
            axum::Json(serde_json::json!({ "installation_id": id })),
        )
            .into_response(),
        Err(e) => internal("register installation", &e),
    }
}

/// The apps' registration (opngw-app `src/lib/push.ts`, Authenticator alike).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceRequest {
    /// The APNs device token in hex.
    token: String,
    /// `sandbox` or `production`.
    environment: String,
    /// The app's bundle id (`bundle_id` is accepted as an alias).
    #[serde(alias = "bundle_id")]
    topic: String,
    /// The relay installation of the app's server (`GET /api/v1/app/push/config`).
    installation: String,
}

async fn register_device(State(relay): State<Arc<Relay>>, parts: Parts, body: Bytes) -> Response {
    if let Err(retry) = relay
        .devices_per_ip
        .take(client_ip(&relay, &parts), Instant::now())
    {
        return too_many(retry);
    }
    let Some(request) = json::<DeviceRequest>(&body) else {
        return error_with(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "expected {token, environment, topic, installation}",
        );
    };
    let Some(token) = decode_device_token(&request.token) else {
        return error_with(
            StatusCode::BAD_REQUEST,
            "invalid_token",
            "token must be the APNs device token in hex",
        );
    };
    let Some(environment) = Environment::parse(&request.environment) else {
        return error_with(
            StatusCode::BAD_REQUEST,
            "invalid_environment",
            "environment must be sandbox or production",
        );
    };
    if !relay.topics.contains(&request.topic) {
        return error_with(
            StatusCode::BAD_REQUEST,
            "invalid_topic",
            "topic is not an app this relay serves",
        );
    }
    match relay.store.get(&request.installation) {
        Ok(Some(_)) => {}
        Ok(None) => {
            return error_with(
                StatusCode::BAD_REQUEST,
                "unknown_installation",
                "installation is not registered at this relay",
            );
        }
        Err(e) => return internal("load installation", &e),
    }
    let device = Device {
        token,
        environment,
        topic: request.topic,
        installation: request.installation,
    };
    match relay.sealer.seal(&device) {
        Ok(relay_token) => (
            StatusCode::CREATED,
            axum::Json(serde_json::json!({ "relay_token": relay_token })),
        )
            .into_response(),
        Err(e) => internal("seal", &e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PushRequest {
    relay_token: String,
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

async fn push(State(relay): State<Arc<Relay>>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(auth) = header_str(&headers, "authorization").and_then(parse_authorization) else {
        return error(StatusCode::UNAUTHORIZED, "bad_signature");
    };
    let installation = match relay.store.get(&auth.installation) {
        Ok(Some(installation)) => installation,
        Ok(None) => return error(StatusCode::UNAUTHORIZED, "unknown_installation"),
        Err(e) => return internal("load installation", &e),
    };
    let now = SystemTime::now();
    let nonce = header_str(&headers, "x-opngw-nonce");
    let checked = if nonce.is_none() && relay.require_nonce {
        Err(Refusal::Nonce)
    } else {
        verify(
            &installation.public_key,
            &Signed {
                method: "POST",
                path: "/v1/push",
                date: header_str(&headers, "date").unwrap_or_default(),
                content_digest: header_str(&headers, "content-digest").unwrap_or_default(),
                nonce,
                body: &body,
                signature: &auth.signature,
            },
            now,
        )
    }
    .and_then(|()| match nonce {
        Some(nonce) if !relay.nonces.first_use(nonce, now) => Err(Refusal::Nonce),
        _ => Ok(()),
    });
    if let Err(refusal) = checked {
        let code = match refusal {
            Refusal::Date => "stale_date",
            Refusal::Digest => "bad_digest",
            Refusal::Nonce => "bad_nonce",
            Refusal::Signature => "bad_signature",
        };
        return error(StatusCode::UNAUTHORIZED, code);
    }
    if installation.blocked {
        return error(StatusCode::FORBIDDEN, "blocked");
    }
    if let Err(retry) = relay
        .per_installation
        .take(installation.id.clone(), Instant::now())
    {
        return too_many(retry);
    }
    let Some(request) = json::<PushRequest>(&body) else {
        return error(StatusCode::BAD_REQUEST, "bad_request");
    };
    // A token this relay cannot open will never work: the control plane should forget it.
    let Some(device) = relay.sealer.open(&request.relay_token) else {
        return error(StatusCode::GONE, "unknown_device");
    };
    if !relay.topics.contains(&device.topic) {
        return error(StatusCode::GONE, "unknown_device");
    }
    // A relay token works only for the installation the app registered it for.
    if device.installation != installation.id {
        return error(StatusCode::FORBIDDEN, "installation_mismatch");
    }
    if let Err(retry) = relay
        .per_device
        .take(relay.sealer.device_key(&device), Instant::now())
    {
        return too_many(retry);
    }
    if let Err(e) = relay.store.count_push(&installation.id) {
        tracing::warn!(error = e, "cannot count a push");
    }
    match relay.apns.send(&device).await {
        Outcome::Delivered => StatusCode::NO_CONTENT.into_response(),
        Outcome::Gone => error(StatusCode::GONE, "unregistered"),
        Outcome::Throttled => too_many(Duration::from_secs(60)),
        Outcome::Failed(reason) => {
            tracing::warn!(reason, "APNs refused a push");
            error(StatusCode::BAD_GATEWAY, "apns_error")
        }
    }
}
