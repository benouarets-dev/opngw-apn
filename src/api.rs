//! The HTTP API (ADR-0163 §3):
//!
//! - `POST /v1/installations` `{"public_key"}` → `201 {"installation_id"}`: a control plane
//!   registers its Ed25519 key, nothing else.
//! - `POST /v1/devices` `{"token", "environment", "bundle_id"}` → `201 {"relay_token"}`: the app
//!   seals its APNs token; the relay stores nothing.
//! - `POST /v1/push` `{"relay_token"}`, signed → `204`; `410` when the device is gone, `401
//!   {"error": "unknown_installation"}` to make the control plane register again, `429` when rate
//!   limited.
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
use crate::seal::{DEVICE_ID_LEN, Device, Environment, Sealer, decode_device_token};
use crate::signature::{parse_authorization, verify};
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
    per_installation: Limiter<String>,
    per_device: Limiter<[u8; DEVICE_ID_LEN]>,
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
            per_installation: Limiter::new(limits::INSTALLATION),
            per_device: Limiter::new(limits::DEVICE),
            register_per_ip: Limiter::new(limits::REGISTER),
            devices_per_ip: Limiter::new(limits::DEVICES),
        }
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceRequest {
    token: String,
    environment: String,
    bundle_id: String,
}

async fn register_device(State(relay): State<Arc<Relay>>, parts: Parts, body: Bytes) -> Response {
    if let Err(retry) = relay
        .devices_per_ip
        .take(client_ip(&relay, &parts), Instant::now())
    {
        return too_many(retry);
    }
    let Some(request) = json::<DeviceRequest>(&body) else {
        return error(StatusCode::BAD_REQUEST, "bad_request");
    };
    let Some(token) = decode_device_token(&request.token) else {
        return error(StatusCode::BAD_REQUEST, "invalid_token");
    };
    let Some(environment) = Environment::parse(&request.environment) else {
        return error(StatusCode::BAD_REQUEST, "invalid_environment");
    };
    if !relay.topics.contains(&request.bundle_id) {
        return error(StatusCode::BAD_REQUEST, "unknown_bundle_id");
    }
    let id = match relay.sealer.random::<DEVICE_ID_LEN>() {
        Ok(id) => id,
        Err(e) => return internal("device id", &e),
    };
    let device = Device {
        id,
        token,
        environment,
        topic: request.bundle_id,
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
    if let Err(refusal) = verify(
        &installation.public_key,
        "POST",
        "/v1/push",
        header_str(&headers, "date").unwrap_or_default(),
        header_str(&headers, "content-digest").unwrap_or_default(),
        &body,
        &auth.signature,
        now,
    ) {
        let code = match refusal {
            crate::signature::Refusal::Date => "stale_date",
            crate::signature::Refusal::Digest => "bad_digest",
            crate::signature::Refusal::Signature => "bad_signature",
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
    if let Err(retry) = relay.per_device.take(device.id, Instant::now()) {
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
