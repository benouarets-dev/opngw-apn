//! End to end: a control plane signing exactly like opngw-control's `push/relay.rs`, the app
//! registering its device, and a mock APNs over HTTP/2.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Path as UrlPath, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http_body_util::BodyExt;
use opngw_apn::api::{Relay, router};
use opngw_apn::apns::{Apns, PAYLOAD};
use opngw_apn::seal::Sealer;
use opngw_apn::store::Store;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};
use tower::ServiceExt;

const TOPIC: &str = "com.opngw.app";

/// What the mock APNs received.
#[derive(Debug, Clone)]
struct Received {
    device: String,
    topic: String,
    push_type: String,
    authorization: String,
    body: Bytes,
}

async fn mock_apns() -> (String, Arc<Mutex<Vec<Received>>>) {
    let received = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route(
            "/3/device/{device}",
            post(
                |State(seen): State<Arc<Mutex<Vec<Received>>>>,
                 UrlPath(device): UrlPath<String>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    let h = |n: &str| {
                        headers
                            .get(n)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default()
                            .to_owned()
                    };
                    let gone = device.starts_with("dead");
                    seen.lock().unwrap().push(Received {
                        device,
                        topic: h("apns-topic"),
                        push_type: h("apns-push-type"),
                        authorization: h("authorization"),
                        body,
                    });
                    if gone {
                        (StatusCode::GONE, r#"{"reason":"Unregistered"}"#)
                    } else {
                        (StatusCode::OK, "")
                    }
                },
            ),
        )
        .with_state(received.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    (format!("http://{addr}"), received)
}

fn p8(dir: &std::path::Path) -> std::path::PathBuf {
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .unwrap();
    let b64 = STANDARD.encode(pkcs8.as_ref());
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        lines.join("\n")
    );
    let path = dir.join("AuthKey_TEST.p8");
    std::fs::write(&path, pem).unwrap();
    path
}

struct Harness {
    app: Router,
    relay: Arc<Relay>,
    apns: Arc<Mutex<Vec<Received>>>,
    _dir: tempfile::TempDir,
}

async fn harness() -> Harness {
    harness_with(false).await
}

async fn harness_with(require_nonce: bool) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let (endpoint, apns) = mock_apns().await;
    let sender = Apns::new(
        p8(dir.path()),
        "KEY123".into(),
        "TEAM123".into(),
        Some(endpoint),
    );
    sender.check_key().unwrap();
    let relay = Arc::new(
        Relay::new(
            Store::open(&dir.path().join("relay.sqlite3")).unwrap(),
            Sealer::new(&[42; 32]),
            sender,
            vec![TOPIC.into(), "com.opngw.authenticator".into()],
            false,
        )
        .with_require_nonce(require_nonce),
    );
    Harness {
        app: router(relay.clone()),
        relay,
        apns,
        _dir: dir,
    }
}

async fn call(app: &Router, request: Request<Body>) -> (StatusCode, serde_json::Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

fn post_json(path: &str, body: &serde_json::Value) -> Request<Body> {
    Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

/// The control plane, as opngw-control's `push/relay.rs` builds its requests.
struct ControlPlane {
    key: Ed25519KeyPair,
    installation: String,
}

impl ControlPlane {
    fn new() -> Self {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Self {
            key: Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap(),
            installation: String::new(),
        }
    }

    async fn register(&mut self, app: &Router) -> StatusCode {
        let (status, body) = call(
            app,
            post_json(
                "/v1/installations",
                &serde_json::json!({
                    "public_key": URL_SAFE_NO_PAD.encode(self.key.public_key().as_ref()),
                }),
            ),
        )
        .await;
        self.installation = body["installation_id"].as_str().unwrap_or_default().into();
        status
    }

    fn push_at(&self, relay_token: &str, at: SystemTime) -> Request<Body> {
        self.push_signed(relay_token, at, None)
    }

    /// With a nonce, the signed string gets it as a fifth line and `X-Opngw-Nonce` carries it.
    fn push_signed(&self, relay_token: &str, at: SystemTime, nonce: Option<&str>) -> Request<Body> {
        self.push_body(
            &serde_json::json!({ "relay_token": relay_token }),
            at,
            nonce,
        )
    }

    /// A signed push with any body, as opngw-control's `Relay::push` sends it.
    fn push_body(
        &self,
        body: &serde_json::Value,
        at: SystemTime,
        nonce: Option<&str>,
    ) -> Request<Body> {
        let body = body.to_string().into_bytes();
        let date = httpdate::fmt_http_date(at);
        let digest = format!(
            "sha-256=:{}:",
            STANDARD.encode(ring::digest::digest(&ring::digest::SHA256, &body))
        );
        let signed = match nonce {
            Some(nonce) => format!("POST\n/v1/push\n{date}\n{digest}\n{nonce}"),
            None => format!("POST\n/v1/push\n{date}\n{digest}"),
        };
        let signature = self.key.sign(signed.as_bytes());
        let mut request = Request::post("/v1/push");
        if let Some(nonce) = nonce {
            request = request.header("x-opngw-nonce", nonce);
        }
        request
            .header("content-type", "application/json")
            .header("accept", "application/json")
            .header("date", date)
            .header("content-digest", digest)
            .header(
                "authorization",
                format!(
                    "Signature installation=\"{}\", signature=\"{}\"",
                    self.installation,
                    URL_SAFE_NO_PAD.encode(signature.as_ref())
                ),
            )
            .body(Body::from(body))
            .unwrap()
    }

    fn push(&self, relay_token: &str) -> Request<Body> {
        self.push_at(relay_token, SystemTime::now())
    }
}

/// The apps' registration (opngw-app `src/lib/push.ts`).
async fn device(
    app: &Router,
    token_hex: &str,
    topic: &str,
    installation: &str,
) -> (StatusCode, String) {
    let (status, body) = call(
        app,
        post_json(
            "/v1/devices",
            &serde_json::json!({
                "token": token_hex,
                "environment": "production",
                "topic": topic,
                "installation": installation,
            }),
        ),
    )
    .await;
    (
        status,
        body["relay_token"].as_str().unwrap_or_default().to_owned(),
    )
}

/// A Live Activity token's registration.
async fn live_device(
    app: &Router,
    token_hex: &str,
    installation: &str,
    kind: &str,
) -> (StatusCode, String) {
    let (status, body) = call(
        app,
        post_json(
            "/v1/devices",
            &serde_json::json!({
                "token": token_hex,
                "environment": "production",
                "topic": TOPIC,
                "installation": installation,
                "kind": kind,
            }),
        ),
    )
    .await;
    (
        status,
        body["relay_token"].as_str().unwrap_or_default().to_owned(),
    )
}

fn unix_now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

#[tokio::test]
async fn live_activities_start_and_end_with_fixed_payloads_and_matching_kinds() {
    let h = harness().await;
    let mut cp = ControlPlane::new();
    assert_eq!(cp.register(&h.app).await, StatusCode::CREATED);
    let start_hex = "c1".repeat(32);
    let activity_hex = "c2".repeat(32);
    let (status, start_token) =
        live_device(&h.app, &start_hex, &cp.installation, "liveactivity_start").await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, activity_token) = live_device(
        &h.app,
        &activity_hex,
        &cp.installation,
        "liveactivity_update",
    )
    .await;
    let (_, alert_token) = device(&h.app, &"c3".repeat(32), TOPIC, &cp.installation).await;
    let (status, body) = call(
        &h.app,
        post_json(
            "/v1/devices",
            &serde_json::json!({"token": "c4".repeat(32), "environment": "production",
                "topic": TOPIC, "installation": cp.installation, "kind": "liveactivity"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_kind");

    let expires = unix_now() + 120;
    let start = |token: &str| {
        serde_json::json!({"relay_token": token, "kind": "liveactivity_start",
            "event": "start", "expires_at": expires})
    };
    let end = |token: &str, kind: &str| {
        serde_json::json!({"relay_token": token, "kind": kind,
            "event": "end", "expires_at": expires, "status": "denied"})
    };
    let now = SystemTime::now();
    let (status, _) = call(&h.app, cp.push_body(&start(&start_token), now, None)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(
        &h.app,
        cp.push_body(&end(&activity_token, "liveactivity_update"), now, None),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let seen = h.apns.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].device, start_hex);
    assert_eq!(seen[0].push_type, "liveactivity");
    assert_eq!(seen[0].topic, format!("{TOPIC}.push-type.liveactivity"));
    let payload: serde_json::Value = serde_json::from_slice(&seen[0].body).unwrap();
    assert_eq!(payload["aps"]["event"], "start");
    assert_eq!(payload["aps"]["attributes-type"], "SignInActivity");
    assert_eq!(
        payload["aps"]["attributes"],
        serde_json::json!({"surface": null, "host": null}),
        "the relay never learns an origin"
    );
    assert_eq!(
        payload["aps"]["content-state"],
        serde_json::json!({"expires_at": expires, "status": "pending"})
    );
    assert_eq!(payload["aps"]["stale-date"], expires);
    assert_eq!(payload["aps"]["alert"]["title"], "Sign-in request");
    let payload: serde_json::Value = serde_json::from_slice(&seen[1].body).unwrap();
    assert_eq!(seen[1].device, activity_hex);
    assert_eq!(payload["aps"]["event"], "end");
    assert_eq!(payload["aps"]["content-state"]["status"], "denied");
    let dismissal = payload["aps"]["dismissal-date"].as_i64().unwrap();
    assert!((unix_now() + 25..=unix_now() + 31).contains(&dismissal));

    // Each kind only for its events; a plain push only to a device token.
    for body in [
        end(&start_token, "liveactivity_start"),
        end(&start_token, "liveactivity_update"),
        start(&activity_token),
        start(&alert_token),
        serde_json::json!({"relay_token": start_token}),
        serde_json::json!({"relay_token": activity_token}),
    ] {
        let (status, answer) = call(&h.app, cp.push_body(&body, now, None)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(answer["error"], "kind_mismatch", "{body}");
    }
    // Malformed Live Activity pushes.
    for body in [
        serde_json::json!({"relay_token": alert_token, "event": "start"}),
        serde_json::json!({"relay_token": start_token, "kind": "liveactivity_start", "event": "start"}),
        serde_json::json!({"relay_token": activity_token, "kind": "liveactivity_update",
            "event": "end", "expires_at": expires}),
        serde_json::json!({"relay_token": start_token, "kind": "liveactivity_start",
            "event": "start", "expires_at": expires + 7_200}),
        serde_json::json!({"relay_token": start_token, "kind": "liveactivity_start",
            "event": "start", "expires_at": expires, "host": "console.example.com"}),
    ] {
        let (status, answer) = call(&h.app, cp.push_body(&body, now, None)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(answer["error"], "bad_request", "{body}");
    }
    assert_eq!(
        h.apns.lock().unwrap().len(),
        2,
        "nothing refused reached APNs"
    );
}

#[tokio::test]
async fn live_activity_tokens_are_rate_limited_per_kind() {
    let h = harness().await;
    let mut cp = ControlPlane::new();
    assert_eq!(cp.register(&h.app).await, StatusCode::CREATED);
    let (_, start_token) = live_device(
        &h.app,
        &"d1".repeat(32),
        &cp.installation,
        "liveactivity_start",
    )
    .await;
    let (_, activity_token) = live_device(
        &h.app,
        &"d2".repeat(32),
        &cp.installation,
        "liveactivity_update",
    )
    .await;
    let expires = unix_now() + 120;
    let now = SystemTime::now();
    let start = serde_json::json!({"relay_token": start_token, "kind": "liveactivity_start",
        "event": "start", "expires_at": expires});
    for _ in 0..5 {
        let (status, _) = call(&h.app, cp.push_body(&start, now, None)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }
    let (status, _) = call(&h.app, cp.push_body(&start, now, None)).await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "5 starts in 10 minutes"
    );
    let update = serde_json::json!({"relay_token": activity_token, "kind": "liveactivity_update",
        "event": "update", "expires_at": expires});
    for _ in 0..10 {
        let (status, _) = call(&h.app, cp.push_body(&update, now, None)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }
    let (status, _) = call(&h.app, cp.push_body(&update, now, None)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "10 updates a minute");
}

#[tokio::test]
async fn a_signed_push_reaches_apns_with_the_fixed_payload() {
    let h = harness().await;
    let mut cp = ControlPlane::new();
    assert_eq!(cp.register(&h.app).await, StatusCode::CREATED);
    assert!(cp.installation.starts_with("inst_"));
    let first = cp.installation.clone();
    assert_eq!(cp.register(&h.app).await, StatusCode::CREATED);
    assert_eq!(cp.installation, first, "the same key keeps its id");

    let token_hex = "ab".repeat(32);
    let (status, relay_token) = device(&h.app, &token_hex, TOPIC, &cp.installation).await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(!relay_token.contains(&token_hex));

    let (status, _) = call(&h.app, cp.push(&relay_token)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let seen = h.apns.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    let r = &seen[0];
    assert_eq!(r.device, token_hex);
    assert_eq!(r.topic, TOPIC);
    assert_eq!(r.push_type, "alert");
    assert_eq!(
        r.body,
        PAYLOAD.as_bytes(),
        "always the fixed, content-free alert"
    );
    // ES256 provider JWT with the key id and team.
    let jwt = r.authorization.strip_prefix("bearer ").unwrap();
    let header: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(jwt.split('.').next().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(header, serde_json::json!({"alg": "ES256", "kid": "KEY123"}));
    let claims: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(jwt.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["iss"], "TEAM123");
}

#[tokio::test]
async fn gone_devices_and_foreign_tokens_answer_410() {
    let h = harness().await;
    let mut cp = ControlPlane::new();
    cp.register(&h.app).await;
    let (_, gone) = device(
        &h.app,
        &format!("dead{}", "00".repeat(30)),
        TOPIC,
        &cp.installation,
    )
    .await;
    let (status, body) = call(&h.app, cp.push(&gone)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::GONE, Some("unregistered"))
    );

    let foreign = Sealer::new(&[1; 32]);
    let other = foreign
        .seal(&opngw_apn::seal::Device {
            token: vec![1; 32],
            environment: opngw_apn::seal::Environment::Production,
            topic: TOPIC.into(),
            installation: cp.installation.clone(),
            kind: opngw_apn::seal::Kind::Alert,
        })
        .unwrap();
    let (status, _) = call(&h.app, cp.push(&other)).await;
    assert_eq!(status, StatusCode::GONE);
    let (status, _) = call(&h.app, cp.push("garbage")).await;
    assert_eq!(status, StatusCode::GONE);
}

#[tokio::test]
async fn unknown_installations_register_again() {
    let h = harness().await;
    let mut cp = ControlPlane::new();
    cp.register(&h.app).await;
    let (_, token) = device(&h.app, &"ab".repeat(32), TOPIC, &cp.installation).await;
    let real = cp.installation.clone();
    cp.installation = "inst_forgotten".into();
    let (status, body) = call(&h.app, cp.push(&token)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "unknown_installation");
    cp.register(&h.app).await;
    assert_eq!(
        cp.installation, real,
        "registering again returns the same id"
    );
    let (status, _) = call(&h.app, cp.push(&token)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn devices_register_with_the_apps_format() {
    let h = harness().await;
    let mut cp = ControlPlane::new();
    cp.register(&h.app).await;

    // The apps' field is `topic`; `bundle_id` is accepted as an alias.
    let (status, body) = call(
        &h.app,
        post_json(
            "/v1/devices",
            &serde_json::json!({
                "token": "ab".repeat(32),
                "environment": "sandbox",
                "bundle_id": TOPIC,
                "installation": cp.installation,
            }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(body["relay_token"].is_string());

    // Equivalent input, equivalent token: both open to the same device.
    let (_, a) = device(&h.app, &"ab".repeat(32), TOPIC, &cp.installation).await;
    let (_, b) = device(&h.app, &"ab".repeat(32), TOPIC, &cp.installation).await;
    assert_eq!(h.relay.sealer.open(&a), h.relay.sealer.open(&b));

    for (body, code) in [
        (
            serde_json::json!({"token": "ab".repeat(32), "environment": "production", "topic": TOPIC, "installation": "inst_nobody"}),
            "unknown_installation",
        ),
        (
            serde_json::json!({"token": "ab".repeat(32), "environment": "production", "topic": TOPIC}),
            "bad_request",
        ),
        (
            serde_json::json!({"token": "xyz", "environment": "production", "topic": TOPIC, "installation": cp.installation}),
            "invalid_token",
        ),
        (
            serde_json::json!({"token": "ab".repeat(32), "environment": "staging", "topic": TOPIC, "installation": cp.installation}),
            "invalid_environment",
        ),
        (
            serde_json::json!({"token": "ab".repeat(32), "environment": "production", "topic": "com.example.other", "installation": cp.installation}),
            "invalid_topic",
        ),
    ] {
        let (status, answer) = call(&h.app, post_json("/v1/devices", &body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{code}");
        assert_eq!(answer["error"], code);
        assert!(answer["message"].is_string(), "{code} has a message");
    }
}

#[tokio::test]
async fn a_relay_token_works_only_for_its_installation() {
    let h = harness().await;
    let mut owner = ControlPlane::new();
    owner.register(&h.app).await;
    let mut thief = ControlPlane::new();
    thief.register(&h.app).await;
    let (_, token) = device(&h.app, &"ab".repeat(32), TOPIC, &owner.installation).await;

    let (status, body) = call(&h.app, thief.push(&token)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("installation_mismatch"))
    );
    assert!(h.apns.lock().unwrap().is_empty());
    let (status, _) = call(&h.app, owner.push(&token)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn nonces_are_checked_when_present_and_required_when_configured() {
    let h = harness().await;
    let mut cp = ControlPlane::new();
    cp.register(&h.app).await;
    let (_, token) = device(&h.app, &"ab".repeat(32), TOPIC, &cp.installation).await;
    let nonce = URL_SAFE_NO_PAD.encode([3u8; 16]);
    let now = SystemTime::now();

    let (status, _) = call(&h.app, cp.push_signed(&token, now, Some(&nonce))).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = call(&h.app, cp.push_signed(&token, now, Some(&nonce))).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("bad_nonce")),
        "a nonce is used once"
    );
    let old = now - Duration::from_secs(90);
    let other = URL_SAFE_NO_PAD.encode([4u8; 16]);
    let (status, body) = call(&h.app, cp.push_signed(&token, old, Some(&other))).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("stale_date")),
        "with a nonce, 60 s of skew"
    );
    // Without a nonce the four-line format still works...
    let (status, _) = call(&h.app, cp.push(&token)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // ...unless the relay requires one.
    let strict = harness_with(true).await;
    let mut cp = ControlPlane::new();
    cp.register(&strict.app).await;
    let (_, token) = device(&strict.app, &"ab".repeat(32), TOPIC, &cp.installation).await;
    let (status, body) = call(&strict.app, cp.push(&token)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("bad_nonce"))
    );
    let fresh = URL_SAFE_NO_PAD.encode([5u8; 16]);
    let (status, _) = call(
        &strict.app,
        cp.push_signed(&token, SystemTime::now(), Some(&fresh)),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn bad_signatures_and_stale_dates_are_refused() {
    let h = harness().await;
    let mut cp = ControlPlane::new();
    cp.register(&h.app).await;
    let (_, token) = device(&h.app, &"ab".repeat(32), TOPIC, &cp.installation).await;

    // Another key claiming the installation.
    let mut impostor = ControlPlane::new();
    impostor.installation = cp.installation.clone();
    let (status, body) = call(&h.app, impostor.push(&token)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("bad_signature"))
    );

    let stale = SystemTime::now() - Duration::from_mins(6);
    let (status, body) = call(&h.app, cp.push_at(&token, stale)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("stale_date"))
    );

    // A body that does not match its digest.
    let request = cp.push(&token);
    let (parts, _) = request.into_parts();
    let tampered = Request::from_parts(parts, Body::from(r#"{"relay_token":"other"}"#));
    let (status, body) = call(&h.app, tampered).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("bad_digest"))
    );

    // Two pushes to one device within a second are byte-identical; both are delivered.
    let at = SystemTime::now();
    let (status, _) = call(&h.app, cp.push_at(&token, at)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(&h.app, cp.push_at(&token, at)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, body) = call(
        &h.app,
        Request::post("/v1/push").body(Body::from("{}")).unwrap(),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("bad_signature"))
    );
}

#[tokio::test]
async fn blocked_installations_and_unknown_bundles_are_refused() {
    let h = harness().await;
    let mut cp = ControlPlane::new();
    cp.register(&h.app).await;
    let (status, _) = device(
        &h.app,
        &"ab".repeat(32),
        "com.example.other",
        &cp.installation,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = device(&h.app, "not-hex", TOPIC, &cp.installation).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (_, token) = device(
        &h.app,
        &"ab".repeat(32),
        "com.opngw.authenticator",
        &cp.installation,
    )
    .await;
    assert!(h.relay.store.set_blocked(&cp.installation, true).unwrap());
    let (status, body) = call(&h.app, cp.push(&token)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("blocked"))
    );
    assert!(h.apns.lock().unwrap().is_empty());
}

#[tokio::test]
async fn pushes_to_one_device_are_rate_limited() {
    let h = harness().await;
    let mut cp = ControlPlane::new();
    cp.register(&h.app).await;
    let (_, token) = device(&h.app, &"ab".repeat(32), TOPIC, &cp.installation).await;
    let mut limited = None;
    for i in 0..25 {
        let at = SystemTime::now() + Duration::from_millis(i);
        let response = h.app.clone().oneshot(cp.push_at(&token, at)).await.unwrap();
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            limited = Some((i, response.headers().get("retry-after").cloned()));
            break;
        }
    }
    let (i, retry) = limited.expect("the device bucket runs out");
    assert_eq!(i, 20, "a burst of 20 per device");
    assert!(retry.is_some());
}
