//! APNs over HTTP/2 with a token-based provider JWT (ES256, refreshed every 50 minutes). The `.p8`
//! key is read from its path when a token is signed; errors name the path, never the content.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, header};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use rustls_pki_types::PrivatePkcs8KeyDer;
use rustls_pki_types::pem::PemObject;

use crate::seal::{Device, Environment, encode_hex};

const PRODUCTION: &str = "https://api.push.apple.com";
const SANDBOX: &str = "https://api.sandbox.push.apple.com";
/// Apple accepts a provider token for an hour and refuses refreshing more than every 20 minutes.
const TOKEN_LIFETIME: Duration = Duration::from_mins(50);
const TIMEOUT: Duration = Duration::from_secs(15);

/// The only payload the relay ever sends: a fixed alert the app's Notification Service Extension
/// replaces with the real text it fetches from its own server. The same as opngw-control's.
pub const PAYLOAD: &str = r#"{"aps":{"alert":{"title":"opngw","body":"New activity"},"mutable-content":1,"sound":"default","interruption-level":"time-sensitive"},"opngw":{}}"#;

/// What goes to APNs: the push type, the topic suffix and the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// The fixed alert ([`PAYLOAD`]), `apns-push-type: alert`.
    Alert,
    /// A Live Activity payload, `apns-push-type: liveactivity` to `<topic>.push-type.liveactivity`.
    LiveActivity(String),
}

/// What APNs said about a push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Accepted.
    Delivered,
    /// The device token is gone; the control plane should forget the device.
    Gone,
    /// APNs throttles this device.
    Throttled,
    /// Anything else, with APNs's status and reason (never the token).
    Failed(String),
}

/// A sender to APNs.
pub struct Apns {
    key_file: PathBuf,
    key_id: String,
    team_id: String,
    endpoint: Option<String>,
    rng: SystemRandom,
    token: Mutex<Option<(String, Instant)>>,
    http: HyperClient<HttpsConnector<HttpConnector>, Full<Bytes>>,
}

impl std::fmt::Debug for Apns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Apns")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl Apns {
    /// A sender with the `.p8` key at `key_file`; `endpoint` overrides Apple's hosts (tests).
    #[must_use]
    pub fn new(
        key_file: PathBuf,
        key_id: String,
        team_id: String,
        endpoint: Option<String>,
    ) -> Self {
        let connector = HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http2()
            .build();
        Self {
            key_file,
            key_id,
            team_id,
            endpoint: endpoint.map(|e| e.trim_end_matches('/').to_owned()),
            rng: SystemRandom::new(),
            token: Mutex::new(None),
            http: HyperClient::builder(TokioExecutor::new())
                .http2_only(true)
                .build(connector),
        }
    }

    /// Signs a provider token; checked at startup so a bad key fails early.
    pub fn check_key(&self) -> Result<(), String> {
        self.provider_token().map(|_| ())
    }

    fn provider_token(&self) -> Result<String, String> {
        let mut cached = self
            .token
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((token, at)) = cached.as_ref()
            && at.elapsed() < TOKEN_LIFETIME
        {
            return Ok(token.clone());
        }
        let path = &self.key_file;
        let der = PrivatePkcs8KeyDer::from_pem_file(path).map_err(|_| {
            format!(
                "OPNGW_APN_KEY_FILE {}: not a PKCS#8 PEM key",
                path.display()
            )
        })?;
        let key = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            der.secret_pkcs8_der(),
            &self.rng,
        )
        .map_err(|_| format!("OPNGW_APN_KEY_FILE {}: not a P-256 key", path.display()))?;
        let iat = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let header = serde_json::json!({ "alg": "ES256", "kid": self.key_id });
        let claims = serde_json::json!({ "iss": self.team_id, "iat": iat });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = key
            .sign(&self.rng, input.as_bytes())
            .map_err(|_| "cannot sign the APNs provider token".to_owned())?;
        let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()));
        *cached = Some((token.clone(), Instant::now()));
        Ok(token)
    }

    fn forget_token(&self) {
        self.token
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }

    /// Sends a message to a device.
    pub async fn send(&self, device: &Device, message: Message) -> Outcome {
        let base = match (&self.endpoint, device.environment) {
            (Some(url), _) => url.clone(),
            (None, Environment::Sandbox) => SANDBOX.to_owned(),
            (None, Environment::Production) => PRODUCTION.to_owned(),
        };
        let token = match self.provider_token() {
            Ok(token) => token,
            Err(e) => return Outcome::Failed(e),
        };
        let request = Request::post(format!("{base}/3/device/{}", encode_hex(&device.token)))
            .header(header::AUTHORIZATION, format!("bearer {token}"))
            .header(
                "apns-topic",
                match message {
                    Message::Alert => device.topic.clone(),
                    Message::LiveActivity(_) => format!("{}.push-type.liveactivity", device.topic),
                },
            )
            .header(
                "apns-push-type",
                match message {
                    Message::Alert => "alert",
                    Message::LiveActivity(_) => "liveactivity",
                },
            )
            .header("apns-priority", "10")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(match message {
                Message::Alert => Bytes::from_static(PAYLOAD.as_bytes()),
                Message::LiveActivity(payload) => Bytes::from(payload),
            }));
        let request = match request {
            Ok(request) => request,
            Err(e) => return Outcome::Failed(e.to_string()),
        };
        let answer = tokio::time::timeout(TIMEOUT, async {
            let response = self
                .http
                .request(request)
                .await
                .map_err(|e| e.to_string())?;
            let status = response.status();
            let bytes = Limited::new(response.into_body(), 64 * 1024)
                .collect()
                .await
                .map_err(|e| e.to_string())?
                .to_bytes();
            Ok::<_, String>((status, bytes))
        })
        .await;
        let (status, bytes) = match answer {
            Ok(Ok(answer)) => answer,
            Ok(Err(e)) => return Outcome::Failed(format!("APNs: {e}")),
            Err(_) => return Outcome::Failed("APNs did not answer in time".into()),
        };
        if status.is_success() {
            return Outcome::Delivered;
        }
        let reason = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|v| v["reason"].as_str().map(str::to_owned))
            .unwrap_or_default();
        match (status.as_u16(), reason.as_str()) {
            (410, _) | (400, "BadDeviceToken" | "DeviceTokenNotForTopic") => Outcome::Gone,
            (429, _) => Outcome::Throttled,
            (403, "ExpiredProviderToken" | "InvalidProviderToken") => {
                self.forget_token();
                Outcome::Failed(format!("APNs {status}: {reason}"))
            }
            _ => Outcome::Failed(format!("APNs {status}: {reason}")),
        }
    }
}
