//! Request signatures of control planes (ADR-0163 §3, the client is opngw-control's
//! `push/relay.rs`): Ed25519 over `METHOD\nPATH\nDate\nContent-Digest`, the digest being
//! `sha-256=:<base64 of SHA-256(body)>:` (RFC 9530), the date an IMF-fixdate within ±5 minutes.
//!
//! **Replay guard.** With an `X-Opngw-Nonce` header (16 random bytes, base64url without padding)
//! the signed string gets the nonce as a fifth line, `Date` may be at most 60 s off, and a nonce
//! seen within the last 120 s is refused. Without the header the original four-line format and
//! ±5 minutes apply, so control planes that do not send a nonce yet keep working; with
//! `OPNGW_APN_REQUIRE_NONCE=1` the relay refuses them.

use std::collections::HashMap;
use std::sync::Mutex;

use std::time::{Duration, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::digest::{SHA256, digest};
use ring::signature::{ED25519, UnparsedPublicKey};

/// Accepted clock skew between a control plane and the relay without a nonce.
pub const MAX_SKEW: Duration = Duration::from_mins(5);
/// Accepted clock skew with a nonce.
pub const NONCE_MAX_SKEW: Duration = Duration::from_secs(60);
/// How long a nonce is remembered: longer than any request with it can be accepted.
pub const NONCE_WINDOW: Duration = Duration::from_secs(120);
/// Nonces are 16 random bytes.
pub const NONCE_LEN: usize = 16;

/// The string a control plane signs; with a nonce it is the fifth line.
#[must_use]
pub fn signing_string(
    method: &str,
    path: &str,
    date: &str,
    content_digest: &str,
    nonce: Option<&str>,
) -> String {
    match nonce {
        Some(nonce) => format!("{method}\n{path}\n{date}\n{content_digest}\n{nonce}"),
        None => format!("{method}\n{path}\n{date}\n{content_digest}"),
    }
}

/// `sha-256=:<base64>:` of a body.
#[must_use]
pub fn content_digest(body: &[u8]) -> String {
    format!("sha-256=:{}:", STANDARD.encode(digest(&SHA256, body)))
}

/// The parts of `Authorization: Signature installation="…", signature="…"`.
#[derive(Debug, PartialEq, Eq)]
pub struct Authorization {
    /// The installation id.
    pub installation: String,
    /// The raw Ed25519 signature.
    pub signature: Vec<u8>,
}

/// Parses the `Authorization` header; parameters may come in any order.
#[must_use]
pub fn parse_authorization(value: &str) -> Option<Authorization> {
    let rest = value.strip_prefix("Signature ")?;
    let mut installation = None;
    let mut signature = None;
    for part in rest.split(',') {
        let (name, value) = part.trim().split_once('=')?;
        let value = value.strip_prefix('"')?.strip_suffix('"')?;
        match name.trim() {
            "installation" => installation = Some(value.to_owned()),
            "signature" => signature = URL_SAFE_NO_PAD.decode(value).ok(),
            _ => {}
        }
    }
    let installation = installation.filter(|i| !i.is_empty() && i.len() <= 200)?;
    Some(Authorization {
        installation,
        signature: signature.filter(|s| s.len() == 64)?,
    })
}

/// Why a request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Missing or malformed `Date`, or outside the skew.
    Date,
    /// `Content-Digest` does not match the body.
    Digest,
    /// Malformed nonce, a nonce seen before, or none where one is required.
    Nonce,
    /// The signature does not verify.
    Signature,
}

/// One signed request, as received.
#[derive(Debug, Clone, Copy)]
pub struct Signed<'a> {
    /// HTTP method.
    pub method: &'a str,
    /// Request path as signed (`/v1/push`).
    pub path: &'a str,
    /// `Date` header.
    pub date: &'a str,
    /// `Content-Digest` header.
    pub content_digest: &'a str,
    /// `X-Opngw-Nonce` header, if any.
    pub nonce: Option<&'a str>,
    /// The body.
    pub body: &'a [u8],
    /// The raw Ed25519 signature.
    pub signature: &'a [u8],
}

/// Checks date, nonce format, digest and signature. Whether the nonce was seen before is the
/// [`NonceGuard`]'s job, after the signature verified.
pub fn verify(public_key: &[u8], request: &Signed<'_>, now: SystemTime) -> Result<(), Refusal> {
    let at = httpdate::parse_http_date(request.date).map_err(|_| Refusal::Date)?;
    let skew = at
        .duration_since(now)
        .or_else(|_| now.duration_since(at))
        .unwrap_or(Duration::MAX);
    let max_skew = if request.nonce.is_some() {
        NONCE_MAX_SKEW
    } else {
        MAX_SKEW
    };
    if skew > max_skew {
        return Err(Refusal::Date);
    }
    if let Some(nonce) = request.nonce
        && URL_SAFE_NO_PAD.decode(nonce).map(|n| n.len()) != Ok(NONCE_LEN)
    {
        return Err(Refusal::Nonce);
    }
    let content_digest_header = request.content_digest.trim();
    if content_digest_header != content_digest(request.body) {
        return Err(Refusal::Digest);
    }
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(
            signing_string(
                request.method,
                request.path,
                request.date,
                content_digest_header,
                request.nonce,
            )
            .as_bytes(),
            request.signature,
        )
        .map_err(|_| Refusal::Signature)
}

/// Nonces seen in the last [`NONCE_WINDOW`], in memory.
#[derive(Debug, Default)]
pub struct NonceGuard {
    seen: Mutex<HashMap<String, SystemTime>>,
}

impl NonceGuard {
    /// True the first time a nonce is seen within the window.
    pub fn first_use(&self, nonce: &str, now: SystemTime) -> bool {
        let mut seen = self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let fresh = |at: &SystemTime| now.duration_since(*at).unwrap_or_default() <= NONCE_WINDOW;
        if seen.len() > 50_000 {
            seen.retain(|_, at| fresh(at));
        }
        if seen.get(nonce).is_some_and(fresh) {
            return false;
        }
        seen.insert(nonce.to_owned(), now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn digest_matches_the_client_vector() {
        // The same vector as opngw-control's push/relay.rs test.
        assert_eq!(
            content_digest(b"{\"hello\": \"world\"}\n"),
            "sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:"
        );
    }

    #[test]
    fn authorization_header_parses() {
        let sig = URL_SAFE_NO_PAD.encode([9u8; 64]);
        let parsed = parse_authorization(&format!(
            "Signature installation=\"inst_1\", signature=\"{sig}\""
        ));
        assert_eq!(
            parsed,
            Some(Authorization {
                installation: "inst_1".into(),
                signature: vec![9; 64]
            })
        );
        assert_eq!(parse_authorization("Bearer x"), None);
        assert_eq!(
            parse_authorization("Signature installation=\"a\", signature=\"short\""),
            None
        );
    }

    #[test]
    fn signatures_dates_and_digests_are_checked() {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .unwrap_or_else(|_| panic!("keygen"));
        let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap_or_else(|_| panic!("key"));
        let body = br#"{"relay_token":"x"}"#;
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(784_111_777);
        let date = "Sun, 06 Nov 1994 08:49:37 GMT";
        let digest = content_digest(body);
        let sig = key.sign(signing_string("POST", "/v1/push", date, &digest, None).as_bytes());
        let public = key.public_key().as_ref();
        let check = |date: &str, digest: &str, body: &[u8], now| {
            verify(
                public,
                &Signed {
                    method: "POST",
                    path: "/v1/push",
                    date,
                    content_digest: digest,
                    nonce: None,
                    body,
                    signature: sig.as_ref(),
                },
                now,
            )
        };
        assert_eq!(check(date, &digest, body, now), Ok(()));
        assert_eq!(
            check(date, &digest, body, now + Duration::from_secs(301)),
            Err(Refusal::Date)
        );
        assert_eq!(check("yesterday", &digest, body, now), Err(Refusal::Date));
        assert_eq!(check(date, &digest, b"{}", now), Err(Refusal::Digest));
        let other = content_digest(b"{}");
        assert_eq!(check(date, &other, b"{}", now), Err(Refusal::Signature));

        // With a nonce: fifth line, 60 s skew, 16 bytes.
        let nonce = URL_SAFE_NO_PAD.encode([5u8; NONCE_LEN]);
        let signed = key.sign(
            signing_string("POST", "/v1/push", date, &digest, Some(&nonce)).as_bytes(),
        );
        let with = |nonce: &str, sig: &[u8], now| {
            verify(
                public,
                &Signed {
                    method: "POST",
                    path: "/v1/push",
                    date,
                    content_digest: &digest,
                    nonce: Some(nonce),
                    body,
                    signature: sig,
                },
                now,
            )
        };
        assert_eq!(with(&nonce, signed.as_ref(), now), Ok(()));
        assert_eq!(
            with(&nonce, signed.as_ref(), now + Duration::from_secs(61)),
            Err(Refusal::Date)
        );
        assert_eq!(with("short", signed.as_ref(), now), Err(Refusal::Nonce));
        assert_eq!(
            with(&nonce, sig.as_ref(), now),
            Err(Refusal::Signature),
            "a four-line signature does not cover the nonce"
        );

        let guard = NonceGuard::default();
        assert!(guard.first_use(&nonce, now));
        assert!(!guard.first_use(&nonce, now + Duration::from_secs(119)));
        assert!(guard.first_use(&nonce, now + Duration::from_secs(400)));
    }
}
