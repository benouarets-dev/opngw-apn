//! Request signatures of control planes (ADR-0163 §3, the client is opngw-control's
//! `push/relay.rs`): Ed25519 over `METHOD\nPATH\nDate\nContent-Digest`, the digest being
//! `sha-256=:<base64 of SHA-256(body)>:` (RFC 9530), the date an IMF-fixdate within ±5 minutes.
//!
//! There is no replay guard: the wire format has no nonce and the date has one-second resolution,
//! so two legitimate pushes to one device within a second are byte-identical. A replayed request
//! can only repeat the same content-free alert within the skew, and the per-device rate limit
//! bounds that.

use std::time::{Duration, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::digest::{SHA256, digest};
use ring::signature::{ED25519, UnparsedPublicKey};

/// Accepted clock skew between a control plane and the relay.
pub const MAX_SKEW: Duration = Duration::from_mins(5);

/// The string a control plane signs.
#[must_use]
pub fn signing_string(method: &str, path: &str, date: &str, content_digest: &str) -> String {
    format!("{method}\n{path}\n{date}\n{content_digest}")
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
    /// The signature does not verify.
    Signature,
}

/// Checks date, digest and signature of a request.
#[allow(clippy::too_many_arguments)] // the parts of one signed request, kept flat for clarity
pub fn verify(
    public_key: &[u8],
    method: &str,
    path: &str,
    date: &str,
    content_digest_header: &str,
    body: &[u8],
    signature: &[u8],
    now: SystemTime,
) -> Result<(), Refusal> {
    let at = httpdate::parse_http_date(date).map_err(|_| Refusal::Date)?;
    let skew = at
        .duration_since(now)
        .or_else(|_| now.duration_since(at))
        .unwrap_or(Duration::MAX);
    if skew > MAX_SKEW {
        return Err(Refusal::Date);
    }
    if content_digest_header.trim() != content_digest(body) {
        return Err(Refusal::Digest);
    }
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(
            signing_string(method, path, date, content_digest_header.trim()).as_bytes(),
            signature,
        )
        .map_err(|_| Refusal::Signature)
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
        let sig = key.sign(signing_string("POST", "/v1/push", date, &digest).as_bytes());
        let public = key.public_key().as_ref();
        let check = |date: &str, digest: &str, body: &[u8], now| {
            verify(
                public,
                "POST",
                "/v1/push",
                date,
                digest,
                body,
                sig.as_ref(),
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
    }
}
