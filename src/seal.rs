//! Relay tokens: the device's APNs token, its environment, its topic (bundle id) and the relay
//! installation of the control plane it belongs to, sealed with XChaCha20-Poly1305 under the
//! relay's key. The relay stores none of it; a token is opened on each push, and only the
//! installation sealed into it may push with it. Whoever holds a relay token learns nothing from it.

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ring::rand::{SecureRandom, SystemRandom};

/// Version byte in front of every token, so the format can change later.
const VERSION: u8 = 1;
/// Binds the ciphertext to its purpose.
const AAD: &[u8] = b"opngw-apn relay token v1";
const NONCE_LEN: usize = 24;
/// Length of [`Device::key`].
pub const DEVICE_KEY_LEN: usize = 16;

/// The APNs environment of a device token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Environment {
    /// `api.sandbox.push.apple.com`: development builds.
    Sandbox,
    /// `api.push.apple.com`: `TestFlight` and App Store builds.
    Production,
}

impl Environment {
    /// Parses `sandbox` or `production`.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "sandbox" => Some(Self::Sandbox),
            "production" => Some(Self::Production),
            _ => None,
        }
    }
}

/// What a relay token holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// The APNs device token (raw bytes, sent to Apple in hex).
    pub token: Vec<u8>,
    /// Which APNs endpoint the token belongs to.
    pub environment: Environment,
    /// The bundle id the token was issued for (the APNs topic).
    pub topic: String,
    /// The relay installation (control plane) that may push with this token.
    pub installation: String,
}

/// Seals and opens relay tokens.
pub struct Sealer {
    cipher: XChaCha20Poly1305,
    /// HMAC-SHA256 key for device keys, derived from the seal key with its own label.
    device_mac: ring::hmac::Key,
    rng: SystemRandom,
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sealer")
    }
}

impl Sealer {
    /// A sealer with a 32-byte key.
    #[must_use]
    pub fn new(key: &[u8; 32]) -> Self {
        let derive = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
        let device_secret = ring::hmac::sign(&derive, b"opngw-apn device key v1");
        Self {
            cipher: XChaCha20Poly1305::new(key.into()),
            device_mac: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, device_secret.as_ref()),
            rng: SystemRandom::new(),
        }
    }

    /// Loads the key file: 32 raw bytes, or their base64 (standard or URL-safe) on one line.
    /// Errors name the file, never its content.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let bytes = std::fs::read(path)
            .map_err(|e| format!("OPNGW_APN_SEAL_KEY_FILE {}: {e}", path.display()))?;
        let key: Vec<u8> = if bytes.len() == 32 {
            bytes
        } else {
            let text = String::from_utf8_lossy(&bytes);
            let text = text.trim();
            STANDARD
                .decode(text)
                .or_else(|_| URL_SAFE_NO_PAD.decode(text.trim_end_matches('=')))
                .unwrap_or_default()
        };
        let key: [u8; 32] = key.try_into().map_err(|_| {
            format!(
                "OPNGW_APN_SEAL_KEY_FILE {}: not a 32-byte key (raw or base64)",
                path.display()
            )
        })?;
        Ok(Self::new(&key))
    }

    /// A stable key for per-device rate limits: HMAC-SHA256 of the APNs token under a secret
    /// derived from the seal key, truncated. Without the relay's secret it can neither be linked
    /// to a token nor guessed; it is kept in memory only.
    #[must_use]
    pub fn device_key(&self, device: &Device) -> [u8; DEVICE_KEY_LEN] {
        let tag = ring::hmac::sign(&self.device_mac, &device.token);
        let mut key = [0; DEVICE_KEY_LEN];
        key.copy_from_slice(&tag.as_ref()[..DEVICE_KEY_LEN]);
        key
    }

    /// Random bytes from the system.
    pub fn random<const N: usize>(&self) -> Result<[u8; N], String> {
        let mut out = [0u8; N];
        self.rng
            .fill(&mut out)
            .map_err(|_| "no system randomness".to_owned())?;
        Ok(out)
    }

    /// Seals a device into a relay token (base64url, no padding).
    pub fn seal(&self, device: &Device) -> Result<String, String> {
        let topic = device.topic.as_bytes();
        let topic_len = u8::try_from(topic.len()).map_err(|_| "topic too long".to_owned())?;
        let installation = device.installation.as_bytes();
        let installation_len =
            u8::try_from(installation.len()).map_err(|_| "installation id too long".to_owned())?;
        let mut plain =
            Vec::with_capacity(3 + installation.len() + topic.len() + device.token.len());
        plain.push(match device.environment {
            Environment::Sandbox => 0,
            Environment::Production => 1,
        });
        plain.push(installation_len);
        plain.extend_from_slice(installation);
        plain.push(topic_len);
        plain.extend_from_slice(topic);
        plain.extend_from_slice(&device.token);

        let nonce: [u8; NONCE_LEN] = self.random()?;
        let sealed = self
            .cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: AAD,
                },
            )
            .map_err(|_| "cannot seal the relay token".to_owned())?;
        let mut out = Vec::with_capacity(1 + NONCE_LEN + sealed.len());
        out.push(VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        Ok(URL_SAFE_NO_PAD.encode(out))
    }

    /// Opens a relay token; `None` for anything this relay did not seal.
    #[must_use]
    pub fn open(&self, token: &str) -> Option<Device> {
        if token.len() > 1024 {
            return None;
        }
        let raw = URL_SAFE_NO_PAD.decode(token).ok()?;
        let (&version, rest) = raw.split_first()?;
        if version != VERSION || rest.len() < NONCE_LEN {
            return None;
        }
        let (nonce, sealed) = rest.split_at(NONCE_LEN);
        let plain = self
            .cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: sealed,
                    aad: AAD,
                },
            )
            .ok()?;
        let (&environment, rest) = plain.split_first()?;
        let environment = match environment {
            0 => Environment::Sandbox,
            1 => Environment::Production,
            _ => return None,
        };
        let (installation, rest) = take_prefixed(rest)?;
        let (topic, token) = take_prefixed(rest)?;
        if token.is_empty() {
            return None;
        }
        Some(Device {
            token: token.to_vec(),
            environment,
            topic: String::from_utf8(topic.to_vec()).ok()?,
            installation: String::from_utf8(installation.to_vec()).ok()?,
        })
    }
}

/// Splits a one-byte length prefix and its bytes off the front.
fn take_prefixed(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&len, rest) = bytes.split_first()?;
    let len = usize::from(len);
    (rest.len() >= len).then(|| rest.split_at(len))
}

/// Decodes a hex APNs device token (32 to 100 bytes).
#[must_use]
pub fn decode_device_token(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) || !(64..=200).contains(&hex.len()) {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Lower-case hex, as APNs expects in the request path.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device() -> Device {
        Device {
            token: decode_device_token(&"ab".repeat(32)).unwrap_or_default(),
            environment: Environment::Production,
            topic: "com.opngw.app".into(),
            installation: "inst_abc".into(),
        }
    }

    #[test]
    fn tokens_round_trip_and_differ_each_time() {
        let sealer = Sealer::new(&[1; 32]);
        let a = sealer.seal(&device()).unwrap_or_default();
        let b = sealer.seal(&device()).unwrap_or_default();
        assert_ne!(a, b, "random nonce per token");
        assert_eq!(sealer.open(&a), Some(device()));
        assert!(!a.contains("abab"), "the APNs token is not visible");
        assert_eq!(sealer.device_key(&device()), sealer.device_key(&device()));
    }

    #[test]
    fn device_keys_depend_on_the_relay_secret() {
        let a = Sealer::new(&[1; 32]);
        let b = Sealer::new(&[2; 32]);
        assert_ne!(a.device_key(&device()), b.device_key(&device()));
        let mut other = device();
        other.token[0] ^= 1;
        assert_ne!(a.device_key(&device()), a.device_key(&other));
        let plain = ring::digest::digest(&ring::digest::SHA256, &device().token);
        assert_ne!(
            &a.device_key(&device())[..],
            &plain.as_ref()[..DEVICE_KEY_LEN]
        );
    }

    #[test]
    fn foreign_or_tampered_tokens_do_not_open() {
        let sealer = Sealer::new(&[1; 32]);
        let token = sealer.seal(&device()).unwrap_or_default();
        assert_eq!(Sealer::new(&[2; 32]).open(&token), None);
        let mut raw = URL_SAFE_NO_PAD.decode(&token).unwrap_or_default();
        if let Some(last) = raw.last_mut() {
            *last ^= 1;
        }
        assert_eq!(sealer.open(&URL_SAFE_NO_PAD.encode(raw)), None);
        assert_eq!(sealer.open("not a token"), None);
        assert_eq!(sealer.open(""), None);
    }

    #[test]
    fn device_tokens_are_hex() {
        assert_eq!(
            decode_device_token(&"0f".repeat(32)).map(|t| t.len()),
            Some(32)
        );
        assert_eq!(decode_device_token("abc"), None);
        assert_eq!(decode_device_token(&"zz".repeat(32)), None);
        assert_eq!(encode_hex(&[0, 255, 16]), "00ff10");
    }
}
