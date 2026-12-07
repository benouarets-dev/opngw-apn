//! Configuration from the environment. Keys are configured as paths only; their content is read
//! where it is used and never logged.

use std::net::SocketAddr;
use std::path::PathBuf;

/// Everything the relay needs to run.
#[derive(Clone)]
pub struct Config {
    /// Address to listen on (`OPNGW_APN_LISTEN`, default `0.0.0.0:8080`).
    pub listen: SocketAddr,
    /// SQLite database of installations (`OPNGW_APN_DATABASE`).
    pub database: PathBuf,
    /// The APNs provider key, a `.p8` PKCS#8 PEM file (`OPNGW_APN_KEY_FILE`).
    pub apns_key_file: PathBuf,
    /// The key's id (`OPNGW_APN_KEY_ID`).
    pub apns_key_id: String,
    /// The Apple developer team id (`OPNGW_APN_TEAM_ID`).
    pub apns_team_id: String,
    /// Bundle ids devices may register for (`OPNGW_APN_TOPIC`, comma-separated).
    pub topics: Vec<String>,
    /// The 32-byte key that seals relay tokens (`OPNGW_APN_SEAL_KEY_FILE`).
    pub seal_key_file: PathBuf,
    /// APNs base URL override for tests (`OPNGW_APN_ENDPOINT`); unset picks Apple's by environment.
    pub apns_endpoint: Option<String>,
    /// Take the client address from the last `X-Forwarded-For` hop (`OPNGW_APN_TRUST_FORWARDED=1`),
    /// for running behind opngw's gateway. Only used for rate limits, never stored.
    pub trust_forwarded: bool,
    /// Refuse pushes without `X-Opngw-Nonce` (`OPNGW_APN_REQUIRE_NONCE=1`), once every control
    /// plane sends one.
    pub require_nonce: bool,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("listen", &self.listen)
            .field("database", &self.database)
            .field("apns_key_id", &self.apns_key_id)
            .field("topics", &self.topics)
            .finish_non_exhaustive()
    }
}

fn required(name: &str) -> Result<String, String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("{name} is not set"))
}

impl Config {
    /// Reads the configuration from the environment.
    pub fn from_env() -> Result<Self, String> {
        let listen = std::env::var("OPNGW_APN_LISTEN")
            .unwrap_or_else(|_| "0.0.0.0:8080".into())
            .parse()
            .map_err(|e| format!("OPNGW_APN_LISTEN: {e}"))?;
        let topics: Vec<String> = required("OPNGW_APN_TOPIC")?
            .split(',')
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
            .collect();
        if topics.is_empty() {
            return Err("OPNGW_APN_TOPIC names no bundle id".into());
        }
        Ok(Self {
            listen,
            database: std::env::var("OPNGW_APN_DATABASE")
                .unwrap_or_else(|_| "/var/lib/opngw-apn/relay.sqlite3".into())
                .into(),
            apns_key_file: required("OPNGW_APN_KEY_FILE")?.into(),
            apns_key_id: required("OPNGW_APN_KEY_ID")?,
            apns_team_id: required("OPNGW_APN_TEAM_ID")?,
            topics,
            seal_key_file: required("OPNGW_APN_SEAL_KEY_FILE")?.into(),
            apns_endpoint: std::env::var("OPNGW_APN_ENDPOINT")
                .ok()
                .filter(|v| !v.is_empty()),
            trust_forwarded: std::env::var("OPNGW_APN_TRUST_FORWARDED").as_deref() == Ok("1"),
            require_nonce: std::env::var("OPNGW_APN_REQUIRE_NONCE").as_deref() == Ok("1"),
        })
    }
}
