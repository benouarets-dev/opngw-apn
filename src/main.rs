//! `opngw-apn` serves the relay; `opngw-apn seal-key <file>` writes a new seal key;
//! `opngw-apn block|unblock <installation id>` stops or allows an installation.

use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use opngw_apn::api::{Relay, router};
use opngw_apn::apns::Apns;
use opngw_apn::config::Config;
use opngw_apn::seal::Sealer;
use opngw_apn::store::Store;

const USAGE: &str = "usage: opngw-apn [serve] | seal-key <file> | block <installation id> | unblock <installation id>";

fn write_seal_key(path: &Path) -> Result<(), String> {
    let key: [u8; 32] = Sealer::new(&[0; 32]).random()?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .and_then(|mut f| f.write_all(&key))
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn database() -> std::path::PathBuf {
    std::env::var("OPNGW_APN_DATABASE")
        .unwrap_or_else(|_| "/var/lib/opngw-apn/relay.sqlite3".into())
        .into()
}

async fn serve() -> Result<(), String> {
    let config = Config::from_env()?;
    let store = Store::open(&config.database)?;
    let sealer = Sealer::from_file(&config.seal_key_file)?;
    let apns = Apns::new(
        config.apns_key_file.clone(),
        config.apns_key_id.clone(),
        config.apns_team_id.clone(),
        config.apns_endpoint.clone(),
    );
    apns.check_key()?;
    let relay = Arc::new(
        Relay::new(
            store,
            sealer,
            apns,
            config.topics.clone(),
            config.trust_forwarded,
        )
        .with_require_nonce(config.require_nonce),
    );
    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .map_err(|e| format!("{}: {e}", config.listen))?;
    tracing::info!(listen = %config.listen, topics = ?config.topics, "opngw-apn listening");
    axum::serve(
        listener,
        router(relay).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
    .map_err(|e| e.to_string())
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("OPNGW_APN_LOG")
                .unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] | ["serve"] => serve().await,
        ["seal-key", file] => write_seal_key(Path::new(file)),
        [action @ ("block" | "unblock"), id] => Store::open(&database())
            .and_then(|store| store.set_blocked(id, *action == "block"))
            .and_then(|found| {
                if found {
                    println!("{id}: {action}ed");
                    Ok(())
                } else {
                    Err(format!("no installation {id}"))
                }
            }),
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("opngw-apn: {e}");
            ExitCode::FAILURE
        }
    }
}
