//! `portcullis broker` and `portcullis secret`.
//!
//! The broker is its own process (ADR-0006): it is the only process that opens
//! the secret store. `secret` manages that store. Secret values are read from
//! stdin, never from the command line, where other users can see them in the
//! process list.

use std::io::Read;
use std::path::Path;

use anyhow::{Context, bail};
use pc_broker::config::BrokerConfig;
use pc_broker::relay::Relay;
use pc_broker::{EncryptedFileStore, SecretStore};
use tracing::warn;
use zeroize::Zeroizing;

/// Load a broker config. Unknown keys warn, or fail under `strict` (§8).
pub fn load(path: &Path, strict: bool) -> anyhow::Result<BrokerConfig> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading broker config {}", path.display()))?;
    let de = toml::Deserializer::new(&text);
    let mut unknown = Vec::new();
    let config: BrokerConfig = serde_ignored::deserialize(de, |p| unknown.push(p.to_string()))
        .with_context(|| format!("interpreting {}", path.display()))?;
    if !unknown.is_empty() {
        if strict {
            bail!(
                "unknown config keys under --strict-config: {}",
                unknown.join(", ")
            );
        }
        for key in &unknown {
            warn!(key = %key, "unknown config key ignored");
        }
    }
    Ok(config)
}

fn env_secret(var: &str, what: &str) -> anyhow::Result<Zeroizing<String>> {
    let value = Zeroizing::new(
        std::env::var(var).with_context(|| format!("{what} env var {var:?} is not set"))?,
    );
    if value.is_empty() {
        bail!("{what} env var {var:?} is empty");
    }
    Ok(value)
}

fn open_store(config: &BrokerConfig) -> anyhow::Result<EncryptedFileStore> {
    let passphrase = env_secret(&config.store.passphrase_env, "store passphrase")?;
    EncryptedFileStore::open(&config.store.path, &passphrase)
        .with_context(|| format!("opening secret store {}", config.store.path.display()))
}

/// Run the broker until it exits.
pub async fn serve(config: BrokerConfig) -> anyhow::Result<()> {
    let key = env_secret(&config.server.key_env, "broker key")?;
    let store = open_store(&config)?;
    let relay = Relay::new(
        &config,
        Zeroizing::new(key.as_bytes().to_vec()),
        Box::new(store),
    )
    .context("broker configuration")?;
    relay.serve().await.context("broker relay exited")
}

/// Create an empty store at the configured path.
pub fn secret_init(config: &BrokerConfig) -> anyhow::Result<()> {
    let passphrase = env_secret(&config.store.passphrase_env, "store passphrase")?;
    EncryptedFileStore::create(&config.store.path, &passphrase)
        .with_context(|| format!("creating secret store {}", config.store.path.display()))?;
    eprintln!("created {}", config.store.path.display());
    Ok(())
}

/// Store the value read from stdin under `name`. One trailing newline is
/// dropped, so `echo value | portcullis secret put name` stores `value`.
pub fn secret_put(config: &BrokerConfig, name: &str) -> anyhow::Result<()> {
    let mut value = Zeroizing::new(String::new());
    std::io::stdin()
        .read_to_string(&mut value)
        .context("reading the secret value from stdin")?;
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    if value.is_empty() {
        bail!("no secret value on stdin");
    }
    open_store(config)?.put(name, value)?;
    eprintln!("stored {name:?}");
    Ok(())
}

/// List secret names, never values.
pub fn secret_list(config: &BrokerConfig) -> anyhow::Result<()> {
    for name in open_store(config)?.names()? {
        println!("{name}");
    }
    Ok(())
}

pub fn secret_delete(config: &BrokerConfig, name: &str) -> anyhow::Result<()> {
    open_store(config)?.delete(name)?;
    eprintln!("deleted {name:?}");
    Ok(())
}
