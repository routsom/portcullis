//! Broker process configuration, typically parsed from `broker.toml`.
//!
//! The broker owns everything a credential touches: the secret store, the
//! upstream URLs credentials are sent to, and the egress allowlist those URLs
//! must pass (ADR-0006). The edge names a brokered upstream and nothing more.
//! As in the edge, secret *values* are never written here: the store
//! passphrase and the edge-to-broker key are read from named environment
//! variables, and credentials live in the encrypted store.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Top-level broker configuration.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrokerConfig {
    pub server: BrokerServerConfig,
    pub store: StoreConfig,
    /// Destinations credentials may be sent to. Fail-closed: empty allows
    /// nothing, and every upstream URL and token endpoint must match a rule.
    #[serde(default)]
    pub egress: EgressConfig,
    #[serde(default)]
    pub upstream: Vec<BrokeredUpstreamConfig>,
    #[serde(default)]
    pub telemetry: BrokerTelemetryConfig,
}

/// Where the broker listens for the edge.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrokerServerConfig {
    /// Loopback socket address, e.g. `127.0.0.1:8090`. Anything else is
    /// refused until edge-to-broker mTLS exists (ADR-0006).
    pub bind: String,
    /// Env var holding the shared edge-to-broker key.
    pub key_env: String,
}

/// The encrypted secret store (ADR-0004).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoreConfig {
    pub path: PathBuf,
    /// Env var holding the store passphrase.
    pub passphrase_env: String,
}

/// Egress allowlist rules in their string form: `example.com`,
/// `*.example.com`, or a CIDR such as `127.0.0.1/32`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EgressConfig {
    #[serde(default)]
    pub allow: Vec<String>,
}

/// An upstream the broker calls on the edge's behalf.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrokeredUpstreamConfig {
    /// Name the edge uses. Letters, digits, `.`, `_` and `-` only, because it
    /// is a path segment on the relay API.
    pub name: String,
    /// Full URL of the upstream MCP endpoint.
    pub url: String,
    pub credential: CredentialConfig,
}

/// How the broker authenticates to one upstream.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CredentialConfig {
    /// A header whose value is a stored secret, e.g. an API key or PAT.
    Static {
        /// Header to set, e.g. `authorization`.
        header: String,
        /// Name of the secret in the store.
        secret: String,
        /// Prepended to the secret, e.g. `Bearer `.
        #[serde(default)]
        prefix: String,
    },
    /// An OAuth 2 refresh token, exchanged for short-lived access tokens with
    /// the refresh-token grant (RFC 6749 §6) and sent as `Authorization:
    /// Bearer`. A rotated refresh token is written back to the store.
    OauthRefresh {
        /// The authorization server's token endpoint.
        token_url: String,
        /// The public client id the refresh token was issued to.
        client_id: String,
        /// Name of the secret holding the current refresh token.
        refresh_secret: String,
        /// RFC 8707 resource indicator, if the authorization server wants one.
        #[serde(default)]
        resource: Option<String>,
        /// Scope to request, if narrower than the original grant.
        #[serde(default)]
        scope: Option<String>,
    },
}

/// Local-only logging (Directive #8).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrokerTelemetryConfig {
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

impl Default for BrokerTelemetryConfig {
    fn default() -> Self {
        Self {
            log_level: default_log_level(),
        }
    }
}

fn default_log_level() -> String {
    "info".to_string()
}

/// Whether `name` is usable as a relay path segment.
#[must_use]
pub fn is_valid_upstream_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && name != "."
        && name != ".."
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_credential_kinds() {
        let cfg: BrokerConfig = toml::from_str(
            r#"
            [server]
            bind = "127.0.0.1:8090"
            key_env = "K"
            [store]
            path = "s.pcs"
            passphrase_env = "P"
            [egress]
            allow = ["localhost"]
            [[upstream]]
            name = "gh"
            url = "http://localhost:1/mcp"
            credential = { kind = "static", header = "authorization", secret = "pat", prefix = "Bearer " }
            [[upstream]]
            name = "ao"
            url = "http://localhost:2/mcp"
            [upstream.credential]
            kind = "oauth_refresh"
            token_url = "http://localhost:3/token"
            client_id = "c"
            refresh_secret = "rt"
            resource = "http://localhost:2/mcp"
            "#,
        )
        .unwrap();
        assert!(matches!(
            cfg.upstream[0].credential,
            CredentialConfig::Static { .. }
        ));
        assert!(matches!(
            cfg.upstream[1].credential,
            CredentialConfig::OauthRefresh { scope: None, .. }
        ));
    }

    #[test]
    fn rejects_unknown_credential_kind() {
        let r: Result<CredentialConfig, _> = toml::from_str(r#"kind = "magic""#);
        assert!(r.is_err());
    }

    #[test]
    fn upstream_names_are_path_safe() {
        for ok in ["ao", "auto-ontology", "a.b_c-1"] {
            assert!(is_valid_upstream_name(ok), "{ok}");
        }
        for bad in ["", ".", "..", "a/b", "a b", "a%2f", &"x".repeat(65)] {
            assert!(!is_valid_upstream_name(bad), "{bad}");
        }
    }
}
