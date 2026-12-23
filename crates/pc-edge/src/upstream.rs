//! Upstream connection pool.
//!
//! The edge connects to upstream MCP servers over Streamable HTTP only. It
//! cannot spawn a process, so it never launches a stdio server itself
//! (Directive #1; see `docs/adr/0003-m0-upstream-over-http.md`). A single
//! [`reqwest::Client`] is shared across all requests, giving connection pooling
//! and HTTP/2 multiplexing for free, which the latency budget depends on
//! (CLAUDE.md §5 row #1).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use crate::config::UpstreamConfig;
use crate::error::EdgeError;

/// The Streamable HTTP session header, on both the client and upstream side.
pub const SESSION_HEADER: &str = "mcp-session-id";

/// Set by the broker on responses it produced itself (a bad broker key, an
/// unknown upstream, an unavailable credential), as opposed to responses it
/// relayed. Mirrors `pc_broker::relay::BROKER_ERROR_HEADER`.
pub const BROKER_ERROR_HEADER: &str = "x-portcullis-broker-error";

/// The broker's own error code, if `resp` came from the broker rather than
/// through it. Only meaningful for brokered upstreams: a direct upstream does
/// not get to declare itself the broker.
#[must_use]
pub fn broker_error(resp: &reqwest::Response) -> Option<&str> {
    resp.headers()
        .get(BROKER_ERROR_HEADER)
        .and_then(|v| v.to_str().ok())
}

/// Longest upstream session id the edge will carry. The spec allows only
/// visible ASCII and sets no length; the cap stops an upstream from inflating
/// every client token.
pub const MAX_UPSTREAM_SESSION_LEN: usize = 512;

/// An upstream response named a session id the edge will not carry.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("upstream sent an invalid session id")]
pub struct InvalidUpstreamSession;

/// The session id an upstream response names, if any. The value comes from the
/// upstream, so it is checked before the edge carries it anywhere: visible
/// ASCII only (the spec's rule) and at most [`MAX_UPSTREAM_SESSION_LEN`] bytes.
pub fn upstream_session_id(
    resp: &reqwest::Response,
) -> Result<Option<String>, InvalidUpstreamSession> {
    let Some(raw) = resp.headers().get(SESSION_HEADER) else {
        return Ok(None);
    };
    let id = raw.as_bytes();
    if id.is_empty()
        || id.len() > MAX_UPSTREAM_SESSION_LEN
        || !id.iter().all(|b| (0x21..=0x7e).contains(b))
    {
        return Err(InvalidUpstreamSession);
    }
    String::from_utf8(id.to_vec())
        .map(Some)
        .map_err(|_| InvalidUpstreamSession)
}

/// Where the edge sends one upstream's calls.
#[derive(Clone)]
struct Endpoint {
    /// The upstream itself, or the broker's relay URL for it.
    url: String,
    /// The broker key, for brokered upstreams. This authenticates the edge to
    /// the broker; it is not a credential for any upstream.
    broker_key: Option<Arc<str>>,
}

/// How the edge reaches the broker (ADR-0006).
#[derive(Clone)]
pub struct BrokerLink {
    base_url: String,
    key: Arc<str>,
}

impl std::fmt::Debug for BrokerLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render the key.
        f.debug_struct("BrokerLink")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

impl BrokerLink {
    /// A link to the broker at `base_url`, which must be loopback: the link
    /// has no TLS yet, so the key must not cross a network.
    pub fn new(base_url: &str, key: &str) -> Result<Self, EdgeError> {
        let url = reqwest::Url::parse(base_url)
            .map_err(|_| EdgeError::Config(format!("broker.url {base_url:?} is not a URL")))?;
        let loopback = match url.host_str() {
            Some("localhost") => true,
            Some(h) => h
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback()),
            None => false,
        };
        if url.scheme() != "http" || !loopback {
            return Err(EdgeError::Config(
                "broker.url must be http on a loopback address (ADR-0006)".to_string(),
            ));
        }
        if key.is_empty() {
            return Err(EdgeError::Config("the broker key is empty".to_string()));
        }
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            key: Arc::from(key),
        })
    }
}

/// Whether `name` can be a path segment on the broker's relay API. Mirrors
/// `pc_broker::config::is_valid_upstream_name`, which the broker enforces.
fn is_relay_safe(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && name != "."
        && name != ".."
}

/// A pool of named upstream endpoints behind a shared HTTP client.
#[derive(Clone)]
pub struct UpstreamPool {
    client: reqwest::Client,
    endpoints: HashMap<String, Endpoint>,
}

impl std::fmt::Debug for UpstreamPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamPool")
            .field("endpoints", &self.endpoints.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl UpstreamPool {
    /// Build the pool from directly reached upstreams. A brokered upstream is
    /// a configuration error here; use [`UpstreamPool::with_broker`].
    pub fn from_config(upstreams: &[UpstreamConfig]) -> Result<Self, EdgeError> {
        Self::with_broker(upstreams, None)
    }

    /// Build the pool, routing brokered upstreams through `broker`.
    pub fn with_broker(
        upstreams: &[UpstreamConfig],
        broker: Option<&BrokerLink>,
    ) -> Result<Self, EdgeError> {
        let client = reqwest::Client::builder()
            // Pool idle connections so multi-turn workloads reuse them.
            .pool_idle_timeout(Duration::from_secs(90))
            .build()
            .map_err(EdgeError::Upstream)?;
        let mut endpoints = HashMap::new();
        for u in upstreams {
            let endpoint = match (&u.url, u.brokered) {
                (Some(url), false) => Endpoint {
                    url: url.clone(),
                    broker_key: None,
                },
                (None, true) => {
                    let link = broker.ok_or_else(|| {
                        EdgeError::Config(format!(
                            "upstream {:?} is brokered but no [broker] is configured",
                            u.name
                        ))
                    })?;
                    if !is_relay_safe(&u.name) {
                        return Err(EdgeError::Config(format!(
                            "brokered upstream name {:?} may use only letters, digits, \
                             '.', '_' and '-'",
                            u.name
                        )));
                    }
                    Endpoint {
                        url: format!("{}/relay/{}", link.base_url, u.name),
                        broker_key: Some(Arc::clone(&link.key)),
                    }
                }
                (Some(_), true) => {
                    return Err(EdgeError::Config(format!(
                        "upstream {:?} is brokered, so its url belongs in the broker's \
                         config, not here",
                        u.name
                    )));
                }
                (None, false) => {
                    return Err(EdgeError::Config(format!(
                        "upstream {:?} needs a url (or brokered = true)",
                        u.name
                    )));
                }
            };
            if endpoints.insert(u.name.clone(), endpoint).is_some() {
                return Err(EdgeError::Config(format!(
                    "upstream {:?} is listed twice",
                    u.name
                )));
            }
        }
        Ok(Self { client, endpoints })
    }

    /// Where the edge sends a named upstream's calls: the upstream itself, or
    /// the broker's relay URL for it.
    #[must_use]
    pub fn url(&self, name: &str) -> Option<&str> {
        self.endpoints.get(name).map(|e| e.url.as_str())
    }

    /// Whether a named upstream goes through the broker.
    #[must_use]
    pub fn is_brokered(&self, name: &str) -> bool {
        self.endpoints
            .get(name)
            .is_some_and(|e| e.broker_key.is_some())
    }

    fn endpoint(&self, name: &str) -> Result<&Endpoint, EdgeError> {
        self.endpoints
            .get(name)
            .ok_or_else(|| EdgeError::UnknownUpstream(name.to_string()))
    }

    /// Forward a JSON-RPC frame to an upstream and return the raw response for
    /// the caller to relay. The body is sent verbatim; the response is *not*
    /// buffered here - callers stream it (CLAUDE.md §5 row #1 "streaming relayed,
    /// never buffered").
    ///
    /// `upstream_session` is the upstream's own session id, recovered from a
    /// verified session token; it is never a value the client supplied directly.
    pub async fn forward(
        &self,
        name: &str,
        body: Bytes,
        accept: Option<&str>,
        upstream_session: Option<&str>,
    ) -> Result<reqwest::Response, EdgeError> {
        let endpoint = self.endpoint(name)?;
        let mut req = self
            .client
            .post(&endpoint.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body);
        if let Some(key) = &endpoint.broker_key {
            req = req.bearer_auth(key);
        }
        if let Some(id) = upstream_session {
            req = req.header(SESSION_HEADER, id);
        }
        // Relay the client's Accept so the upstream can choose JSON vs SSE.
        if let Some(accept) = accept {
            req = req.header(reqwest::header::ACCEPT, accept);
        } else {
            req = req.header(
                reqwest::header::ACCEPT,
                "application/json, text/event-stream",
            );
        }
        req.send().await.map_err(EdgeError::Upstream)
    }

    /// Ask an upstream to end one of its sessions (Streamable HTTP `DELETE`).
    /// The caller relays the status: an upstream that does not allow clients to
    /// end sessions answers 405, which the client is expected to accept.
    pub async fn terminate(
        &self,
        name: &str,
        upstream_session: &str,
    ) -> Result<reqwest::Response, EdgeError> {
        let endpoint = self.endpoint(name)?;
        let mut req = self
            .client
            .delete(&endpoint.url)
            .header(SESSION_HEADER, upstream_session);
        if let Some(key) = &endpoint.broker_key {
            req = req.bearer_auth(key);
        }
        req.send().await.map_err(EdgeError::Upstream)
    }

    #[must_use]
    pub fn names(&self) -> Vec<&str> {
        self.endpoints.keys().map(String::as_str).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool() -> UpstreamPool {
        UpstreamPool::from_config(&[UpstreamConfig::direct(
            "default",
            "http://127.0.0.1:9090/mcp",
        )])
        .unwrap()
    }

    fn link() -> BrokerLink {
        BrokerLink::new("http://127.0.0.1:8090/", "broker-key").unwrap()
    }

    #[test]
    fn url_resolves_known_upstream() {
        assert_eq!(pool().url("default"), Some("http://127.0.0.1:9090/mcp"));
        assert!(!pool().is_brokered("default"));
    }

    #[test]
    fn url_is_none_for_unknown_upstream() {
        assert_eq!(pool().url("missing"), None);
    }

    #[test]
    fn brokered_upstream_goes_to_the_relay() {
        let p =
            UpstreamPool::with_broker(&[UpstreamConfig::brokered("ao")], Some(&link())).unwrap();
        assert_eq!(p.url("ao"), Some("http://127.0.0.1:8090/relay/ao"));
        assert!(p.is_brokered("ao"));
    }

    #[test]
    fn brokered_upstream_needs_a_broker() {
        assert!(UpstreamPool::from_config(&[UpstreamConfig::brokered("ao")]).is_err());
    }

    #[test]
    fn upstream_must_be_exactly_one_of_direct_or_brokered() {
        let both = UpstreamConfig {
            name: "x".into(),
            url: Some("http://127.0.0.1:1/mcp".into()),
            brokered: true,
        };
        let neither = UpstreamConfig {
            name: "x".into(),
            url: None,
            brokered: false,
        };
        assert!(UpstreamPool::with_broker(&[both], Some(&link())).is_err());
        assert!(UpstreamPool::with_broker(&[neither], Some(&link())).is_err());
    }

    #[test]
    fn duplicate_and_unsafe_names_are_refused() {
        let dup = [
            UpstreamConfig::direct("a", "http://127.0.0.1:1/mcp"),
            UpstreamConfig::direct("a", "http://127.0.0.1:2/mcp"),
        ];
        assert!(UpstreamPool::from_config(&dup).is_err());
        let unsafe_name = [UpstreamConfig::brokered("../admin")];
        assert!(UpstreamPool::with_broker(&unsafe_name, Some(&link())).is_err());
    }

    #[test]
    fn broker_link_must_be_loopback_http() {
        for ok in [
            "http://127.0.0.1:8090",
            "http://localhost:8090",
            "http://[::1]:8090",
        ] {
            assert!(BrokerLink::new(ok, "k").is_ok(), "{ok}");
        }
        for bad in [
            "http://10.0.0.5:8090",
            "https://127.0.0.1:8090",
            "http://broker.internal:8090",
            "not a url",
        ] {
            assert!(BrokerLink::new(bad, "k").is_err(), "{bad}");
        }
        assert!(BrokerLink::new("http://127.0.0.1:8090", "").is_err());
    }
}
