//! The broker's relay API: the edge's upstream calls for brokered upstreams.
//!
//! The edge sends `POST /relay/{upstream}` (or `DELETE` to end a session) with
//! the shared broker key. The broker looks up the upstream's URL, which it
//! owns, attaches the credential, sends the request, and streams the response
//! back (ADR-0006). Headers are allowlisted both ways, so neither side can
//! smuggle anything else across:
//!
//! - to the upstream: `Content-Type`, `Accept`, `Mcp-Session-Id`, and the
//!   credential;
//! - back to the edge: status, `Content-Type`, `Mcp-Session-Id`.
//!
//! The edge never receives a credential value.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use subtle::ConstantTimeEq;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::Broker;
use crate::config::{BrokerConfig, CredentialConfig, is_valid_upstream_name};
use crate::egress::{Destination, EgressPolicy};
use crate::oauth::{CredentialError, OAuthRefresh, OAuthRefreshConfig};

/// The Streamable HTTP session header, relayed both ways.
const SESSION_HEADER: &str = "mcp-session-id";
/// Shortest edge-to-broker key accepted.
const MIN_KEY_LEN: usize = 32;
/// Headers a static credential may not replace: the relayed ones and the ones
/// that frame the request.
const RESERVED_HEADERS: &[&str] = &[
    "content-type",
    "accept",
    SESSION_HEADER,
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
];

/// Why the relay could not be built from configuration.
#[derive(Debug, thiserror::Error)]
pub enum RelayConfigError {
    #[error("{0}")]
    Invalid(String),
    #[error("secret store: {0}")]
    Store(#[from] crate::BrokerError),
}

fn invalid(msg: impl Into<String>) -> RelayConfigError {
    RelayConfigError::Invalid(msg.into())
}

/// How the broker authenticates to one upstream.
enum Credential {
    /// Resolved per request through [`Broker::injection_for`].
    Static,
    OAuth(Box<OAuthRefresh>),
}

struct Route {
    url: reqwest::Url,
    credential: Credential,
}

struct RelayState {
    key: Zeroizing<Vec<u8>>,
    routes: HashMap<String, Route>,
    broker: Arc<Broker>,
    client: reqwest::Client,
}

/// A configured relay, ready to serve.
pub struct Relay {
    bind: SocketAddr,
    state: Arc<RelayState>,
}

impl std::fmt::Debug for Relay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render the key or credentials.
        f.debug_struct("Relay")
            .field("bind", &self.bind)
            .field("upstreams", &self.state.routes.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl Relay {
    /// Validate `config` and build the relay around an opened secret store.
    /// Everything that can be checked before the first request is checked
    /// here: the bind address is loopback, every name is path-safe, every URL
    /// a credential can reach passes egress, every named secret exists, and
    /// every static header is settable.
    pub fn new(
        config: &BrokerConfig,
        key: Zeroizing<Vec<u8>>,
        store: Box<dyn crate::SecretStore>,
    ) -> Result<Self, RelayConfigError> {
        let bind: SocketAddr = config
            .server
            .bind
            .parse()
            .map_err(|_| invalid("server.bind must be an IP address and port"))?;
        if !bind.ip().is_loopback() {
            return Err(invalid(
                "server.bind must be a loopback address: the edge-to-broker link has \
                 no TLS yet (ADR-0006)",
            ));
        }
        if key.len() < MIN_KEY_LEN {
            return Err(invalid(format!(
                "the broker key must be at least {MIN_KEY_LEN} bytes"
            )));
        }
        let egress = EgressPolicy::from_strings(&config.egress.allow, false)?;

        let mut routes = HashMap::new();
        let mut injections = Vec::new();
        for up in &config.upstream {
            if !is_valid_upstream_name(&up.name) {
                return Err(invalid(format!(
                    "upstream name {:?} may use only letters, digits, '.', '_' and '-'",
                    up.name
                )));
            }
            let url = checked_url(&up.url, &egress, &up.name)?;
            let credential = match &up.credential {
                CredentialConfig::Static {
                    header,
                    secret,
                    prefix,
                } => {
                    let name = HeaderName::from_bytes(header.as_bytes()).map_err(|_| {
                        invalid(format!("upstream {:?}: invalid header {header:?}", up.name))
                    })?;
                    if RESERVED_HEADERS.contains(&name.as_str()) {
                        return Err(invalid(format!(
                            "upstream {:?}: header {header:?} is relayed or framing and \
                             cannot carry a credential",
                            up.name
                        )));
                    }
                    store.get(secret)?;
                    injections.push(crate::InjectionRule {
                        upstream: up.name.clone(),
                        header: name.as_str().to_string(),
                        secret: secret.clone(),
                        value_prefix: prefix.clone(),
                    });
                    Credential::Static
                }
                CredentialConfig::OauthRefresh {
                    token_url,
                    client_id,
                    refresh_secret,
                    resource,
                    scope,
                } => {
                    let token_url = checked_url(token_url, &egress, &up.name)?;
                    store.get(refresh_secret)?;
                    Credential::OAuth(Box::new(OAuthRefresh::new(OAuthRefreshConfig {
                        token_url,
                        client_id: client_id.clone(),
                        refresh_secret: refresh_secret.clone(),
                        resource: resource.clone(),
                        scope: scope.clone(),
                    })))
                }
            };
            if routes
                .insert(up.name.clone(), Route { url, credential })
                .is_some()
            {
                return Err(invalid(format!("upstream {:?} is listed twice", up.name)));
            }
        }

        let minter_key = random_key()?;
        let broker = Broker::new(
            store,
            crate::TokenMinter::from_key(minter_key.to_vec()),
            egress,
            injections,
        );
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .pool_idle_timeout(Duration::from_secs(90))
            // A redirect would carry the credential to a URL egress never saw.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| invalid("could not build the HTTP client"))?;
        Ok(Self {
            bind,
            state: Arc::new(RelayState {
                key,
                routes,
                broker: Arc::new(broker),
                client,
            }),
        })
    }

    /// The address the relay will listen on.
    #[must_use]
    pub fn bind(&self) -> SocketAddr {
        self.bind
    }

    /// The axum router, for serving or for tests.
    pub fn router(&self) -> Router {
        Router::new()
            .route("/relay/{upstream}", post(relay_post).delete(relay_delete))
            .with_state(Arc::clone(&self.state))
    }

    /// Listen on the configured address until the server exits.
    pub async fn serve(self) -> std::io::Result<()> {
        let listener = tokio::net::TcpListener::bind(self.bind).await?;
        info!(bind = %self.bind, upstreams = self.state.routes.len(), "broker relay listening");
        axum::serve(listener, self.router()).await
    }
}

/// Parse a URL a credential will be sent to and check it against egress.
fn checked_url(
    raw: &str,
    egress: &EgressPolicy,
    upstream: &str,
) -> Result<reqwest::Url, RelayConfigError> {
    let url = reqwest::Url::parse(raw)
        .map_err(|_| invalid(format!("upstream {upstream:?}: invalid URL {raw:?}")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(invalid(format!(
            "upstream {upstream:?}: only http and https URLs are supported"
        )));
    }
    let Some(host) = url.host_str() else {
        return Err(invalid(format!("upstream {upstream:?}: URL has no host")));
    };
    // IPv6 hosts come bracketed; an IP literal is checked as both a host
    // string and an address, so either rule form can allow it.
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let dest = Destination {
        host: Some(bare.to_ascii_lowercase()),
        ip: bare.parse::<std::net::IpAddr>().ok(),
    };
    if !egress.evaluate(&dest).is_allowed() {
        return Err(invalid(format!(
            "upstream {upstream:?}: {raw:?} is not allowed by the egress allowlist"
        )));
    }
    Ok(url)
}

fn random_key() -> Result<Zeroizing<[u8; 32]>, RelayConfigError> {
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *key)
        .map_err(|_| RelayConfigError::Store(crate::BrokerError::Random))?;
    Ok(key)
}

/// Marks a response the broker produced itself, as opposed to one it relayed
/// from the upstream. The edge turns these into a gateway error, so a broker
/// status (for example a 401 for a bad broker key) never reaches the client
/// looking like the upstream's answer. The value is a short fixed code.
pub const BROKER_ERROR_HEADER: &str = "x-portcullis-broker-error";

fn error(status: StatusCode, code: &'static str) -> Response {
    (
        status,
        [(BROKER_ERROR_HEADER, code)],
        axum::Json(serde_json::json!({ "error": code })),
    )
        .into_response()
}

/// Whether the request carries the shared broker key.
fn authorized(state: &RelayState, headers: &HeaderMap) -> bool {
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::as_bytes);
    presented.is_some_and(|p| p.len() == state.key.len() && bool::from(p.ct_eq(&state.key)))
}

async fn relay_post(
    State(state): State<Arc<RelayState>>,
    Path(upstream): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    relay(&state, &upstream, &headers, Method::POST, body).await
}

async fn relay_delete(
    State(state): State<Arc<RelayState>>,
    Path(upstream): Path<String>,
    headers: HeaderMap,
) -> Response {
    relay(&state, &upstream, &headers, Method::DELETE, Bytes::new()).await
}

async fn relay(
    state: &Arc<RelayState>,
    upstream: &str,
    headers: &HeaderMap,
    method: Method,
    body: Bytes,
) -> Response {
    if !authorized(state, headers) {
        return error(StatusCode::UNAUTHORIZED, "broker_key");
    }
    let Some(route) = state.routes.get(upstream) else {
        return error(StatusCode::NOT_FOUND, "unknown_upstream");
    };

    let mut resp = match send(state, upstream, route, headers, &method, body.clone()).await {
        Ok(r) => r,
        Err(r) => return *r,
    };
    // An OAuth upstream that rejects the token gets one retry with a fresh
    // one: the token may have been revoked or expired early. The request was
    // not processed, so resending it is safe.
    if resp.response.status() == reqwest::StatusCode::UNAUTHORIZED
        && let (Credential::OAuth(oauth), Some(used)) = (&route.credential, resp.used.as_ref())
    {
        oauth.invalidate(used).await;
        resp = match send(state, upstream, route, headers, &method, body).await {
            Ok(r) => r,
            Err(r) => return *r,
        };
    }
    let status = resp.response.status().as_u16();
    info!(upstream, method = %method, status, "relayed");
    back_to_edge(resp.response)
}

struct Sent {
    response: reqwest::Response,
    /// The OAuth access token sent, so a 401 can invalidate exactly it.
    used: Option<Zeroizing<String>>,
}

/// Build and send one upstream request. `Err` is a ready response for the
/// edge: the credential could not be produced or the upstream was unreachable.
async fn send(
    state: &Arc<RelayState>,
    upstream: &str,
    route: &Route,
    headers: &HeaderMap,
    method: &Method,
    body: Bytes,
) -> Result<Sent, Box<Response>> {
    let mut req = state.client.request(method.clone(), route.url.clone());
    for name in [header::CONTENT_TYPE, header::ACCEPT] {
        if let Some(v) = headers.get(&name) {
            req = req.header(name, v.clone());
        }
    }
    if let Some(v) = headers.get(SESSION_HEADER) {
        req = req.header(SESSION_HEADER, v.clone());
    }

    let mut used = None;
    let credential = match &route.credential {
        Credential::Static => match state.broker.injection_for(upstream) {
            Ok(Some(inj)) => sensitive(inj.value.as_str()).map(|v| (inj.header, v)),
            Ok(None) => Err(CredentialError::InvalidValue),
            Err(e) => Err(CredentialError::Store(e)),
        },
        Credential::OAuth(oauth) => match oauth.access_token(&state.broker, &state.client).await {
            Ok(token) => {
                let value = sensitive(&format!("Bearer {}", token.as_str()));
                used = Some(token);
                value.map(|v| ("authorization".to_string(), v))
            }
            Err(e) => Err(e),
        },
    };
    let (name, value) = credential.map_err(|e| {
        warn!(upstream, error = %e, "credential unavailable");
        Box::new(error(StatusCode::BAD_GATEWAY, "credential"))
    })?;
    req = req.header(name, value);

    let response = req.body(body).send().await.map_err(|e| {
        warn!(upstream, error = %e, "upstream unreachable");
        Box::new(error(StatusCode::BAD_GATEWAY, "unreachable"))
    })?;
    Ok(Sent { response, used })
}

/// A header value that `Debug` output and HTTP/2 header compression treat as
/// secret.
fn sensitive(value: &str) -> Result<HeaderValue, CredentialError> {
    let mut v = HeaderValue::from_str(value).map_err(|_| CredentialError::InvalidValue)?;
    v.set_sensitive(true);
    Ok(v)
}

/// Stream the upstream response back with only the allowlisted headers.
fn back_to_edge(resp: reqwest::Response) -> Response {
    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut builder = Response::builder().status(status);
    if let Some(v) = resp.headers().get(reqwest::header::CONTENT_TYPE) {
        builder = builder.header(header::CONTENT_TYPE, v.clone());
    }
    if let Some(v) = resp.headers().get(SESSION_HEADER) {
        builder = builder.header(SESSION_HEADER, v.clone());
    }
    builder
        .body(Body::from_stream(resp.bytes_stream()))
        .unwrap_or_else(|_| error(StatusCode::BAD_GATEWAY, "relay"))
}
