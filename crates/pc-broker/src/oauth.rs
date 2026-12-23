//! OAuth 2 refresh-token credentials (RFC 6749 §6).
//!
//! An MCP server protected by OAuth issues short-lived access tokens and a
//! refresh token, and many authorization servers rotate the refresh token on
//! every use. [`OAuthRefresh`] holds one such credential for one upstream:
//!
//! - The access token is cached in memory until shortly before it expires.
//! - One refresh runs at a time; concurrent callers wait for it and share the
//!   result, so a burst of requests costs one token call, not many.
//! - A rotated refresh token is written back to the store before the new
//!   access token is used, so a restart resumes with a valid token. It is also
//!   kept in memory: if the write fails, the running broker still uses the
//!   current token instead of the one the authorization server just retired.
//! - [`OAuthRefresh::invalidate`] drops the cached access token after an
//!   upstream 401, but only if it is still the token that was rejected.
//!
//! Rotation has a single writer: one broker process per credential
//! (ADR-0006). Token values never appear in logs or errors.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use tracing::{error, info};
use zeroize::Zeroizing;

use crate::Broker;
use crate::secret::SecretValue;

/// Refresh this long before the authorization server's stated expiry, so a
/// token does not expire between the check and the upstream's validation.
const EXPIRY_MARGIN: Duration = Duration::from_secs(30);
/// Assumed lifetime when the token response omits `expires_in`. Short, so a
/// missing value costs extra refreshes rather than failed requests.
const DEFAULT_LIFETIME: Duration = Duration::from_secs(60);
/// Largest token-endpoint response the broker will read.
const MAX_TOKEN_RESPONSE: usize = 64 * 1024;
/// Upper bound on one token call.
const TOKEN_TIMEOUT: Duration = Duration::from_secs(30);

/// Why a credential could not be produced. Never carries token material or
/// response bodies.
#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    #[error("secret store: {0}")]
    Store(#[from] crate::BrokerError),
    #[error("token endpoint request failed")]
    Transport(#[source] reqwest::Error),
    #[error("token endpoint answered HTTP {0}")]
    Status(u16),
    #[error("token endpoint response is malformed")]
    Malformed,
    #[error("token endpoint returned a token type other than bearer")]
    NotBearer,
    #[error("credential value cannot be sent as a header")]
    InvalidValue,
    #[error("secret store task failed")]
    Join,
}

/// The configuration of one refresh-token credential.
#[derive(Clone, Debug)]
pub struct OAuthRefreshConfig {
    pub token_url: reqwest::Url,
    pub client_id: String,
    pub refresh_secret: String,
    pub resource: Option<String>,
    pub scope: Option<String>,
}

struct Cached {
    access: Zeroizing<String>,
    refresh_at: Instant,
}

struct State {
    cached: Option<Cached>,
    /// The newest refresh token seen, once the broker has refreshed.
    latest_refresh: Option<Zeroizing<String>>,
}

/// One OAuth refresh-token credential.
pub struct OAuthRefresh {
    config: OAuthRefreshConfig,
    state: tokio::sync::Mutex<State>,
}

impl std::fmt::Debug for OAuthRefresh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render tokens.
        f.debug_struct("OAuthRefresh")
            .field("token_url", &self.config.token_url.as_str())
            .field("client_id", &self.config.client_id)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    refresh_token: Option<String>,
}

impl OAuthRefresh {
    #[must_use]
    pub fn new(config: OAuthRefreshConfig) -> Self {
        Self {
            config,
            state: tokio::sync::Mutex::new(State {
                cached: None,
                latest_refresh: None,
            }),
        }
    }

    /// A valid access token, refreshing first if the cached one is missing or
    /// about to expire.
    pub async fn access_token(
        &self,
        broker: &Arc<Broker>,
        client: &reqwest::Client,
    ) -> Result<SecretValue, CredentialError> {
        let mut state = self.state.lock().await;
        if let Some(c) = &state.cached
            && Instant::now() < c.refresh_at
        {
            return Ok(c.access.clone());
        }
        self.refresh(&mut state, broker, client).await
    }

    /// Forget the cached access token after the upstream rejected `rejected`.
    /// A token refreshed meanwhile by another request is kept.
    pub async fn invalidate(&self, rejected: &str) {
        let mut state = self.state.lock().await;
        if state
            .cached
            .as_ref()
            .is_some_and(|c| c.access.as_str() == rejected)
        {
            state.cached = None;
        }
    }

    async fn refresh(
        &self,
        state: &mut State,
        broker: &Arc<Broker>,
        client: &reqwest::Client,
    ) -> Result<SecretValue, CredentialError> {
        let refresh_token = match &state.latest_refresh {
            Some(t) => t.clone(),
            None => broker.secret(&self.config.refresh_secret)?,
        };
        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
            ("client_id", self.config.client_id.as_str()),
        ];
        if let Some(r) = &self.config.resource {
            form.push(("resource", r));
        }
        if let Some(s) = &self.config.scope {
            form.push(("scope", s));
        }
        let resp = client
            .post(self.config.token_url.clone())
            .header(reqwest::header::ACCEPT, "application/json")
            .form(&form)
            .timeout(TOKEN_TIMEOUT)
            .send()
            .await
            .map_err(CredentialError::Transport)?;
        let status = resp.status();
        let body = read_capped(resp, MAX_TOKEN_RESPONSE).await?;
        if !status.is_success() {
            error!(
                token_url = %self.config.token_url,
                status = status.as_u16(),
                "refresh-token grant refused"
            );
            return Err(CredentialError::Status(status.as_u16()));
        }
        let token: TokenResponse =
            serde_json::from_slice(&body).map_err(|_| CredentialError::Malformed)?;
        drop(body);
        if token
            .token_type
            .as_deref()
            .is_some_and(|t| !t.eq_ignore_ascii_case("bearer"))
        {
            return Err(CredentialError::NotBearer);
        }
        if token.access_token.is_empty() {
            return Err(CredentialError::Malformed);
        }

        if let Some(rotated) = token.refresh_token.filter(|r| !r.is_empty()) {
            let rotated = Zeroizing::new(rotated);
            if rotated != refresh_token {
                state.latest_refresh = Some(rotated.clone());
                self.persist(broker, rotated).await;
            }
        }

        let lifetime = token
            .expires_in
            .map_or(DEFAULT_LIFETIME, Duration::from_secs);
        let usable = if lifetime > EXPIRY_MARGIN * 2 {
            lifetime.saturating_sub(EXPIRY_MARGIN)
        } else {
            lifetime / 2
        };
        let access = Zeroizing::new(token.access_token);
        state.cached = Some(Cached {
            access: access.clone(),
            refresh_at: Instant::now() + usable,
        });
        info!(
            client_id = %self.config.client_id,
            lifetime_s = lifetime.as_secs(),
            "access token refreshed"
        );
        Ok(access)
    }

    /// Write a rotated refresh token back to the store. The store does
    /// blocking file I/O, so it runs off the async workers. A failure is
    /// logged, not returned: the token is already in memory, and failing the
    /// request would not bring the retired token back.
    async fn persist(&self, broker: &Arc<Broker>, rotated: Zeroizing<String>) {
        let broker = Arc::clone(broker);
        let name = self.config.refresh_secret.clone();
        let result = tokio::task::spawn_blocking(move || broker.replace_secret(&name, rotated))
            .await
            .map_err(|_| CredentialError::Join)
            .and_then(|r| r.map_err(CredentialError::Store));
        if result.is_ok() {
            info!(secret = %self.config.refresh_secret, "rotated refresh token stored");
        }
        if let Err(e) = result {
            error!(
                secret = %self.config.refresh_secret,
                error = %e,
                "could not store the rotated refresh token; it is held in memory \
                 only and will be lost on restart"
            );
        }
    }
}

/// Read a response body, refusing more than `cap` bytes.
async fn read_capped(
    mut resp: reqwest::Response,
    cap: usize,
) -> Result<Zeroizing<Vec<u8>>, CredentialError> {
    // The body holds tokens; zeroize it when dropped.
    let mut out = Zeroizing::new(Vec::new());
    while let Some(chunk) = resp.chunk().await.map_err(CredentialError::Transport)? {
        if out.len() + chunk.len() > cap {
            return Err(CredentialError::Malformed);
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}
