//! The broker relay end to end: a real relay server in front of a fake
//! upstream and a fake OAuth token endpoint that rotates refresh tokens.
//! ADR-0006.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use pc_broker::config::BrokerConfig;
use pc_broker::relay::Relay;
use pc_broker::{EncryptedFileStore, MemoryStore, SecretStore};
use zeroize::Zeroizing;

const KEY: &str = "edge-to-broker-key-0123456789abcdef";

// ---- fake upstream ---------------------------------------------------------

/// Records what reached it. Accepts a request when its `Authorization` header
/// is in `accept`; tokens in `revoked` get 401 once and are then accepted.
#[derive(Clone, Default)]
struct Upstream {
    seen: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
    accept_prefix: Arc<Mutex<String>>,
    revoked_once: Arc<Mutex<Vec<String>>>,
    redirect_to: Arc<Mutex<Option<String>>>,
}

impl Upstream {
    fn hits(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
    fn last(&self) -> BTreeMap<String, String> {
        self.seen.lock().unwrap().last().cloned().unwrap()
    }
}

async fn upstream_handler(
    State(up): State<Upstream>,
    method: axum::http::Method,
    headers: HeaderMap,
) -> Response {
    let mut seen: BTreeMap<String, String> = headers
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    seen.insert(":method".into(), method.to_string());
    up.seen.lock().unwrap().push(seen);
    if let Some(to) = up.redirect_to.lock().unwrap().clone() {
        return (StatusCode::TEMPORARY_REDIRECT, [("location", to)]).into_response();
    }
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    {
        let mut revoked = up.revoked_once.lock().unwrap();
        if let Some(i) = revoked.iter().position(|t| *t == auth) {
            revoked.remove(i);
            return StatusCode::UNAUTHORIZED.into_response();
        }
    }
    if !auth.starts_with(up.accept_prefix.lock().unwrap().as_str()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    (
        [
            ("content-type", "application/json"),
            ("mcp-session-id", "up-session-1"),
            ("set-cookie", "upstream=1"),
            ("x-upstream-secret", "do-not-relay"),
        ],
        r#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
    )
        .into_response()
}

// ---- fake token endpoint ---------------------------------------------------

/// Issues `at-N` access tokens and rotates refresh tokens `rt-0` -> `rt-1` ...
#[derive(Clone)]
struct TokenServer {
    calls: Arc<AtomicUsize>,
    current_refresh: Arc<Mutex<String>>,
    expires_in: u64,
    refuse: Arc<Mutex<bool>>,
}

async fn token_handler(State(ts): State<TokenServer>, body: String) -> Response {
    let form: BTreeMap<String, String> = body
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    if *ts.refuse.lock().unwrap() {
        return (StatusCode::BAD_REQUEST, r#"{"error":"invalid_grant"}"#).into_response();
    }
    let mut current = ts.current_refresh.lock().unwrap();
    if form.get("grant_type").map(String::as_str) != Some("refresh_token")
        || form.get("refresh_token") != Some(&*current)
        || form.get("client_id").map(String::as_str) != Some("client-1")
    {
        return (StatusCode::BAD_REQUEST, r#"{"error":"invalid_grant"}"#).into_response();
    }
    let n = ts.calls.fetch_add(1, Ordering::SeqCst) + 1;
    *current = format!("rt-{n}");
    let body = serde_json::json!({
        "access_token": format!("at-{n}"),
        "token_type": "Bearer",
        "expires_in": ts.expires_in,
        "refresh_token": format!("rt-{n}"),
    });
    ([("content-type", "application/json")], body.to_string()).into_response()
}

// ---- harness ---------------------------------------------------------------

async fn listen(app: Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

async fn spawn_upstream() -> (Upstream, SocketAddr) {
    let up = Upstream::default();
    let app = Router::new()
        .route("/mcp", post(upstream_handler).delete(upstream_handler))
        .with_state(up.clone());
    (up.clone(), listen(app).await)
}

async fn spawn_token_server(expires_in: u64) -> (TokenServer, SocketAddr) {
    let ts = TokenServer {
        calls: Arc::new(AtomicUsize::new(0)),
        current_refresh: Arc::new(Mutex::new("rt-0".into())),
        expires_in,
        refuse: Arc::new(Mutex::new(false)),
    };
    let app = Router::new()
        .route("/token", post(token_handler))
        .with_state(ts.clone());
    (ts.clone(), listen(app).await)
}

fn config(upstreams: &str) -> BrokerConfig {
    toml::from_str(&format!(
        r#"
        [server]
        bind = "127.0.0.1:0"
        key_env = "UNUSED"
        [store]
        path = "unused"
        passphrase_env = "UNUSED"
        [egress]
        allow = ["127.0.0.1/32"]
        {upstreams}
        "#
    ))
    .unwrap()
}

fn static_cfg(up: SocketAddr) -> BrokerConfig {
    config(&format!(
        r#"[[upstream]]
        name = "gh"
        url = "http://{up}/mcp"
        credential = {{ kind = "static", header = "authorization", secret = "pat", prefix = "Bearer " }}"#
    ))
}

fn oauth_cfg(up: SocketAddr, token: SocketAddr) -> BrokerConfig {
    config(&format!(
        r#"[[upstream]]
        name = "ao"
        url = "http://{up}/mcp"
        [upstream.credential]
        kind = "oauth_refresh"
        token_url = "http://{token}/token"
        client_id = "client-1"
        refresh_secret = "rt"
        resource = "http://{up}/mcp""#
    ))
}

fn store_with(pairs: &[(&str, &str)]) -> Box<dyn SecretStore> {
    let s = MemoryStore::new();
    for (k, v) in pairs {
        s.put(k, Zeroizing::new((*v).to_string())).unwrap();
    }
    Box::new(s)
}

fn key() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(KEY.as_bytes().to_vec())
}

async fn start(cfg: &BrokerConfig, store: Box<dyn SecretStore>) -> String {
    let relay = Relay::new(cfg, key(), store).unwrap();
    let addr = listen(relay.router()).await;
    format!("http://{addr}/relay")
}

async fn call(base: &str, upstream: &str, key: Option<&str>) -> reqwest::Response {
    let mut req = reqwest::Client::new()
        .post(format!("{base}/{upstream}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-session-id", "up-session-1")
        .header("cookie", "edge=1")
        .header("x-forwarded-for", "10.0.0.1")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
    if let Some(k) = key {
        req = req.bearer_auth(k);
    }
    req.send().await.unwrap()
}

// ---- tests -----------------------------------------------------------------

#[tokio::test]
async fn request_without_the_broker_key_is_refused_before_the_upstream() {
    let (up, addr) = spawn_upstream().await;
    let base = start(&static_cfg(addr), store_with(&[("pat", "ghp_x")])).await;

    for key in [None, Some("wrong-key")] {
        let resp = call(&base, "gh", key).await;
        assert_eq!(resp.status(), 401);
        assert_eq!(resp.headers()["x-portcullis-broker-error"], "broker_key");
    }
    assert_eq!(up.hits(), 0);
}

#[tokio::test]
async fn unknown_upstream_is_not_found() {
    let (_up, addr) = spawn_upstream().await;
    let base = start(&static_cfg(addr), store_with(&[("pat", "ghp_x")])).await;
    assert_eq!(call(&base, "nope", Some(KEY)).await.status(), 404);
}

#[tokio::test]
async fn static_credential_is_attached_and_only_allowlisted_headers_cross() {
    let (up, addr) = spawn_upstream().await;
    *up.accept_prefix.lock().unwrap() = "Bearer ghp_x".into();
    let base = start(&static_cfg(addr), store_with(&[("pat", "ghp_x")])).await;

    let resp = call(&base, "gh", Some(KEY)).await;
    assert_eq!(resp.status(), 200);

    let seen = up.last();
    assert_eq!(
        seen["authorization"], "Bearer ghp_x",
        "the credential, not the broker key"
    );
    assert_eq!(seen["mcp-session-id"], "up-session-1");
    assert_eq!(seen["content-type"], "application/json");
    for leaked in ["cookie", "x-forwarded-for"] {
        assert!(!seen.contains_key(leaked), "{leaked} reached the upstream");
    }

    assert_eq!(resp.headers()["mcp-session-id"], "up-session-1");
    for leaked in ["set-cookie", "x-upstream-secret"] {
        assert!(
            !resp.headers().contains_key(leaked),
            "{leaked} reached the edge"
        );
    }
}

#[tokio::test]
async fn delete_is_relayed_with_the_session() {
    let (up, addr) = spawn_upstream().await;
    *up.accept_prefix.lock().unwrap() = "Bearer ".into();
    let base = start(&static_cfg(addr), store_with(&[("pat", "ghp_x")])).await;

    let resp = reqwest::Client::new()
        .delete(format!("{base}/gh"))
        .bearer_auth(KEY)
        .header("mcp-session-id", "up-session-1")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let seen = up.last();
    assert_eq!(seen[":method"], "DELETE");
    assert_eq!(seen["mcp-session-id"], "up-session-1");
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let (up, addr) = spawn_upstream().await;
    let (elsewhere, other) = spawn_upstream().await;
    *up.redirect_to.lock().unwrap() = Some(format!("http://{other}/mcp"));
    let base = start(&static_cfg(addr), store_with(&[("pat", "ghp_x")])).await;

    assert_eq!(call(&base, "gh", Some(KEY)).await.status(), 307);
    assert_eq!(
        elsewhere.hits(),
        0,
        "the credential never left for another URL"
    );
}

#[tokio::test]
async fn oauth_access_token_is_fetched_once_and_reused() {
    let (up, addr) = spawn_upstream().await;
    *up.accept_prefix.lock().unwrap() = "Bearer at-".into();
    let (ts, token) = spawn_token_server(3600).await;
    let base = start(&oauth_cfg(addr, token), store_with(&[("rt", "rt-0")])).await;

    for _ in 0..3 {
        assert_eq!(call(&base, "ao", Some(KEY)).await.status(), 200);
    }
    assert_eq!(ts.calls.load(Ordering::SeqCst), 1);
    assert_eq!(up.last()["authorization"], "Bearer at-1");
}

#[tokio::test]
async fn concurrent_requests_share_one_refresh() {
    let (up, addr) = spawn_upstream().await;
    *up.accept_prefix.lock().unwrap() = "Bearer at-".into();
    let (ts, token) = spawn_token_server(3600).await;
    let base = start(&oauth_cfg(addr, token), store_with(&[("rt", "rt-0")])).await;

    let calls: Vec<_> = (0..10)
        .map(|_| {
            let base = base.clone();
            tokio::spawn(async move { call(&base, "ao", Some(KEY)).await.status() })
        })
        .collect();
    for c in calls {
        assert_eq!(c.await.unwrap(), 200);
    }
    // A second refresh would also have presented a retired refresh token.
    assert_eq!(ts.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn rejected_access_token_is_refreshed_and_retried_once() {
    let (up, addr) = spawn_upstream().await;
    *up.accept_prefix.lock().unwrap() = "Bearer at-".into();
    let (ts, token) = spawn_token_server(3600).await;
    let base = start(&oauth_cfg(addr, token), store_with(&[("rt", "rt-0")])).await;
    assert_eq!(call(&base, "ao", Some(KEY)).await.status(), 200);

    // The upstream revokes at-1.
    up.revoked_once.lock().unwrap().push("Bearer at-1".into());
    assert_eq!(call(&base, "ao", Some(KEY)).await.status(), 200);
    assert_eq!(ts.calls.load(Ordering::SeqCst), 2);
    assert_eq!(up.last()["authorization"], "Bearer at-2");
}

#[tokio::test]
async fn persistent_rejection_is_relayed_after_one_retry() {
    let (up, addr) = spawn_upstream().await;
    *up.accept_prefix.lock().unwrap() = "never".into();
    let (ts, token) = spawn_token_server(3600).await;
    let base = start(&oauth_cfg(addr, token), store_with(&[("rt", "rt-0")])).await;

    let resp = call(&base, "ao", Some(KEY)).await;
    assert_eq!(resp.status(), 401);
    assert!(
        !resp.headers().contains_key("x-portcullis-broker-error"),
        "the upstream's own 401 is relayed as the upstream's"
    );
    assert_eq!(up.hits(), 2, "one attempt and one retry, no loop");
    assert_eq!(ts.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn expiring_token_is_refreshed_before_use() {
    let (up, addr) = spawn_upstream().await;
    *up.accept_prefix.lock().unwrap() = "Bearer at-".into();
    // A 2-second token is used for 1 second (half its life).
    let (ts, token) = spawn_token_server(2).await;
    let base = start(&oauth_cfg(addr, token), store_with(&[("rt", "rt-0")])).await;

    assert_eq!(call(&base, "ao", Some(KEY)).await.status(), 200);
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    assert_eq!(call(&base, "ao", Some(KEY)).await.status(), 200);
    assert_eq!(ts.calls.load(Ordering::SeqCst), 2);
    assert_eq!(up.last()["authorization"], "Bearer at-2");
}

#[tokio::test]
async fn rotated_refresh_token_is_written_to_the_encrypted_store() {
    let (up, addr) = spawn_upstream().await;
    *up.accept_prefix.lock().unwrap() = "Bearer at-".into();
    let (_ts, token) = spawn_token_server(3600).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secrets.pcs");
    let store = EncryptedFileStore::create(&path, "pw").unwrap();
    store.put("rt", Zeroizing::new("rt-0".into())).unwrap();
    let base = start(&oauth_cfg(addr, token), Box::new(store)).await;

    assert_eq!(call(&base, "ao", Some(KEY)).await.status(), 200);
    // A restarted broker would read this from disk.
    let reopened = EncryptedFileStore::open(&path, "pw").unwrap();
    assert_eq!(reopened.get("rt").unwrap().as_str(), "rt-1");
}

#[tokio::test]
async fn refused_refresh_fails_closed_without_calling_the_upstream() {
    let (up, addr) = spawn_upstream().await;
    let (ts, token) = spawn_token_server(3600).await;
    *ts.refuse.lock().unwrap() = true;
    let base = start(&oauth_cfg(addr, token), store_with(&[("rt", "rt-0")])).await;

    let resp = call(&base, "ao", Some(KEY)).await;
    assert_eq!(resp.status(), 502);
    assert_eq!(resp.headers()["x-portcullis-broker-error"], "credential");
    assert_eq!(up.hits(), 0, "no unauthenticated request was sent");
}

#[test]
fn configuration_is_checked_before_serving() {
    let up: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let ok = static_cfg(up);
    let store = || store_with(&[("pat", "x")]);
    assert!(Relay::new(&ok, key(), store()).is_ok());

    let mut cfg = ok.clone();
    cfg.server.bind = "0.0.0.0:8090".into();
    assert!(
        Relay::new(&cfg, key(), store()).is_err(),
        "non-loopback bind"
    );

    assert!(
        Relay::new(&ok, Zeroizing::new(b"short".to_vec()), store()).is_err(),
        "short key"
    );

    let mut cfg = ok.clone();
    cfg.egress.allow = vec!["example.com".into()];
    assert!(
        Relay::new(&cfg, key(), store()).is_err(),
        "egress denies the URL"
    );

    let mut cfg = ok.clone();
    cfg.upstream[0].url = "http://169.254.169.254/latest".into();
    cfg.egress.allow = vec!["0.0.0.0/0".into()];
    assert!(
        Relay::new(&cfg, key(), store()).is_err(),
        "IMDS is never allowed"
    );

    assert!(
        Relay::new(&ok, key(), store_with(&[])).is_err(),
        "named secret missing"
    );

    let mut cfg = ok.clone();
    cfg.upstream[0].name = "../x".into();
    assert!(Relay::new(&cfg, key(), store()).is_err(), "unsafe name");

    let mut cfg = ok.clone();
    cfg.upstream.push(cfg.upstream[0].clone());
    assert!(Relay::new(&cfg, key(), store()).is_err(), "duplicate name");

    let reserved = config(&format!(
        r#"[[upstream]]
        name = "gh"
        url = "http://{up}/mcp"
        credential = {{ kind = "static", header = "mcp-session-id", secret = "pat" }}"#
    ));
    assert!(
        Relay::new(&reserved, key(), store()).is_err(),
        "reserved header"
    );

    let ftp = config(
        r#"[[upstream]]
        name = "gh"
        url = "ftp://127.0.0.1/x"
        credential = { kind = "static", header = "authorization", secret = "pat" }"#,
    );
    assert!(Relay::new(&ftp, key(), store()).is_err(), "non-http scheme");
}
