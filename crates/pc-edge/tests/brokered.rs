//! A brokered upstream end to end: client -> edge -> broker relay -> upstream.
//! The upstream requires a credential the edge never holds, and keeps a
//! session that must survive the extra hop. ADR-0006.

mod common;

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use pc_broker::config::BrokerConfig;
use pc_broker::relay::Relay;
use pc_broker::{MemoryStore, SecretStore};
use pc_core::{Principal, PrincipalId, PrincipalKind, TenantId};
use pc_edge::auth::{AuthContext, Authenticator};
use pc_edge::config::UpstreamConfig;
use pc_edge::gateway::Gateway;
use pc_edge::security::SecurityPolicy;
use pc_edge::session::SessionSigner;
use pc_edge::transport::Transport;
use pc_edge::transport::http::HttpTransport;
use pc_edge::upstream::{BrokerLink, UpstreamPool};
use serde_json::Value;
use zeroize::Zeroizing;

const BROKER_KEY: &str = "edge-to-broker-key-0123456789abcdef";
const CREDENTIAL: &str = "pat-upstream-secret";
const CLIENT_TOKEN: &str = "client-token";
const INIT: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28","capabilities":{}}}"#;
const CALL: &[u8] =
    br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"t","arguments":{}}}"#;

/// Requires `Authorization: Bearer <CREDENTIAL>`, opens a session on
/// `initialize`, and requires it afterwards.
#[derive(Clone, Default)]
struct GuardedUpstream {
    auth_seen: Arc<Mutex<Vec<String>>>,
}

async fn guarded(
    State(up): State<GuardedUpstream>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    up.auth_seen.lock().unwrap().push(auth.clone());
    if auth != format!("Bearer {CREDENTIAL}") {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let req: Value = serde_json::from_slice(&body).unwrap_or_default();
    let session = if req["method"] == "initialize" {
        "guarded-1".to_string()
    } else {
        match headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) {
            Some("guarded-1") => "guarded-1".to_string(),
            Some(_) => return StatusCode::NOT_FOUND.into_response(),
            None => return StatusCode::BAD_REQUEST.into_response(),
        }
    };
    let resp = serde_json::json!({"jsonrpc":"2.0","id":req["id"],"result":{"ok":true}});
    (
        [
            ("content-type", "application/json".to_string()),
            ("mcp-session-id", session),
        ],
        resp.to_string(),
    )
        .into_response()
}

async fn listen(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr.to_string()
}

/// Start upstream, broker and edge. The edge gets `edge_key` for the broker.
async fn chain(edge_key: &str) -> (GuardedUpstream, String) {
    let up = GuardedUpstream::default();
    let up_addr = listen(
        Router::new()
            .route("/mcp", post(guarded))
            .with_state(up.clone()),
    )
    .await;

    let cfg: BrokerConfig = toml::from_str(&format!(
        r#"
        [server]
        bind = "127.0.0.1:0"
        key_env = "UNUSED"
        [store]
        path = "unused"
        passphrase_env = "UNUSED"
        [egress]
        allow = ["127.0.0.1/32"]
        [[upstream]]
        name = "guarded"
        url = "http://{up_addr}/mcp"
        credential = {{ kind = "static", header = "authorization", secret = "pat", prefix = "Bearer " }}
        "#
    ))
    .unwrap();
    let store = MemoryStore::new();
    store.put("pat", Zeroizing::new(CREDENTIAL.into())).unwrap();
    let relay = Relay::new(
        &cfg,
        Zeroizing::new(BROKER_KEY.as_bytes().to_vec()),
        Box::new(store),
    )
    .unwrap();
    let broker_addr = listen(relay.router()).await;

    let link = BrokerLink::new(&format!("http://{broker_addr}"), edge_key).unwrap();
    let upstreams =
        UpstreamPool::with_broker(&[UpstreamConfig::brokered("guarded")], Some(&link)).unwrap();
    let ctx = AuthContext {
        tenant: TenantId::new("default").unwrap(),
        principal: Principal::new(PrincipalId::new("agent"), PrincipalKind::Pat),
        upstream: "guarded".into(),
        roles: Vec::new(),
        attributes: std::collections::BTreeMap::new(),
    };
    let gateway = Gateway::new(
        Authenticator::with_static_context(CLIENT_TOKEN, ctx),
        upstreams,
        SessionSigner::from_key(b"session-key-0123456789abcdef0123".to_vec()),
    );
    let bind = {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().to_string()
    };
    let security = SecurityPolicy::new(Vec::new(), Vec::new(), &bind);
    let transport = HttpTransport::new(bind.clone(), "/mcp".into(), security);
    tokio::spawn(async move {
        let _ = transport.serve(gateway).await;
    });
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(&bind).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    (up, format!("http://{bind}/mcp"))
}

async fn post_mcp(url: &str, body: &'static [u8], session: Option<&str>) -> reqwest::Response {
    let mut req = reqwest::Client::new()
        .post(url)
        .bearer_auth(CLIENT_TOKEN)
        .header("content-type", "application/json")
        .body(body);
    if let Some(s) = session {
        req = req.header("mcp-session-id", s);
    }
    req.send().await.unwrap()
}

#[tokio::test]
async fn brokered_call_carries_the_credential_and_the_session() {
    let (up, url) = chain(BROKER_KEY).await;

    let init = post_mcp(&url, INIT, None).await;
    assert_eq!(init.status(), 200);
    let token = init.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        !token.contains("guarded-1"),
        "the edge wraps the upstream id"
    );

    let call = post_mcp(&url, CALL, Some(&token)).await;
    assert_eq!(call.status(), 200);
    let body: Value = serde_json::from_slice(&call.bytes().await.unwrap()).unwrap();
    assert_eq!(body["result"]["ok"], true);

    // The upstream saw the credential on every call; the broker key and the
    // client's token never reached it.
    for auth in up.auth_seen.lock().unwrap().iter() {
        assert_eq!(auth, &format!("Bearer {CREDENTIAL}"));
    }
}

#[tokio::test]
async fn client_never_sees_the_credential() {
    let (_up, url) = chain(BROKER_KEY).await;
    let resp = post_mcp(&url, INIT, None).await;
    let headers = format!("{:?}", resp.headers());
    let body = resp.text().await.unwrap();
    assert!(!headers.contains(CREDENTIAL));
    assert!(!body.contains(CREDENTIAL));
}

#[tokio::test]
async fn broker_refusal_reaches_the_client_as_a_gateway_error() {
    // The edge holds the wrong broker key; the broker's 401 must not look like
    // the client failed to authenticate.
    let (up, url) = chain("wrong-broker-key-0123456789abcdefgh").await;
    let resp = post_mcp(&url, INIT, None).await;
    assert_eq!(resp.status(), 502);
    assert!(
        up.auth_seen.lock().unwrap().is_empty(),
        "nothing reached the upstream"
    );
}
