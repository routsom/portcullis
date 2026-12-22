//! Shared test harness: an in-process echo MCP upstream behind a real gateway
//! built from public `pc-edge` APIs (no env, no `unsafe`).

// Each integration-test binary uses only a subset of these helpers; the module
// is shared, so unused-in-one-binary is expected.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::routing::post;
use pc_core::{Principal, PrincipalId, PrincipalKind, TenantId};
use pc_edge::auth::{AuthContext, Authenticator};
use pc_edge::config::UpstreamConfig;
use pc_edge::gateway::Gateway;
use pc_edge::security::SecurityPolicy;
use pc_edge::session::SessionSigner;
use pc_edge::transport::Transport;
use pc_edge::transport::http::HttpTransport;
use pc_edge::upstream::UpstreamPool;

pub struct Harness {
    pub gateway_url: String,
    pub token: String,
    pub client: reqwest::Client,
}

/// Start an echo upstream and a default gateway in front of it.
pub async fn start() -> Harness {
    start_with(|g| g).await
}

/// Start like [`start`] but apply `customize` to the gateway (e.g. attach a
/// policy engine or rate limiter) before it serves.
pub async fn start_with(customize: impl FnOnce(Gateway) -> Gateway) -> Harness {
    let echo_addr = spawn_echo().await;
    let echo_url = format!("http://{echo_addr}/mcp");
    start_against(&echo_url, customize).await
}

/// Start a gateway in front of `upstream_url`, which need not be listening.
/// Readiness is checked by connecting, not by sending a request, so nothing
/// reaches the upstream (or a circuit breaker) before the test does.
pub async fn start_against(
    upstream_url: &str,
    customize: impl FnOnce(Gateway) -> Gateway,
) -> Harness {
    let echo_url = upstream_url.to_string();
    let token = "test-token".to_string();

    let ctx = AuthContext {
        tenant: TenantId::new("default").unwrap(),
        principal: Principal::new(PrincipalId::new("tester"), PrincipalKind::Pat),
        upstream: "echo".to_string(),
        roles: Vec::new(),
        attributes: std::collections::BTreeMap::new(),
    };
    let auth = Authenticator::with_static_context(&token, ctx);
    let upstreams =
        UpstreamPool::from_config(&[UpstreamConfig::direct("echo".to_string(), echo_url.clone())])
            .unwrap();
    let gateway = customize(Gateway::new(auth, upstreams, SessionSigner::ephemeral()));

    let gw_addr = reserve_port().await;
    let bind = gw_addr.to_string();
    // Empty origins + host derived from bind.
    let security = SecurityPolicy::new(Vec::new(), Vec::new(), &bind);
    let transport = HttpTransport::new(bind.clone(), "/mcp".to_string(), security);
    tokio::spawn(async move {
        let _ = transport.serve(gateway).await;
    });

    let client = reqwest::Client::new();
    let gateway_url = format!("http://{bind}/mcp");
    wait_listening(&gateway_url).await;

    Harness {
        gateway_url,
        token,
        client,
    }
}

/// Start `nodes` gateways in front of one shared echo upstream, all sharing the
/// same auth token and session signing key - i.e. an active-active cluster with
/// no session affinity. Any node can serve any request (CLAUDE.md §5 row #9).
pub async fn start_cluster(nodes: usize, session_key: &[u8]) -> Vec<Harness> {
    let echo_addr = spawn_echo().await;
    let echo_url = format!("http://{echo_addr}/mcp");
    let token = "test-token".to_string();

    let mut harnesses = Vec::new();
    for _ in 0..nodes {
        let ctx = AuthContext {
            tenant: TenantId::new("default").unwrap(),
            principal: Principal::new(PrincipalId::new("tester"), PrincipalKind::Pat),
            upstream: "echo".to_string(),
            roles: Vec::new(),
            attributes: std::collections::BTreeMap::new(),
        };
        let auth = Authenticator::with_static_context(&token, ctx);
        let upstreams = UpstreamPool::from_config(&[UpstreamConfig::direct(
            "echo".to_string(),
            echo_url.clone(),
        )])
        .unwrap();
        // Every node shares the same signing key, so a session token minted by
        // one node verifies on any other.
        let gateway = Gateway::new(
            auth,
            upstreams,
            SessionSigner::from_key(session_key.to_vec()),
        );

        let gw_addr = reserve_port().await;
        let bind = gw_addr.to_string();
        let security = SecurityPolicy::new(Vec::new(), Vec::new(), &bind);
        let transport = HttpTransport::new(bind.clone(), "/mcp".to_string(), security);
        tokio::spawn(async move {
            let _ = transport.serve(gateway).await;
        });

        let client = reqwest::Client::new();
        let gateway_url = format!("http://{bind}/mcp");
        wait_ready(&client, &gateway_url, &token).await;
        harnesses.push(Harness {
            gateway_url,
            token: token.clone(),
            client,
        });
    }
    harnesses
}

async fn wait_ready(client: &reqwest::Client, url: &str, token: &str) {
    for _ in 0..100 {
        let r = client
            .post(url)
            .bearer_auth(token)
            .header("content-type", "application/json")
            .body(br#"{"jsonrpc":"2.0","id":0,"method":"ping"}"#.as_slice())
            .send()
            .await;
        if r.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("gateway did not become ready");
}

async fn spawn_echo() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route("/mcp", post(echo_handler));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

/// Echoes back the request: the response `result` carries the method and the
/// verbatim params, so tests can assert faithful relay. For `initialize`, it
/// reflects the requested protocol version like a real server would.
async fn echo_handler(body: axum::body::Bytes) -> axum::response::Response {
    use axum::response::IntoResponse;
    let req: serde_json::Value = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    let id = req.get("id").cloned().unwrap_or(serde_json::Value::Null);
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = req
        .get("params")
        .cloned()
        .unwrap_or(serde_json::Value::Null);

    let result = if method == "initialize" {
        let version = params
            .get("protocolVersion")
            .and_then(|v| v.as_str())
            .unwrap_or("2026-07-28");
        serde_json::json!({
            "protocolVersion": version,
            "serverInfo": {"name": "echo", "version": "0"},
            "capabilities": {}
        })
    } else {
        serde_json::json!({ "echoed_method": method, "echoed_params": params })
    };

    let resp = serde_json::json!({"jsonrpc":"2.0","id":id,"result":result});
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        serde_json::to_vec(&resp).unwrap(),
    )
        .into_response()
}

async fn reserve_port() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    addr
}

/// A stateful MCP upstream, like a Streamable HTTP server that keeps sessions:
/// `initialize` opens a session and names it in `Mcp-Session-Id`; every later
/// request must carry a live id (400 if missing, 404 if unknown); `DELETE`
/// ends one. Responses echo the session id the upstream received, so tests can
/// prove what crossed the edge.
#[derive(Clone, Default)]
pub struct StatefulUpstream {
    sessions: std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
    next: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Requests that reached the upstream, of any method.
    pub hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl StatefulUpstream {
    /// Whether the upstream still holds this session.
    pub fn is_live(&self, id: &str) -> bool {
        self.sessions.lock().unwrap().contains(id)
    }

    pub fn hits(&self) -> usize {
        self.hits.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Start a [`StatefulUpstream`] and return it with its MCP URL.
pub async fn spawn_stateful() -> (StatefulUpstream, String) {
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use std::sync::atomic::Ordering;

    async fn on_post(
        State(up): State<StatefulUpstream>,
        headers: HeaderMap,
        body: axum::body::Bytes,
    ) -> axum::response::Response {
        up.hits.fetch_add(1, Ordering::SeqCst);
        let req: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        let id = req.get("id").cloned().unwrap_or_default();
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
        if method == "initialize" {
            // A client named "bad-session" gets an id the spec does not allow.
            let bad = req["params"]["clientInfo"]["name"] == "bad-session";
            let sid = if bad {
                "not visible ascii".to_string()
            } else {
                format!("up-{}", up.next.fetch_add(1, Ordering::SeqCst))
            };
            up.sessions.lock().unwrap().insert(sid.clone());
            let resp = serde_json::json!({"jsonrpc":"2.0","id":id,"result":{
                "protocolVersion": req["params"]["protocolVersion"],
                "serverInfo": {"name": "stateful", "version": "0"}, "capabilities": {}}});
            return (
                [
                    ("content-type", "application/json".to_string()),
                    ("mcp-session-id", sid),
                ],
                serde_json::to_vec(&resp).unwrap(),
            )
                .into_response();
        }
        let Some(sid) = headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        if !up.is_live(sid) {
            return StatusCode::NOT_FOUND.into_response();
        }
        let resp = serde_json::json!({"jsonrpc":"2.0","id":id,
            "result":{"echoed_method": method, "upstream_session": sid}});
        (
            [
                ("content-type", "application/json".to_string()),
                ("mcp-session-id", sid.to_string()),
            ],
            serde_json::to_vec(&resp).unwrap(),
        )
            .into_response()
    }

    async fn on_delete(State(up): State<StatefulUpstream>, headers: HeaderMap) -> StatusCode {
        up.hits.fetch_add(1, Ordering::SeqCst);
        let sid = headers.get("mcp-session-id").and_then(|v| v.to_str().ok());
        match sid {
            Some(sid) if up.sessions.lock().unwrap().remove(sid) => StatusCode::NO_CONTENT,
            Some(_) => StatusCode::NOT_FOUND,
            None => StatusCode::BAD_REQUEST,
        }
    }

    let up = StatefulUpstream::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/mcp", post(on_post).delete(on_delete))
        .with_state(up.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (up, format!("http://{addr}/mcp"))
}

/// Start one gateway node in front of `upstream_url` for a single principal,
/// signing sessions with `session_key`. Nodes built with the same key form one
/// cluster.
pub async fn start_node(upstream_url: &str, principal: &str, session_key: &[u8]) -> Harness {
    let token = format!("token-{principal}");
    let ctx = AuthContext {
        tenant: TenantId::new("default").unwrap(),
        principal: Principal::new(PrincipalId::new(principal), PrincipalKind::Pat),
        upstream: "up".to_string(),
        roles: Vec::new(),
        attributes: std::collections::BTreeMap::new(),
    };
    let auth = Authenticator::with_static_context(&token, ctx);
    let upstreams = UpstreamPool::from_config(&[UpstreamConfig::direct(
        "up".to_string(),
        upstream_url.to_string(),
    )])
    .unwrap();
    let gateway = Gateway::new(
        auth,
        upstreams,
        SessionSigner::from_key(session_key.to_vec()),
    );
    let bind = reserve_port().await.to_string();
    let security = SecurityPolicy::new(Vec::new(), Vec::new(), &bind);
    let transport = HttpTransport::new(bind.clone(), "/mcp".to_string(), security);
    tokio::spawn(async move {
        let _ = transport.serve(gateway).await;
    });
    let client = reqwest::Client::new();
    let gateway_url = format!("http://{bind}/mcp");
    wait_listening(&gateway_url).await;
    Harness {
        gateway_url,
        token,
        client,
    }
}

/// Wait until the gateway accepts connections, without sending a request the
/// upstream would see (a stateful upstream counts every request).
async fn wait_listening(url: &str) {
    let addr = url
        .trim_start_matches("http://")
        .trim_end_matches("/mcp")
        .to_string();
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(&addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("gateway did not start listening");
}
